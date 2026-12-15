use crate::config::PipelineConfig;
use crate::connectors::Connectors;
use crate::model::{ClassifierVerdict, ModelClient, RelevanceVerdict};
use crate::permissions::{Disclosure, Permissions};
use crate::solver::{SolveFailure, SolverDraft, repair, solve};
use crate::store::{ApprovalKind, AuditEvent, RequestStatus};
use bouncer_guard::{
    Canary, PrescreenConfig, PrescreenDecision, RedactKind, prescreen, redact, verify_quotes,
};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

pub const FALLBACK_ANSWER: &str = "Dunno";

#[derive(Clone, Copy)]
pub struct Deps<'a> {
    pub model: &'a dyn ModelClient,
    pub connectors: &'a Connectors,
    pub permissions: &'a Permissions,
}

#[derive(Debug, Clone)]
pub struct PipelineOutcome {
    pub status: RequestStatus,
    pub answer: Option<String>,
    pub reason: Option<String>,
    pub approval: Option<ApprovalKind>,
    pub held_answer: Option<String>,
    pub disclosure: Option<Disclosure>,
    pub audit_events: Vec<AuditEvent>,
}

pub struct Audit {
    request_id: String,
    client: String,
    events: Vec<AuditEvent>,
}

impl Audit {
    pub fn new(request_id: &str, client: &str) -> Self {
        Self {
            request_id: request_id.to_string(),
            client: client.to_string(),
            events: Vec::new(),
        }
    }

    pub fn push(
        &mut self,
        stage: &str,
        outcome: &str,
        rule: Option<String>,
        started: Option<Instant>,
    ) {
        self.push_counts(stage, outcome, rule, BTreeMap::new(), started);
    }

    fn push_counts(
        &mut self,
        stage: &str,
        outcome: &str,
        rule: Option<String>,
        redaction_counts: BTreeMap<RedactKind, usize>,
        started: Option<Instant>,
    ) {
        self.events.push(AuditEvent {
            request_id: self.request_id.clone(),
            client: self.client.clone(),
            stage: stage.to_string(),
            outcome: outcome.to_string(),
            rule,
            redaction_counts,
            duration_ms: started.map_or(0, |s| s.elapsed().as_millis() as u64),
        });
    }

    pub(crate) fn persist(self, store: &crate::store::Store) -> anyhow::Result<()> {
        self.events
            .iter()
            .try_for_each(|event| store.record_audit(event))
    }

    fn finish(
        self,
        status: RequestStatus,
        answer: Option<String>,
        reason: Option<String>,
    ) -> PipelineOutcome {
        PipelineOutcome {
            status,
            answer,
            reason,
            approval: None,
            held_answer: None,
            disclosure: None,
            audit_events: self.events,
        }
    }

    fn retry(self, reason: &str) -> PipelineOutcome {
        self.hold(ApprovalKind::Run, reason.to_string(), None)
    }

    fn unchecked(self, reason: &str, answer: String) -> PipelineOutcome {
        self.hold(ApprovalKind::Release, reason.to_string(), Some(answer))
    }

    fn hold(
        self,
        kind: ApprovalKind,
        reason: String,
        held_answer: Option<String>,
    ) -> PipelineOutcome {
        PipelineOutcome {
            approval: Some(kind),
            held_answer,
            ..self.finish(RequestStatus::PendingApproval, None, Some(reason))
        }
    }
}

fn verdict_str(verdict: ClassifierVerdict) -> &'static str {
    match verdict {
        ClassifierVerdict::Allow => "allow",
        ClassifierVerdict::Uncertain => "uncertain",
        ClassifierVerdict::Match => "match",
    }
}

fn relevance_str(verdict: RelevanceVerdict) -> &'static str {
    match verdict {
        RelevanceVerdict::Minimal => "minimal",
        RelevanceVerdict::Overshares => "overshares",
        RelevanceVerdict::Uncertain => "uncertain",
    }
}

pub async fn run_pipeline(
    request_id: &str,
    client: &str,
    question: &str,
    owner_approved: bool,
    cfg: &PipelineConfig,
    deps: Deps<'_>,
) -> PipelineOutcome {
    let mut audit = Audit::new(request_id, client);
    if !owner_approved {
        let started = Instant::now();
        let screen = prescreen(question, &PrescreenConfig::default());
        let matched = screen.decision == PrescreenDecision::Quarantine;
        audit.push(
            "input_prescreen",
            if matched { "match" } else { "allow" },
            screen.matched_rules.first().map(|r| format!("{r:?}")),
            Some(started),
        );
        if matched {
            return audit.retry("input_prescreen");
        }
    }

    let canary = Canary::generate();
    let solver_started = Instant::now();
    let solved = tokio::time::timeout(
        Duration::from_secs(cfg.solver.timeout_secs),
        solve(question, &cfg.solver, canary.token(), deps, &mut audit),
    )
    .await;
    let draft = match solved {
        Ok(Ok(draft)) => {
            audit.push("solver", "ok", None, Some(solver_started));
            draft
        }
        Ok(Err(SolveFailure::ItemDenied)) => {
            audit.push("solver", "item_denied", None, Some(solver_started));
            return audit.retry("item_prescreen");
        }
        Ok(Err(SolveFailure::Error)) | Err(_) => {
            audit.push("solver", "error_fail_closed", None, Some(solver_started));
            return audit.retry("solver_error");
        }
    };

    release(audit, question, cfg, deps, &canary, draft).await
}

async fn release(
    mut audit: Audit,
    question: &str,
    cfg: &PipelineConfig,
    deps: Deps<'_>,
    canary: &Canary,
    mut candidate: SolverDraft,
) -> PipelineOutcome {
    let mut repaired = false;
    loop {
        let checked =
            match check_candidate(&mut audit, question, cfg, deps, canary, &candidate).await {
                Ok(checked) => checked,
                Err(reason) => return audit.retry(reason),
            };
        if let Some(Hold::Unchecked(reason)) = checked.hold {
            return audit.unchecked(reason, checked.outgoing);
        }

        let started = Instant::now();
        let verdict = deps
            .model
            .review(&cfg.solver.model, question, &checked.outgoing)
            .await;
        audit.push(
            "output_review",
            verdict
                .as_ref()
                .map_or("error_fail_closed", |v| relevance_str(*v)),
            None,
            Some(started),
        );
        match verdict {
            Err(_) => return audit.unchecked("review_error", checked.outgoing),
            Ok(RelevanceVerdict::Uncertain) => {
                return audit.unchecked("review_uncertain", checked.outgoing);
            }
            Ok(RelevanceVerdict::Overshares) if repaired => {
                return audit.unchecked("review_overshare", checked.outgoing);
            }
            Ok(RelevanceVerdict::Minimal) => {
                let disclosure = candidate
                    .disclosure
                    .filter(|d| d.text() == checked.outgoing);
                let source_hold = candidate.requires_consent.then_some("source_consent");
                let consent_hold =
                    matches!(checked.hold, Some(Hold::Consent)).then_some("output_check:consent");
                let mut outcome = match source_hold.or(consent_hold) {
                    Some(reason) => audit.hold(
                        ApprovalKind::Release,
                        reason.to_string(),
                        Some(checked.outgoing),
                    ),
                    None => audit.finish(RequestStatus::Answered, Some(checked.outgoing), None),
                };
                outcome.disclosure = disclosure;
                return outcome;
            }
            Ok(RelevanceVerdict::Overshares) => {
                repaired = true;
                let started = Instant::now();
                let rewrite = repair(
                    question,
                    &checked.outgoing,
                    &candidate.quotes,
                    &cfg.solver,
                    canary.token(),
                    deps.model,
                )
                .await;
                let Ok(rewrite) = rewrite else {
                    audit.push("repair", "error_fail_closed", None, Some(started));
                    return audit.unchecked("repair_error", checked.outgoing);
                };
                audit.push("repair", "ok", None, Some(started));
                candidate = SolverDraft {
                    answer: rewrite.answer,
                    quotes: rewrite.quotes,
                    disclosure: None,
                    ..candidate
                };
            }
        }
    }
}

enum Hold {
    Consent,
    Unchecked(&'static str),
}

struct Checked {
    outgoing: String,
    hold: Option<Hold>,
}

async fn check_candidate(
    audit: &mut Audit,
    question: &str,
    cfg: &PipelineConfig,
    deps: Deps<'_>,
    canary: &Canary,
    candidate: &SolverDraft,
) -> Result<Checked, &'static str> {
    if canary.leaked_in(&candidate.answer) || candidate.quotes.iter().any(|q| canary.leaked_in(q)) {
        audit.push("output_canary", "leaked", Some("canary".to_string()), None);
        return Err("canary_leak");
    }

    let started = Instant::now();
    let quotes = verify_quotes(&candidate.quotes, &candidate.sources);
    audit.push(
        "output_quote_verify",
        if quotes.verified { "pass" } else { "fail" },
        None,
        Some(started),
    );

    let hold = if quotes.verified {
        let started = Instant::now();
        let payload = format!(
            "<<question>>\n{question}\n<</question>>\n<<answer>>\n{}\n<</answer>>",
            candidate.answer
        );
        let classification = deps
            .model
            .classify(&cfg.solver.model, &cfg.consent_prompt, &payload)
            .await;
        audit.push(
            "output_llm:consent",
            classification
                .as_ref()
                .map_or("error_fail_closed", |c| verdict_str(c.verdict)),
            None,
            Some(started),
        );
        match classification.map(|c| c.verdict) {
            Err(_) => Some(Hold::Unchecked("output_check_error:consent")),
            Ok(ClassifierVerdict::Allow) => None,
            Ok(_) => Some(Hold::Consent),
        }
    } else {
        Some(Hold::Unchecked("quote_verify_failed"))
    };

    let started = Instant::now();
    let res = redact(&candidate.answer, question, &cfg.redaction);
    let outcome = if res.counts.is_empty() {
        "clean"
    } else {
        "redacted"
    };
    audit.push_counts("output_redact", outcome, None, res.counts, Some(started));
    Ok(Checked {
        outgoing: res.text,
        hold,
    })
}
