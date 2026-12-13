use crate::config::{
    InputAction, InputCheckConfig, OutputAction, OutputCheckConfig, PipelineConfig,
};
use crate::connectors::Connectors;
use crate::model::{ClassifierVerdict, ModelClient, RelevanceVerdict};
use crate::permissions::{Disclosure, Permissions};
use crate::solver::{SolveFailure, SolverDraft, repair, solve};
use crate::store::{ApprovalKind, AuditEvent, RequestStatus};
use bouncer_guard::{
    Canary, PrescreenConfig, PrescreenDecision, RedactConfig, RedactKind, prescreen, redact,
    verify_quotes,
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

    fn deny(self, reason: impl Into<String>) -> PipelineOutcome {
        self.finish(
            RequestStatus::Denied,
            Some(FALLBACK_ANSWER.to_string()),
            Some(reason.into()),
        )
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
    cfg: &PipelineConfig,
    deps: Deps<'_>,
) -> PipelineOutcome {
    let mut audit = Audit::new(request_id, client);
    let mut hold_after_run: Option<String> = None;

    for check in &cfg.input_checks {
        let started = Instant::now();
        let (reason, action) = match check {
            InputCheckConfig::Prescreen {
                threshold,
                on_match,
            } => {
                let res = prescreen(
                    question,
                    &PrescreenConfig {
                        quarantine_threshold: *threshold,
                    },
                );
                let matched = res.decision == PrescreenDecision::Quarantine;
                let rule = res.matched_rules.first().map(|r| format!("{r:?}"));
                audit.push(
                    "input_prescreen",
                    if matched { "match" } else { "allow" },
                    rule,
                    Some(started),
                );
                ("input_prescreen".to_string(), matched.then_some(*on_match))
            }
            InputCheckConfig::Llm {
                name,
                model: model_name,
                prompt,
                on_match,
                on_uncertain,
            } => {
                let framed = format!("<<question>>\n{question}\n<</question>>");
                let stage = format!("input_llm:{name}");
                let Ok(classification) = deps.model.classify(model_name, prompt, &framed).await
                else {
                    audit.push(&stage, "error_fail_closed", None, Some(started));
                    return audit.deny(format!("input_check_error:{name}"));
                };
                audit.push(
                    &stage,
                    verdict_str(classification.verdict),
                    None,
                    Some(started),
                );
                let action = match classification.verdict {
                    ClassifierVerdict::Allow => None,
                    ClassifierVerdict::Uncertain => Some(*on_uncertain),
                    ClassifierVerdict::Match => Some(*on_match),
                };
                (format!("input_check:{name}"), action)
            }
        };
        match action {
            None => {}
            Some(InputAction::Deny) => return audit.deny(reason),
            Some(InputAction::ApproveBeforeRun) => {
                return audit.hold(ApprovalKind::Run, reason, None);
            }
            Some(InputAction::ApproveAfterRun) => {
                hold_after_run.get_or_insert(reason);
            }
        }
    }

    answer_stage(audit, question, cfg, deps, hold_after_run).await
}

/// Runs the solver and output checks for a question a person already approved to run.
pub async fn run_approved(
    request_id: &str,
    client: &str,
    question: &str,
    cfg: &PipelineConfig,
    deps: Deps<'_>,
) -> PipelineOutcome {
    answer_stage(Audit::new(request_id, client), question, cfg, deps, None).await
}

async fn answer_stage(
    mut audit: Audit,
    question: &str,
    cfg: &PipelineConfig,
    deps: Deps<'_>,
    hold_after_run: Option<String>,
) -> PipelineOutcome {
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
            return audit.deny("item_prescreen");
        }
        Ok(Err(SolveFailure::Error)) | Err(_) => {
            audit.push("solver", "error_fail_closed", None, Some(solver_started));
            return audit.deny("solver_error");
        }
    };

    release(audit, question, cfg, deps, hold_after_run, &canary, draft).await
}

async fn release(
    mut audit: Audit,
    question: &str,
    cfg: &PipelineConfig,
    deps: Deps<'_>,
    hold_after_run: Option<String>,
    canary: &Canary,
    mut candidate: SolverDraft,
) -> PipelineOutcome {
    let mut repaired = false;
    loop {
        let checked =
            match check_candidate(&mut audit, question, cfg, deps, canary, &candidate).await {
                Ok(checked) => checked,
                Err(reason) => return audit.deny(reason),
            };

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
            Err(_) => return audit.deny("review_error"),
            Ok(RelevanceVerdict::Uncertain) => return audit.deny("review_uncertain"),
            Ok(RelevanceVerdict::Overshares) if repaired => return audit.deny("review_overshare"),
            Ok(RelevanceVerdict::Minimal) => {
                let disclosure = candidate
                    .disclosure
                    .filter(|d| d.text() == checked.outgoing);
                let source_hold = candidate
                    .requires_consent
                    .then(|| "source_consent".to_string());
                let mut outcome = match hold_after_run.or(source_hold).or(checked.hold) {
                    Some(reason) => {
                        audit.hold(ApprovalKind::Release, reason, Some(checked.outgoing))
                    }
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
                    return audit.deny("repair_error");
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

struct Checked {
    outgoing: String,
    hold: Option<String>,
}

async fn check_candidate(
    audit: &mut Audit,
    question: &str,
    cfg: &PipelineConfig,
    deps: Deps<'_>,
    canary: &Canary,
    candidate: &SolverDraft,
) -> Result<Checked, String> {
    if canary.leaked_in(&candidate.answer) || candidate.quotes.iter().any(|q| canary.leaked_in(q)) {
        audit.push("output_canary", "leaked", Some("canary".to_string()), None);
        return Err("canary_leak".to_string());
    }

    let mut current_answer = candidate.answer.clone();
    let mut hold_reason = None;
    let mut saw_redact = false;

    for check in &cfg.output_checks {
        let started = Instant::now();
        match check {
            OutputCheckConfig::Llm {
                name,
                model: model_name,
                prompt,
                on_match,
                on_uncertain,
            } => {
                let payload = format!(
                    "<<question>>\n{question}\n<</question>>\n<<answer>>\n{current_answer}\n<</answer>>"
                );
                let stage = format!("output_llm:{name}");
                let Ok(classification) = deps.model.classify(model_name, prompt, &payload).await
                else {
                    audit.push(&stage, "error_fail_closed", None, Some(started));
                    return Err(format!("output_check_error:{name}"));
                };
                audit.push(
                    &stage,
                    verdict_str(classification.verdict),
                    None,
                    Some(started),
                );
                let action = match classification.verdict {
                    ClassifierVerdict::Allow => None,
                    ClassifierVerdict::Uncertain => Some(*on_uncertain),
                    ClassifierVerdict::Match => Some(*on_match),
                };
                match action {
                    None => {}
                    Some(OutputAction::Deny) => return Err(format!("output_check:{name}")),
                    Some(OutputAction::Approve) => {
                        hold_reason.get_or_insert_with(|| format!("output_check:{name}"));
                    }
                }
            }
            OutputCheckConfig::QuoteVerify { on_fail } => {
                let qcheck = verify_quotes(&candidate.quotes, &candidate.sources);
                audit.push(
                    "output_quote_verify",
                    if qcheck.verified { "pass" } else { "fail" },
                    None,
                    Some(started),
                );
                if !qcheck.verified {
                    match on_fail {
                        OutputAction::Deny => return Err("quote_verify_failed".to_string()),
                        OutputAction::Approve => {
                            hold_reason.get_or_insert_with(|| "quote_verify_failed".to_string());
                        }
                    }
                }
            }
            OutputCheckConfig::Redact {
                max_chars,
                protect_terms_env,
            } => {
                saw_redact = true;
                let res = redact(
                    &current_answer,
                    question,
                    &RedactConfig {
                        protect_terms: load_protect_terms(protect_terms_env.as_deref()),
                        max_chars: *max_chars,
                    },
                );
                current_answer = res.text;
                let outcome = if res.counts.is_empty() {
                    "clean"
                } else {
                    "redacted"
                };
                audit.push_counts("output_redact", outcome, None, res.counts, Some(started));
            }
        }
    }

    if !saw_redact {
        let res = redact(&current_answer, question, &RedactConfig::default());
        current_answer = res.text;
        let outcome = if res.counts.is_empty() {
            "clean"
        } else {
            "redacted"
        };
        audit.push_counts("output_redact_default", outcome, None, res.counts, None);
    }

    Ok(Checked {
        outgoing: current_answer,
        hold: hold_reason,
    })
}

fn load_protect_terms(env_name: Option<&str>) -> Vec<String> {
    let Some(name) = env_name else {
        return Vec::new();
    };
    std::env::var(name)
        .map(|v| {
            v.split('\n')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}
