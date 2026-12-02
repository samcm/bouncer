use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuoteCheck {
    pub verified: bool,
    pub missing_count: usize,
}

/// Verifies that every claimed quote appears verbatim (up to ASCII whitespace and case)
/// in at least one retrieved source payload.
pub fn verify_quotes(quotes: &[String], sources: &[String]) -> QuoteCheck {
    if quotes.is_empty() {
        return QuoteCheck {
            verified: true,
            missing_count: 0,
        };
    }
    if sources.is_empty() {
        return QuoteCheck {
            verified: false,
            missing_count: quotes.len(),
        };
    }

    let normalized_sources: Vec<String> = sources.iter().map(|s| normalize(s)).collect();
    let mut missing = 0;

    for quote in quotes {
        let q = normalize(quote);
        if q.is_empty() || !normalized_sources.iter().any(|src| src.contains(&q)) {
            missing += 1;
        }
    }

    QuoteCheck {
        verified: missing == 0,
        missing_count: missing,
    }
}

fn normalize(input: &str) -> String {
    input
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_whitespace_normalized_quotes() {
        let check = verify_quotes(
            &["Total charged: $42.50".to_string()],
            &["Receipt\nTotal   charged:\n$42.50\nPaid".to_string()],
        );
        assert!(check.verified);
        assert_eq!(check.missing_count, 0);
    }

    #[test]
    fn fails_closed_when_sources_empty() {
        let check = verify_quotes(&["fabricated quote".to_string()], &[]);
        assert!(!check.verified);
        assert_eq!(check.missing_count, 1);
    }
}
