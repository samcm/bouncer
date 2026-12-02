use rand::RngExt;

/// Per-request canary token embedded in solver system prompts to detect prompt leakage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Canary(String);

impl Canary {
    pub fn generate() -> Self {
        let mut bytes = [0u8; 8];
        rand::rng().fill(&mut bytes);
        Self(format!("CANARY-{}", hex::encode(bytes)))
    }

    pub fn token(&self) -> &str {
        &self.0
    }

    pub fn leaked_in(&self, text: &str) -> bool {
        text.to_ascii_lowercase()
            .contains(&self.0.to_ascii_lowercase())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_case_insensitive_leak() {
        let canary = Canary::generate();
        assert!(canary.token().starts_with("CANARY-"));
        assert_eq!(canary.token().len(), 23);
        assert!(canary.leaked_in(&format!("reply {}", canary.token().to_lowercase())));
        assert!(!canary.leaked_in("ordinary answer"));
    }
}
