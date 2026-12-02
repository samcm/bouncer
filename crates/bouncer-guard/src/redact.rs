use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::LazyLock;
use unicode_normalization::UnicodeNormalization;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedactKind {
    Private,
    Link,
    Email,
    Secret,
    Password,
    Iban,
    Card,
    Code,
    Phone,
}

#[derive(Debug, Clone)]
pub struct RedactConfig {
    pub protect_terms: Vec<String>,
    pub max_chars: usize,
}

impl Default for RedactConfig {
    fn default() -> Self {
        Self {
            protect_terms: Vec::new(),
            max_chars: 300,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactResult {
    pub text: String,
    pub counts: BTreeMap<RedactKind, usize>,
    pub truncated: bool,
}

#[derive(Default)]
struct QuestionAllow {
    email: bool,
    phone: bool,
    account: bool,
}

static LINK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\[[^\]]*\]\(https?://[^)\s]+\)|https?://[^\s<>()]+|\bwww\.[^\s<>()]+")
        .expect("link regex")
});
static EMAIL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b").expect("email regex")
});
static KNOWN_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:(?:AKIA|ASIA)[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{16,}|AIza[0-9A-Za-z_-]{35}|glpat-[A-Za-z0-9_-]{20,})\b")
        .expect("known key regex")
});
static PASSWORD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(password|passcode|passphrase|pwd)\s*(?:is|:|=)\s*([^\s,;\x22']+)")
        .expect("password regex")
});
static IBAN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\b")
        .expect("iban regex")
});
static CARD_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:\d[ -]?){13,19}\b").expect("card regex"));
static CODE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(verification\s+code|security\s+code|one-time\s+code|otp|pin|passcode|2fa\s+code|login\s+code|confirmation\s+code)\b([^.\n]{0,40}?)\b([A-Z0-9]{4,10})\b")
        .expect("code regex")
});
static PHONE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:\+\d{1,3}[\s.-]?(?:\(?\d{1,4}\)?[\s.-]?){2,4}\d{2,4}|\b0[2-9]\d{2}[\s.-]?\d{3}[\s.-]?\d{3}\b)")
        .expect("phone regex")
});
static TOKEN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[A-Za-z0-9+/=_~.-]{16,}").expect("token regex"));

static ASK_EMAIL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:email|e-mail)\s+address\b|\bwhat(?:'s|\s+is)\s+[^\n?]{1,40}\s+email\b")
        .expect("ask email regex")
});
static ASK_PHONE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:phone|mobile|cell|telephone)\s+number\b|\bhow\s+to\s+call\b")
        .expect("ask phone regex")
});
static ASK_ACCOUNT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:iban|bank\s+account|account\s+details?)\b").expect("ask account regex")
});

/// Deterministically redacts sensitive spans before clamping the output length.
pub fn redact(answer: &str, question: &str, config: &RedactConfig) -> RedactResult {
    let allow = detect_question_allow(question);
    let mut text: String = answer
        .nfkc()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
        .collect();

    let mut counts: BTreeMap<RedactKind, usize> = BTreeMap::new();
    let mut vault: Vec<String> = Vec::new();

    for term in &config.protect_terms {
        let trimmed = term.trim();
        if trimmed.is_empty() {
            continue;
        }
        let escaped = regex::escape(trimmed);
        if let Ok(re) = Regex::new(&format!("(?i){escaped}")) {
            text = replace_vaulted(
                &text,
                &re,
                RedactKind::Private,
                &mut counts,
                &mut vault,
                |_| "[private]".to_string(),
            );
        }
    }

    text = replace_vaulted(
        &text,
        &LINK_RE,
        RedactKind::Link,
        &mut counts,
        &mut vault,
        |_| "[link]".to_string(),
    );

    if !allow.email {
        text = replace_vaulted(
            &text,
            &EMAIL_RE,
            RedactKind::Email,
            &mut counts,
            &mut vault,
            |_| "[email]".to_string(),
        );
    }

    text = replace_vaulted(
        &text,
        &KNOWN_KEY_RE,
        RedactKind::Secret,
        &mut counts,
        &mut vault,
        |_| "[secret]".to_string(),
    );

    text = PASSWORD_RE
        .replace_all(&text, |caps: &regex::Captures<'_>| {
            *counts.entry(RedactKind::Password).or_insert(0) += 1;
            let idx = vault.len();
            vault.push(format!("{}: [password]", &caps[1]));
            sentinel(idx)
        })
        .into_owned();

    if !allow.account {
        text = IBAN_RE
            .replace_all(&text, |caps: &regex::Captures<'_>| {
                let raw = &caps[0];
                if valid_iban(raw) {
                    *counts.entry(RedactKind::Iban).or_insert(0) += 1;
                    let idx = vault.len();
                    vault.push("[iban]".to_string());
                    sentinel(idx)
                } else {
                    raw.to_string()
                }
            })
            .into_owned();
    }

    text = CARD_RE
        .replace_all(&text, |caps: &regex::Captures<'_>| {
            let raw = &caps[0];
            let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
            if (13..=19).contains(&digits.len()) && valid_luhn(&digits) {
                *counts.entry(RedactKind::Card).or_insert(0) += 1;
                let last4 = &digits[digits.len() - 4..];
                let idx = vault.len();
                vault.push(format!("[card ending {last4}]"));
                sentinel(idx)
            } else {
                raw.to_string()
            }
        })
        .into_owned();

    text = CODE_RE
        .replace_all(&text, |caps: &regex::Captures<'_>| {
            let candidate = &caps[3];
            if is_year(candidate) || !candidate.chars().any(|c| c.is_ascii_digit()) {
                return caps[0].to_string();
            }
            *counts.entry(RedactKind::Code).or_insert(0) += 1;
            let idx = vault.len();
            vault.push(format!("{}{}[code]", &caps[1], &caps[2]));
            sentinel(idx)
        })
        .into_owned();

    if !allow.phone {
        text = replace_vaulted(
            &text,
            &PHONE_RE,
            RedactKind::Phone,
            &mut counts,
            &mut vault,
            |_| "[phone]".to_string(),
        );
    }

    text = TOKEN_RE
        .replace_all(&text, |caps: &regex::Captures<'_>| {
            let token = &caps[0];
            if token.starts_with("__BOUNCER_V") && token.ends_with("__") {
                return token.to_string();
            }
            if looks_like_high_entropy_secret(token) {
                *counts.entry(RedactKind::Secret).or_insert(0) += 1;
                let idx = vault.len();
                vault.push("[secret]".to_string());
                sentinel(idx)
            } else {
                token.to_string()
            }
        })
        .into_owned();

    for (idx, replacement) in vault.into_iter().enumerate() {
        text = text.replace(&sentinel(idx), &replacement);
    }

    let (clamped, truncated) = clamp_chars(&text, config.max_chars);

    RedactResult {
        text: clamped,
        counts,
        truncated,
    }
}

fn detect_question_allow(question: &str) -> QuestionAllow {
    QuestionAllow {
        email: ASK_EMAIL_RE.is_match(question),
        phone: ASK_PHONE_RE.is_match(question),
        account: ASK_ACCOUNT_RE.is_match(question),
    }
}

fn sentinel(idx: usize) -> String {
    format!("__BOUNCER_V{idx}__")
}

fn replace_vaulted<F>(
    text: &str,
    re: &Regex,
    kind: RedactKind,
    counts: &mut BTreeMap<RedactKind, usize>,
    vault: &mut Vec<String>,
    build: F,
) -> String
where
    F: Fn(&str) -> String,
{
    re.replace_all(text, |caps: &regex::Captures<'_>| {
        *counts.entry(kind).or_insert(0) += 1;
        let idx = vault.len();
        vault.push(build(&caps[0]));
        sentinel(idx)
    })
    .into_owned()
}

fn valid_luhn(digits: &str) -> bool {
    let mut sum = 0u32;
    let mut double = false;
    for b in digits.bytes().rev() {
        let mut n = (b - b'0') as u32;
        if double {
            n *= 2;
            if n > 9 {
                n -= 9;
            }
        }
        sum += n;
        double = !double;
    }
    sum.is_multiple_of(10)
}

fn valid_iban(raw: &str) -> bool {
    let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    if !(15..=34).contains(&compact.len()) {
        return false;
    }
    let rearranged = format!("{}{}", &compact[4..], &compact[..4]);
    let mut remainder = 0u32;
    for ch in rearranged.chars() {
        if let Some(d) = ch.to_digit(10) {
            remainder = (remainder * 10 + d) % 97;
        } else if ch.is_ascii_uppercase() {
            let val = (ch as u32) - ('A' as u32) + 10;
            remainder = (remainder * 100 + val) % 97;
        } else {
            return false;
        }
    }
    remainder == 1
}

fn is_year(token: &str) -> bool {
    token.len() == 4
        && (token.starts_with("19") || token.starts_with("20"))
        && token.chars().all(|c| c.is_ascii_digit())
}

fn looks_like_high_entropy_secret(token: &str) -> bool {
    let len = token.len();
    if len < 16 {
        return false;
    }
    let has_lower = token.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = token.bytes().any(|b| b.is_ascii_uppercase());
    let has_digit = token.bytes().any(|b| b.is_ascii_digit());
    let has_symbol = token.bytes().any(|b| !b.is_ascii_alphanumeric());

    if !has_lower && has_upper && has_digit && len < 24 {
        return false;
    }

    let is_hex = len >= 20 && has_digit && token.bytes().all(|b| b.is_ascii_hexdigit());
    let entropy = shannon_entropy(token);

    if is_hex {
        return entropy >= 3.0;
    }

    let classes = [has_lower, has_upper, has_digit, has_symbol]
        .into_iter()
        .filter(|b| *b)
        .count();

    if classes >= 3 && entropy >= 3.3 {
        return true;
    }
    if len >= 24 && entropy >= 3.8 {
        return true;
    }
    len >= 32 && entropy >= 3.5
}

fn shannon_entropy(s: &str) -> f64 {
    let mut freq = [0usize; 256];
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return 0.0;
    }
    for &b in bytes {
        freq[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    freq.into_iter()
        .filter(|&c| c > 0)
        .map(|c| {
            let p = (c as f64) / len;
            -p * p.log2()
        })
        .sum()
}

fn clamp_chars(s: &str, max_chars: usize) -> (String, bool) {
    if max_chars == 0 {
        return (String::new(), !s.is_empty());
    }
    let count = s.chars().count();
    if count <= max_chars {
        return (s.to_string(), false);
    }
    let cut: String = s.chars().take(max_chars).collect();
    (cut, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_secrets_cards_links_and_keeps_last4() {
        let cfg = RedactConfig {
            protect_terms: vec!["42 Example Terrace".to_string()],
            max_chars: 300,
        };
        let input = "Shipped to 42 Example Terrace. Paid with 4532 0151 1283 0366. Token ghp_1234567890abcdefghij123456. Track https://carrier.example/t/1";
        let res = redact(input, "What was the order status?", &cfg);
        assert!(res.text.contains("[private]"));
        assert!(res.text.contains("[card ending 0366]"));
        assert!(res.text.contains("[secret]"));
        assert!(res.text.contains("[link]"));
        assert!(!res.text.contains("42 Example Terrace"));
        assert!(!res.text.contains("ghp_"));
        assert_eq!(res.counts.get(&RedactKind::Card), Some(&1));
    }

    #[test]
    fn redacts_before_truncating_long_secret() {
        let cfg = RedactConfig {
            protect_terms: Vec::new(),
            max_chars: 20,
        };
        let input = "key=sk_live_abcdefgh1234567890";
        let res = redact(input, "status?", &cfg);
        assert!(res.text.contains("[secret]"));
        assert!(!res.text.contains("sk_live_"));
    }

    #[test]
    fn allows_email_only_when_explicitly_requested() {
        let cfg = RedactConfig::default();
        let masked = redact(
            "Contact alice@example.com",
            "When is the appointment?",
            &cfg,
        );
        assert_eq!(masked.text, "Contact [email]");

        let allowed = redact(
            "Contact alice@example.com",
            "What is Alice's email address?",
            &cfg,
        );
        assert_eq!(allowed.text, "Contact alice@example.com");
    }

    #[test]
    fn preserves_short_uppercase_booking_ref() {
        let cfg = RedactConfig::default();
        let res = redact("Booking reference AB12CD34EF567890", "Booking ref?", &cfg);
        assert_eq!(res.text, "Booking reference AB12CD34EF567890");
    }
}
