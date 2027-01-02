

use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallClass {
    
    Decompose,
    
    Plan,
    
    Work,
    
    Validate,
}

impl CallClass {
    pub fn as_str(self) -> &'static str {
        match self {
            CallClass::Decompose => "decompose",
            CallClass::Plan => "plan",
            CallClass::Work => "work",
            CallClass::Validate => "validate",
        }
    }

    pub fn is_cheap(self) -> bool {
        matches!(self, CallClass::Decompose | CallClass::Plan)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct RetryPolicy {
    
    pub attempts: u32,
    
    pub base_ms: u64,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            attempts: 3,
            base_ms: 250,
        }
    }
}

impl RetryPolicy {
    
    pub fn immediate() -> Self {
        Self {
            attempts: 3,
            base_ms: 0,
        }
    }

    pub fn delay_ms(&self, attempt: u32) -> u64 {
        let shift = attempt.saturating_sub(1).min(6);
        self.base_ms.saturating_mul(1u64 << shift).min(8_000)
    }

    pub async fn wait(&self, attempt: u32) {
        let delay = self.delay_ms(attempt);
        if delay > 0 {
            tokio::time::sleep(Duration::from_millis(delay)).await;
        }
    }
}

pub fn is_provider_exhausted(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("402")
        || lower.contains("insufficient balance")
        || lower.contains("insufficient credit")
        || lower.contains("payment required")
        || lower.contains("insufficient funds")
}

pub fn is_transient(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    const TRANSIENT: &[&str] = &[
        "429",
        "500",
        "502",
        "503",
        "504",
        "rate limit",
        "too many requests",
        "overloaded",
        "temporarily unavailable",
        "service unavailable",
        "timed out",
        "timeout",
        "connection reset",
        "connection closed",
        "unexpected eof",
        "broken pipe",
        "error sending request",
        "no choices",
        "missing field `choices`",
        "missing choices",
        "body undecodable",
        "decoding chat completion",
    ];
    TRANSIENT.iter().any(|needle| lower.contains(needle))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transient_errors_are_classified() {
        for text in [
            "HTTP 429 Too Many Requests",
            "503 Service Unavailable",
            "request timed out after 60s",
            "connection reset by peer",
            "upstream overloaded",
        ] {
            assert!(is_transient(text), "{text} should retry");
        }
        for text in [
            "HTTP 400 Bad Request",
            "401 unauthorized",
            "invalid api key",
            "model not found",
        ] {
            assert!(!is_transient(text), "{text} must not retry");
        }
    }

    #[test]
    fn backoff_grows_then_caps() {
        let p = RetryPolicy {
            attempts: 6,
            base_ms: 250,
        };
        assert_eq!(p.delay_ms(1), 250);
        assert_eq!(p.delay_ms(2), 500);
        assert_eq!(p.delay_ms(3), 1_000);
        assert!(p.delay_ms(9) <= 8_000);
        assert_eq!(RetryPolicy::immediate().delay_ms(4), 0);
    }

    #[test]
    fn cheap_classes_are_the_planning_ones() {
        assert!(CallClass::Decompose.is_cheap());
        assert!(CallClass::Plan.is_cheap());
        assert!(!CallClass::Work.is_cheap());
        assert!(!CallClass::Validate.is_cheap());
    }

    #[test]
    fn provider_exhaustion_classified() {
        assert!(is_provider_exhausted(
            "llm http 402 Payment Required: Insufficient Balance"
        ));
        assert!(is_provider_exhausted("insufficient credit"));
        assert!(!is_provider_exhausted("429 rate limit"));
        assert!(!is_provider_exhausted("500 internal error"));
    }
}
