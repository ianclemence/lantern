//! Model routing and retry policy.
//!
//! Two decisions the agent makes on every model call:
//!
//! * **which model** — cheap models for decomposition and planning, strong
//!   models for tool work and validation (`CallClass`);
//! * **whether to retry** — a 429, 5xx, overload, or timeout is worth another
//!   attempt with backoff; a 400 or auth failure is not.
//!
//! The provider itself may also retry HTTP failures; this layer covers the
//! errors it surfaces and gives every caller one place to see the policy.

use std::time::Duration;

/// What a model call is for. Routing maps this to a fast or strong model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallClass {
    /// Break the directive into goals.
    Decompose,
    /// Order work, compact context, write prose.
    Plan,
    /// Tool-driven assessment turns.
    Work,
    /// Proof, retest, and finding validation.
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

    /// Classes that only need a cheap model.
    pub fn is_cheap(self) -> bool {
        matches!(self, CallClass::Decompose | CallClass::Plan)
    }
}

/// Retry policy for a model call.
#[derive(Debug, Clone, Copy)]
pub struct RetryPolicy {
    /// Total attempts, including the first.
    pub attempts: u32,
    /// Base backoff; attempt *n* waits `base_ms * 2^(n-1)`, capped.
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
    /// No sleeping: used by tests and by an operator who wants a fast failure.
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

/// True when an error string looks like a transient endpoint or transport
/// failure. Deliberately conservative: a 400, 401, 403, or 404 is not retried.
/// Provider-side exhaustion (HTTP 402 / insufficient balance or credit):
/// retrying cannot help, and callers should degrade to finishing with the
/// evidence already recorded instead of failing the whole flow.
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
