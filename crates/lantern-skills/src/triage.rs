//! The seven-question triage gate, shared by the CLI and the agent tool.
//!
//! A candidate is not a finding until every question has a concrete answer.
//! `pass` means eligible to be written as confirmed; it is not proof.

use serde::Serialize;
use serde_json::Value;

const QUESTIONS: &[(&str, &[&str])] = &[
    ("boundary", &["boundary", "trust_boundary", "principal"]),
    (
        "preconditions",
        &[
            "preconditions",
            "precondition",
            "prerequisites",
            "conditions",
        ],
    ),
    (
        "reproduction",
        &["reproduction", "repro", "steps", "request"],
    ),
    (
        "observed_result",
        &["observed_result", "observed", "result", "response"],
    ),
    ("impact", &["impact", "consequence", "affected"]),
    ("evidence", &["evidence", "proof", "artifacts"]),
    ("fix", &["fix", "remediation", "recommendation"]),
];

fn answer(candidate: &Value, keys: &[&str]) -> Option<String> {
    for key in keys {
        match candidate.get(*key) {
            Some(Value::String(s)) if s.trim().len() >= 10 => return Some(s.trim().to_string()),
            Some(Value::Array(a)) if !a.is_empty() => return Some(format!("{} item(s)", a.len())),
            Some(Value::Object(o)) if !o.is_empty() => {
                return Some(format!("{} field(s)", o.len()))
            }
            _ => {}
        }
    }
    None
}

#[derive(Debug, Clone, Serialize)]
pub struct Gate {
    pub gate: &'static str,
    pub answered: Vec<&'static str>,
    pub missing: Vec<&'static str>,
    pub note: String,
}

impl Gate {
    pub fn passed(&self) -> bool {
        self.gate == "pass"
    }
}

/// Apply the gate to a candidate object.
pub fn triage(candidate: &Value) -> Gate {
    let mut answered = Vec::new();
    let mut missing = Vec::new();
    for (name, keys) in QUESTIONS {
        if answer(candidate, keys).is_some() {
            answered.push(*name);
        } else {
            missing.push(*name);
        }
    }
    let core_missing = ["boundary", "reproduction", "observed_result", "impact"]
        .iter()
        .any(|k| missing.contains(k));
    let gate = if missing.is_empty() {
        "pass"
    } else if missing.len() <= 2 && !core_missing {
        "hold"
    } else {
        "fail"
    };
    let note = match gate {
        "pass" => "all seven questions are answered: eligible for a confirmed finding".to_string(),
        "hold" => format!(
            "close, but {} is unanswered or too thin: report as needs_validation",
            missing.join(", ")
        ),
        _ => format!(
            "not yet a finding: answer {} with concrete facts before writing it",
            missing.join(", ")
        ),
    };
    Gate {
        gate,
        answered,
        missing,
        note,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn empty_candidates_fail() {
        assert_eq!(triage(&json!({})).gate, "fail");
        assert_eq!(triage(&json!({"evidence": "a log line"})).gate, "fail");
    }

    #[test]
    fn core_questions_without_fix_hold() {
        let g = triage(&json!({
            "boundary": "anonymous reaches tenant data",
            "preconditions": "any order id",
            "reproduction": "GET /api/orders/42",
            "observed_result": "other tenant's order returned",
            "impact": "cross-tenant read",
            "evidence": "request/response captured"
        }));
        assert_eq!(g.gate, "hold");
        assert_eq!(g.missing, vec!["fix"]);
    }

    #[test]
    fn all_seven_pass() {
        let g = triage(&json!({
            "boundary": "anonymous reaches tenant data",
            "preconditions": "any order id",
            "reproduction": "GET /api/orders/42",
            "observed_result": "other tenant's order returned",
            "impact": "cross-tenant read",
            "evidence": "request/response captured",
            "remediation": "authorize object reads against the caller's tenant"
        }));
        assert_eq!(g.gate, "pass");
        assert!(g.passed());
    }
}
