use crate::evidence::EvidenceVault;
use crate::ops::{next_actions, BlockerKind, Stage, TargetState};
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    pub rule: &'static str,
    pub detail: String,
}

pub fn check_ops_state(state: &TargetState) -> Vec<Violation> {
    let mut out = Vec::new();
    if matches!(state.stage, Stage::Money | Stage::Withdraw)
        && !(state.has_authenticated_account() && state.has_balance())
    {
        out.push(Violation {
            rule: "stage_never_advances_without_evidence",
            detail: format!(
                "stage {} requires authenticated account and balance (auth={}, balance={})",
                state.stage.as_str(),
                state.has_authenticated_account(),
                state.has_balance()
            ),
        });
    }
    let attempts = crate::ops::normalize_attempts(&state.slug, &state.attempts);
    for blocker in &state.blockers {
        let actions = next_actions(state.stage, &state.slug, &[*blocker], &attempts);
        let actionable = actions
            .iter()
            .any(|rec| !matches!(rec.action, crate::ops::ActionKind::Stop));
        if !actionable {
            out.push(Violation {
                rule: "blockers_always_map_to_action",
                detail: format!(
                    "blocker {} has no next action in stage {}",
                    blocker.as_str(),
                    state.stage.as_str()
                ),
            });
        }
    }
    if !state.evidence_ids.is_empty()
        && matches!(state.stage, Stage::Money | Stage::Withdraw | Stage::Verify)
        && state.evidence_ids.is_empty()
    {
        out.push(Violation {
            rule: "stage_never_advances_without_evidence",
            detail: "stage has no evidence ids".into(),
        });
    }
    out
}

pub fn check_secret_projection(root: &std::path::Path) -> Vec<Violation> {
    let vault = EvidenceVault::new(root);
    let mut out = Vec::new();
    let raw = vault.load_secret_records();
    if raw.is_empty() {
        return out;
    }
    if !vault.secrets_path().exists() {
        out.push(Violation {
            rule: "secret_has_raw_artifact",
            detail: "secrets.json raw map missing".into(),
        });
    }
    if !vault.redacted_secrets_path().exists() {
        out.push(Violation {
            rule: "secret_has_redacted_projection",
            detail: "secrets.redacted.json missing".into(),
        });
    } else {
        let redacted_text = std::fs::read_to_string(vault.redacted_secrets_path())
            .unwrap_or_default();
        for record in &raw {
            if record.value.len() >= 8 && redacted_text.contains(&record.value) {
                out.push(Violation {
                    rule: "secret_has_redacted_projection",
                    detail: format!(
                        "redacted projection exposes raw value for {}",
                        record.name
                    ),
                });
            }
            if !vault.raw_path(&hash_blob(&record.value)).exists() {
                out.push(Violation {
                    rule: "secret_has_raw_artifact",
                    detail: format!("raw blob missing for {}", record.name),
                });
            }
        }
    }
    out
}

fn hash_blob(text: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(text.as_bytes()))
}

pub fn check_egress_row(proxy_required: bool, request_headers: &Value) -> Vec<Violation> {
    let mut out = Vec::new();
    if proxy_required {
        let meta = request_headers.get("_lantern");
        let proxy = meta
            .and_then(|m| m.get("proxy_used"))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty());
        if proxy.is_none() {
            out.push(Violation {
                rule: "proxy_required_flows_record_proxy",
                detail: "traffic row has no proxy_used metadata".into(),
            });
        }
    }
    out
}

pub fn check_rate_limit_invariant(
    status: u16,
    rate_before: f64,
    rate_after: f64,
    rotated: bool,
) -> Vec<Violation> {
    let mut out = Vec::new();
    if status == 429 && !(rate_after < rate_before || rotated) {
        out.push(Violation {
            rule: "429_reduces_rate_or_rotates",
            detail: format!(
                "429 left rate at {rate_after} (before {rate_before}) and did not rotate egress"
            ),
        });
    }
    out
}

pub fn blockers_are_mapped(blockers: &[BlockerKind], stage: Stage, slug: &str) -> bool {
    blockers.iter().all(|blocker| {
        next_actions(stage, slug, &[*blocker], &[])
            .iter()
            .any(|rec| !matches!(rec.action, crate::ops::ActionKind::Stop) || *blocker == BlockerKind::HumanOnly)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ops::TargetState;
    use serde_json::json;

    #[test]
    fn money_without_auth_and_balance_is_flagged() {
        let mut state = TargetState::default();
        state.slug = "example-com".into();
        state.stage = Stage::Money;
        let v = check_ops_state(&state);
        assert!(v.iter().any(|x| x.rule == "stage_never_advances_without_evidence"));
        state.accounts.push(json!({"token": "abc"}));
        state.balances.push(json!({"amount": 1}));
        assert!(check_ops_state(&state).is_empty());
    }

    #[test]
    fn every_blocker_has_an_action() {
        for blocker in BlockerKind::ALL {
            assert!(
                blockers_are_mapped(&[blocker], Stage::Discover, "example-com"),
                "{} has no action",
                blocker.as_str()
            );
        }
    }

    #[test]
    fn proxy_required_row_needs_proxy_metadata() {
        let empty = json!({});
        assert!(!check_egress_row(true, &empty).is_empty());
        let ok = json!({"_lantern": {"proxy_used": "socks5h://127.0.0.1:9050"}});
        assert!(check_egress_row(true, &ok).is_empty());
    }

    #[test]
    fn rate_limit_must_change_something() {
        assert!(check_rate_limit_invariant(429, 8.0, 4.0, false).is_empty());
        assert!(!check_rate_limit_invariant(429, 8.0, 8.0, false).is_empty());
        assert!(check_rate_limit_invariant(429, 8.0, 8.0, true).is_empty());
    }
}
