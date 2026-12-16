//! Reproduce-twice verification.
//!
//! A finding is only proof if the exchange that revealed it still produces the
//! same result. This module replays a finding's bound GET/HEAD request twice
//! through the normal scoped `http_request` tool and compares the response
//! signature with the captured one:
//!
//! * both replays match → `judge = "reproduced 2/2"`, status stays `open`;
//! * anything else → status `needs-review` and a judge note saying why.
//!
//! Failures are conservative on purpose. A page with a per-request nonce will
//! not reproduce byte-for-byte and is marked for a human, which is the honest
//! outcome rather than a false confirmation.

use crate::ctx::AgentCtx;
use lantern_tools::ctx::ToolCtx;
use serde_json::json;

/// A stable response fingerprint: status plus an FNV-1a hash of the body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Signature {
    pub status: i64,
    pub body: u64,
}

/// FNV-1a. Not cryptographic; used only to compare one response with another
/// within the same run.
pub fn body_hash(body: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in body.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

pub fn signature(status: i64, body: &str) -> Signature {
    Signature {
        status,
        body: body_hash(body),
    }
}

/// Call `replay` twice and require both to equal `original`. Test-only: the
/// live path inline-loops `replay_once` to avoid a captured-borrow future.
#[cfg(test)]
async fn reproduces<F, Fut>(original: Signature, mut replay: F) -> anyhow::Result<bool>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<Signature>>,
{
    for _ in 0..2 {
        if replay().await? != original {
            return Ok(false);
        }
    }
    Ok(true)
}

async fn replay_once(
    agent: &AgentCtx,
    url: &str,
    method: &str,
    tool_ctx: &ToolCtx,
) -> anyhow::Result<Signature> {
    let out = agent
        .registry
        .execute(
            "http_request",
            json!({"url": url, "method": method}),
            tool_ctx,
        )
        .await?;
    if !out.ok {
        anyhow::bail!("replay failed: {}", out.summary);
    }
    let status = out.data.get("status").and_then(|v| v.as_i64()).unwrap_or(0);
    let body = out.data.get("body").and_then(|v| v.as_str()).unwrap_or("");
    Ok(signature(status, body))
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerifySummary {
    pub reproduced: usize,
    pub needs_review: usize,
    pub skipped: usize,
}

/// Verify every finding in a flow that has a replayable bound exchange.
pub async fn verify_flow(
    agent: &AgentCtx,
    flow_id: &str,
    tool_ctx: &ToolCtx,
) -> anyhow::Result<VerifySummary> {
    let findings = agent.db.findings_for_flow(flow_id)?;
    // Jev (when configured) is the swarm's findings judge: a second,
    // independent read on whether the quoted evidence supports the claim.
    // It can only send a reproduced finding to review, never confirm one —
    // reproduce-twice stays the authority that opens a finding.
    let jev = crate::jev::JevClient::from_env();
    let mut summary = VerifySummary::default();
    for finding in &findings {
        if finding.status == "needs-review" {
            summary.skipped += 1;
            continue;
        }
        let traffic = agent.db.traffic_for_finding(finding.id)?;
        let Some(original) = traffic.iter().find(|t| {
            matches!(t.method.as_str(), "GET" | "HEAD")
                && (t.url.starts_with("http://") || t.url.starts_with("https://"))
        }) else {
            summary.skipped += 1;
            continue;
        };
        let expected = signature(original.status, &original.response_body);
        let url = original.url.clone();
        let method = original.method.clone();
        let mut replayed = true;
        for _ in 0..2 {
            match replay_once(agent, &url, &method, tool_ctx).await {
                Ok(got) if got == expected => {}
                _ => {
                    replayed = false;
                    break;
                }
            }
        }

        if replayed {
            let mut judged_down = false;
            if let Some(jev) = &jev {
                let state = format!(
                    "Finding (severity {}): {}\\nDescription: {}\\nQuoted evidence: {}",
                    finding.severity,
                    finding.title,
                    finding.description,
                    finding.evidence.as_deref().unwrap_or("(none recorded)")
                );
                match jev
                    .noul(
                        &state,
                        "Is this security finding supported by the quoted evidence in the state?",
                        Some("The quoted evidence directly demonstrates the claimed vulnerability on the named asset"),
                        Some("The evidence is missing, generic, about a different property, or does not demonstrate the claim"),
                    )
                    .await
                {
                    Ok(p) if p < 0.30 => {
                        agent.db.mark_finding_needs_review(
                            finding.id,
                            &format!(
                                "reproduced 2/2 but jev evidence-support p={p:.2} (< 0.30)"
                            ),
                        )?;
                        summary.needs_review += 1;
                        judged_down = true;
                    }
                    Ok(_) => {}
                    Err(e) => {
                        tracing::warn!(error = %e, finding = finding.id, "jev finding judge unavailable; keeping reproduce-twice result");
                    }
                }
            }
            if !judged_down {
                agent
                    .db
                    .mark_finding_reproduced(finding.id, "reproduced 2/2")?;
                summary.reproduced += 1;
            }
        } else {
            agent
                .db
                .mark_finding_needs_review(finding.id, "did not reproduce 2/2")?;
            summary.needs_review += 1;
        }
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn two_matching_replays_confirm() {
        let original = signature(200, "ok");
        let ok = reproduces(original, || async { Ok(signature(200, "ok")) })
            .await
            .unwrap();
        assert!(ok);
    }

    #[tokio::test]
    async fn one_mismatched_replay_denies() {
        let original = signature(200, "ok");
        let mut calls = 0;
        let ok = reproduces(original, || {
            calls += 1;
            async move {
                if calls == 2 {
                    Ok(signature(500, "error"))
                } else {
                    Ok(signature(200, "ok"))
                }
            }
        })
        .await
        .unwrap();
        assert!(!ok);
    }

    #[test]
    fn hash_is_stable_and_distinguishes_bodies() {
        assert_eq!(body_hash("abc"), body_hash("abc"));
        assert_ne!(body_hash("abc"), body_hash("abd"));
    }
}
