---
name: offensive-testing
description: Authorised adversary simulation and penetration testing across web applications, APIs, cloud/identity, mobile, AI/agentic systems and infrastructure. Use for scoped pentests, red-team engagements, bug-bounty triage and validating exploitability of a suspected vulnerability. Produces evidence-backed findings, not checklist noise.
---

# Offensive Testing and Adversary Simulation

This is the offensive counterpart to the source-first `security-audit` skill.
It is for engagements where the operator is authorised to test running systems
and needs to prove what an adversary could actually do.

For multi-target campaigns, load the `swarm-ops` skill first: it enforces a
persistent workspace (not `/tmp`), target memory JSON, the 5-target/5-worker
cap, worker/session cleanup, and the proven-first takeover ladder.

## Authorization comes before technique

1. Confirm the written scope: hosts, CIDRs, wildcards, excluded assets, test
   windows, rate limits, prohibited techniques and the emergency contact.
2. Lantern enforces its own scope allowlist independently. If the engagement
   scope is broader than lantern's `--scope`, widen lantern's declaration only
   after re-reading the authorisation.
3. State-changing, destructive, persistence, data-exfiltration and
   denial-of-service tests need explicit written permission. They are never
   implied by "pentest".
4. `--offensive` is an operator grant, not a finding. Without it, active tools
   are refused; with it, every call is still logged and scope-checked.
5. Stop at the minimum effect that proves the defect. Do not pivot through
   production data, other tenants, or third-party infrastructure.

## The 7-question gate (every candidate)

A candidate is not a finding until all seven answers are concrete:

1. **Boundary** — which trust boundary is crossed (lower-trust principal →
   higher-trust resource)?
2. **Preconditions** — what access, configuration or user action is required,
   and is that realistic for the threat model?
3. **Reproduction** — what exact request/sequence reaches the sink, with
   variables named rather than described?
4. **Observed result** — what did the target actually return, beyond the
   ordinary baseline?
5. **Impact** — whose data, capability or availability is affected, and how
   much?
6. **Evidence** — the request, response, timing and identity that prove it,
   reproducible by a second operator.
7. **Fix** — the invariant that should hold and the smallest change that
   enforces it at the last trusted decision point.

If any answer is "probably", the candidate is `needs_validation`, not
`confirmed`. Severity may never exceed demonstrated impact.

`lantern triage --file candidate.json` runs this gate deterministically and
`triage_finding` exposes it to the agent.

## Engagement flow

1. **Scope and rules of engagement** — `RECON-AND-OSINT.md`.
2. **Surface mapping** — deterministic inventory first (hosts, services,
   endpoints, parameters, technologies, identities). Rank it with
   `lantern surface`; classify it with `lantern classify`.
3. **Hypothesis per surface** — pick the smallest test that can falsify the
   hypothesis. One question per request.
4. **Hunt by class** — `WEB-APPLICATIONS.md`, `API-AND-MODERN-STACKS.md`,
   `CLOUD-AND-INFRASTRUCTURE.md`, `AI-AND-EMERGING.md`,
   `MOBILE-AND-ENDPOINT.md`.
5. **Validate** — replay from a clean identity, capture both the vulnerable
   and the control response, rule out caching/CDN/edge artefacts.
6. **Report** — `VALIDATION-AND-REPORTING.md`.

## Agentic attack surface (why this matters now)

Adversaries are no longer only humans with proxies. Assume:

- **Prompt injection** reaches any agent that reads untrusted content. A
  target's agent is part of its attack surface: retrieved documents, web
  pages, emails, tickets and tool output are all input.
- **Tool abuse** turns a benign agent into an insider: an over-broad tool
  (shell, HTTP fetch, file write) plus injection equals remote code execution
  against the agent's authority.
- **Memory poisoning** persists an attacker's instruction across sessions.
  Test whether untrusted content can write memory, and whether retrieved
  memory is trusted without provenance.
- **Cross-agent delegation** can launder scope: a sub-agent with a wider tool
  set defeats the parent's guardrails. Map who can delegate what.
- **Model supply chain**: system prompts, plugins, MCP servers and model
  endpoints are code. Treat them as untrusted dependencies.

When assessing an AI-enabled target, record the model, prompt version,
retrieval sources and tool list you observed. A finding without them is not
reproducible.

## Evidence discipline

- One finding, one root cause. Chain findings only when each link is proven.
- Capture request and response, not a screenshot of a browser console.
- Include the control: the same request with the malicious input removed, or
  from an unprivileged identity.
- Redact secrets; keep enough to prove the class and location.
- Timestamp, identity and target version belong in every record.
- A scanner's output is a lead. It becomes evidence only after manual replay.

## Severity anchors

- **Critical** — unauthenticated code execution, full data-store access,
  takeover of arbitrary accounts or the identity provider.
- **High** — full defeat of an explicit control with real consequences:
  authentication bypass, cross-tenant read/write, stored script execution,
  authenticated code execution, remote stop of a shared service.
- **Medium** — real boundary violation with limited blast radius or uncommon
  preconditions.
- **Low** — non-secret internal disclosure, or minimal effect requiring
  sustained effort.
- **Info** — confirmed but only useful as a prerequisite.

## Anti-patterns

- Checklist deviations presented as vulnerabilities.
- A scanner hit with no replay.
- "Could be used for phishing" with no demonstrated control defeat.
- Testing a third-party CDN, identity provider or shared service outside the
  written scope.
- Reporting a self-XSS, a missing header with no consequence, or a
  best-practice gap as a boundary violation.
- Extending a PoC into data collection, persistence or lateral movement
  without explicit authorisation.
