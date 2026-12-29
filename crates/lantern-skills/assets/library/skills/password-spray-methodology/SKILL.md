---
name: password-spray-methodology
description: "Run a lockout-safe password spray across an in-scope user list or SaaS tenant: 5-phase pipeline (recon → user-matrix → budget math → spray rounds → post-spray), Smart Lockout / threshold math, 4 rate-limit states, kill-switch criteria, and evidence capture per round."
version: 1.0.0
license: MIT
platforms: [linux]
compatibility: Uses brute_force, http_request, host_hydra, host_crackmapexec, host_getuserspns (all operator-gated).
metadata:
  tags: [authentication, brute-force, password-spray, lockout, azure-ad, active-directory]
  category: offensive
  related_skills:
    - hunt-brute-force
    - hunt-ato
    - ad-internal-chain
---

# PASSWORD-SPRAY-METHODOLOGY

Lockout-safe credential spraying. The failure mode of naive spraying is
locking out the estate and alerting the SOC on round one. This skill exists
to prevent that.

## The 4 rate-limit states (classify before spraying)

| State | Signature | Meaning for the spray |
|---|---|---|
| Hard lockout | N bad attempts → account locked, admin unlock | Budget = N − safe margin per window |
| Soft lockout | Account locked, auto-unlocks after T | Space rounds > T; reuse budget each window |
| IP throttle | 429/403 per source IP after R req/min | Throttle to < R; rotate sources only if in scope |
| Shadow throttle | No signal; success responses start returning empty/generic | Canary-canary-canary: verify a KNOWN-good login still succeeds between rounds |

A "no rate limit" conclusion is only honest when a shadow-throttle canary
(a known-working credential) still returns the real success state between
rounds.

## The 5-phase pipeline

### Phase 1 — Recon the lockout policy
- Portal docs, ADFS/MFA hints, `GET /wp-login.php` (WordPress plugins often
  reveal lockout config), tenant brute of `Get-MsolPasswordPolicy` equivalents
  is out of band — record what is OBSERVABLE, infer conservatively.
- Default assumption when unknown: **threshold 10, window 15 min**.

### Phase 2 — User matrix
- Enumerate valid usernames FIRST (login error differential, reset-form
  differential, response timing). Spraying invalid users wastes budget and
  alerts.
- For M365/Azure: tenant SSO endpoints reveal valid accounts differently
  than on-prem ADFS — capture both error variants as evidence.

### Phase 3 — Budget math (write it down, per account)
```
effective_budget = lockout_threshold − safe_margin (default margin 3)
attempts_per_account = passwords_per_round × rounds
constraint: attempts_per_account ≤ effective_budget per window
spray_delay ≥ window + jitter (when threshold is per-window)
```
Example: threshold 10, margin 3, one password per round → max 7 rounds
inside a 15-minute window; use 3 and stop.

### Phase 4 — Spray rounds
- One password per round, across ALL users, then wait the window.
- Password order: seasonal → company-name-derived → Welcome1/Password1
  class → seasonal+N. One password per round, never per-user loops.
- Jitter every attempt (0–300ms); randomize request order within a round.

### Phase 5 — Post-spray
- On ANY hit: stop escalating that account; verify access level, capture
  evidence (authenticated response body sha), record finding with the
  exact round + password CLASS (never the literal password in the report —
  redact to pattern).
- Record negative rounds as facts too: "round 2 (Spring2024! class), 41
  accounts, 0 hits, canary OK" — that is the evidence the spray was sane.

## Kill switch — stop the whole spray when
- 2+ accounts hard-locked by the spray (you are causing DoS);
- the shadow-throttle canary stops succeeding;
- WAF starts 429-ing the source (switch to passive recon, record);
- an admin contact asks you to stop (out-of-band).

## Lantern tool mapping
- `brute_force` (native, operator-gated): HTTP basic + seed lists; the
  combination budget and stop-on-hits are enforced in code.
- `host_hydra` / `host_crackmapexec`: SSH/SMB/WinRM rounds — CME spray
  reports per-user lockout state; parse it, do not ignore it.
- `http_request`: capture each round's login POST + response (traffic_id
  on every attempt → evidence chain).
- `record_fact` per round; `report_finding` only on verified access.

## Severity guide
- Valid login on a finance/HR system, no MFA: High.
- Valid login + access to customer PII: Critical.
- Lockout policy absent entirely (spray unthrottled, no alerts): Medium
  (enabler) — report the POLICY gap, not the spray itself.
