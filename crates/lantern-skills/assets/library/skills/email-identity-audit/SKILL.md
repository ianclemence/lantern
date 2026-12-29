---
name: email-identity-audit
description: "Judge and fix an organization's email identity: SPF validity and enforcement, DMARC policy ladder (none → quarantine → reject with sp= and pct), DKIM selector coverage, MTA-STS/TLS-RPT, M365 verification-token hygiene (stale tokens = takeover candidates), and the spoofability verdict with the exact DNS records to remediate."
version: 1.0.0
license: MIT
platforms: [linux]
compatibility: Uses spoof_audit (DNS only, benign).
metadata:
  tags: [email, spf, dmarc, dkim, spoofing, m365, brand-protection]
  category: recon
  related_skills:
    - phishing-simulation
    - osint-methodology
---

# EMAIL-IDENTITY-AUDIT

A bank's customers trust its domain. Email authentication is what stops an
attacker borrowing that trust. This audit scores it and hands back the fix.

## The policy ladder (where an org should be)

1. `p=none` with rua → visibility phase. Acceptable ONLY as a waypoint.
2. `p=quarantine; pct=100` → enforcement with a safety net.
3. `p=reject; sp=reject; pct=100` + MTA-STS + TLS-RPT → done.
- `sp=` missing means subdomains inherit — fine at reject, dangerous at
  none (subdomain spoofing is free real estate).
- `pct<100` at quarantine/reject is a rollout state, not a destination.

## The failure patterns (all verified live in engagements)

- **Merged TXT records**: several `MS=…v=spf1…` strings concatenated into
  ONE TXT value — receivers see a record not starting with `v=spf1` and
  ignore the whole thing. The org's "strict" SPF silently does not exist.
  Fix: one record per TXT string.
- **p=none forever**: reports flow to a mailbox nobody reads; the policy
  ladder never climbs. Set a review date or it is security theater.
- **Stale M365 verification tokens** (MS=ms…, several per domain): every
  token is a tenant that verified the domain. Dead tenants with live
  tokens are domain-namespace takeover candidates.
- **autodiscover pointing at legacy hosting** while mail runs on M365 —
  clients leak autodiscover traffic to the old box.
- **?all / +all** in SPF: "anyone may send as us" in protocol grammar.

## Scoring

`spoof_audit` returns the verdict: hardened / weak / spoofable, with each
problem string naming the exact gap. The remediation is always a concrete
DNS record — include the literal record in the finding's remediation field.
