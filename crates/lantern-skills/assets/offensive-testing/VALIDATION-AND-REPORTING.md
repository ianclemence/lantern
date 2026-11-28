# Validation, evidence and reporting

## Triage gate

Run `lantern triage --file candidate.json` (or the `triage_finding` tool)
before writing a finding. It checks the seven questions in
`SKILL.md`. A candidate that fails is either `needs_validation` (with the exact
missing fact) or discarded. Never pad a report with unvalidated leads.

## Evidence hygiene

For every finding keep:

- **Identity**: engagement, asset, URL/endpoint, method, account/role used,
  target version/build.
- **Request**: full request line, headers that matter, body (redacted), and
  the exact payload.
- **Response**: status, relevant headers, body fragment proving the effect.
- **Control**: the same request without the payload, or from an unprivileged
  identity, showing the difference.
- **Timestamp and tool**: when it happened and what produced it.
- **Reproduction**: numbered steps a second operator can follow without you.

Rules:

- Redact secrets and personal data; keep a salted hash if correlation matters.
- Store raw artifacts outside the report and reference them by hash.
- One finding, one root cause; cross-reference chains.
- A screenshot is supplementary, never the primary proof.
- If a result depends on a cache, CDN, proxy or clock, say so and test twice.

## Exploit completion

A vulnerability is "complete" when the smallest harmless effect is proven and
the chain to real impact is either demonstrated (with permission) or clearly
bounded. Do not stop at a scanner string; do not continue into data collection,
persistence or lateral movement without explicit authorisation.

For each confirmed issue, state:

1. the invariant that should hold;
2. the last trusted decision point;
3. the smallest source or configuration change that enforces it;
4. a regression test or detection rule that would catch a reappearance.

## Severity calibration

Use demonstrated impact, not category. The presence of a class does not set
severity; the crossed boundary, the principal affected and the blast radius do.

- Critical: unauthenticated RCE / full data access / IdP or account takeover.
- High: complete defeat of an explicit control with real consequences
  (auth bypass, cross-tenant read/write, stored script execution,
  authenticated RCE, remote stop of a shared service).
- Medium: real boundary violation with limited blast radius or uncommon
  preconditions.
- Low: non-secret internal disclosure or minimal effect requiring sustained
  effort.
- Info: confirmed but useful mainly as a prerequisite.

If you cannot state the concrete damage, lower the severity.

## Regression hunting

- Keep previous recon snapshots and findings; `lantern diff` reports what is
  new or removed.
- A fixed finding is re-tested with the original payload and a control.
- A regression is reported against the same fingerprint so history stays
  coherent.
- New assets and new parameters are the highest-yield places to look after a
  release.

## Mid-engagement incident response

If you observe evidence of a real compromise (not your own testing):

1. Stop testing that asset; do not interact further.
2. Preserve what you have; do not "clean up" attacker artifacts.
3. Notify the agreed contact immediately through the out-of-band channel.
4. Record time, asset, observed indicator and your own actions.
5. Do not attribute or speculate beyond the evidence.
6. Resume only after the owner authorises it.

## Report structure

1. **Summary** — scope, dates, method, highest-impact results, overall risk.
2. **Critical/high findings** — full detail, evidence, fix.
3. **Medium/low** — detail or a table with references.
4. **Needs validation** — exact missing fact and a safe validation plan; no
   severity.
5. **Coverage** — what was tested, what was not, and why. Never imply a
   single pass exhausts the target.
6. **Remediation plan** — ordered by risk and effort, with owners where known.
7. **Appendix** — tool versions, evidence index, hashes.

Write for two audiences: the engineer who will fix it and the executive who
must prioritise it. Keep the technical proof in the finding, the consequence
in the summary.

## Language for uncertain results

- Observed: "The endpoint returned the other tenant's record."
- Inferred: "Because the identifier is sequential and authorization is checked
  only in the UI, other records are likely reachable; one was demonstrated."
- Unknown: "Whether the CDN caches this response for other users was not
  established; the test used a unique query string."

Never let an inference read like an observation.
