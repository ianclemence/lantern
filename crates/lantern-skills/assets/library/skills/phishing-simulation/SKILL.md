---
name: phishing-simulation
description: "Run an authorized credential-capture simulation end to end: identity groundwork (spoof_audit), page template selection, capture-server arming with per-message markers, controlled delivery (throttled, spaced), submission tracking, and the awareness report with click/submit rates."
version: 1.0.0
license: MIT
platforms: [linux]
compatibility: Uses phish_campaign, phish_results, spoof_audit, http_request.
metadata:
  tags: [phishing, social-engineering, credentials, simulation, awareness]
  category: offensive
  related_skills:
    - email-identity-audit
    - password-spray-methodology
---

# PHISHING-SIMULATION

The authorized credential-assessment campaign. Everything here is gated:
no campaign without the operator's written engagement reference, no sending
without named recipients, every submission logged with canary markers.

## Groundwork: does the target's identity defend itself?

Run `spoof_audit` on the engagement domain FIRST. The audit decides the
entire strategy:

| Audit verdict | What it means | Strategy |
|---|---|---|
| spoofable (p=none / no DMARC / malformed SPF) | spoofed mail delivers to real inboxes | the simulation tests the MAIL PATH itself — a controlled send proves the gap end to end |
| weak (p=quarantine, no reports) | spoofed mail lands in spam | simulation tests only the PAGE + LURE; delivery path needs an authorized send from the target's own infrastructure |
| hardened (p=reject + MTA-STS) | spoofed mail is blocked | simulation runs through the target's own authorized campaign relay (internal red-team send), page/lure testing only |

## The page (capture)

- `phish_campaign` renders the brand-styled login and arms the capture
  server with a per-message marker (`?m=<nanos>`), so EVERY submission
  attributes to a recipient — the report must say WHO, not just HOW MANY.
- Password values are counted, never stored. The evidence is
  password-present + username + marker + user-agent.
- The page carries an "authorized security simulation" footer — covert
  credential capture from real users without mandate and disclosure is
  not a test, it is an attack.

## Delivery (the quiet part)

- Throttle: batches of 5-10, minutes apart, randomized order. Volume
  patterns are what get a simulation flagged by the mail gateway before a
  single click.
- Personalize per recipient (name, department) — realistic sims are
  one-to-one, not mail-merged blasts.
- Track engagement: beacon pixel per message (opens), link marker per
  recipient (clicks), submission per campaign (captures).

## The report (deliverable)

- funnel: sent → delivered → opened → clicked → submitted, per department
- the spoof_audit verdict and exactly which DNS record would fix each gap
- training recommendation, not blame: name no individual users in the
  circulated version; the detailed attribution table goes to the CISO only.
