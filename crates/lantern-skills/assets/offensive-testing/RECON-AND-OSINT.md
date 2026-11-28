# Reconnaissance, OSINT and engagement discipline

## Scope and rules of engagement

Before any packet leaves the host:

- Write the in-scope list (hosts, domains, wildcards, CIDRs, apps, accounts)
  and the excluded list. Deny wins.
- Record test windows, rate limits, prohibited techniques, data-handling
  rules and the emergency contact.
- Resolve every ambiguous asset with the owner in writing. A wildcard does not
  authorise a third-party SaaS tenant; a company name does not authorise every
  subsidiary.
- Lantern's `--scope` is an independent allowlist. Keep it equal to or
  narrower than the authorisation.
- `lantern surface` and `lantern classify` are for planning; they do not
  authorise a probe.

## Passive-first reconnaissance

1. **Ownership and infrastructure**: WHOIS/RDAP, ASN, DNS history, certificate
   transparency, passive DNS, cloud ranges, mail records (SPF/DKIM/DMARC).
2. **Assets**: subdomains, IPs, mobile apps, API hosts, status pages, docs,
   developer portals, CI domains, package registries.
3. **Technology**: server/framework/CDN/WAF from headers and behaviour, JS
   bundles (endpoints, source maps, keys), favicon hashes, error pages.
4. **People and process**: public org chart, job posts (technology stack),
   support workflows, leaked credentials (authorised sources only).
5. **Historical**: archive snapshots, old JS, removed endpoints, exposed repos.

Every passive result is a lead. Verify resolution and ownership before an
active probe.

## Active surface mapping

- Service discovery within the declared ports/ranges.
- HTTP probing: titles, status, TLS certificate, redirects, auth type,
  technology, response fingerprints. Stay within rate limits.
- Content discovery with a small, targeted wordlist, not a firehose.
- Parameter discovery from links, forms, JS and historical URLs.
- Build a single inventory: `{asset, url, method, params, tech, auth,
  source}`. Deduplicate by canonical URL and asset.
- Rank with `lantern surface`, classify with `lantern classify`, then test the
  highest-value hypotheses first.

## OSINT methodology

- **Attribution before action**: whose asset is it? A finding on someone
  else's infrastructure is not yours to test.
- **Corroborate** every claim with two independent sources where possible.
- **Preserve** the source URL, timestamp and screenshot hash; OSINT decays.
- **Redact** personal data that is not necessary to the security question.
- **Never** use breached credentials or private data without a lawful basis
  and written authorisation.
- Distinguish observation (the record exists) from inference (the asset is
  owned/operated by the target).

## Red-team mindset

- Model the adversary's goal, not the checklist. What does the institution
  most fear losing, and what is the shortest path to it?
- Prefer a small number of high-signal tests over broad noise.
- Chain only proven links. A plausible chain is a hypothesis, not a finding.
- Think in terms of detection and response as well: would this action be
  seen, and how fast?
- Assume the target is defended by an agentic system: rate limits, anomaly
  detection, deception. Behave like a professional tester, not an attacker
  evading the defenders.

## Tooling discipline

- Keep a curated, pinned toolkit. A tool you cannot explain is a liability.
- Record version, command and output for every tool run.
- Prefer the target's own interface (`curl`, a browser, a native client) over
  a bespoke exploit when both prove the same point.
- Never run unknown binaries from a target; analyse them in an isolated lab
  and use the reverse-engineering skill.
- Clean up test artifacts and accounts you created; leave the target as you
  found it unless cleanup itself is a finding.

## Reporting cadence

- Send a critical/high finding to the owner as soon as it is proven, through
  the agreed channel, before the final report.
- Keep a running evidence log; do not reconstruct it from memory.
- A finding is not "done" until the owner can reproduce it from the report.
