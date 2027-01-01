# Documentation

Lantern is a terminal security agent for authorized testing. Give it a
target and a question. It plans the work, tests the surface, records every
exchange and proves findings with captured traffic.

Start with [Getting Started](getting-started.md) if you are new. Use this
index when you need a specific guide.

> Assess only systems that you are authorized to test. Lantern enforces
> scope before a tool runs.

## Getting started

- [Getting Started](getting-started.md) covers installation, setup and the
  first campaign.
- [Core Concepts](core-concepts.md) explains flows, goals, intents, facts,
  findings, scope, authorization and the role pipeline.
- [COOKBOOK](COOKBOOK.md) lists ready-to-use engagement prompts.

## Guides

- [Reconnaissance](recon.md) covers port scanning, DNS, subdomains, WHOIS,
  TLS, WAF fingerprinting and host binaries.
- [Web Exploitation](web-exploitation.md) covers SQL injection, XSS, SSTI,
  IDOR, auth bypass, SSO, CORS, CRLF and XXE probes.
- [Exploitation](exploitation.md) covers `cve_match`, exploit chains,
  sessions and replay.
- [Credentials](credentials.md) covers lockout-safe brute force with HTTP
  Basic, HTML forms, CSRF rotation, NTLM spray and Kerberos enumeration.
- [Identity Attacks](identity-attacks.md) covers email spoofing, M365
  takeover paths, phishing and the MFA proxy.
- [Persistence](persistence.md) covers beacons, jobs, internal recon, TCP
  relay and `lantern-beacon`.
- [Evasion](evasion.md) covers pacing, user agents, header families, TLS
  stacks and HTTP/2.
- [Reverse Engineering](reverse-engineering.md) covers `rea_analyze`.
- [The Replica Range](range.md) covers the seven local rehearsal targets.
- [Workspace](workspace.md) covers persistent target memory, the evidence
  index and the worker registry.
- [Fleet](fleet.md) covers multi-target campaigns.
- [The TUI](tui.md) covers `lantern chat`, sessions and keyboard commands.
- [Tutorials](tutorials.md) walks through complete scenarios.
- [Architecture](architecture.md) covers the crates, storage schema, token
  budget and eval harness.
- [Performance](PERFORMANCE.md) records the measured hot paths and storage
  caches.
- [Invariants](INVARIANTS.md) maps fixed defect classes to property tests.
- [Fixed-defect mapping](FIXED-PROPERTIES.md) maps every CHANGELOG fixed
  item and enum parser variant to a property test or counterexample.

## Commands

Run `lantern help` for the command map. Run `lantern <command> --help` for a
single command. Run `lantern doctor` to check tools, keys and host limits.
