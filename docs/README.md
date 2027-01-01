# Documentation

Lantern is a terminal security agent for authorized testing. You give it a
target and a question; it plans the work, tests the surface, records every
exchange, and proves findings with captured traffic. This documentation set
teaches you the whole product, from your first build to multi-target fleet
campaigns.

Start with [Getting Started](getting-started.md) if you are new. Come back to
this page whenever you need to find the right document.

> Assess only systems you are authorized to test. Every section that covers
> active testing states its authorization gate up front, because Lantern
> enforces it before any tool runs.

## Getting Started

- [Installation & First Run](getting-started.md) — build from source, run the
  setup wizard, configure a provider and key, and complete your first campaign
  in about ten minutes.

## Core Concepts

- [Core Concepts](core-concepts.md) — flows, goals, intents, facts and
  findings; the evidence contract; scope and authorization; the role pipeline
  versus autonomous mode; how workers coordinate.
- [Reconnaissance](recon.md) — port scanning, DNS, subdomains, WHOIS, TLS,
  WAF fingerprinting, and the allowlisted host binaries.
- [Web Exploitation](web-exploitation.md) — the probe family (SQLi, XSS,
  SSTI, IDOR, auth bypass, SSO, CORS, CRLF, XXE), directory bruteforce,
  JavaScript analysis, JWT analysis, and the browser tools.
- [Exploitation](exploitation.md) — `cve_match`, the `exploit_run` template
  engine, sessions and replay, and the surface-aware matching benchmark.
- [Credentials](credentials.md) — lockout-safe brute force: HTTP Basic, HTML
  forms with CSRF rotation, NTLM spray, and Kerberos enumeration.
- [Identity Attacks](identity-attacks.md) — email spoofing audits, M365
  takeover angles, phishing campaigns, and the MFA ride-through proxy.
- [Persistence](persistence.md) — beacons, the command channel, internal
  recon, TCP relay, and the compiled `lantern-beacon` binary.
- [Evasion](evasion.md) — the EvasionProfile: pacing shapes, user-agent
  pools, per-family headers, TLS stack and HTTP/2 toggles.
- [Reverse Engineering](reverse-engineering.md) — `rea_analyze` across the
  four surfaces, with the Honeycoin worked example.
- [The Replica Range](range.md) — seven self-owned targets for kill-chain
  rehearsal: the EOL portal, the NTLM endpoint, the classical-TLS service, and
  the crypto-app's seven wire-exploitable flaws.

## Operating

- [Fleet](fleet.md) — orchestrate one campaign across many targets.
- [Workspace](workspace.md) — persistent target memory, evidence index, worker registry and the proven-first ladder.
- [The TUI](tui.md) — `lantern chat` deep-dive: sessions, streaming, the TEAM
  sidebar, the palette, `@files`, and bash mode.

## Reference & Study

- [Tutorials](tutorials.md) — six complete scenarios written as step-by-step
  guides, each with the actual commands.
- [Architecture](architecture.md) — the crates, a flow's life through the
  system, the storage schema, token budgeting, and the eval harness.

## Companion documents

These live beside this folder and go deeper on specific internals:

- [CAPABILITY_MATRIX.md](CAPABILITY_MATRIX.md) — every capability mapped to
  the tool that provides it.
- [CHAT_COMMANDS.md](CHAT_COMMANDS.md) — the chat command and key-routing map.
- [PROMPT_LIBRARY.md](PROMPT_LIBRARY.md) — ready-to-use engagement prompts.
- [INVARIANTS.md](INVARIANTS.md) — historical bugs turned into property tests.
- [PERFORMANCE.md](PERFORMANCE.md) — measured hot paths.

## Help and commands

Run `lantern help` for the command map, or `lantern <command> --help` for any
single command. `lantern doctor` tells you whether your machine, key, and
tools are ready before you spend a single token.
