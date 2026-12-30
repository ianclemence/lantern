# Credentials

Credential attacks are where a security tool does its most visible damage to
a client's operation: one careless run locks out a bank's helpdesk. Lantern's
credential tooling is built around a single doctrine — **lockout safety is
not a setting, it is the design** — and every tool in this section enforces
it in code.

> Active testing gate: everything here requires `--offensive` plus an
> in-scope target, and the engagement should name test accounts
> (`--test-account`) so the spray has honest subjects.

## The lockout-safety doctrine

Four rules, applied by every credential tool:

1. **Spray, do not grind.** One password across all users (or few passwords
   per user), never many passwords against one account.
2. **Small budgets.** Hard caps in the tools — 3–6 attempts per user, tens
   of combinations per run — enforced in code, not left to the model.
3. **Jittered pacing.** Inter-attempt delays with jitter (1.2–1.5 seconds
   base), so attempts look human and never machine-gun a controller.
4. **Stop on hit, re-verify before reporting.** A candidate hit is
   re-confirmed with a fresh attempt before it is called valid; false
   positives are excluded, not reported.

The real campaigns behind these docs ran **230 credential attempts across
seven surfaces and recovered zero credentials** — and that result is a
finding about the targets' hygiene, not a dead end. Every negative was
verified before acceptance, and hydra false positives were excluded.

## `brute_force`: HTTP Basic auth

`brute_force` covers HTTP Basic auth. Its schema is deliberately honest: the
`service` enum accepts only `http_basic`, because SSH, FTP, SMTP, MySQL, and
Postgres attacks route through `host_hydra` or the catalogue runner instead
of pretending to be supported here.

```json
{
  "tool": "brute_force",
  "input": {
    "service": "http_basic",
    "url": "https://staging.target.example",
    "users": ["audit_test"],
    "passwords": ["Password1", "Welcome1"],
    "max_hits": 3,
    "delay_ms": 400
  }
}
```

| Parameter | Default | Meaning |
|---|---|---|
| `service` | required | only `http_basic` is native |
| `users` / `passwords` | small seed sets | keep both tiny |
| `max_hits` | `3` | stop after N valid logins |
| `delay_ms` | `400` | base delay, jittered upward |

## `form_brute`: HTML login forms with the CSRF story

Most bank and webmail logins are HTML forms guarded by CSRF tokens — which
is exactly why naive form sprayers fail or hammer servers with invalid
requests. `form_brute` handles the whole dance:

1. **Form and field auto-discovery** — it parses the login page, finds the
   form, and identifies the username and password inputs (overridable with
   `user_field` / `pass_field`).
2. **CSRF-token rotation** — the token is re-fetched per attempt, so every
   submission is valid against the server's session state.
3. **Ordered success classification** — a hit is recognized by response
   signature first, then cookie-set-without-failure, then redirect shape.
4. **Lockout budgets** — `max_attempts_per_user` defaults to 3, hard cap 6;
   `max_combinations` defaults to 24, hard cap 60; delays start at 1,200 ms
   and jitter upward.
5. **Every hit re-verified** with a fresh token before reporting.

```json
{
  "tool": "form_brute",
  "input": {
    "url": "https://webmail.target.example/login/",
    "users": ["administrator", "ictsupport", "info"],
    "passwords": ["Finbank2024", "Password1"],
    "max_attempts_per_user": 2,
    "delay_ms": 1500
  }
}
```

The real OWA spray from the FinBank engagement: **10 attempts across five
plausible accounts × two passwords — 0 hits**, with the reason recorded
(Exchange 2013+ offers no user enumeration, so 2 failures tell you nothing
about whether the user exists). That is the correct, honest negative; the
engagement's recommendation was to return with a *named* user list from the
operator, 2–3 passwords each, spaced.

| Parameter | Default | Cap |
|---|---|---|
| `max_attempts_per_user` | `3` | `6` |
| `max_combinations` | `24` | `60` |
| `delay_ms` | `1200` | jittered upward |
| `stop_on_hit` | `true` | — |

## `ntlm_spray`: NTLMv2 in pure Rust

`ntlm_spray` speaks NTLMv2 over HTTP natively — MD4/HMAC pinned to RFC
1320/2202 with the well-known NT-hash test vectors, type-1/2/3 wire layout
per MS-NLMP. The domain is harvested from the type-2 challenge's AV_PAIRS,
so `DOMAIN\\user` and bare names both work.

```json
{
  "tool": "ntlm_spray",
  "input": {
    "url": "https://mail.target.example/ews/exchange.asmx",
    "users": ["DOMAIN\\administrator", "DOMAIN\\helpdesk"],
    "passwords": ["Summer2026!"],
    "delay_ms": 1500
  }
}
```

The spray semantics are structural: **one attempt per user** per password.
Users max out at 50, `stop_on_first_hit` defaults to `true`. You spray one
password across the org, wait, then try the next — never the reverse.

## `kerberos_enum`: the badPwdCount safety story

`kerberos_enum` enumerates usernames against a Domain Controller without
ever touching lockout state. It sends one AS-REQ UDP datagram per user and
classifies the KDC's response:

| KDC reply | Meaning |
|---|---|
| `PRINCIPAL_UNKNOWN` (6) | user does not exist |
| `PREAUTH_REQUIRED` (25) | user exists, preauth needed |
| `PREAUTH_FAILED` (24) | user exists, wrong preauth |

The safety story: a preauth-required reply answers **before** any password
is tested, so the user's `badPwdCount` is never incremented and Event 4625
is never written. Enumeration is invisible to the blue team's lockout
alarms — by protocol design, not by throttling.

```json
{
  "tool": "kerberos_enum",
  "input": {
    "host": "dc01.corp.target.example",
    "users": ["administrator", "jdoe", "svc-backup", "sql_svc"],
    "realm": "CORP.TARGET.EXAMPLE",
    "max_users": 100
  }
}
```

When AS-REP-roastable accounts are found (accounts with preauth disabled),
the tool emits hashes in hashcat `-m 18200` format for offline cracking with
`john` — an offline operation, which is where the password work belongs.

`max_users` caps at 100 per run. Pair the user list with `ad_graph`, which
flags Kerberoastable (SPN set, enabled), AS-REP roastable
(`DONT_REQ_PREAUTH`), and unconstrained-delegation accounts over LDAP.

## The wider credential arsenal

Host binaries cover the service-specific cases, all behind `--offensive`:

| Binary | Use | Notes |
|---|---|---|
| `hydra` | ssh/ftp/smtp/mysql/postgres login attacks | one service per call |
| `john` | offline hash cracking | wordlist, optional rules, then `--show` |
| `GetUserSPNs.py` | Kerberoasting | dumps crackable TGS hashes |
| `GetNPUsers.py` | AS-REP roasting | dumps crackable hashes |
| `crackmapexec` | credential validation, SMB/WinRM/LDAP | read-only modules only |
| `crowbar` | rdp/sshkey/vnckey brute force | opt-in profile |
| `patator` | login brute force, closed module set | opt-in profile |

The MySQL attempt from the NIC engagement shows the pattern: 4 hydra
handshakes (root/admin × admin/Password1) — **0 valid**, each logged with
its full argument array. Small, bounded, honest.

## Reading the results

Every attempt is audited; every hit is re-verified; every surface reports
its own totals. The Uganda credential campaign's summary table is the model:

| Surface | Target | Attempts | Valid |
|---|---|---|---|
| cPanel webmail form (443) | webmail.nic-bank.com | 40 | 0 |
| IMAPS (993, Dovecot) | 170.10.163.171 | 52 | 0 |
| SMTP AUTH over STARTTLS (587) | 170.10.163.171 | 52 | 0 |
| FTP (21) | 170.10.163.171 | 32 | 0 |
| MySQL (3306) | 170.10.163.171 | 20 | 0 |

Zero valid across 230 attempts is a clean bill of health for the targets'
credential hygiene — and, in that campaign, the springboard to the identity
layer: when the doors hold, the letterhead doesn't. See
[Identity Attacks](identity-attacks.md).
