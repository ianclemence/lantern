# Identity Attacks

Password doors hold more often than letterheads do. The identity layer —
SPF, DKIM, DMARC, federation tokens, MFA flows — is where modern
organizations leak trust, and Lantern gives it the same treatment as
everything else: structured tools, captured evidence, and authorization
gates that are checked before anything runs.

> Every tool in this chapter requires an explicit **authorization
> reference** — your engagement identifier plus operator approval — passed
> as a parameter and stored on every artifact the tool produces. Phishing
> simulation is a legitimate engagement activity only inside that frame.

## `spoof_audit`: can your client's mail be forged?

`spoof_audit` audits one in-scope domain's email-authentication posture:
SPF records (including the duplicate-record failure mode), DMARC policy and
`sp=`, DKIM selector probes, and the resulting spoofability verdict.

```json
{"tool": "spoof_audit", "input": {"domain": "nic-bank.com"}}
```

Real findings from the Uganda/sector campaign — every one a live DNS answer
bound to evidence:

| Domain | What the audit found |
|---|---|
| `stanbicbank.com` | no DMARC + SPF `?all` — spoofable, zero monitoring |
| `bankofbaroda.ug` | no DMARC record at all |
| `nic-bank.com` | DMARC `p=none` + **duplicate SPF records → PermError**, so neither policy (`-all`, `~all`) is enforced; reports routed to an address that sees garbage |
| `dfcugroup.com` | `sp=none` — all subdomains spoofable |
| `finbank.bi` | `p=none`, no `sp=`; SPF `~all` valid — spoofed mail delivers |

The duplicate-SPF case deserves a note, because it is the sneaky one: two
TXT records that each parse alone fail together with a PermError, and
**PermError means no policy is enforced**. That is how a bank that wrote
`-all` still ships with an effectively unenforced policy. It became the
top-priority finding of the engagement.

The extra DKIM selectors parameter lets you probe beyond the common
defaults:

```json
{"tool": "spoof_audit", "input": {"domain": "target.example", "dkim_selectors": ["s1", "google", "selector1"]}}
```

## The M365 takeover angle

Federation and tenant metadata create their own takeover surface. The audit
path looks for:

- **Stale M365 verification DNS tokens** — TXT records like
  `MS=msXXXXXXXX` that once proved domain ownership. If a tenant no longer
  needs the domain (or was de-federated), a stale token is a takeover
  candidate: whoever can re-verify the domain in a tenant can claim the
  namespace.
- **Federation state** — the NIC engagement found a Managed federation to
  tenant **NCBA Group PLC** (state 4) with **3–4 stale verification tokens**
  left on the domain: the classic claim-it-back target, gated behind an
  operator decision because claiming affects production mail flow.
- **MTA-STS absence** — no policy means downgrade paths stay open.

The workflow is *verify-then-claim*: first prove the token is truly stale
and the namespace unclaimed, present that to the operator, and only act on
their explicit decision. Lantern documents the candidate; the operator
makes the move.

## `phish_campaign` + `phish_results`

Authorized phishing simulation with a capture server and persistent results.

```json
{
  "tool": "phish_campaign",
  "input": {
    "authorization": "ERO-2026-119 + operator approval in-session",
    "brand": "FinBank",
    "template": null,
    "port": 8088,
    "test_mode": true
  }
}
```

| Parameter | Default | Meaning |
|---|---|---|
| `authorization` | required | your engagement reference, stored on every event |
| `brand` | required | brand shown on the page; must be an in-scope entity |
| `accent` | `#0a5ca8` | brand accent color |
| `template` | built-in | custom HTML with `{{BRAND}}`, `{{CAMPAIGN}}`, `{{MARKER}}`, `{{ACCENT}}` placeholders |
| `port` | `8088` | capture-server port |
| `test_mode` | `true` | campaign starts but **sends nothing** — you deliver the link |

**`test_mode` is always true unless an SMTP relay is configured.** The
campaign never sends email on its own initiative: it stands up the capture
page and tracking pixel, you distribute the link through your engagement's
own channel, and the results accrue.

`phish_results` reads the campaign record: submissions (credential captures
from your test subjects), open pixels, and timeline — stored in SQLite
(`phish_events`), so a crash or a second Lantern instance cannot lose or
fork the record.

### The authorization gates, stated plainly

1. The `authorization` parameter is required and persisted with every event.
2. Sending requires a configured relay; without one the campaign is
   link-delivery-only.
3. The brand must be an in-scope entity — no simulating a brand you are not
   engaged to test.
4. The `phishing-simulation` skill (in the built-in library of 125) carries
   the methodology: consent, scoping, subject communication, and data
   handling for captured submissions.

## `phish_proxy`: the MFA ride-through

`phish_proxy` is a transparent reverse proxy that relays a real site — the
target's own login page — and records the session material that flows
through it. Because the victim's credentials are used live against the real
site, the session cookies that come back are **already MFA-validated**: the
proxy rides through the second factor rather than defeating it.

```json
{
  "tool": "phish_proxy",
  "input": {
    "authorization": "ERO-2026-119 + operator approval in-session",
    "target_host": "mail.finbank.bi",
    "listen_port": 8080,
    "proxy_hostname": "secure-finbank-login.example",
    "landing_path": "/",
    "capture_cookies": ["-session", "token"],
    "store_tokens": false
  }
}
```

| Parameter | Default | Meaning |
|---|---|---|
| `target_host` | required | the real site to relay (explicit `http://`/`https://` honored) |
| `listen_port` | `8080` | proxy listen port |
| `proxy_hostname` | loopback default | the hostname victims see; response URLs are rewritten to it |
| `landing_path` | `/` | path that starts the flow; hits are recorded |
| `capture_cookies` | broad session-cookie watchlist | names to record |
| `store_tokens` | `false` | raw cookie values in the phish DB — off by default |

**Privacy by default:** with `store_tokens: false`, the proxy records cookie
*names*, SHA-256 hashes, and expiry — never raw values. Turn it on only
when your engagement's data-handling terms allow session capture.

The FinBank engagement's identity findings set this up: with `p=none` mail
spoofable and an OWA surface reachable, a proxied login page delivered via
the spoofable mail plane is the engagement's highest-signal attack path —
and it needs the operator's relay and recipient list first.

## The phishing-simulation skill

`lantern skills show phishing-simulation` loads the built-in methodology:
campaign design, consent and authorization framing, marker hygiene (every
campaign carries a unique marker so submissions are attributable), result
interpretation, and reporting that treats your test subjects with the same
care as the target infrastructure.

```sh
lantern skills show phishing-simulation
```

The agent loads it through `skill_load` mid-engagement when a campaign
starts; you can read it any time.

## Where identity work goes next

The honest end state of most identity engagements is not "we took over the
tenant" — it is a prioritized list: enforce DMARC (`p=quarantine`, then
`reject`), publish `sp=`, dedupe SPF, purge stale verification tokens, add
MTA-STS, and roll MFA number-matching. The spoofing findings from these
campaigns were the portfolio's cheapest fixes: DNS records, not
infrastructure.
