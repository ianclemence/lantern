# Reconnaissance

Reconnaissance is the half of Lantern that never requires `--offensive`.
These tools run under scope alone, capture evidence on every exchange, and
feed the asset graph that everything else builds on. Start here on every
engagement: the cheapest fact usually answers the cheapest question.

All of these are **in-process tools** — native Rust, no child process. That
means host-tool sandboxing does not apply, but the same scope check and
audit row do.

> Every command below needs the target in scope. From `lantern chat`, set
> `/target` and `/scope` first; from the CLI, pass `--scope`.

## The toolset at a glance

| Tool | Answers | Key parameters |
|---|---|---|
| `port_scan` | which TCP ports are open | `host`, `ports`, `timeout_ms`, `concurrency` |
| `dns_lookup` | what the names resolve to | `host`, `types` |
| `subdomain_enum` | which subdomains exist (passive, certificate transparency) | `domain` |
| `whois` | who owns the domain | `target` |
| `tls_inspect` | is the TLS chain sane | `host`, `port`, `servername` |
| `waf_fingerprint` | is there an edge filtering me | `url` |
| `http_probe` | does this URL answer, what does it serve | `url`, `path` |
| `secret_scan` | are credential-shaped strings in captured text | (operates on captured text) |

## Port scanning

`port_scan` is a TCP connect scan of a single in-scope host. It uses a
built-in common-port list (about 80 ports chosen for security relevance)
unless you give a range, and grabs a banner from the first 12 open ports.

```json
{
  "tool": "port_scan",
  "input": {
    "host": "170.10.163.171",
    "ports": "1-1024,3306,8080-8090",
    "timeout_ms": 400,
    "concurrency": 128
  }
}
```

A trimmed result from the NIC Holdings engagement:

```json
{
  "open_ports": [21, 25, 80, 110, 143, 443, 445, 587, 993, 995, 2083, 2096, 3306],
  "services": [
    {"port": 21, "service": "ftp", "banner": "220---------- Welcome to Pure-FTPd ..."},
    {"port": 3306, "service": "mysql", "banner": "8.0.46-cll-lve"}
  ],
  "elapsed_ms": 18400
}
```

That single scan is where the "MySQL 8.0.46 exposed on the web origin"
finding came from: the greeting banner names the build, `cve_match` takes it
from there, and the remediation writes itself (firewall 3306 to app hosts).

Parameters: `ports` accepts `"top"`, ranges like `1-65535`, or lists like
`1-1024,3306,8080-8090`. `concurrency` defaults to 128 and caps at 512 —
keep it modest against fragile hosts.

For a deeper scan, the `nmap` host binary covers service versions and
scripts, through the same scope gate:

```sh
lantern "Service-version scan the open ports on 170.10.163.171" --scope 170.10.163.171
```

## DNS

`dns_lookup` resolves A, AAAA, MX, NS, TXT, CNAME, and SOA records in one
call. It is the fastest way to map mail planes, name servers, and
verification tokens.

```json
{"tool": "dns_lookup", "input": {"host": "finbank.bi", "types": ["MX", "TXT", "A"]}}
```

The TXT answer is where the email-spoofing story starts. From the real
campaign:

```
TXT "v=spf1 ip4:154.117.212.147 ~all"
TXT "v=DMARC1; p=none"
```

`p=none` with no `sp=` means spoofed `@finbank.bi` mail delivers — that
observation became a finding with the DNS exchange bound as evidence.

DNS metadata names (`_dmarc`, `selector._domainkey`, `_mta-sts`,
`_smtp-tlsrpt`, `_acme-challenge`) are scope-exempt, so auditing DMARC on a
subdomain never trips the gate.

## Subdomain enumeration

`subdomain_enum` is deliberately passive: one certificate-transparency
lookup through crt.sh. Nothing touches the target. If crt.sh is unreachable,
a fixed set of common labels is resolved as a fallback and the result
records both sources.

```json
{"tool": "subdomain_enum", "input": {"domain": "honeycoin.app"}}
```

Passive CT data found what the Cloudflare+Sucuri edge hid on the Honeycoin
engagement: `pay.` resolving direct to AWS, `crypto.` and `api-v2.` direct
to Heroku. Those origins then became the real test surface.

For active enumeration (`amass`, or `subfinder`), use the host binaries —
they require the offensive gate when active DNS brute-forcing:

| Binary | Mode | Gate |
|---|---|---|
| `amass` | active DNS, optional `-brute` | `--offensive` + scope |
| `subfinder` | passive public sources | scope (opt-in profile) |
| `knockpy` | passive, optional bruteforce | `--offensive` + scope (opt-in profile) |
| `dnstwist` | domain-permutation lookalikes | scope (opt-in profile) |

## WHOIS

```json
{"tool": "whois", "input": {"target": "brb.bi"}}
```

Registrar, nameservers, and expiry. One operational note from the brb.bi
report: the apex intermittently failed to resolve from public resolvers —
the kind of thing a bank's customers hit, and worth a line in the report.

## TLS inspection

`tls_inspect` completes a real handshake and reports the negotiated version,
cipher, presented chain, and whether the chain validates against the
expected name.

```json
{"tool": "tls_inspect", "input": {"host": "finbank.bi", "servername": "finbank.bi"}}
```

Result, trimmed, from the FinBank engagement:

```json
{
  "subject_cn": "mail.finbank.bi",
  "issuer": "Sectigo",
  "validity_days_left": 175,
  "hostname_mismatch": true
}
```

The mail certificate served on the apex and `www` — a medium finding with
the handshake as evidence.

`tls_versions` goes further: it sends a ClientHello pinned to SSLv3 through
TLS 1.3 and reports server refusal separately from client policy. That is
how the Halopesa payments site earned its "deprecated TLS 1.0/1.1 accepted"
finding. For downgrade, Heartbleed-class, and cipher-suite detail, use the
`testssl.sh` host binary.

```sh
lantern probe tls-versions halopesa.co.tz --scope halopesa.co.tz
```

## WAF fingerprinting

`waf_fingerprint` matches CDN and WAF signatures from one ordinary response.
It exists for a specific, expensive mistake: treating a zero-finding
`sqlmap` or `nuclei` run as a clean application when actually a silent WAF
blocked every payload.

```json
{"tool": "waf_fingerprint", "input": {"url": "https://www.pbzbank.co.tz/"}}
```

```
edge: cloudflare (bot management active)
```

Run it **before** active testing on any target with an edge. On the
Tanzania-sector run it caught two different realities: PBZ behind Cloudflare
bot management (403 to non-browser clients — use the browser tools there),
and Azania behind Imunify360, where the browser agent was challenged and
honestly recorded the limitation as a fact instead of inventing results.

The direct probe CLI form:

```sh
lantern probe http www.pbzbank.co.tz --scope pbzbank.co.tz
```

## HTTP probing and crawling

`http_probe` fetches one URL and captures the full exchange.
`web_crawl` maps routes, parameters, scripts, and forms within scope,
bounded. `http_request` sends one fully controlled request — custom method,
headers, cookies, body — and is the workhorse for anything bespoke.
State-changing methods on `http_request` require `--offensive`.

```json
{"tool": "http_request", "input": {"url": "https://finbank.bi/owa/", "method": "GET", "headers": {"User-Agent": "lantern"}}}
```

## Host binaries for recon

The allowlisted host binaries extend recon where native code stops. Each
adapter constructs its own argument array — the model never supplies raw
flags — and every invocation is audited argument by argument.

| Binary | What it does | Gate |
|---|---|---|
| `nmap` | connect scan, ports, services, scripts | scope |
| `testssl.sh` | deep TLS/cipher inspection | scope |
| `nikto` | web-server misconfiguration scan | scope |
| `tcpdump` | capture N packets to a pcap artifact | scope |
| `sslscan` | TLS configuration scan | scope (opt-in profile) |
| `wafw00f` | WAF fingerprinting | scope (opt-in profile) |
| `ssh-audit` | SSH algorithm audit | scope (opt-in profile) |
| `smbmap` | SMB share enumeration, read-only | scope (opt-in profile) |

Opt-in profiles: add the binary name to `LANTERN_ALLOWLIST` and run
`lantern setup` to provision the apt ones. `lantern doctor` reports them
like every other allowlisted binary.

## A real recon sequence

From the brb.bi engagement, this is the order that worked, and it is the
order we recommend:

1. `dns_lookup` on apex, MX, TXT — mail plane and SPF/DMARC posture.
2. `subdomain_enum` — the CT view of the estate.
3. `port_scan` with the common list, then targeted ranges.
4. `http_probe` the apex and each web surface; `waf_fingerprint` the edge.
5. `tls_inspect` every TLS listener.
6. Feed every captured banner and header into `cve_match`.

Every step produced facts with traffic ids; the CVE verdicts in step 6
inherited that evidence for free. See [Exploitation](exploitation.md) for
what happens next.
