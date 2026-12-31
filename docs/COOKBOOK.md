# The Lantern Prompt Cookbook

Every example below is a prompt you can type — in `lantern chat`, or straight
on the command line as `lantern "the prompt"`. Nothing here is pseudo-code:
each one was parsed and run against the real binary before it earned its
place in this book.

You do not need to be precise. Lantern infers the target and the scope from
your words. `acme.co.tz` alone is a complete instruction. So is `hack
acme.co.tz`. Precision buys you control; plain words still work.

---

## 1. One-liners — the lazy path

These are complete prompts. Type them and walk away.

```
lantern "acme.co.tz"
```
Bare domain. Lantern infers the target, suggests the scope, and assesses.

```
lantern "hack acme.co.tz"
```
The casual version of a full assessment.

```
lantern "is acme.co.tz secure?"
```
Same engine, judgment phrasing — you get findings plus a posture answer.

```
lantern "scan my site acme.co.tz"
```
```
lantern "check acme.co.tz"
```
```
lantern "audit bank.example.co.tz"
```
```
lantern "what's exposed on acme.co.tz?"
```

> **Tip**: prompt-first mode prints the inferred target and scope before it
> starts. If it inferred wrong, `Ctrl+C` and restate with the explicit form
> (`--target ... --scope ...`).

---

## 2. Recon — knowing the ground

```
map acme.co.tz's entire attack surface: subdomains, ports, TLS, technologies
```
```
which of acme's subdomains are live? scan them all and rank by attack value
```
```
port scan acme.co.tz — full range on the web server, top-1000 elsewhere
```
```
check acme.co.tz's TLS: chain, versions, ciphers, expiry — does the cert
even match the name?
```
```
fingerprint the WAF in front of acme.co.tz
```
```
diff acme's surface against our last flow — what changed?
```
```
who hosts acme.co.tz? PTR, NS, MX, hosting fingerprints — give me the
infrastructure story
```

---

## 3. Web exploitation

```
probe acme.co.tz for SQLi on the /search endpoint's q parameter
```
```
test acme's login flow: auth_compare with my two test sessions
```
```
check every form on acme.co.tz for XSS — reflected first
```
```
is /admin on acme.co.tz accessible without auth? sso_probe and idor_probe
the panel
```
```
crawl acme.co.tz up to 50 pages and pull every API endpoint from the JS
bundles
```
```
analyze the JWT acme's app issues — algorithm, claims, expiry, weak-secret
check
```
```
drive acme's login page with the browser and show me what a session looks
like
```

---

## 4. Exploitation — from banner to proof

```
grab acme's banners and run cve_match — then exploit_run everything
banner-confirmed and prove each one with captured traffic
```
```
their nginx is 1.8.1 — confirm CVE-2017-7529 with the range leak and show
me the bytes
```
```
run exploit_run against acme with these observations: [nginx/1.8.1,
Tomcat 7.0.109, PHP/5.6]
```
```
is Spring Actuator exposed on acme's app server? if yes, pull /actuator/env
and look for credentials
```
```
check acme's Jenkins: anonymous read, script console, default creds —
safely
```

---

## 5. Credentials — lockout-safe by law

```
brute acme's basic-auth admin page — 3 users, 3 passwords, stop on hit,
jitter it
```
```
form_brute acme's login page at acme.co.tz/login — users: [jdoe, asmith],
passwords: [Password1, Company2024], 2 attempts per user
```
```
spray acme's OWA: ntlm_spray on /ews/exchange.asmx, one password across the
finance team, 1500ms pacing
```
```
enumerate valid usernames on dc.acme.local via kerberos — no passwords, no
lockout risk
```
```
which of acme's domain accounts are AS-REP roastable? give me hashcat
format
```
```
crack this JWT's HS256 secret offline — embedded top-500 first, then my
wordlist if it survives: <token>
```

> **The lockout doctrine**: every credential tool spaces its attempts,
> caps per-user tries, and re-verifies a hit with a fresh attempt before
> believing it. A hit that doesn't reproduce is reported as noise, never
> as access.

---

## 6. Sessions & business logic — the money-path class

```
replay this session against acme's API: import_cookies {"JSESSIONID":
"abc123"} — probe the authenticated endpoints as that user
```
```
with my session, test acme's transfer endpoint: tamper the amount field
(up, down, zero, negative) and tell me what the server EXECUTED vs what
the display path SHOWS
```
```
logic_probe acme's payment API — baseline first, then the tamper matrix,
display at /account/summary — find the trust-boundary leaks
```
```
double-spend test: replay acme's payment POST twice, exact same request —
does idempotency hold?
```
```
swap the recipient id on acme's transfer form in my test session — does
the backend accept a client-controlled id without re-validation?
```

---

## 7. Identity attacks — the mail plane

```
audit acme.co.tz's email identity end to end: SPF, DMARC ladder, DKIM,
MTA-STS, M365 verification tokens
```
```
which banks in my sector are spoofable right now? run the matrix and rank
them
```
```
give me the exact DNS records that fix acme's DMARC — literal records, not
advice
```
```
acme has 5 stale M365 tenant tokens — which tenants are dead and claimable?
```
```
stage a phishing simulation for acme: brand their portal, arm the capture
server with per-recipient markers, log password-presence only. Delivery
waits for my relay.
```
```
spin up the session proxy against mail.acme.com — cookies hashed by
default, ready for the authorized window
```
```
show me acme's phish campaign results — the funnel: opened, clicked,
submitted
```

---

## 8. Persistence & the inside view

```
stage a beacon for acme's web host pointing at my collector — deploy
command, uninstall command, both
```
```
deploy the compiled beacon binary for acme's Linux server
```
```
queue an internal network scan on the beacon at FINBANK-KAV1 —
interfaces, ARP, the /24 sweep
```
```
relay acme's internal 10.0.0.5:445 back through the beacon — loopback
port 1445
```
```
open a tunnel on the compiled beacon at FINBANK-KAV1 — listener 13389
forwarding to 10.20.0.15:3389, and show me the tunnel list after
```
```
pull /etc/shadow's neighbor /etc/krb5.keytab off FINBANK-KAV1 through a
beacon job — chunked base64, I'll reassemble
```
```
push this 2KB agent config onto FINBANK-KAV1 at /opt/lntn/config.json
through a beacon push job
```
```
what's running on FINBANK-KAV1? beacon job: process list and the
services inventory
```
```
grab a screenshot from FINBANK-KAV1's desktop session via a beacon job —
and tell me honestly if it's headless
```
```
update the beacon on FINBANK-KAV1 to the 0.9.0 binary from my collector
— http URL plus the sha256 from SHA256SUMS, verify before swap
```
```
what did the beacon see since last check-in? show the intel
```
```
run `whoami /all` on acme-serv01 over WinRM as the test user — capture it
```
```
stage the Windows beacon for acme's domain-joined machine — credential
surface inventory only, presence not values
```
```
remove the windows beacon from acme-ws-42 — the -Uninstall command,
task, state dir and script
```
```
dump LSASS on acme-ws-42 through the beacon — elevated WinRM pre-check
with the NT hash, comsvcs minidump, pull it back in chunks
```

---

## 9. Lateral movement — the AD graph

```
map acme's Active Directory: users, groups, trusts — then the shortest
paths to Domain Admins
```
```
who is kerberoastable in acme's domain? who skips pre-auth?
```
```
enumerate ALL paths from acme's enabled users to every privileged group —
rank them by cost, cheapest first
```
```
which Domain Controllers and file servers does jane.doe administer? pull
the local-admin map off acme's domain over WinRM — pass-the-hash with her
NT hash
```
```
which of acme's workstations have LAPS, and can my bind account read
them? presence first — reveal values only when I say so
```
```
map acme's GPO landscape: every GPO, which OUs it's linked to, what each
OU actually inherits
```
```
export acme's AD graph as a BloodHound JSON — local-admin edges from the
net localgroup results included
```
```
who authenticated on acme's domain in the last two weeks? lastLogonTimestamp
recency — and be honest about what LDAP can't tell me about sessions
```
```
from the AD graph, which compromised account reaches the finance share in
fewest hops?
```

---

## 10. Reverse engineering — what the client confesses

```
analyze acme's APK at ~/artifacts/acme.apk — every API endpoint, embedded
key, and the crypto scheme
```
```
this dashboard bundle: extract the backend topology, every API route, and
any hardcoded secrets — the Honeycoin play
```
```
what does acme's mobile app trust that a customer's phone shouldn't?
```
```
RE the firmware dump in ~/artifacts/firmware.bin — default creds, service
configs, hardcoded keys
```

---

## 11. Fleet — many targets, one clock

```
fleet new q3-banks --targets bank1.bi,bank2.tz,bank3.ug --scope paired
--offensive --parallel 2
```
```
run the q3-banks fleet overnight and give me the executive report
```
```
fleet status q3-banks — who's done, who's stuck?
```
```
fleet report q3-banks — the sector matrix: who's one-click from breach?
```

---

## 12. Evidence, memory & reporting

```
what do you remember about acme from our engagements?
```
```
show me the proof behind finding #3 — the captured traffic
```
```
draft the executive summary for the acme flow — CISO voice, worst first
```
```
which findings on acme are still unverified? retest them
```
```
export the acme flow as evidence files for the regulator
```

---

## 13. The TUI, in prompts

```
switch me to the worker-owa-spray view
```
```
show me what the mysql-plane worker is streaming right now
```
```
back to the main session
```
Click a TEAM sidebar row to jump into any worker's stream; `Tab` cycles
workers; `Esc` returns to the main transcript. `/palette` lists every
command; `@filename` drops a file into the composer; `!command` runs bash.

---

## 14. Chaining — a full engagement in five prompts

```
lantern "assess acme.co.tz, scope *.acme.co.tz — surface first"
```
```
"now the identity plane: spoof_audit on the apex and every M365 token"
```
```
"exploit_run everything banner-confirmed — proof, not guesses"
```
```
"stage the beacon on the exposed host and queue an internal scan"
```
```
"write the executive report — findings, paths, the one-click-from-breach
call"
```

Each prompt builds on the flow before it: the surface feeds the matching,
the matching feeds the exploits, the exploits feed the beacon, everything
feeds the report. One engagement, five sentences, every claim carrying its
evidence.

---

## 15. Conversational — no target needed

```
explain how the proof gate decides a goal is proven
```
```
what tools do I have for database reconnaissance?
```
```
why was the last campaign's salvage turn needed?
```
```
which of our skills cover payment-fintech assessments?
```
```
plan tomorrow's sector engagement: 12 banks, 3 countries — what order and
why
```

---

## 16. Evasion — pace the traffic, keep the evidence

Set the persona once; every in-process request follows it.

```
run tonight's recon quiet: browser user-agent pool, auto header families,
human pacing — bursts, not a metronome
```
```
scan acme at rate_per_host_per_sec 20 inside the maintenance window —
fast but never faster than the floor
```
```
use a custom user-agent pool matching the client's fleet — Chrome 131 on
Windows, Firefox 133 on macOS — with rotation
```
```
build the http clients on the rustls stack and force http2 prior
knowledge against acme's edge
```

The profile lives in `LANTERN_EVASION` — one JSON object, documented in
[Evasion](evasion.md). Pacing changes how requests read on the wire; it
never touches scope, budgets, or the evidence record.

## 17. The replica range — rehearse before the real thing

The range is seven self-owned targets on 127.0.0.1 (EOL Drupal portal, OWA
NTLM endpoint, PRTG, SMTP edge, classical TLS, and a crypto service with seven
live flaws). See [the range guide](range.md). Nothing here touches a system
you do not own.

```
bring up the replica range and show me what is listening
```
```
run the full crypto kill chain against the range — crack the weak JWT,
forge admin through the confusion path, recover the ECDSA key from the
repeating nonce, malleate the ed25519 signature, length-extend the MAC,
and finish with the padding oracle
```
```
hunt the range portal like it is a government site — I want the
install.php finding and the directory listing with evidence
```
```
spray the range OWA endpoint with the documented credentials, lockout-safe,
and show me the attempts log afterwards
```
```
the prtg service is up: try the defaults, then tell me what a monitored
appliance with default creds means for the network around it
```
```
audit the crypto-app source with crypto_audit and rank its flaws as prey
— which ones can crypto_exploit take today?
```
```
recover a block from the crypto-app's padding oracle, budget 4608
requests, and show me the recovered padding structure
```
```
seal two GCM messages around a restart, prove the nonce reuse, and
decrypt the second message from the first pair's keystream
```
```
take signatures one and six from the ecdsa endpoint, recover the private
key, and verify a forged signature against the published public key
```
```
forge an admin token for the crypto-app using nothing but its public key
(the alg confusion), then confirm the admin panel answers
```
```
bitflip the legacy session token's role through the IV — no garbling,
and show the session verifier accepting it
```
```
extend the secret-prefix MAC past its glue padding and get the verifier
to accept &role=admin
```
```
tear the range down and prove every port is free
```

---

*Every prompt here parses against Lantern's prompt-first router: bare
domains, questions, imperatives, and casual phrasing all resolve to a
target and an instruction. Precision is optional. Proof is not.*
