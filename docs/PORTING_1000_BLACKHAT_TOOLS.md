# Porting the 912-tool Blackhat List into Lantern - Plan and implementation status

> Status: **implementation in progress, verified batches.** The full 912-tool catalogue is embedded in Lantern and searchable by the agent via the native `arsenal_lookup` tool (`crates/lantern-tools/assets/arsenal_catalogue.json`, `tools/arsenal.rs`; in researcher/coder/pentester schemas). Tier-4 (58) is carried as the `arsenal-t4-operator-run` skill. Typed host adapters exist for the highest-value tools (batches 1-16, see `host_tools()` in `crates/lantern-tools/src/tools/host.rs`). Batch 17 added the generic `catalogue_run` runner: any catalogue entry with a verified spec in `arsenal_runners.json` becomes agent-callable through the allowlist/scope/`--offensive` gates with zero Rust changes.
>
> **Honest catalogue status (FINAL, 2026-12-28): every one of the 912 tools now has a confirmed, evidence-backed route.** All 912 upstreams were verified by direct fetch (raw README/GitHub HTML; zero unverified remain). Final counts: `implemented`=322 (typed host adapter, native probe, or `catalogue_run` spec - 287 verified runner specs), `covered by existing tool`=28 (T0), `operator-run`=478 (T3/T4: GUI, interactive, daemon, needs root/device/credentials, or Tier-4 by safety model - methodology carried in the 17 `arsenal-cat-*` skills + `arsenal-t4-operator-run`), `dead upstream`=84 (empty/joke/moved repos documented in route). Sum = 912. `arsenal_lookup` exposes `status_counts` and a `status` filter. Batches 18-21 (Misc 93, Reverse-engineering 51, Sniffing/MITM 50, Network-recon 76) were upstream-verified: 0 dead, 56 new runner specs, 118 operator-run reclasses, 3 T0 mappings.

## 1. The honest headline

**Do not vendor or fork all 912 repos into Lantern.** That is the wrong port. The list is a 2019 link dump mixing (a) tools Lantern already ships, (b) ordinary Linux CLIs, (c) GUI programs, (d) Python/Java/Windows *libraries*, (e) hardware/RF tools needing devices and root, and (f) credential-harvesting / DoS / payload tooling that Lantern's published safety model explicitly forbids. The correct goal: **every one of the 912 is accounted for, and every tool that can legitimately run inside Lantern gets a route to run there, through Lantern's existing gates.**

Lantern's README states it *"carries no exploit code or payload generator"*, never invokes a shell, gives the model no raw flags, and runs unprivileged (only `tcpdump` holds `CAP_NET_RAW`). Tier-4 tools cannot be 'ported' without repealing those invariants. That is an operator decision, not an engineering detail.

## 2. How Lantern uses tools today (the pattern every port must fit)

| Mechanism | Where it lives | What a port must do |
|---|---|---|
| Scope + `--offensive` enforcement | `crates/lantern-tools/src/registry.rs` (`Registry::execute`), `ctx.rs` (`check_scope`) | Nothing - inheritance is automatic. A new tool gains both gates by registering. Never add a side door around `Registry::execute`. |
| Native tools (44 today) | `crates/lantern-tools/src/tools/*.rs`, registered in `registry.rs`, exposed per-role via `defs_for` in `lantern-agent/src/roles.rs` | Implement as a bounded Rust check using `fetch`/`ToolCtx`; every HTTP exchange is captured with hashes (`traffic_id`) so findings meet the evidence proof gate. |
| Host binaries (16 today) | `host_tools()` in `tools/host.rs`; sandbox in `exec.rs` (allowlist + restricted `PATH` + cleared env + `setrlimit` + timeout + output cap + audit row); opt-in via `LANTERN_ALLOWLIST` | Add **one typed adapter**: fixed argv builder in `host.rs` (closed enums, validated inputs like `valid_dc_target`/`valid_secret`), entry in `host_tools()`, `host_tool_name()` mapping, **no model-supplied raw flags ever** (precedents: `crackmapexec` read-only module allowlist, `nuclei -no-interactsh`, single validated `msfconsole` module). Host list today: nmap, nikto, tcpdump, testssl.sh, gobuster, sqlmap, hydra, nuclei, amass, msfconsole, john, GetUserSPNs.py, GetNPUsers.py, crackmapexec, bloodhound-python, kube-hunter. |
| Provisioning | `lantern setup` in `crates/lantern-cli/src/setup.rs`: apt packages, then source build (john-jumbo), release binary + sparse clone (nuclei), shallow clone (testssl.sh), pip --user (Impacket, kube-hunter), Metasploit apt repo; into `~/.local/share/lantern-tools/` and `~/.local/bin` | Reuse these five shapes; pin version + checksum; never run an upstream `install.sh`; record in `THIRD_PARTY_NOTICES.md`. Setup must never widen the agent allowlist permanently (existing invariant/test). |
| Skills/playbooks (99+) | `crates/lantern-skills/assets/` (`SKILL.md` each), via `skill_load`; checked by `scripts/validate_skills.py` | Route for GUI/interactive/hardware/Windows/library tools: Lantern gains methodology + output ingestion; operator runs the tool. |
| Evidence gate | `lantern evidence`, reports from SQLite, goal proof in `lantern-agent` | Output must land as a captured exchange or concrete `tool_output` fact, or it cannot close a goal. |
| Visibility | `lantern tools`, `lantern doctor`, `crates/lantern-agent/tests/capability_drift.rs` | Every adapter appears in `lantern tools` with its gate badge and in `doctor`; update the drift test or CI fails. |

Live state on this host (evidence: `lantern tools` / `lantern doctor`, 2026-12-25): 44 native tools, 16 allowlisted host binaries, **12 missing** (sqlmap, nikto, hydra, msfconsole, john, gobuster, amass, GetUserSPNs.py, GetNPUsers.py, crackmapexec, bloodhound-python, kube-hunter), and **only 2.21 GB free of 30.79 GB disk**. That rules out provisioning hundreds of tools here (Metasploit alone is ~754 MB) without a storage decision.

## 3. The five tiers (every tool lands in exactly one)

| Tier | Meaning | Lantern route | Approx. effort each |
|---|---|---|---|
| T0 - Already covered | A native tool or existing host binary already does this job | Map to existing tool (host_nikto, dir_bruteforce, dns_lookup...); no new code | Hours: docs + capability-matrix row |
| T1 - Host adapter (default port) | Maintained Linux CLI, target/scope-shaped, argv-constructible | `lantern setup` provisioning + typed adapter in `host.rs` + allowlist opt-in + structured-output parsing | ~0.5-2 days incl. tests |
| T2 - Native Lantern tool | Small bounded protocol/web check, no binary needed | New Rust tool in `crates/lantern-tools/src/tools/`, evidence-captured via `fetch` | ~1-3 days incl. tests |
| T3 - Skill / operator-run | GUI, interactive framework, library, Windows-only, hardware/RF, device-bound mobile | Playbook in `lantern-skills`; operator runs it; output imported into the flow (artifact / `code_run` offline analysis). Lantern *uses* it; it does not execute it | ~0.5 day per playbook |
| T4 - Reject under current invariants | Phishing/AiTM kits, evil-twin credential harvest, live credential dumping, DoS/flood/jammer, webshells/backdoors, payload generators | **Not ported.** Porting any T4 tool requires amending the README safety model first - an explicit operator decision | - |

Counts from the appendix mapping: T0 - Already covered=30, T1 - Host adapter=736, T2 - Native Lantern tool=23, T3 - Skill / library=7, T3 - Skill / operator-run=58, T4 - Reject under current invariants=58 (total 912).

## 4. Recommended sequence (value / risk, reusing existing patterns)

**Phase 0 - Inventory hardening (~1 week, do first).** Verify all 912 upstreams: alive/renamed/archived, license (Apache-2.0 Lantern cannot absorb GPL wholesale by copying source - wrapping a binary as a host tool differs from vendoring; record per-tool in `THIRD_PARTY_NOTICES.md`), language/runtime, last release, root/CAP/device/Windows needs. Expect a large dead fraction: source list unmaintained since 2019-11-28. Validate the appendix T0-T4 column per tool.

**Phase 1 - Zero-code wins (~days).** Publish the T0 mapping; extend `docs/CAPABILITY_MATRIX.md`'s *"External tools are optional"* list (today: subfinder, dnsx, httpx, katana, ffuf, masscan, rustscan, interactsh-client, wpscan, gobuster, feroxbuster, nikto, whatweb, searchsploit - not bundled) into a per-tool table; bulk-ship T3 playbooks (markdown + validation, cheapest coverage).

**Phase 2 - Host adapters, highest-value first (~1-2 days each).** Order by maintained x fits-scope-model x structured output: content discovery, subdomain/DNS, HTTP toolkits, cloud posture read-only (prowler/scout2-class), offline artifact analysis (extra hash formats, yara, volatility3 on operator-supplied images - offline, no target contact), mobile static CLIs. Each adapter: closed-enum schema, argv snapshot tests, scope-refusal test, offensive-refusal test, missing-binary test, drift-test update, `doctor` line, pinned provisioning in `setup.rs`.

**Phase 3 - Native protocol probes (~1-3 days each).** Only small checks Lantern lacks that produce capturable evidence: more unauth-service probes in the established style (redis_probe, postgres_probe, ldap_probe, rdp_probe already exist; add Mongo/Elasticsearch/CouchDB/SMB-negotiate equivalents), CORS/CRLF/XXE differential checks in the style of `sqli_probe`/`xss_probe` (baseline + canary, fail-closed), host-header/cache checks.

**Phase 4 - Skills for everything else.** GUI RE (jadx/cutter/bytecode-viewer), hardware (Proxmark3/HackRF/Ubertooth/RTL-SDR - needs devices + RF authorization Lantern cannot grant), Windows-target procedures (operator-run on a Windows jump host; import output), interactive frameworks (Veil/Routersploit/Shellsploit - note `host_msfconsole` is already Lantern's one controlled framework exception, single-module only), libraries (pwntools/ysoserial/Scapy-class; `code_run` sandbox can analyse artifacts offline). Ingestion: operator drops output/pcap/image into the flow directory, `code_run`/offline T1 tools parse it, facts/findings recorded with provenance.

**Phase 5 - T4 decisions (operator gate, before any code).** Either (a) accept exclusion permanently, or (b) amend Lantern's published invariants in `README.md`/`docs/INVARIANTS.md` with new gates (e.g. a separate opt-in profile unreachable from chat/autonomous mode). Recommendation: (a) for phishing/AiTM, evil-twin harvest, DoS/jamming, webshells/backdoors - they endanger third parties/bystanders, so scope alone cannot make them safe; (b) only if ever for live Windows credential tools, and then only as operator-run T3 procedures on authorized lab hosts.

**Realistic scale.** At an optimistic 1 adapter-day average, 912 tools is 3+ years for one developer plus upstream breakage. After Phase 0 triage the executable remainder (T1+T2) is realistically ~150-250 tools; T0+T3 coverage is mostly writing, not code. Automate the adapter *skeleton* (argv builder + tests + setup step) from a per-tool spec table - that is the leverage, and a later separate coding task.

## 5. Non-negotiable rules for every port

1. No new execution path around `Registry::execute`; scope + `--offensive` inheritance are free - keep them that way.
2. Model supplies typed fields only; adapters build argv; closed enums for modes/modules (precedents: crackmapexec, msfconsole, bloodhound collection methods).
3. Secrets never in argv where avoidable (env/file in flow dir instead); `valid_secret` vetting is defense-in-depth, not a license to pass passwords as flags.
4. Prefer JSON/XML/JSONL output (nuclei precedent); parse into facts/findings/artifacts; screen-scraped stdout is a last resort and must be capped (`LANTERN_MAX_OUTPUT_BYTES`).
5. Disable outbound callbacks by default (`nuclei -no-interactsh` precedent); pin versions/checksums in `setup`; record license + credit in `THIRD_PARTY_NOTICES.md`.
6. No root/CAP by default; tcpdump's `CAP_NET_RAW` is the sole precedent and needs its own justification per tool. Wi-Fi monitor/injection, raw-socket flooders, promiscuous sniffers fail this by construction.
7. Per-tool tests: argv snapshot, scope refusal, offensive refusal, missing binary, malformed-input refusal; run `cargo test -p lantern-tools`, capability-drift, `scripts/validate_skills.py`, scoped lab smoke run (`--dry-run` first).
8. Disk/host reality: `lantern doctor` gates provisioning (2.21 GB free today); install on-demand per profile, not all-at-once.

## 6. Appendix - all 912 tools mapped (T0-T4)

T0 route names the existing Lantern tool that already covers the function. T4 = not portable without changing Lantern's safety invariants (see Phase 5).

### Cloud, Docker & Infrastructure Security

| Tool | Tier | Lantern route | Link |
|---|---|---|---|
| CloudFail | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/m0rtem/CloudFail |
| cloudflare_enum | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/mandatoryprogrammer/cloudflare_enum |
| cloudget | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/eudemonics/cloudget |
| dockerscan | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/cr0hn/dockerscan |
| HatCloud | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/HatBashBR/HatCloud |
| mikrotik-npk | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/kost/mikrotik-npk |
| nimbostratus | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/andresriancho/nimbostratus |
| PMapper | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/nccgroup/PMapper |
| prowler | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/alfresco/prowler |
### Exploitation Frameworks, Shells & Post-Exploitation

| Tool | Tier | Lantern route | Link |
|---|---|---|---|
| backdoors | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/Shellntel/backdoors |
| chiasm-shell | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/0xbc/chiasm-shell |
| CJExploiter | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/enddo/CJExploiter |
| cloakify | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/trycatchhcf/cloakify |
| clusterd | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/hatRiot/clusterd |
| CMSeeK | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/Tuhinshubhra/CMSeeK |
| Dr0p1t-Framework | T3 - Skill / operator-run | Interactive framework: Lantern playbook (lantern-skills), not an embedded agent shell | https://github.com/D4Vinci/Dr0p1t-Framework |
| exploit-database | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/offensive-security/exploit-database |
| exploitpack | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/juansacco/exploitpack |
| findsploit | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/1N3/findsploit |
| firecat | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/BishopFox/firecat |
| firstexecution | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/nccgroup/firstexecution |
| getsploit | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/vulnersCom/getsploit |
| Gloom-Framework | T3 - Skill / operator-run | Interactive framework: Lantern playbook (lantern-skills), not an embedded agent shell | https://github.com/joshDelta/Gloom-Framework |
| hackredis | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/Ridter/hackredis |
| hakkuframework | T3 - Skill / operator-run | Interactive framework: Lantern playbook (lantern-skills), not an embedded agent shell | https://github.com/4shadoww/hakkuframework |
| HQLmap | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/PaulSec/HQLmap |
| hsecscan | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/riramar/hsecscan |
| htshells | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/wireghoul/htshells |
| Hyde | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/CoolerVoid/Hyde |
| icmpsh | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/inquisb/icmpsh |
| Insanity-Framework | T3 - Skill / operator-run | Interactive framework: Lantern playbook (lantern-skills), not an embedded agent shell | https://github.com/4w4k3/Insanity-Framework |
| IPObfuscator | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/OsandaMalith/IPObfuscator |
| jexboss | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/joaomatosf/jexboss |
| joomlavs | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/rastating/joomlavs |
| Kadimus | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/P0cL4bs/Kadimus |
| Kautilya | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/samratashok/Kautilya/releases |
| kitty | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/cisco-sas/kitty |
| koadic | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/zerosum0x0/koadic |
| leviathan | T3 - Skill / operator-run | Interactive framework: Lantern playbook (lantern-skills), not an embedded agent shell | https://github.com/leviathan-framework/leviathan |
| lightbulb-framework | T3 - Skill / operator-run | Interactive framework: Lantern playbook (lantern-skills), not an embedded agent shell | https://github.com/lightbulb-framework/lightbulb-framework |
| locasploit | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/lightfaith/locasploit |
| mando.me | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/z0noxz/mando.me |
| massExpConsole | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/jm33-m0/massExpConsole |
| morpheus | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/r00txp10it/morpheus |
| Necromant | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/PentesterES/Necromant |
| novahot | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/chrisallenlane/novahot |
| Ob3vil1on | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/BL4CKvGHOST/Ob3vil1on |
| OpenDoor | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/stanislav-web/OpenDoor |
| operative-framework | T3 - Skill / operator-run | Interactive framework: Lantern playbook (lantern-skills), not an embedded agent shell | https://github.com/graniet/operative-framework |
| osrframework | T3 - Skill / operator-run | Interactive framework: Lantern playbook (lantern-skills), not an embedded agent shell | https://github.com/i3visio/osrframework |
| payloadmask | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/CoolerVoid/payloadmask |
| PenBox | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/x3omdax/PenBox |
| pentestly | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/praetorian-inc/pentestly |
| pentmenu | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/GinjaChris/pentmenu |
| petools | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/petoolse/petools |
| php-findsock-shell | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/pentestmonkey/php-findsock-shell |
| phpsploit | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/nil0x42/phpsploit |
| Pocsuite | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/knownsec/Pocsuite |
| Pompem | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/rfunix/Pompem |
| PowerSploit | T3 - Skill / operator-run | Windows-target tooling: run by the operator on/for the Windows host; Lantern consumes output as evidence | https://github.com/mattifestation/PowerSploit |
| PRET | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/RUB-NDS/PRET |
| ps1encode | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/CroweCybersecurity/ps1encode |
| ptf | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/trustedsec/ptf |
| pwnloris | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/h0ussni/pwnloris |
| PyExfil | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/ytisf/PyExfil |
| revsh | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/emptymonkey/revsh |
| riwifshell | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/graniet/riwifshell |
| routersploit | T3 - Skill / operator-run | Interactive framework: Lantern playbook (lantern-skills), not an embedded agent shell | https://github.com/reverse-shell/routersploit |
| ruler | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/sensepost/ruler |
| shellen | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/merrychap/shellen |
| shellinabox | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/shellinabox/shellinabox |
| shelling | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/ewilded/shelling |
| shellme | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/hatRiot/shellme |
| shellnoob | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/reyammer/shellnoob |
| shellsploit-framework | T3 - Skill / operator-run | Interactive framework: Lantern playbook (lantern-skills), not an embedded agent shell | https://github.com/b3mb4m/shellsploit-framework |
| Sickle | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/wetw0rk/Sickle |
| smod | T3 - Skill / operator-run | Interactive framework: Lantern playbook (lantern-skills), not an embedded agent shell | https://github.com/enddo/smod |
| smplshllctrlr | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/z0noxz/smplshllctrlr |
| sploitctl | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/BlackArch/sploitctl |
| syringe | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/securestate/syringe |
| tactical-exploitation | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/0xdea/tactical-exploitation |
| tomcatWarDeployer | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/mgeeky/tomcatWarDeployer |
| Veil | T3 - Skill / operator-run | Interactive framework: Lantern playbook (lantern-skills), not an embedded agent shell | https://github.com/Veil-Framework/Veil |
| WebExploitationTool | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/AutoSecTools/WebExploitationTool |
| webshells | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/BlackArch/webshells |
| weeman | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/Hypsurus/weeman |
| Weevely | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://epinna.github.io/Weevely |
| xcat | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/orf/xcat |
| XPL-SEARCH | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/CoderPirata/XPL-SEARCH |
| ysoserial | T3 - Skill / library | Library, not a Lantern CLI tool: playbook for operator use; import results as artifacts | https://github.com/frohoff/ysoserial |
### Forensics & Malware Analysis

| Tool | Tier | Lantern route | Link |
|---|---|---|---|
| bulk_extractor | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/simsong/bulk_extractor |
| chopshop | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/MITRECND/chopshop |
| Daredevil | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/SideChannelMarvels/Daredevil |
| dcrawl | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/kgretzky/dcrawl |
| Detect-It-Easy | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/horsicq/Detect-It-Easy |
| detectem | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/spectresearch/detectem |
| Exe2Image | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/OsandaMalith/Exe2Image |
| Exescan | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/cysinfo/Exescan |
| FakeNetBIOS | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/mubix/FakeNetBIOS |
| flare-fakenet-ng | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/fireeye/flare-fakenet-ng |
| flare-floss | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/fireeye/flare-floss |
| ForensicsTools | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/KasperskyLab/ForensicsTools |
| fridump | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/Nightbringer21/fridump |
| grr | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/trailofbits/grr |
| imagegrep-bash | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/coderofsalvation/imagegrep-bash |
| imagejs | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/jklmnn/imagejs |
| imagemounter | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/ralphje/imagemounter |
| LiMEaide | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/kd8bny/LiMEaide |
| lorg | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/jensvoid/lorg |
| malcom | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/tomchop/malcom |
| MalScan | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/Ice3man543/MalScan |
| maltrieve | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/technoskald/maltrieve |
| Matroschka | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/fgrimme/Matroschka |
| moloch | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/aol/moloch |
| Noriben | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/Rurik/Noriben |
| omnibus | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/InQuest/omnibus |
| PacketSender | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/dannagle/PacketSender |
| pcapfex | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/vikwin/pcapfex |
| PcapXray | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/Srinivas11789/PcapXray |
| peframe | T3 - Skill / library | Library, not a Lantern CLI tool: playbook for operator use; import results as artifacts | https://github.com/guelfoweb/peframe |
| pftriage | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/idiom/pftriage |
| pip3line | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/nccgroup/pip3line |
| pixd | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/FireyFly/pixd |
| pkt2flow | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/caesar0301/pkt2flow |
| ProcDump-for-Linux | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/Microsoft/ProcDump-for-Linux |
| python-haystack | T3 - Skill / library | Library, not a Lantern CLI tool: playbook for operator use; import results as artifacts | https://github.com/trolldbois/python-haystack |
| quicksand_lite | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/tylabs/quicksand_lite |
| RecuperaBit | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/Lazza/RecuperaBit |
| ssdeep | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://ssdeep-project.github.io/ssdeep |
| StegoLeggo | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/razc411/StegoLeggo |
| stegsolve (in zardus/ctf-tools) | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/zardus/ctf-tools/blob/master/stegsolve/install |
| stenographer | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/google/stenographer |
| swap_digger | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/sevagas/swap_digger |
| tcpflow | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/simsong/tcpflow |
| theZoo | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/ytisf/theZoo |
| viper | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/botherder/viper |
| virustotal | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/botherder/virustotal |
| vmcloak | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/jbremer/vmcloak |
| volafox | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/n0fate/volafox |
| volatility | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/volatilityfoundation/volatility/wiki |
| voltron | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/snare/voltron |
| whapa | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/B16f00t/whapa |
| winregfs | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/jbruchon/winregfs |
| yara | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/VirusTotal/yara |
| yara-python | T3 - Skill / library | Library, not a Lantern CLI tool: playbook for operator use; import results as artifacts | https://github.com/VirusTotal/yara-python |
### Fuzzing & Protocol Analysis

| Tool | Tier | Lantern route | Link |
|---|---|---|---|
| CMSFuzz | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/nahamsec/CMSFuzz |
| fuddly | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/k0retux/fuddly |
| fuxploider | T0 - Already covered | dir_bruteforce (web discovery) | https://github.com/almandin/fuxploider |
| FuzzAP | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/lostincynicism/FuzzAP |
| fuzzdb | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/fuzzdb-project/fuzzdb |
| h2spec | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/summerwind/h2spec |
| jaidam | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/stasinopoulos/jaidam |
| ProFuzz | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/HSASec/ProFuzz |
| PyJFuzz | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/mseclab/PyJFuzz |
| s3-fuzzer | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/petermbenjamin/s3-fuzzer |
| sloth-fuzzer | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/mfontanini/sloth-fuzzer |
| socketfuzz | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/landw1re/socketfuzz |
| sulley | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/OpenRCE/sulley |
| thefuzz | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/droberson/thefuzz |
### Hardware, Radio & Embedded Attacks

| Tool | Tier | Lantern route | Link |
|---|---|---|---|
| cangibrina | T3 - Skill / operator-run | Hardware/SDR/RF: needs device, RF grants, often root/monitor mode; ship playbook + artifact import | https://github.com/fnk0c/cangibrina |
| CANToolz | T3 - Skill / operator-run | Hardware/SDR/RF: needs device, RF grants, often root/monitor mode; ship playbook + artifact import | https://github.com/eik00d/CANToolz |
| ChameleonMini | T3 - Skill / operator-run | Hardware/SDR/RF: needs device, RF grants, often root/monitor mode; ship playbook + artifact import | https://github.com/emsec/ChameleonMini |
| chipsec | T3 - Skill / operator-run | Hardware/SDR/RF: needs device, RF grants, often root/monitor mode; ship playbook + artifact import | https://github.com/chipsec/chipsec |
| dump1090 | T3 - Skill / operator-run | Hardware/SDR/RF: needs device, RF grants, often root/monitor mode; ship playbook + artifact import | https://github.com/MalcolmRobb/dump1090 |
| firmwalker | T3 - Skill / operator-run | Hardware/SDR/RF: needs device, RF grants, often root/monitor mode; ship playbook + artifact import | https://github.com/craigz28/firmwalker |
| gps-sdr-sim | T3 - Skill / operator-run | Hardware/SDR/RF: needs device, RF grants, often root/monitor mode; ship playbook + artifact import | https://github.com/osqzss/gps-sdr-sim |
| hackrf | T3 - Skill / operator-run | Hardware/SDR/RF: needs device, RF grants, often root/monitor mode; ship playbook + artifact import | https://github.com/mossmann/hackrf |
| hdcp-genkey | T3 - Skill / operator-run | Hardware/SDR/RF: needs device, RF grants, often root/monitor mode; ship playbook + artifact import | https://github.com/rjw57/hdcp-genkey |
| hdmi-sniff | T3 - Skill / operator-run | Hardware/SDR/RF: needs device, RF grants, often root/monitor mode; ship playbook + artifact import | https://github.com/ApertureLabsLtd/hdmi-sniff |
| heartleech | T3 - Skill / operator-run | Hardware/SDR/RF: needs device, RF grants, often root/monitor mode; ship playbook + artifact import | https://github.com/robertdavidgraham/heartleech |
| kalibrate-rtl | T3 - Skill / operator-run | Hardware/SDR/RF: needs device, RF grants, often root/monitor mode; ship playbook + artifact import | https://github.com/steve-m/kalibrate-rtl |
| libbde | T3 - Skill / operator-run | Hardware/SDR/RF: needs device, RF grants, often root/monitor mode; ship playbook + artifact import | https://github.com/libyal/libbde |
| minimodem | T3 - Skill / operator-run | Hardware/SDR/RF: needs device, RF grants, often root/monitor mode; ship playbook + artifact import | https://github.com/kamalmostafa/minimodem |
| mousejack_transmit | T3 - Skill / operator-run | Hardware/SDR/RF: needs device, RF grants, often root/monitor mode; ship playbook + artifact import | https://github.com/iamckn/mousejack_transmit |
| multimon-ng | T3 - Skill / operator-run | Hardware/SDR/RF: needs device, RF grants, often root/monitor mode; ship playbook + artifact import | https://github.com/EliasOenal/multimon-ng |
| proxmark3 | T3 - Skill / operator-run | Hardware/SDR/RF: needs device, RF grants, often root/monitor mode; ship playbook + artifact import | https://github.com/Proxmark/proxmark3 |
| Redpoint3 | T3 - Skill / operator-run | Hardware/SDR/RF: needs device, RF grants, often root/monitor mode; ship playbook + artifact import | https://github.com/digitalbond/Redpoint3 |
| rtlamr | T3 - Skill / operator-run | Hardware/SDR/RF: needs device, RF grants, often root/monitor mode; ship playbook + artifact import | https://github.com/bemasher/rtlamr |
| rtlizer | T3 - Skill / operator-run | Hardware/SDR/RF: needs device, RF grants, often root/monitor mode; ship playbook + artifact import | https://github.com/csete/rtlizer |
| RTLSDR-Scanner | T3 - Skill / operator-run | Hardware/SDR/RF: needs device, RF grants, often root/monitor mode; ship playbook + artifact import | https://github.com/EarToEarOak/RTLSDR-Scanner |
| sandsifter | T3 - Skill / operator-run | Hardware/SDR/RF: needs device, RF grants, often root/monitor mode; ship playbook + artifact import | https://github.com/xoreaxeaxeax/sandsifter |
| ubertooth | T3 - Skill / operator-run | Hardware/SDR/RF: needs device, RF grants, often root/monitor mode; ship playbook + artifact import | https://github.com/greatscottgadgets/ubertooth/releases |
| UDSim | T3 - Skill / operator-run | Hardware/SDR/RF: needs device, RF grants, often root/monitor mode; ship playbook + artifact import | https://github.com/zombieCraig/UDSim |
| uefi-firmware-parser | T3 - Skill / operator-run | Hardware/SDR/RF: needs device, RF grants, often root/monitor mode; ship playbook + artifact import | https://github.com/theopolis/uefi-firmware-parser |
| urh | T3 - Skill / operator-run | Hardware/SDR/RF: needs device, RF grants, often root/monitor mode; ship playbook + artifact import | https://github.com/jopohl/urh |
### Honeypots, IDS/IPS & Defensive Detection

| Tool | Tier | Lantern route | Link |
|---|---|---|---|
| detect_sniffer (in galkan/tools) | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/galkan/tools/tree/master/detect_sniffer |
| detectXSSlib | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/gwroblew/detectXSSlib |
| DGA-Detection | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/philarkwright/DGA-Detection |
| Honeyd | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/DataSoft/Honeyd |
| HoneyPy | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/foospidy/HoneyPy |
| kippo | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/desaster/kippo |
| maltrail | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/stamparm/maltrail |
| Nohidy | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/flipchan/Nohidy |
| onioff | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/k4m4/onioff |
| opensvp | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/regit/opensvp |
| pulledpork | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/shirkdog/pulledpork |
| ssh-honeypot | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/droberson/ssh-honeypot |
| stegdetect | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/redNixon/stegdetect |
| sticky_keys_hunter | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/ztgrace/sticky_keys_hunter |
| TCHunt-ng | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/antagon/TCHunt-ng |
| waidps | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/SYWorks/waidps |
| wireless-ids | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/SYWorks/wireless-ids |
| wordpot | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/gbrindisi/wordpot |
### Miscellaneous / Unclassified by Name (no description in source)

| Tool | Tier | Lantern route | Link |
|---|---|---|---|
| 943776 | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://gist.github.com/esperlu/943776 |
| Blue-Sky-Information-Security | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/insaneisnotfree/Blue-Sky-Information-Security |
| buttinsky | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/buttinsky/buttinsky |
| Centry | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/0xPoly/Centry |
| Cheetah | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/bl4de/Cheetah |
| choronzon | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/CENSUS/choronzon |
| ChromeFreak | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://osandamalith.github.io/ChromeFreak |
| chw00t | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/earthquake/chw00t |
| ciphr | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/frohoff/ciphr |
| climber | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/raffaele-forte/climber |
| Cminer | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/EgeBalci/Cminer |
| cnamulator | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/packetassailant/cnamulator |
| comission | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/Intrinsec/comission |
| creak | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/codepr/creak |
| CryptHook | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/chokepoint/CryptHook |
| D-TECT | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/shawarkhanethicalhacker/D-TECT |
| DAMM | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/504ensicsLabs/DAMM |
| Debinject | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/UndeadSec/Debinject |
| Decodify | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/UltimateHackers/Decodify |
| deen | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/takeshixx/deen |
| depdep | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/galkan/depdep |
| det | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/sensepost/det |
| doona | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/wireghoul/doona |
| doork | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/AeonDave/doork |
| drinkme | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/emptymonkey/drinkme |
| dsd | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/szechyjs/dsd |
| dudley | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/furface/dudley |
| Dumb0 | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/0verl0ad/Dumb0 |
| Dutas | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/dungtv543/Dutas |
| easyda | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/nccgroup/easyda |
| EliDecode | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/DeveloppSoft/EliDecode |
| enteletaor | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/cr0hn/enteletaor |
| evtkit | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/yarox24/evtkit |
| ExpImp-Lookup | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/tr3w/ExpImp-Lookup |
| fbht-linux | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/chinoogawa/fbht-linux |
| fi6s | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/sfan5/fi6s |
| flashlight | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/galkan/flashlight |
| Forager | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/byt3smith/Forager |
| foresight | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/ALSchwalm/foresight |
| FrisbeeLite | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/nccgroup/FrisbeeLite |
| fs | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/miaouPlop/fs |
| fssb | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/adtac/fssb |
| gasmask | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/twelvesec/gasmask |
| gatecrasher | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/michaeltelford/gatecrasher |
| GithubCloner | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/mazen160/GithubCloner |
| gitleaks | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/zricethezav/gitleaks |
| glue | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/OWASP/glue |
| GoBD | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/razc411/GoBD |
| Harness | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/Rich5/Harness |
| hasere | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/galkan/hasere |
| hemingway | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/ytisf/hemingway |
| HERCULES | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/EgeBalci/HERCULES |
| hodor | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/nccgroup/hodor |
| hpfeeds | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/rep/hpfeeds |
| inquisitor | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/penafieljlm/inquisitor |
| IPTV | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/Pinperepette/IPTV |
| isf | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/dark-lbp/isf |
| JeanGrey | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/SideChannelMarvels/JeanGrey |
| js-beautify | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/beautify-web/js-beautify |
| junkie | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/securactive/junkie |
| kacak | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/galkan/kacak |
| kimi | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/ChaitanyaHaritash/kimi |
| l0l | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/roissy/l0l |
| laf | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/takeshixx/laf |
| levye | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/galkan/levye |
| LfLe | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/williballenthin/LfLe |
| LHF | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/blindfuzzy/LHF |
| mail-crawl (in galkan/tools) | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://raw.githubusercontent.com/galkan/tools/master/mail-crawl |
| metame | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/a0rtega/metame |
| mpc | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/g0tmi1k/mpc |
| neglected | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/GuerrillaWarfare/neglected |
| nili | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/niloofarkheirkhah/nili |
| onionshare | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/micahflee/onionshare |
| OWASP-ZSC | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/zscproject/OWASP-ZSC |
| packer | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/hashicorp/packer |
| Pipeline2 | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/hirnschallsebastian/Pipeline2 |
| plasma | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/joelpx/plasma |
| plown | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/unweb/plown |
| pr0cks | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/n1nj4sec/pr0cks |
| prads | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://gamelinux.github.io/prads |
| Praeda | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/percx/Praeda |
| proctal | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/daniel-araujo/proctal |
| prometheus | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/averagesecurityguy/prometheus |
| pshitt | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/regit/pshitt |
| punter | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/nethunteros/punter |
| pykek | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/bidord/pykek |
| PytheM | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/m4n3dw0lf/PytheM |
| ranger | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/funkandwagnalls/ranger |
| raven | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/0x09AL/raven |
| rbndr | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/taviso/rbndr |
| revipd | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/PypeRanger/revipd |
| rex | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/shellphish/rex |
| rext | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/j91321/rext |
| rr | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/mozilla/rr |
| RSPET | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/panagiks/RSPET |
| rtfm | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/leostat/rtfm |
| samydeluxe | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/jensp/samydeluxe |
| sandy | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/donctl/sandy |
| sawef | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/danilovazb/sawef |
| sb0x-project | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/levi0x0/sb0x-project |
| Scout2 | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://isecpartners.github.io/Scout2 |
| SEA | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/neuromancer/SEA |
| sees | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/galkan/sees |
| shard | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/philwantsfish/shard |
| skul | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/cryptcoffee/skul |
| SkypeFreak | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://osandamalith.github.io/SkypeFreak |
| slurp | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/bbb31/slurp |
| snapception | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/thebradbain/snapception |
| snarf | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/purpleteam/snarf |
| spiga.py (in getdual/scripts-n-tools) | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/getdual/scripts-n-tools/blob/master/spiga.py |
| SSMA | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/secrary/SSMA |
| stackflow | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/d4rkcat/stackflow |
| staekka | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/j-t/staekka |
| swarm | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/Arvin-X/swarm |
| tabi | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/ANSSI-FR/tabi |
| tachyon | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/delvelabs/tachyon |
| tckfc | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/Octosec/tckfc |
| tilt | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/AeonDave/tilt |
| topera | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/toperaproject/topera |
| Treasure | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/GuerrillaWarfare/Treasure |
| trizen | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/trizen/trizen |
| truehunter | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/adoreste/truehunter |
| truffleHog | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/dxa4481/truffleHog |
| TrustTrees | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/mandatoryprogrammer/TrustTrees |
| untwister | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/altf4/untwister |
| vsaudit | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/sanvil/vsaudit |
| VSVBP | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/varunjammula/VSVBP |
| waldo | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/red-team-labs/waldo |
| wcc | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/endrazine/wcc |
| whitewidow | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/Ekultek/whitewidow |
| wolpertinger | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/Crapworks/wolpertinger |
| xcavator | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/nccgroup/xcavator |
| YAAF | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/Plasticoo/YAAF |
| zirikatu | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/pasahitz/zirikatu |
### Mobile Application Security

| Tool | Tier | Lantern route | Link |
|---|---|---|---|
| dexpatcher-tool | T3 - Skill / operator-run | Needs device/emulator or heavy server (MobSF): playbook + artifact import; static CLIs may become T1 later | https://github.com/DexPatcher/dexpatcher-tool |
| drozer | T3 - Skill / operator-run | Needs device/emulator or heavy server (MobSF): playbook + artifact import; static CLIs may become T1 later | https://github.com/mwrlabs/drozer |
| iOSForensic | T3 - Skill / operator-run | Needs device/emulator or heavy server (MobSF): playbook + artifact import; static CLIs may become T1 later | https://github.com/Flo354/iOSForensic |
| JAADAS | T3 - Skill / operator-run | Needs device/emulator or heavy server (MobSF): playbook + artifact import; static CLIs may become T1 later | https://github.com/flankerhqd/JAADAS |
| MARA_Framework | T3 - Skill / operator-run | Interactive framework: Lantern playbook (lantern-skills), not an embedded agent shell | https://github.com/xtiankisutsa/MARA_Framework |
| Mobile-Security-Framework-MobSF | T3 - Skill / operator-run | Interactive framework: Lantern playbook (lantern-skills), not an embedded agent shell | https://github.com/ajinabraham/Mobile-Security-Framework-MobSF |
| myBFF | T3 - Skill / operator-run | Needs device/emulator or heavy server (MobSF): playbook + artifact import; static CLIs may become T1 later | https://github.com/MooseDojo/myBFF |
| needle | T3 - Skill / operator-run | Needs device/emulator or heavy server (MobSF): playbook + artifact import; static CLIs may become T1 later | https://github.com/mwrlabs/needle |
| qark | T3 - Skill / operator-run | Needs device/emulator or heavy server (MobSF): playbook + artifact import; static CLIs may become T1 later | https://github.com/linkedin/qark |
| Smartphone-Pentest-Framework | T3 - Skill / operator-run | Interactive framework: Lantern playbook (lantern-skills), not an embedded agent shell | https://github.com/georgiaw/Smartphone-Pentest-Framework |
### Network Scanning, Recon & Enumeration

| Tool | Tier | Lantern route | Link |
|---|---|---|---|
| c5scan | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/auraltension/c5scan |
| camscan | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/securestate/camscan |
| catnthecanary | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/packetassailant/catnthecanary |
| CECster | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/nccgroup/CECster |
| cipherscan | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/jvehent/cipherscan |
| ciphertest | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/OpenSecurityResearch/ciphertest |
| cisco-snmp-enumeration | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/nccgroup/cisco-snmp-enumeration |
| cisco-snmp-slap | T2 - Native Lantern tool | Small bounded check reimplemented in crates/lantern-tools/src/tools/ with evidence capture | https://github.com/nccgroup/cisco-snmp-slap |
| CyberScan | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/medbenali/CyberScan |
| D-Scanner | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/dlang-community/D-Scanner |
| davscan | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/Graph-X/davscan |
| dbusmap | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/taviso/dbusmap |
| Divert | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/basil00/Divert |
| dns-parallel-prober | T2 - Native Lantern tool | Small bounded check reimplemented in crates/lantern-tools/src/tools/ with evidence capture | https://github.com/lorenzog/dns-parallel-prober |
| dnsfilexfer | T2 - Native Lantern tool | Small bounded check reimplemented in crates/lantern-tools/src/tools/ with evidence capture | https://github.com/leonjza/dnsfilexfer |
| dnsrecon | T0 - Already covered | dns_lookup + subdomain_enum | https://github.com/darkoperator/dnsrecon |
| dnssearch | T0 - Already covered | dns_lookup | https://github.com/evilsocket/dnssearch |
| dnstwist | T2 - Native Lantern tool | Small bounded check reimplemented in crates/lantern-tools/src/tools/ with evidence capture | https://github.com/elceef/dnstwist |
| domi-owned | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/coldfusion39/domi-owned |
| Dracnmap | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/screetsec/Dracnmap |
| droopescan | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/droope/droopescan |
| drupal-module-enumeration | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/Tethik/drupal-module-enumeration |
| enum_shares | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/dejanlevaja/enum_shares |
| eternal_scanner | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/peterpt/eternal_scanner |
| exabgp | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/Exa-Networks/exabgp |
| exitmap | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/NullHypothesis/exitmap |
| ExtractHosts | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/bwall/ExtractHosts |
| featherduster | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/nccgroup/featherduster |
| FlashScanner | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/riusksk/FlashScanner |
| fpdns | T2 - Native Lantern tool | Small bounded check reimplemented in crates/lantern-tools/src/tools/ with evidence capture | https://github.com/kirei/fpdns |
| ftpscout | T2 - Native Lantern tool | Small bounded check reimplemented in crates/lantern-tools/src/tools/ with evidence capture | https://github.com/RubenRocha/ftpscout |
| Ghost.py (owner only) | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://jeanphix.github.com/Ghost.py |
| goddi | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/NetSPI/goddi |
| habu | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/portantier/habu |
| haka | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/haka-security/haka |
| hoper | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/gabamnml/hoper |
| howmanypeoplearearound | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/schollz/howmanypeoplearearound |
| htcap | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/segment-srl/htcap |
| htrosbif | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/lkarsten/htrosbif |
| hulk | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/grafov/hulk |
| IIS_shortname_Scanner | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/lijiejie/IIS_shortname_Scanner |
| Intersect.5 | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/ohdae/Intersect.5 |
| isip | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/halitalptekin/isip |
| JWScan | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/katjahahn/JWScan |
| knock | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/guelfoweb/knock |
| knxmap | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/ernw/knxmap |
| lanmap2 | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/rflynn/lanmap2 |
| lbmap | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/wireghoul/lbmap |
| Leroy-Jenkins | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/captainhooligan/Leroy-Jenkins |
| LetMeFuckIt-Scanner | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/onthefrontline/LetMeFuckIt-Scanner |
| lisa.py | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/ant4g0nist/lisa.py |
| LOIC | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/NewEraCracker/LOIC |
| lunar | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/lateralblast/lunar |
| magescan | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/steverobbins/magescan |
| masscan | T0 - Already covered | port_scan / host_nmap | https://github.com/robertdavidgraham/masscan |
| MasscanAutomation | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/trevordavenport/MasscanAutomation |
| massdns | T0 - Already covered | dns_lookup (bulk) | https://github.com/blechschmidt/massdns |
| mongoaudit | T2 - Native Lantern tool | Small bounded check reimplemented in crates/lantern-tools/src/tools/ with evidence capture | https://github.com/stampery/mongoaudit |
| mooscan | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/vortexau/mooscan |
| Mosca | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/CoolerVoid/Mosca |
| mosquito | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/koto/mosquito |
| MotS | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/kevinkoo001/MotS |
| mptcp-abuse | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/Neohapsis/mptcp-abuse |
| mr.sip | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/meliht/mr.sip |
| msfenum | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/wez3/msfenum |
| multiscanner | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/mitre/multiscanner |
| mylg | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/mehrdadrad/mylg |
| nacker | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/carmaa/nacker |
| nasnum | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/tcstool/nasnum |
| Neighbor-Cache-Fingerprinter | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/PherricOxide/Neighbor-Cache-Fingerprinter |
| nemesis | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/troglobit/nemesis |
| netattack2 | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/chrizator/netattack2 |
| netscan2 | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/walchko/netscan2 |
| Network-App-Stress-Tester | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/PherricOxide/Network-App-Stress-Tester |
| NetworkMap | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/lorenzog/NetworkMap |
| nextnet | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/hdm/nextnet |
| nipe | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/GouveaHeitor/nipe |
| nsearch | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/JKO/nsearch |
| nsec3map | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/anonion0/nsec3map |
| ntpdos | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/vpnguy/ntpdos |
| nullinux | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/m8r0wn/nullinux |
| PacketQ | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/DNS-OARC/PacketQ |
| pacumen | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/bniemczyk/pacumen |
| pasv-agrsv | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/isaudits/pasv-agrsv |
| phpstress | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/nightlionsecurity/phpstress |
| PiDense | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/WiPi-Hunter/PiDense |
| pmacct | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/pmacct/pmacct |
| pyersinia | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/nottinghamprisateam/pyersinia |
| pyfiscan | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/fgeek/pyfiscan |
| Reconnoitre | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/codingo/Reconnoitre |
| ReconScan | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/RoliSoft/ReconScan |
| ridenum | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/trustedsec/ridenum |
| Routerhunter.0 | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/jh00nbr/Routerhunter.0 |
| RPDscan | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/freakyclown/RPDscan |
| S3Scanner | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/sa7mon/S3Scanner |
| samplicator | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/sleinen/samplicator |
| scanless | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/vesche/scanless |
| scanmem | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/scanmem/scanmem |
| scannerl | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/kudelskisecurity/scannerl |
| scansploit | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/huntergregal/scansploit |
| Scrape-DNS | T2 - Native Lantern tool | Small bounded check reimplemented in crates/lantern-tools/src/tools/ with evidence capture | https://github.com/304GEEK/Scrape-DNS |
| shareenum | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/CroweCybersecurity/shareenum |
| shitflood | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/acidvegas/shitflood |
| SigPloit | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/SigPloiter/SigPloit |
| SIPffer | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/xenomuta/SIPffer |
| SIPI | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/ST2Labs/SIPI |
| sippts | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/Pepelux/sippts |
| sipshock | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/zaf/sipshock |
| SleuthQL | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/RhinoSecurityLabs/SleuthQL |
| slowloris | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/gkbrk/slowloris |
| smap | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/suraj-root/smap |
| SMBCrunch | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/Raikia/SMBCrunch |
| smbexec | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/pentestgeek/smbexec |
| smbmap | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/ShawnDEvans/smbmap |
| Sn1per | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/1N3/Sn1per |
| ssh-audit | T2 - Native Lantern tool | Small bounded check reimplemented in crates/lantern-tools/src/tools/ with evidence capture | https://github.com/arthepsy/ssh-audit |
| ssh-user-enum | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/nccgroup/ssh-user-enum |
| sshscan.py (in getdual/scripts-n-tools) | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/getdual/scripts-n-tools/blob/master/sshscan.py |
| sshuttle | T2 - Native Lantern tool | Small bounded check reimplemented in crates/lantern-tools/src/tools/ with evidence capture | https://github.com/sshuttle/sshuttle |
| ssllabs-scan | T0 - Already covered | tls_inspect | https://github.com/ssllabs/ssllabs-scan |
| sslscan | T0 - Already covered | host_testssl | https://github.com/DinoTools/sslscan |
| Stegosip | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/epinna/Stegosip |
| subfinder | T0 - Already covered | subdomain_enum | https://github.com/Ice3man543/subfinder |
| tcpdstat | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/netik/tcpdstat |
| TekDefense-Automater | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/1aN0rmus/TekDefense-Automater |
| tlspretense | T2 - Native Lantern tool | Small bounded check reimplemented in crates/lantern-tools/src/tools/ with evidence capture | https://github.com/iSECPartners/tlspretense |
| tsh-sctp | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/infodox/tsh-sctp |
| Typo-Enumerator | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/whoot/Typo-Enumerator |
| ubiquiti-probing | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/headlesszeke/ubiquiti-probing |
| ufonet | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/epsylon/ufonet |
| umap | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/nccgroup/umap |
| UPnP-Pentest-Toolkit | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/nccgroup/UPnP-Pentest-Toolkit |
| V3n0M-Scanner | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/v3n0m-Scanner/V3n0M-Scanner |
| vcsmap | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/melvinsh/vcsmap |
| vlan-hopping | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/nccgroup/vlan-hopping |
| vmap | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/git-rep/vmap |
| Vscan | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/pasjtene/Vscan |
| vuls | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/future-architect/vuls |
| whatportis | T0 - Already covered | host_nmap | https://github.com/ncrocfer/whatportis |
| wssip | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/nccgroup/wssip |
| xcname | T0 - Already covered | dns_lookup | https://github.com/mandatoryprogrammer/xcname |
| xpire-crossdomain-scanner | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/mandatoryprogrammer/xpire-crossdomain-scanner |
| xrdp | T2 - Native Lantern tool | Small bounded check reimplemented in crates/lantern-tools/src/tools/ with evidence capture | https://github.com/sensepost/xrdp |
| Zeus-Scanner | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/Ekultek/Zeus-Scanner |
| zgrab | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/zmap/zgrab |
### OSINT & Passive Reconnaissance

| Tool | Tier | Lantern route | Link |
|---|---|---|---|
| Crawlic | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/Ganapati/Crawlic |
| creepy | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/ilektrojohn/creepy |
| datasploit | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/upgoingstar/datasploit |
| domain_stats | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/MarkBaggett/domain_stats |
| dorkbot | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/utiso/dorkbot |
| DorkNet | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/NullArray/DorkNet |
| dvcs-ripper | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/kost/dvcs-ripper |
| exrex | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/asciimoo/exrex |
| EyeWitness | T0 - Already covered | web_crawl / http_probe | https://github.com/ChrisTruncer/EyeWitness |
| fbid | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/guelfoweb/fbid |
| fileintel | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/keithjjones/fileintel |
| findmyiphone | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/manwhoami/findmyiphone |
| gitem | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/mschwager/gitem |
| githack | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/lijiejie/githack |
| gitmails | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/giovanifss/gitmails |
| GitMiner | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/danilovazb/GitMiner |
| GitTools | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/internetwache/GitTools |
| GoldenEye | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/jseidl/GoldenEye |
| google_explorer | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/anarcoder/google_explorer |
| googlesub | T0 - Already covered | subdomain_enum | https://github.com/zombiesam/googlesub |
| Goohak | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/1N3/Goohak |
| gOSINT | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/Nhoya/gOSINT |
| graBing | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/black-brain/graBing |
| hoover | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/xme/hoover |
| httpscreenshot | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/breenmachine/httpscreenshot |
| ID-entify | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/BillyV4/ID-entify |
| infoga | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/m4ll0k/infoga |
| interrogate | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/carmaa/interrogate |
| iptodomain | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/Hackplayers/iptodomain |
| ircsnapshot | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/bwall/ircsnapshot |
| machinae | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/HurricaneLabs/machinae |
| maclookup | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/paraxor/maclookup |
| maryam | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/black-brain/maryam |
| mdns_recon | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/chadillac/mdns_recon |
| OSINT-SPY | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/SharadKumar97/OSINT-SPY |
| OSINTerator | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/guitarmanj/OSINTerator |
| osueta | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/c0r3dump3d/osueta |
| PhEmail | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/Dionach/PhEmail |
| Photon | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/s0md3v/Photon |
| python-cymruwhois | T3 - Skill / library | Library, not a Lantern CLI tool: playbook for operator use; import results as artifacts | https://github.com/JustinAzoff/python-cymruwhois |
| ReverseIP | T0 - Already covered | dns_lookup | https://github.com/lolwaleet/ReverseIP |
| Search1337 | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/b3mb4m/Search1337 |
| shodan-python | T3 - Skill / library | Library, not a Lantern CLI tool: playbook for operator use; import results as artifacts | https://github.com/achillean/shodan-python |
| ShodanHat | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/HatBashBR/ShodanHat |
| silenteye | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/achorein/silenteye |
| SimplyEmail | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/killswitch-GUI/SimplyEmail |
| smbspider | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/T-S-A/smbspider |
| social-vuln-scanner | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/Betawolf/social-vuln-scanner |
| sploitego | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/allfro/sploitego |
| svn-extractor | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/anantshri/svn-extractor |
| tweets_analyzer | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/x0rz/tweets_analyzer |
| usernamer | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/jseidl/usernamer |
| Vulnerabilities-spider | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/muhammad-bouabid/Vulnerabilities-spider |
| waybackpack | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/jsvine/waybackpack |
| WebSearch | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/PentesterES/WebSearch |
| WhatsMyName | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/WebBreacher/WhatsMyName |
| wikigen | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/zombiesam/wikigen |
### Password Attacks, Hash Cracking & Credential Theft

| Tool | Tier | Lantern route | Link |
|---|---|---|---|
| bruteforce-wallet | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/glv2/bruteforce-wallet |
| brutespray | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/x90skysn3k/brutespray |
| BruteXSS | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/1N3/BruteXSS |
| c-jwt-cracker | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/brendan-rius/c-jwt-cracker |
| changeme | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/ztgrace/changeme |
| chapcrack | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/moxie0/chapcrack |
| cisco7crack | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/madrisan/cisco7crack |
| crack | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/averagesecurityguy/crack |
| crackHOR | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/CoalfireLabs/crackHOR |
| CrackMapExec | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/byt3bl33d3r/CrackMapExec |
| Crackq | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/vnik5287/Crackq |
| credmap | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/lightos/credmap |
| creds.py | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/DanMcInerney/creds.py |
| crowbar | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/galkan/crowbar |
| dnsbrute | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/d4rkcat/dnsbrute |
| easy-creds | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/brav0hax/easy-creds |
| F-Scrack | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/ysrc/F-Scrack |
| gcat | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/byt3bl33d3r/gcat |
| Hash-Buster | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/UltimateHackers/Hash-Buster |
| hash_extender | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/iagox86/hash_extender |
| hashcat-utils | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/hashcat/hashcat-utils |
| hashdb | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/NPS-DEEP/hashdb |
| Hasher | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/ChrisTruncer/Hasher |
| hashfind | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/rurapenthe/hashfind |
| hashID | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/psypanda/hashID |
| HashPump | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/bwall/HashPump |
| HashTag | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/SmeegeSec/HashTag |
| hate_crack | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/trustedsec/hate_crack |
| hlextend | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/stephenbradshaw/hlextend |
| htpwdScan | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/lijiejie/htpwdScan |
| ibrute | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/hackappcom/ibrute |
| iCloudBrutter | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/m4ll0k/iCloudBrutter |
| jooforce | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/rastating/jooforce |
| ldap-brute | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/droope/ldap-brute |
| MKBRUTUS | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://mkbrutusproject.github.io/MKBRUTUS |
| net-creds | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/DanMcInerney/net-creds |
| omnihash | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/Miserlou/omnihash |
| OutLook_WebAPP_Brute | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/lijiejie/OutLook_WebAPP_Brute |
| PANhunt | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/Dionach/PANhunt |
| passcracking | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/jensp/passcracking |
| PassHunt | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/Dionach/PassHunt |
| passivedns | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/gamelinux/passivedns |
| patator | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/lanjelot/patator |
| PCredz | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/lgandx/PCredz |
| pemcrack | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/robertdavidgraham/pemcrack |
| pemcracker | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/bwall/pemcracker |
| princeprocessor | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/jsteube/princeprocessor |
| pth-toolkit | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/byt3bl33d3r/pth-toolkit |
| pulsar | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/hgascon/pulsar |
| pwdlogy | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/tch1001/pwdlogy |
| pwdlyser | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/ins1gn1a/pwdlyser |
| PyBozoCrack | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/ikkebr/PyBozoCrack |
| pydictor | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/LandGrey/pydictor |
| SerialBrute | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/NickstaDB/SerialBrute |
| sipbrute | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/packetassailant/sipbrute |
| SNMP-Brute | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/SECFORCE/SNMP-Brute |
| snoopbrute | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/m57/snoopbrute |
| subbrute | T0 - Already covered | subdomain_enum | https://github.com/TheRook/subbrute |
| Unibrute | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/GDSSecurity/Unibrute |
| vbrute | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/nccgroup/vbrute |
| webrute | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/BlackArch/webrute |
### Phishing & Social Engineering

| Tool | Tier | Lantern route | Link |
|---|---|---|---|
| catphish | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/ring0lab/catphish |
| evilginx | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/kgretzky/evilginx |
| facebot | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/pun1sh3r/facebot |
| facebrok | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/PowerScript/facebrok |
| FaceBrute | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/emerinohdz/FaceBrute |
| fraud-bridge | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/stealth/fraud-bridge |
| instashell | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/thelinuxchoice/instashell |
| phishery | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/ryhanson/phishery |
| PhishingKitHunter | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/t4d/PhishingKitHunter |
| ReelPhish | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/fireeye/ReelPhish |
| shootback | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/aploium/shootback |
| SimpleEmailSpoofer | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/lunarca/SimpleEmailSpoofer |
| SocialFish | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/UndeadSec/SocialFish |
| SPF | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/tatanus/SPF |
| spfmap | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/BishopFox/spfmap |
| spoofcheck | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/bishopfox/spoofcheck |
### Privilege Escalation & Credential Dumping

| Tool | Tier | Lantern route | Link |
|---|---|---|---|
| Cr3dOv3r | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/D4Vinci/Cr3dOv3r |
| enumerid | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/Gilks/enumerid |
| kekeo | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/gentilkiwi/kekeo |
| LaZagne | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/AlessandroZ/LaZagne |
| LinEnum | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/rebootuser/LinEnum |
| linux-exploit-suggester | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/mzet-/linux-exploit-suggester |
| Linux_Exploit_Suggester | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/PenturaLabs/Linux_Exploit_Suggester |
| linux_plumber | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/cybereason/linux_plumber |
| LOLBAS | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/api0cradle/LOLBAS |
| Loot | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/GuerrillaWarfare/Loot |
| meterssh | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/trustedsec/meterssh |
| mimikatz | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/gentilkiwi/mimikatz |
| mimipenguin | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/huntergregal/mimipenguin |
| ntdsxtract | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/csababarta/ntdsxtract |
| powerstager | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/z0noxz/powerstager |
| tlsenum | T0 - Already covered | tls_inspect | https://github.com/Ayrx/tlsenum |
| UACME | T3 - Skill / operator-run | Windows-target tooling: run by the operator on/for the Windows host; Lantern consumes output as evidence | https://github.com/hfiref0x/UACME |
| Windows-Exploit-Suggester | T3 - Skill / operator-run | Windows-target tooling: run by the operator on/for the Windows host; Lantern consumes output as evidence | https://github.com/GDSSecurity/Windows-Exploit-Suggester |
| windows-privesc-check | T3 - Skill / operator-run | Windows-target tooling: run by the operator on/for the Windows host; Lantern consumes output as evidence | https://github.com/pentestmonkey/windows-privesc-check |
### Reverse Engineering & Binary Analysis

| Tool | Tier | Lantern route | Link |
|---|---|---|---|
| bytecode-viewer | T3 - Skill / operator-run | GUI/interactive tool: playbook + artifact import, no headless port | https://github.com/Konloch/bytecode-viewer |
| checksec.sh | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/slimm609/checksec.sh |
| cribdrag | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/SpiderLabs/cribdrag |
| cutter | T3 - Skill / operator-run | GUI/interactive tool: playbook + artifact import, no headless port | https://github.com/radareorg/cutter |
| dbd | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/gitdurandal/dbd |
| dr_checker | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/ucsb-seclab/dr_checker |
| drupwn | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/immunIT/drupwn |
| ecfs | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/elfmaster/ecfs |
| elfparser | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/jacob-baines/elfparser |
| eresi | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/thorkill/eresi |
| fernflower | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/fesh0r/fernflower |
| formatStringExploiter | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/Owlz/formatStringExploiter |
| gdbgui | T3 - Skill / operator-run | GUI/interactive tool: playbook + artifact import, no headless port | https://github.com/cs01/gdbgui |
| gef | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/hugsy/gef |
| IPMIPWN | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/AnarchyAngel/IPMIPWN |
| jadx | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/skylot/jadx |
| jboss-autopwn | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/SpiderLabs/jboss-autopwn |
| jpexs-decompiler | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/jindrapetrik/jpexs-decompiler |
| kernelpop | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/spencerdodd/kernelpop |
| ld-shatner | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/sduverger/ld-shatner |
| loadlibrary | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/taviso/loadlibrary |
| Luyten | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/deathmarine/Luyten |
| marc4dasm | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/ApertureLabsLtd/marc4dasm |
| mrtparse | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/YoshiyukiYamauchi/mrtparse |
| NoMoreXOR | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/hiddenillusion/NoMoreXOR |
| objdump2shellcode | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/wetw0rk/objdump2shellcode |
| patchkit | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/lunixbochs/patchkit |
| peach | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/Caleb1994/peach |
| peda | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/longld/peda |
| pfff | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/facebook/pfff |
| pgdbf | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/kstrauser/pgdbf |
| pintool | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/wagiro/pintool |
| pintool2 | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/sebastiendamaye/pintool2 |
| PowerOPS | T3 - Skill / operator-run | Windows-target tooling: run by the operator on/for the Windows host; Lantern consumes output as evidence | https://github.com/fdiskyou/PowerOPS |
| pwndbg | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/pwndbg/pwndbg |
| pwned | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/wKovacs64/pwned |
| pwntools | T3 - Skill / library | Library, not a Lantern CLI tool: playbook for operator use; import results as artifacts | https://github.com/Gallopsled/pwntools |
| Ropper | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/sashs/Ropper |
| roputils | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/inaz2/roputils |
| rp | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/0vercl0k/rp |
| RsaCtfTool | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/Ganapati/RsaCtfTool |
| rsatool | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/ius/rsatool |
| saruman | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/elfmaster/saruman |
| SASM | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/Dman95/SASM |
| sc-make | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/t00sh/sc-make |
| ScratchABit | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/pfalcon/ScratchABit |
| sdnpwn | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/smythtech/sdnpwn |
| server-status_PWN | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/mazen160/server-status_PWN |
| sha1collisiondetection | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/cr-marcstevens/sha1collisiondetection |
| shellcode-factory | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/danielhenrymantilla/shellcode-factory |
| sherlocked | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/elfmaster/sherlocked |
| simplify | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/CalebFenton/simplify |
| smali | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/JesusFreke/smali |
| Smali-CFGs | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/ch0psticks/Smali-CFGs |
| smalisca | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/dorneanu/smalisca |
| syms2elf | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/danigargu/syms2elf |
| Triton | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/JonathanSalwan/Triton |
| unicorn | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/trustedsec/unicorn |
| unicorn (in radare/radare2-extras) | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/radare/radare2-extras/tree/master/unicorn |
| unstrip | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/pzread/unstrip |
| UpPwn | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/ferrery1/UpPwn |
| wildpwn | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/localh0t/wildpwn |
| xortool | T1 - Host adapter | Offline artifact analysis: allowlisted CLI on operator-supplied files in the flow dir; audited, no target contact | https://github.com/hellman/xortool |
### Sniffing, MITM, Spoofing & Proxying

| Tool | Tier | Lantern route | Link |
|---|---|---|---|
| arpspoof | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/smikims/arpspoof |
| btproxy | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/conorpp/btproxy |
| cdpsnarf | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/Zapotek/cdpsnarf |
| chisel | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/jpillora/chisel |
| cntlm | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/bseb/cntlm |
| Delorean | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/PentesterES/Delorean |
| device-pharmer | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/DanMcInerney/device-pharmer |
| dhcpf | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/elceef/dhcpf |
| DHCPig | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/kamorin/DHCPig |
| dhcpoptinj | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/misje/dhcpoptinj |
| dns-reverse-proxy | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/StalkR/dns-reverse-proxy |
| dns-spoof | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/maurotfilho/dns-spoof |
| dnsteal | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/m57/dnsteal |
| dripcap | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/dripcap/dripcap |
| dtp-spoof | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/fleetcaptain/dtp-spoof |
| elite-proxy-finder | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/DanMcInerney/elite-proxy-finder |
| ettercap (owner only) | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://ettercap.github.com/ettercap |
| FakeDns | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/Crypt0s/FakeDns |
| fang | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/evilsocket/fang |
| fernmelder | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/stealth/fernmelder |
| flowinspect | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/7h3rAm/flowinspect |
| hubbIT-sniffer | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/cthit/hubbIT-sniffer |
| hungry-interceptor | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/nbuechler/hungry-interceptor |
| hyperfox | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/xiam/hyperfox |
| issniff | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/juphoff/issniff |
| LANs.py | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/DanMcInerney/LANs.py |
| ManOnTheSideAttack-DNS-Spoofing | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/waytoalpit/ManOnTheSideAttack-DNS-Spoofing |
| MITMer | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/husam212/MITMer |
| MITMf | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/byt3bl33d3r/MITMf |
| multitun | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/covertcodes/multitun |
| netcommander | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/evilsocket/netcommander |
| NetRipper | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/NytroRST/NetRipper |
| NfSpy | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/bonsaiviking/NfSpy |
| ngrep | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/jpr5/ngrep |
| ofp_sniffer | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/amlight/ofp_sniffer |
| pappy-proxy | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/roglew/pappy-proxy |
| proxenet | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/hugsy/proxenet |
| proxychains | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/rofl0r/proxychains |
| redsocks | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/darkk/redsocks |
| reGeorg | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/sensepost/reGeorg |
| Responder | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/SpiderLabs/Responder |
| Responder | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/lgandx/Responder |
| RPCSniffer | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/AdiKo/RPCSniffer |
| rpivot | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/artkond/rpivot |
| sharesniffer | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/shirosaidev/sharesniffer |
| smtp-test | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/isaudits/smtp-test |
| sniff-probe-req | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/SkypLabs/sniff-probe-req |
| sniffer | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/julioreynaga/sniffer |
| sniffles | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/petabi/sniffles |
| snuck | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/mauro-g/snuck |
| ssh-mitm | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/jtesta/ssh-mitm |
| ssrf_proxy | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/bcoles/ssrf_proxy |
| starttls-mitm | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/ipopov/starttls-mitm |
| sylkie | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/dlrobertson/sylkie |
| tcpcopy | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/session-replay-tools/tcpcopy |
| Tunna | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/SECFORCE/Tunna |
| tuxcut | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/a-atalla/tuxcut |
| udp2raw-tunnel | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/wangyu-/udp2raw-tunnel |
| udpastcp | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/Hello71/udpastcp |
| VPNPivot | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/0x36/VPNPivot |
| websockify | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/kanaka/websockify |
| wsuspect-proxy | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/ctxis/wsuspect-proxy |
| xerosploit | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/LionSec/xerosploit |
| xfltreat | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/earthquake/xfltreat |
| xsscrapy | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/DanMcInerney/xsscrapy |
### Web Application Testing & Exploitation

| Tool | Tier | Lantern route | Link |
|---|---|---|---|
| BSQLinjector | T0 - Already covered | host_sqlmap | https://github.com/enjoiz/BSQLinjector |
| bypass_waf | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/3xp10it/bypass_waf |
| cansina | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/deibit/cansina |
| Chankro | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/TarlogicSecurity/Chankro |
| cintruder | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/epsylon/cintruder |
| commix | T0 - Already covered | host_sqlmap-class (see skill) | https://github.com/stasinopoulos/commix |
| CORStest | T2 - Native Lantern tool | Small bounded check reimplemented in crates/lantern-tools/src/tools/ with evidence capture | https://github.com/RUB-NDS/CORStest |
| crlf-injector | T2 - Native Lantern tool | Small bounded check reimplemented in crates/lantern-tools/src/tools/ with evidence capture | https://github.com/rudSarkar/crlf-injector |
| crozono-free | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/crozono/crozono-free |
| CyberCrowl | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/chamli/CyberCrowl |
| Dagon | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/Ekultek/Dagon |
| darkmysqli | T2 - Native Lantern tool | Small bounded check reimplemented in crates/lantern-tools/src/tools/ with evidence capture | https://github.com/BlackArch/darkmysqli |
| dirbuster-ng | T0 - Already covered | dir_bruteforce | https://github.com/digination/dirbuster-ng |
| dirhunt | T0 - Already covered | dir_bruteforce | https://github.com/hahwul/dirhunt |
| dirsearch | T0 - Already covered | dir_bruteforce | https://github.com/maurosoria/dirsearch |
| DSFS | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/stamparm/DSFS |
| DSJS | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/stamparm/DSJS |
| DSSS | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/stamparm/DSSS |
| DSXS | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/stamparm/DSXS |
| filebuster | T0 - Already covered | dir_bruteforce | https://github.com/henshin/filebuster |
| Filibuster | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/subinacls/Filibuster |
| Firefox-Security-Toolkit | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/mazen160/Firefox-Security-Toolkit |
| gobuster | T0 - Already covered | host_gobuster | https://github.com/OJ/gobuster |
| golismero | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/golismero/golismero |
| httpPwnly | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/Danladi/httpPwnly |
| ip-https-tools | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/takeshixx/ip-https-tools |
| ipv4Bypass | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/milo2012/ipv4Bypass |
| jsql-injection | T0 - Already covered | host_sqlmap | https://github.com/ron190/jsql-injection |
| JStillery | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/mindedsecurity/JStillery |
| LFiFreak | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/OsandaMalith/LFiFreak |
| lfimap | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/aepereyra/lfimap |
| LFISuite | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/D35m0nd142/LFISuite |
| liffy | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/rotlogix/liffy |
| mwebfp | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/falcon-lnhg/mwebfp |
| nikto | T0 - Already covered | host_nikto | https://github.com/sullo/nikto |
| NoSQLAttack | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/youngyangyang04/NoSQLAttack |
| NoSQLMap | T0 - Already covered | http_request probes (skill) | https://github.com/tcstool/NoSQLMap |
| OWASP-ByWaf | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/depasonico/OWASP-ByWaf |
| Pa-th-zuzu | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/ShotokanZH/Pa-th-zuzu |
| Panoptic | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/lightos/Panoptic |
| parameth | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/mak-/parameth |
| Parsero | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/behindthefirewalls/Parsero |
| PHP-RFI-Payload-Decoder | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/bwall/PHP-RFI-Payload-Decoder |
| plecost | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/iniqua/plecost |
| poracle | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/iagox86/poracle |
| portia | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/SpiderLabs/portia |
| pyssltest | T0 - Already covered | host_testssl | https://github.com/moheshmohan/pyssltest |
| RED_HAWK | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/Tuhinshubhra/RED_HAWK |
| shocker | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/nccgroup/shocker |
| sitediff | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/digininja/sitediff |
| snallygaster | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/hannob/snallygaster |
| spaf | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/Ganapati/spaf |
| SPartan | T3 - Skill / operator-run | Interactive framework: Lantern playbook (lantern-skills), not an embedded agent shell | https://github.com/sensepost/SPartan |
| SPIPScan | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/PaulSec/SPIPScan |
| sqlivulscan | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/Hadesy2k/sqlivulscan |
| ssl_phuck3r | T2 - Native Lantern tool | Small bounded check reimplemented in crates/lantern-tools/src/tools/ with evidence capture | https://github.com/zombiesam/ssl_phuck3r |
| sslcaudit | T0 - Already covered | tls_inspect / host_testssl | https://github.com/grwl/sslcaudit |
| sslnuke | T2 - Native Lantern tool | Small bounded check reimplemented in crates/lantern-tools/src/tools/ with evidence capture | https://github.com/jtripper/sslnuke |
| sslyze | T0 - Already covered | host_testssl / tls_inspect | https://github.com/nabla-c0d3/sslyze |
| Striker | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/UltimateHackers/Striker |
| striptls | T2 - Native Lantern tool | Small bounded check reimplemented in crates/lantern-tools/src/tools/ with evidence capture | https://github.com/tintinweb/striptls |
| StrutScan | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/riusksk/StrutScan |
| testssl.sh | T0 - Already covered | host_testssl | https://github.com/drwetter/testssl.sh |
| tinfoleak | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/technoskald/tinfoleak |
| TLS-Attacker | T2 - Native Lantern tool | Small bounded check reimplemented in crates/lantern-tools/src/tools/ with evidence capture | https://github.com/RUB-NDS/TLS-Attacker |
| tls-fingerprinting | T2 - Native Lantern tool | Small bounded check reimplemented in crates/lantern-tools/src/tools/ with evidence capture | https://github.com/LeeBrotherston/tls-fingerprinting |
| tls_prober | T2 - Native Lantern tool | Small bounded check reimplemented in crates/lantern-tools/src/tools/ with evidence capture | https://github.com/WestpointLtd/tls_prober |
| tplmap | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/epinna/tplmap |
| vais | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/hahwul/vais |
| vane | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/delvelabs/vane |
| vbscan | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/rezasp/vbscan |
| Vega | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/subgraph/Vega/wiki |
| VHostScan | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/codingo/VHostScan |
| viSQL | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/blackvkng/viSQL |
| WAFNinja | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/khalilbijjou/WAFNinja |
| wafpass | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/wafpassproject/wafpass |
| wafw00f | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/sandrogauci/wafw00f |
| WAScan | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/m4ll0k/WAScan |
| webborer | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/Matir/webborer |
| webfixy | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/takeshixx/webfixy |
| webhandler | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/lnxg33k/webhandler |
| WebHunter | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/peedcorp/WebHunter |
| webpwn3r | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/zigoo0/webpwn3r |
| WebXploiter | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/xionsec/WebXploiter |
| wfuzz | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/xmendez/wfuzz |
| whichCDN | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/Nitr4x/whichCDN |
| wig | T0 - Already covered | http_probe | https://github.com/jekyc/wig |
| wordpress-exploit-framework | T3 - Skill / operator-run | Interactive framework: Lantern playbook (lantern-skills), not an embedded agent shell | https://github.com/rastating/wordpress-exploit-framework |
| Wordpresscan | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/swisskyrepo/Wordpresscan |
| wpbf | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/dejanlevaja/wpbf |
| wpbrute-rpc | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/zendoctor/wpbrute-rpc |
| WPForce | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/n00py/WPForce |
| WPSeku | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/m4ll0k/WPSeku |
| wpsik | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/0x90/wpsik |
| wreckuests | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/JamesJGoodwin/wreckuests |
| wuzz | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/asciimoo/wuzz |
| xssless | T2 - Native Lantern tool | Small bounded check reimplemented in crates/lantern-tools/src/tools/ with evidence capture | https://github.com/mandatoryprogrammer/xssless |
| XssPy | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/faizann24/XssPy |
| xsssniper | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/gbrindisi/xsssniper |
| XSSTracer | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/1N3/XSSTracer |
| XSStrike | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/UltimateHackers/XSStrike |
| XSSYA | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/yehia-mamdouh/XSSYA |
| XXEinjector | T2 - Native Lantern tool | Small bounded check reimplemented in crates/lantern-tools/src/tools/ with evidence capture | https://github.com/enjoiz/XXEinjector |
| yasuo | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/0xsauby/yasuo |
| yawast | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/adamcaudill/yawast |
| ZackAttack | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/urbanesec/ZackAttack |
### Wireless & Bluetooth Attacks

| Tool | Tier | Lantern route | Link |
|---|---|---|---|
| bully | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/aanarchyy/bully |
| crackle | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/mikeryan/crackle |
| create_ap | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/oblique/create_ap |
| eapeak | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/securestate/eapeak |
| eaphammer | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/s0lst1c3/eaphammer |
| fluxion | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/FluxionNetwork/fluxion |
| FreeWifi | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/kylemcdonald/FreeWifi |
| hcxtools | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/ZerBea/hcxtools |
| hostapd-wpe | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/OpenSecurityResearch/hostapd-wpe |
| kickthemout | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/k4m4/kickthemout |
| linset | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/vk496/linset |
| LTE-Cell-Scanner | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/Evrytania/LTE-Cell-Scanner |
| mana | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/sensepost/mana |
| mitmAP | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/xdavidhu/mitmAP |
| OMEN | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/RUB-SysSec/OMEN |
| pixiewps | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/wiire/pixiewps |
| Pyrit | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/JPaulMora/Pyrit |
| reaver-wps-fork-t6x | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/t6x/reaver-wps-fork-t6x |
| skyjack | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/samyk/skyjack |
| snoopy-ng | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/sensepost/snoopy-ng |
| wavemon | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/uoaerg/wavemon |
| wifi-monitor | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/DanMcInerney/wifi-monitor |
| WiFi-Pumpkin | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/P0cL4bs/WiFi-Pumpkin |
| wifichannelmonitor | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/gentilkiwi/wifichannelmonitor |
| wificurse | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/oblique/wificurse |
| wifijammer | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/DanMcInerney/wifijammer |
| wifiphisher | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/sophron/wifiphisher |
| wifiScanMap | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/mehdilauters/wifiScanMap |
| wifitap | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/GDSSecurity/wifitap |
| wifite | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/derv82/wifite |
| wpa-bruteforcer | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/SYWorks/wpa-bruteforcer |
| WPA2-HalfHandshake-Crack | T4 - Reject under current invariants | Would need a safety-model change; do not port as-is | https://github.com/dxa4481/WPA2-HalfHandshake-Crack |
| zizzania | T1 - Host adapter | Allowlisted binary + typed argv adapter (host.rs pattern), scope+offensive gated | https://github.com/cyrus-and/zizzania |

## 7. Open decisions for the operator (blockers for execution, not for this plan)

1. **T4 policy:** accept exclusion of phishing/AiTM/DoS/jamming/webshell/live-cred-dump tooling, or amend Lantern's invariants (Phase 5)?
2. **Disk:** free space or raise the tool budget before bulk provisioning (doctor shows 2.21 GB free).
3. **Default route:** host-adapter wrapping (fast, per-tool maintenance) vs native reimplementation (slow, evidence-native) - this plan recommends T1 by default, T2 only for small probes.
4. **Profiles:** ship toolsets as opt-in profiles (web / AD / cloud / forensics / mobile-lab) rather than one giant allowlist, to protect token budget (role schema subsetting) and `lantern tools` usability.
