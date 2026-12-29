---
name: arsenal-t4-operator-run
description: "Operator-run playbook for the 58 Tier-4 arsenal tools (phishing/AiTM, evil-twin Wi-Fi, credential dumping, DoS/jamming, webshells). Methodology plus output ingestion; agent never executes them. Authorized lab only."
version: 1.0.0
license: Apache-2.0
platforms: [linux]
metadata:
  tags: [arsenal, operator-run, redteam-lab]
  category: redteam
---

## Lantern Tool Mapping

These 58 tools are in Lantern as this skill, not as agent-executable host
tools. Lantern's native and allowlisted tools remain the agent's execution
surface (`Registry::execute` scope and offensive gates). For a Tier-4 tool,
the operator runs the upstream tool themselves, in an authorized lab, and
imports the output into the flow (artifact directory, then offline parsing
with `code_run`) so it becomes evidence with provenance. This prose grants no
authorization.

## When to Use

- An authorized lab assessment explicitly calls for an arsenal capability in
  the list below (for example validating a detection, reproducing a known
  technique on lab systems, or assessing a lab-only wireless setup).
- The operator has a deliberate, scoped reason to run the upstream tool
  outside Lantern's agent execution path.

## Prerequisites

- Written authorization naming the lab systems and the technique; never a
  production target, never a third party, never bystanders on the same
  network segment.
- A segregated lab host appropriate to the tool (Windows host for Windows
  tools, a monitor-mode wireless adapter and RF-controlled space for Wi-Fi
  tools, a disposable VM for credential tools).
- The upstream tool installed by the operator, pinned, from the link below;
  its licence recorded. Lantern does not download or install these for you.

## How to Run

Lantern does not run these tools. The operator runs the upstream tool on the
lab host, captures its output (log, pcap, screenshot, exported hashes or
sessions file), and places a copy in the flow's artifact directory. Then ask
Lantern to analyse that artifact offline (`code_run`, memory, triage) and
record facts/findings from it. If the output contains live credentials or
captured sessions, treat it as secret material: redact before reporting,
store only the minimum proof the engagement needs.

## Procedure

1. Confirm the lab scope in writing and that no non-lab system can be
   reached: no routed path to production, no shared Wi-Fi channel in use by
   others, no third-party resolver or callback left enabled.
2. Pick the tool from the list below, read its upstream README and licence,
   and run it only on the lab host built for it.
3. Capture output as an artifact. Note tool, version, invocation time, and
   lab target in the artifact filename or a sidecar note.
4. Import into Lantern for offline analysis; apply the seven-question gate
   (`triage_finding`) before anything becomes a finding.
5. Clean up lab artefacts (captured credentials, sessions, payloads) when
   the test ends; do not copy them into reports beyond redacted proof.

## Pitfalls

- Scope creep: several of these tools affect everyone on a LAN or radio
  channel, not only the named target. A scope string cannot contain that
  blast radius; the lab isolation has to.
- Platform mismatch: Windows-only, GUI, and monitor-mode tools cannot run
  under Lantern's unprivileged Linux host executor. Do not try to force them
  through `code_run` or a host adapter.
- Evidence standards: a captured credential or session is sensitive data,
  not a finding by itself. Prove impact on a lab account you own.
- Upstream rot: the source list dates to 2019; verify the upstream repo is
  maintained and safe before installing anything.

## Verification

- Reproduce the result once from a clean lab state and keep both captures.
- Confirm offline analysis in Lantern reaches the same conclusion from the
  artifact alone (no reliance on the tool's exit code).
- Confirm cleanup: lab credentials/sessions revoked or destroyed, captured
  material redacted in the report, leftover processes stopped.

## Tier-4 arsenal tools carried by this skill

- `backdoors` — https://github.com/Shellntel/backdoors
- `webshells` — https://github.com/BlackArch/webshells
- `weeman` — https://github.com/Hypsurus/weeman
- `hulk` — https://github.com/grafov/hulk
- `LOIC` — https://github.com/NewEraCracker/LOIC
- `ntpdos` — https://github.com/vpnguy/ntpdos
- `phpstress` — https://github.com/nightlionsecurity/phpstress
- `shitflood` — https://github.com/acidvegas/shitflood
- `slowloris` — https://github.com/gkbrk/slowloris
- `smbexec` — https://github.com/pentestgeek/smbexec
- `findmyiphone` — https://github.com/manwhoami/findmyiphone
- `GoldenEye` — https://github.com/jseidl/GoldenEye
- `bruteforce-wallet` — https://github.com/glv2/bruteforce-wallet
- `credmap` — https://github.com/lightos/credmap
- `creds.py` — https://github.com/DanMcInerney/creds.py
- `gcat` — https://github.com/byt3bl33d3r/gcat
- `ibrute` — https://github.com/hackappcom/ibrute
- `iCloudBrutter` — https://github.com/m4ll0k/iCloudBrutter
- `jooforce` — https://github.com/rastating/jooforce
- `net-creds` — https://github.com/DanMcInerney/net-creds
- `PCredz` — https://github.com/lgandx/PCredz
- `pth-toolkit` — https://github.com/byt3bl33d3r/pth-toolkit
- `catphish` — https://github.com/ring0lab/catphish
- `evilginx` — https://github.com/kgretzky/evilginx
- `facebot` — https://github.com/pun1sh3r/facebot
- `facebrok` — https://github.com/PowerScript/facebrok
- `FaceBrute` — https://github.com/emerinohdz/FaceBrute
- `instashell` — https://github.com/thelinuxchoice/instashell
- `phishery` — https://github.com/ryhanson/phishery
- `PhishingKitHunter` — https://github.com/t4d/PhishingKitHunter
- `ReelPhish` — https://github.com/fireeye/ReelPhish
- `shootback` — https://github.com/aploium/shootback
- `SocialFish` — https://github.com/UndeadSec/SocialFish
- `kekeo` — https://github.com/gentilkiwi/kekeo
- `LaZagne` — https://github.com/AlessandroZ/LaZagne
- `mimikatz` — https://github.com/gentilkiwi/mimikatz
- `mimipenguin` — https://github.com/huntergregal/mimipenguin
- `NetRipper` — https://github.com/NytroRST/NetRipper
- `Responder` — https://github.com/SpiderLabs/Responder
- `Responder` — https://github.com/lgandx/Responder
- `tuxcut` — https://github.com/a-atalla/tuxcut
- `xerosploit` — https://github.com/LionSec/xerosploit
- `wpbf` — https://github.com/dejanlevaja/wpbf
- `WPForce` — https://github.com/n00py/WPForce
- `wpsik` — https://github.com/0x90/wpsik
- `bully` — https://github.com/aanarchyy/bully
- `fluxion` — https://github.com/FluxionNetwork/fluxion
- `hcxtools` — https://github.com/ZerBea/hcxtools
- `kickthemout` — https://github.com/k4m4/kickthemout
- `linset` — https://github.com/vk496/linset
- `pixiewps` — https://github.com/wiire/pixiewps
- `Pyrit` — https://github.com/JPaulMora/Pyrit
- `reaver-wps-fork-t6x` — https://github.com/t6x/reaver-wps-fork-t6x
- `skyjack` — https://github.com/samyk/skyjack
- `wifijammer` — https://github.com/DanMcInerney/wifijammer
- `wifiphisher` — https://github.com/sophron/wifiphisher
- `wifite` — https://github.com/derv82/wifite
- `WPA2-HalfHandshake-Crack` — https://github.com/dxa4481/WPA2-HalfHandshake-Crack
