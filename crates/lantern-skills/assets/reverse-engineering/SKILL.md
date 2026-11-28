---
name: reverse-engineering
description: Reverse engineer shipped binaries, firmware, archives, JavaScript/Electron applications, Android packages and managed assemblies with the local REA engine. Use when a claim depends on a built artifact rather than source: what a binary does, how an Electron app wires its privileged boundaries, what an APK declares, or how a package is laid out.
---

# Reverse Engineering with REA

Lantern assesses systems. REA — https://github.com/morluto/rea, published as
the `rea-agents` npm package — is the local reverse-engineering engine that
answers questions about artifacts lantern cannot read as source. It runs on the
same machine, returns evidence and explicit unknowns, and never sends a sample
to a third party.

Use the real REA tool; do not re-implement its analysis in lantern. This skill
teaches the routing, the evidence contract and the hand-off back into a lantern
finding.

Lantern itself has no shell, so there are two supported ways to use REA:

1. **Operator CLI** — you run REA in a terminal and bring its evidence into
   lantern (`lantern ask --file`, `lantern chat`, or a finding note).
2. **MCP agent** — an agent that supports local MCP servers registers REA and
   calls its tools directly. Lantern's own findings can then be written from
   the evidence that agent returns.

Both paths produce the same Evidence records; treat them identically.

## Install and verify

REA needs Node.js 22.16 or newer. It is normally run without installing:

```bash
npx -y rea-agents@latest --help
npx -y rea-agents@latest doctor
```

For repeated use, install the `rea` command globally and keep it current:

```bash
npm install --global rea-agents
rea doctor
rea update
```

The first `doctor` run reports which analysis providers are available. Deep
native decompilation needs an existing Ghidra, IDA, Hopper or Kuna installation;
REA does not install or upgrade those. Static JavaScript/Electron analysis and
archive inspection need no native engine. Do not install unrelated software to
repair a provider: read the reported reason and fix that provider.

To connect an MCP-capable agent:

```bash
npx rea-agents@latest setup
```

Review the plan before approving it; setup backs up existing configuration and
writes its MCP registration plus investigation instructions.

## Connect only when needed

Installing this skill supplies instructions; it does not register the REA MCP
server, install analysis engines, or add tools to an already-running agent. If
REA tools are already available and their registration is not known to be
stale, go straight to the target — do not run diagnostics or setup before every
investigation. If tools are absent or a call is blocked, read the reported
reason and use the recovery below; client approval, PATH, registration and
engine availability have different remedies.

```bash
rea doctor                     # read-only: Node, package, providers, registration
rea capabilities               # exact CLI/MCP inventory for the installed version
rea setup                      # write MCP registration (shows a plan, backs up first)
npx -y rea-agents@latest ...   # CLI fallback with no global install
```

Never install or upgrade Node.js, Ghidra, IDA, Hopper, Java or other unrelated
software to repair registration. Ghidra/IDA/Hopper/Kuna are bring-your-own; a
missing deep provider limits native decompilation, it does not block static
JavaScript, archive, manifest or hardening analysis.

## Route the target before choosing a tool

| Target | First command / MCP tool |
|---|---|
| Extracted JavaScript or Electron tree, `.asar` | `rea analyze-javascript-application <path> --json` |
| Unknown target, or you do not want to choose | `rea analyze <path> --json` (selects the workflow) |
| Any archive, package, firmware image, installer, or unknown file | `rea inspect-artifact <path> --detail summary --json` |
| Native executable/library (ELF, PE, Mach-O) | `rea inspect-binary-layout <path>` (pwntools layout), `rea inspect-binary-hardening <path>`, then `rea open-binary <path>` for a session |
| Disassembly / decompilation of a native function | `rea open-binary <path>` then `rea function <name-or-address>` / `rea decompile` |
| Android APK | `rea inspect-android-package <path>` (declarations), `rea inspect-apk-signature <path>` |
| Managed PE/CLI assembly | `rea inspect-managed-artifact <path>` |
| ELF imports/exports/notes/dependencies | `rea inspect-native-exports`, `rea inspect-elf-dependencies`, `rea inspect-elf-notes` |
| PE imports/certificates/load config | `rea inspect-pe-imports`, `rea inspect-pe-certificates`, `rea inspect-pe-load-config` |
| Firmware regions / extraction | `rea inspect-firmware-regions <path>`, `rea extract-artifact` (needs an explicit new output directory) |
| YARA rules against one file | `rea inspect-yara-matches <file> --rule-paths <rules>` |
| Shipped application exposure checklist | `rea audit-release-exposure <path>` |
| Packet capture / recorded crash / SQLite snapshot | `rea inspect-packet-capture`, `rea inspect-crash` / `inspect-apple-ips`, `rea inspect-sqlite-database` |
| Go / Rust / .NET build metadata | `rea inspect-go-binary`, `rea inspect-rust-binary`, `rea inspect-managed-artifact` |

`rea capabilities` prints the exact tool and provider inventory for the
installed version. Use it instead of assuming a command exists.

## Workflow

1. **Identify before analysing.** Run `rea analyze` or `inspect-artifact` and
   read the detected format, architecture, sections, imports and coverage.
   Record the sample's SHA-256; REA reports identity, and every later claim
   should be tied to it.
2. **Choose one question per call.** "Which module registers the IPC handler
   `run-shell`?" is answerable; "is this app secure?" is not. Ask the smallest
   question and follow the evidence.
3. **Summary first.** For a large JavaScript app or native layout, request
   `--detail summary` and then project a view with
   `rea inspect-analysis-view` instead of loading a hundreds-of-megabyte
   Evidence record into a prompt.
4. **Corroborate.** A capability claim needs the entry point, the data path and
   the sink. For Electron, that means the renderer call site, the preload
   bridge and the main-process handler. For native code, the call path and the
   instruction or import that performs the effect.
5. **Close the loop in REA.** Use `reset_investigation` (MCP) or a fresh CLI
   process when the session is finished; export the complete bundle with
   `export_evidence_bundle` / `rea evidence-export` if the record must survive.
6. **Keep the ledger.** For each question record: evidence (command, address or
   file/line, excerpt), status (answered / partial / unresolved), and the
   remaining unknown. REA's Evidence IDs and `limitations` fields belong in the
   ledger verbatim.
7. **Hand it to lantern.** Convert confirmed results into lantern findings:

   ```bash
   cat > rea-findings.json <<'JSON'
   [{"title":"Renderer can invoke a shell","severity":"high","asset":"notes-app 3.2.0",
     "description":"...","evidence":"REA evidence <id>: main.js:41 ipcMain.handle('run-shell') -> child_process.exec",
     "remediation":"Remove the handler or validate an allowlist of commands; move execution to a signed helper."}]
   JSON
   lantern ask --target "Notes 3.2.0 (local artifact)" --scope "localhost" \
     --file rea-findings.json --dry-run
   ```

   For an interactive session, paste the evidence and ask lantern to structure
   the finding. Lantern owns severity, remediation and the report; REA owns the
   artifact evidence.

## Distinguish observation, inference and unknown

- **Observed** — returned verbatim by REA: a section, import, string, address,
  decompiled function, manifest attribute.
- **Inferred** — your conclusion, with the reasoning and confidence stated.
- **Unknown** — not established by the evidence. Name the exact next check
  (a different provider, a runtime probe, an unpacking step) instead of
  guessing.

Static analysis never proves runtime behaviour. An imported `exec` does not
prove it is reachable from untrusted input; a string naming a command does not
prove it runs. Say which side of that line you are on.

## Safety and authorisation

- Analyse artifacts you own or are authorised to examine. A government
  engagement still needs a lawful basis for third-party software.
- Static inspection is read-only. Runtime tools (`frida`, `gdb`, browser and
  desktop capture) execute the target and may alter its state: use them only
  with explicit authorization and inside an isolated environment.
- Treat samples as hostile. Do not run installers, macros or extracted code
  outside a sandbox.
- Redact secrets found in strings or configuration. Report kind and location,
  not the value.
- REA is local-only; do not point it at a live third-party service.

## Limits

- A missing provider is a coverage gap, not a negative result. Say "native
  decompilation was unavailable" rather than "the binary does not do X".
- Packed, encrypted or compressed regions are reported as such. Unpack with an
  approved tool and re-analyse the output.
- Large Evidence records are paged or projected; a preview is not the complete
  record. Use `--evidence_output` / `inspect-analysis-view` when you need the
  whole picture.
- Version drift matters: run `rea capabilities` and keep the version in the
  report.
