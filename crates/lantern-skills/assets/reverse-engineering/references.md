# REA reference and lantern integration recipes

REA is the tool at https://github.com/morluto/rea, published on npm as
`rea-agents`. Pin the version you used in the report.

Exact command shapes, output handling and the evidence contract. Run
`rea capabilities` for the inventory of the installed version; command names
can change between releases.

## Installation and health

```bash
# no-install use
npx -y rea-agents@latest --help
npx -y rea-agents@latest doctor

# persistent command
npm install --global rea-agents
rea doctor
rea update            # upgrade in place, then review setup changes
rea setup             # register with an MCP-capable agent (shows a plan first)
rea completions bash  # shell completion
```

`rea capabilities` is the machine-readable inventory of commands and tools.
`doctor` reports: Node version, package/runtime paths, MCP registration state,
provider availability (Ghidra, IDA, Hopper, Kuna), and remediation for each
failure. Read it before changing configuration.

Linux native sessions are launched as an owned process; the installer guide
lists the required user-namespace or ptrace permissions. If a provider starts
but never answers, read the deadline guidance rather than repeating the same
cold import: a large Ghidra import can take minutes, and the default startup
deadline is 330 seconds.

## Output discipline

Every command accepts `--json`. Large results are Evidence records:

```bash
rea analyze-javascript-application /apps/notes --json > notes-evidence.json
jq -c '{source:{kind:"evidence-file",path:"notes-evidence.json"},view:{kind:"summary"}}' \
  | rea inspect-analysis-view -
```

Other useful delivery flags:

- `--detail summary` — smallest useful inline answer for large inventories.
- `--evidence_output FILE` — retain the complete record while printing a view.
- `--jsonl` — one JSON object per line for streaming/piping.
- `--yaml` / `--toon` — human-readable renderings.
- `rea evidence-export` / `rea evidence-import` — move a bundle between hosts or
  sessions without re-running analysis.
- `rea compare-artifacts A B` — diff two versions of the same artifact.

A preview returned inline is not the complete Evidence record. If a result is
truncated or a resource limit is reported, retrieve the retained record or
project a smaller view; do not treat the preview as the whole answer.

## MCP tool surface

The MCP server exposes the same operations as tools. Names most likely to
matter for a security assessment:

- `open_binary`, `binary_overview`, `binary_session`, `close_binary`
- `analyze_javascript_application`, `inspect_analysis_view`
- `inspect_artifact`, `extract_artifact`
- `inspect_android_package`, `inspect_apk_signature`
- `inspect_managed_artifact`, `inspect_native_exports`
- `inspect_binary_hardening`, `inspect_binary_layout`
- `inspect_firmware_regions`, `inspect_yara_matches`
- `audit_release_exposure`
- `list_electron_targets`, `list_browser_targets`
- `trace_native_values`, `debug_with_gdb`, `debug_with_rizin`
- `export_evidence_bundle`, `get_evidence_bundle`, `reset_investigation`

The server's tool list is authoritative. A skill installed from a newer release
may describe a tool the installed server does not advertise; call
`binary_session` with `{}` or `rea capabilities` and use what is actually there.

## Target-specific notes

### JavaScript / Electron

`analyze-javascript-application` accepts an extracted directory or an ASAR. It
returns the module graph, package identity, Electron boundary facts and
limitations. Questions worth asking:

- Which preload scripts run, and what does `contextBridge.exposeInMainWorld`
  expose?
- Which `ipcMain` handlers exist, and do they validate renderer input?
- Are `nodeIntegration`, `contextIsolation`, `sandbox` or `webSecurity` set to
  a dangerous value?
- Does the renderer reach `child_process`, `vm`, `eval` or a remote module?
- Which modules are unresolved or dynamically required (coverage gap)?

A preload that exposes a narrow, validated API is materially different from one
that exposes `ipcRenderer` wholesale. Evidence needs both sides of the bridge.

### Native binaries

Start with `inspect-binary-hardening` (NX/PIE/RELRO/canary), then
`inspect-binary-layout` for sections, symbols and mitigations, then
`open-binary` for a session. Use `function`/`decompile` per symbol or address.
Record the exact address range and provider. A decompiler's variable names and
types are not source facts.

Runtime probes (`debug-with-gdb`, `trace_native_values`, Frida) require explicit
authorization and an isolated environment; they are not a substitute for static
evidence when static evidence is sufficient.

### Archives and firmware

`inspect-artifact` identifies containers (ZIP/APK, tar, gzip, xz, SquashFS,
CramFS, UBI/UBIFS, JFFS2, Android sparse, ESP, UEFI, device trees) and lists
members without executing them. `extract-artifact` needs a new, explicit output
directory; never extract into the target tree. A filesystem header inside
compressed data is a candidate until the container is decompressed.

### Android

`inspect-android-package` reports package identity, SDK levels, permissions,
`debuggable`, `allowBackup`, cleartext traffic and exported components with
intent filters. `inspect-apk-signature` reports signing identity and integrity,
not a trust verdict. An omitted `exported` value has an SDK- and component-
dependent default; state it as implicit rather than guessing.

### Managed assemblies and build metadata

`inspect-managed-artifact` for PE/CLI assemblies; `inspect-go-binary` for Go
build info and strings; `inspect-rust-binary` for cargo-auditable dependency
lists; `inspect-dwarf-units` for debug info. None of these prove behaviour.

## Integrating evidence into lantern

Lantern's finding contract is deliberately small. A REA-derived finding should
carry:

- `title` — the boundary violation, not the tool.
- `asset` — artifact name, version and SHA-256 (or the host and port for a
  network finding).
- `evidence` — REA command + Evidence ID + exact address/file:line + excerpt.
- `description` — observed path and the inferred consequence.
- `remediation` — smallest effective change at the last trusted decision point.
- `confidence` — honest probability an operator reproduces it.

Example conversion:

```json
[
  {
    "title": "Electron renderer can execute arbitrary commands",
    "severity": "high",
    "asset": "notes-app 3.2.0 (sha256:7f3c…)",
    "description": "The renderer calls window.api.run(cmd); the preload exposes ipcRenderer.invoke unchecked, and main.js passes the argument to child_process.exec. Any script in the renderer (including remote content) reaches command execution in the main process.",
    "evidence": "REA analyze-javascript-application, evidence ev_01J…: preload.js:8 contextBridge.exposeInMainWorld('api',{run:(c)=>ipcRenderer.invoke('run-shell',c)}); main.js:41 ipcMain.handle('run-shell',(e,c)=>exec(c)); webPreferences.contextIsolation=false",
    "remediation": "Remove the run-shell handler or validate an allowlist; expose a typed, argument-checked API through contextBridge and keep contextIsolation enabled.",
    "confidence": 0.95
  }
]
```

Feed it back without starting an assessment:

```bash
lantern ask --target "notes-app 3.2.0" --scope "localhost" \
  --file rea-findings.json --dry-run
```

`--dry-run` records and renders the finding without model calls. Remove it when
you want lantern to verify, enrich and report.

## Failure handling

- `capability_unavailable` — the selected provider cannot handle this format.
  Read the candidates/remediation; do not repeat the same call.
- `configuration_invalid` — a provider or registration setting is wrong. Run
  `rea doctor` and follow its plan.
- Timeout with no result — the work may still be running server-side; check
  session state or use the retained Evidence ID rather than repeating a cold
  import.
- Unsupported format — report the gap and the next tool that could handle it.
  Never infer behaviour from a filename or a failed parse.
