# Mobile and endpoint playbooks

## Android red-team pipeline

1. **Acquire** the APK/AAB (authorised), record SHA-256, package id, version
   code and signing certificate.
2. **Manifest**: exported components, intent filters, permissions,
   `debuggable`, `allowBackup`, cleartext traffic, network security config,
   task affinity, deep links.
3. **Static code**: hardcoded secrets, API keys, endpoints, WebView settings
   (`setJavaScriptEnabled`, `addJavascriptInterface`, file access), exported
   providers, broadcast receivers, content providers, implicit intents.
4. **Storage**: `SharedPreferences`, SQLite, files, external storage,
   world-readable modes, backup extraction.
5. **Network**: certificate pinning bypass only in a test build; cleartext
   endpoints; OAuth redirect schemes; token storage.
6. **Runtime (authorised, isolated)**: exported component invocation, deeplink
   handling, WebView bridge, Frida hooks to confirm dataflow.
7. **Evidence**: component name, intent, observed effect, app version and a
   redacted logcat/trace.

**Trap**: an exported component that requires a signature-level permission; a
secret that is a public client id by design.

## iOS red-team pipeline

- IPA/decrypted binary acquisition (authorised), Info.plist, entitlements,
  URL schemes, associated domains, App Transport Security exceptions, keychain
  accessibility, pasteboard, WebView bridges, biometric bypass, jailbreak
  detection (test only), local file protection classes.
- Evidence: the class/method or plist key and the observed effect.
- Trap: simulator-only behaviour; jailbreak-dependent findings need a real
  threat model.

## Endpoint and directory services

### NTLM / Windows authentication
- **Probe**: NTLM challenge on HTTP/SMB endpoints, relay targets (with
  permission), signing requirements, downgrade, NTLMv1.
- **Evidence**: a relayed authentication or a resource accessed as another
  principal.
- **Trap**: information disclosure with no relay target; coercion without a
  listener.

### LDAP / directory
- **Probe**: anonymous bind, simple bind over cleartext, injection in filters,
  attribute exposure, ACL gaps, service-account kerberoasting/AS-REP (with
  permission), delegation.
- **Evidence**: directory data or an authentication as another principal that
  the ACL should forbid.
- **Trap**: a read that the authenticated test account is entitled to.

## Local IPC and desktop apps

- Named pipes/sockets, DBus, XPC, COM, local HTTP ports, Electron preload
  bridges, auto-update channels, file association handlers, template
  injection in office suites, macro execution.
- Evidence: a lower-privileged process causing a higher-privileged action.
- Trap: a local endpoint that requires the same user context and grants
  nothing new.

## Endpoint hardening review (defensive)

When the task is to secure the institution rather than test it, check:
disk encryption, EDR coverage, patch latency, local admin, credential caching,
macro policy, browser isolation, USB policy, backup integrity and restore
tests, logging to a remote collector, and an incident contact that answers.
Report gaps with the attack they enable, not as a checklist.
