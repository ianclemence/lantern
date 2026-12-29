---
name: browser-agent
description: "Drive Lantern's built-in headless browser through the full agent loop: open → snapshot (a11y tree with @eN refs) → act on refs → re-snapshot to verify. Use for login flows, JavaScript-rendered pages, multi-step forms, DOM/XSS confirmation, and anything http_request cannot see."
version: 1.0.0
license: MIT
platforms: [linux]
compatibility: Requires the browser_open/browser_snapshot/browser_click/browser_type/browser_eval/browser_screenshot/browser_get/browser_close native tools.
metadata:
  tags: [browser, dom, javascript, automation, evidence]
  category: offensive
  related_skills:
    - hunt-dom
    - hunt-xss
    - hunt-auth-bypass
    - wstg-web-pentest
---

# BROWSER-AGENT

The browser is for pages, not for endpoints. If a plain `http_request`
returns the data, use it — it is cheaper. Reach for the browser when:
- content is JavaScript-rendered (empty body, SPA shell);
- a flow spans steps with state (login → navigate → act);
- an XSS/DOM claim must be PROVEN in a real DOM, not inferred from a body;
- elements must be clicked/typed where form encoding is non-trivial
  (CSRF tokens, anti-bot cookies set by JS).

## The loop (never break it)

1. `browser_open` with the URL → returns snapshot + refs (@e1, @e2, ...).
2. Read the snapshot: interactive elements carry roles (link, button,
   textbox) and names. Pick the ref you need.
3. Act: `browser_click @eN` or `browser_type @eN "text" (submit=true|false)`.
4. RE-SNAPSHOT (`browser_snapshot`) before touching any ref again — refs
   describe the page AT SNAPSHOT TIME; after navigation or DOM change they
   are stale and the tool refuses stale refs on purpose.
5. Repeat until the objective is met; `browser_close` when done.

The click/type tools fail (rather than pretending) when the element is
hidden or has no on-screen bounds. That failure is information: the page
changed — take a fresh snapshot and find the element again.

## Evidence

- `browser_screenshot` after every meaningful state change: the PNG lands
  in the flow artifacts and is your visual evidence.
- `browser_eval` reads state the snapshot cannot express:
  - `localStorage.getItem('token')` / `sessionStorage` keys
  - `document.cookie` (HttpOnly cookies are NOT visible here — use
    `browser_get cookies` for the full jar)
  - `document.querySelector('#admin-panel') !== null` (DOM presence proof)
- For an XSS claim: inject the canary, re-snapshot/eval to show the marker
  IN the DOM (e.g. `document.body.innerHTML.includes('CANARY')`), screenshot.
  An escaped reflection is NOT a finding — verify actual DOM insertion.

## Scope and safety

- `browser_open` enforces the engagement scope at the URL level. The page
  itself may reference third-party assets; that is normal browsing — but do
  not navigate off-scope to follow an interesting link.
- One session per flow: reuse it (`browser_open` replaces the session).
- `browser_eval` runs in the page origin only; keep expressions read-only.

## Reading snapshots efficiently

Snapshots list interactive elements and named containers, most-recently
relevant first in document order. If it is long, `browser_eval` a targeted
query instead (`document.querySelectorAll('a').length`) — but for ACTING
you still need the ref from a snapshot.

## Failure playbook

| Symptom | Meaning | Fix |
|---|---|---|
| `ref is stale` | page changed since your snapshot | fresh `browser_snapshot` |
| `no on-screen bounds` | element hidden/collapsed/off-viewport | snapshot again; the element may need a click to reveal, or use `browser_eval` |
| open times out | target unreachable | fall back to `http_probe`, record limitation |
| SPA renders blank | JS framework needs more time | `browser_eval "document.readyState"` poll, then snapshot |
