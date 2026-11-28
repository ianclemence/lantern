# API and modern application stacks

## API-specific classes

### Broken object-level authorization (IDOR/BOLA)
- **Probe**: enumerate object ids across two identities; try UUIDs, sequential
  ids, hashes, nested ownership (org → project → object), and bulk endpoints.
- **Evidence**: identity A reads or mutates identity B's object with the same
  request shape, plus the denied control from B's own session.
- **Trap**: public objects; an id that is unguessable but shared by design.

### Broken function-level authorization (BFLA)
- **Probe**: call admin/internal endpoints as a normal user; change method,
  version (`/v1` → `/v2`), content type, or path case.
- **Evidence**: the privileged action succeeds under the lower role.
- **Trap**: the UI hides it but the gateway still enforces it; test the
  enforcing layer.

### API misconfiguration
- **Probe**: verbose errors, stack traces, debug endpoints, missing rate limits,
  permissive CORS, mass assignment, excessive data exposure, unsafe defaults,
  old API versions still served.
- **Evidence**: sensitive field or capability returned to an unauthorised
  caller.
- **Trap**: fields visible in a response the caller is entitled to.

### Shadow and deprecated APIs
- **Probe**: old versions, internal hosts, mobile-only routes, `X-Forwarded-*`,
  OpenAPI/GraphQL introspection, JS bundle strings, archive.org.
- **Evidence**: an undocumented endpoint that performs a sensitive action with
  weaker controls than the documented one.
- **Trap**: the endpoint exists but is equally protected.

### GraphQL
- **Probe**: introspection, field-level authz, batching/aliasing for rate-limit
  bypass, nested traversal, mutations as another user, subscription authz,
  query depth/cost limits, error-based schema leaks.
- **Evidence**: unauthorised data or mutation via a single query, with the
  persisted query shown.
- **Trap**: introspection disabled but the schema still reachable via errors.

### gRPC
- **Probe**: reflection, method enumeration, metadata-based auth bypass,
  missing per-message authz, deadline/stream abuse (bounded).
- **Evidence**: an RPC returning another principal's data or performing a
  privileged action.
- **Trap**: reflection off; use the shipped proto only when authorised.

## Frameworks and stacks

### Next.js
- **Probe**: `/_next/data/<buildId>/*.json`, middleware bypass via encoded paths,
  Server Actions (CSRF/authz), image optimizer SSRF, ISR cache poisoning,
  `next.config` exposure, build id leakage.
- **Evidence**: protected data or action reachable without the expected guard.
- **Trap**: the static shell is public by design; prove the data/action.

### Node.js / Express
- **Probe**: prototype pollution (`__proto__`, `constructor.prototype`),
  `path.join` traversal, `child_process` sinks, JWT middleware ordering,
  body-parser type confusion, unhandled promise rejections.
- **Evidence**: a polluted property changing an auth decision, or traversal
  outside the root.
- **Trap**: a reflected `__proto__` with no gadget.

### Spring Boot
- **Probe**: Actuator endpoints (`/actuator/env`, `/heapdump`, `/gateway`),
  SpEL injection, mass assignment, Spring Security matcher gaps, deserialization
  in remoting, error stack traces.
- **Evidence**: exposed env/secret, or SpEL evaluation with a canary.
- **Trap**: actuator exposed but sanitised; prove the leak.

### ASP.NET
- **Probe**: ViewState without MAC, machineKey disclosure, deserialization
  (`__VIEWSTATE`, `BinaryFormatter`), path traversal in `MapPath`, request
  validation bypass, ELMAH/trace.axd, identity impersonation.
- **Evidence**: code execution or file read with a controlled payload.
- **Trap**: ViewState enabled but MAC-protected; test for the key first.

### Laravel
- **Probe**: `APP_KEY` leakage (cookies/encryption), debug mode (`/_ignition`),
  mass assignment, signed URL misuse, queue/serialization, `.env` exposure.
- **Evidence**: decrypted/forged cookie or an ignition RCE canary.
- **Trap**: debug mode only on staging; confirm the target.

### SharePoint
- **Probe**: version-specific deserialization/toolpane issues, anonymous
  lists, `_layouts` exposure, workflow/InfoPath, legacy SOAP endpoints.
- **Evidence**: unauthorised data access or code execution on the tested farm.
- **Trap**: patch level assumptions; verify the build number.

### SPA / client-rendered APIs
- **Probe**: hidden routes in JS, client-side authz, tokens in storage,
  postMessage trust, source maps, API base URLs, feature flags.
- **Evidence**: a privileged API call accepted without server-side authz.
- **Trap**: route guards are not authorization.

## Identity protocols and enterprise access

### NTLM information disclosure
- **Probe**: NTLM challenge parsing on exposed endpoints (OWA, Exchange, IIS),
  NTLM relay feasibility (with permission), downgrade.
- **Evidence**: domain/netbios/OS version leakage plus a demonstrated relay or
  auth bypass.
- **Trap**: information disclosure alone is low; relay needs a target that
  accepts the relayed identity.

### Enterprise VPN / remote access
- **Probe**: version fingerprint, pre-auth endpoints, MFA enforcement, split
  tunnelling, session fixation, default portals, client update channel.
- **Evidence**: pre-auth access to a protected resource or bypass of MFA.
- **Trap**: testing the vendor's shared cloud outside scope.

### Okta / Entra (M365) identity
- **Probe**: tenant enumeration, federation misconfiguration, consent phishing
  (with permission), conditional-access gaps, legacy auth, token replay,
  service-principal secrets, guest access.
- **Evidence**: access to a tenant resource without the required control.
- **Trap**: do not phish real users; use test tenants or written approval.

### VMware vCenter / virtualisation
- **Probe**: version CVEs, `/sdk` and `/ui` exposure, SSO/SAML configuration,
  snapshot and datastore permissions, vSphere permissions model.
- **Evidence**: unauthorised VM/data access or code execution on the appliance.
- **Trap**: management interfaces are often out of scope; confirm.

## CI/CD and software supply chain

### CI/CD pipelines
- **Probe**: fork PR secrets, workflow `pull_request_target`, self-hosted
  runners, artifact poisoning, cache poisoning, OIDC trust policies, branch
  protection bypass, environment approvals, dependency confusion.
- **Evidence**: a secret or deploy capability obtained from an unauthorised
  change, with the pipeline run shown.
- **Trap**: a public pipeline definition without a reachable secret.

### Supply-chain reconnaissance
- **Probe**: dependency confusion, typosquatting, maintainer takeover,
  abandoned packages, install scripts, container base images, signing and
  provenance (SLSA/Sigstore), update channels.
- **Evidence**: a malicious or unverified artifact that the target actually
  consumes, with the resolution path.
- **Trap**: a vulnerable dependency not reachable from the target's code.
