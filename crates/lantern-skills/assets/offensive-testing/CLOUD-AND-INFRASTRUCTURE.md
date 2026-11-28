# Cloud, identity and infrastructure

Only assess accounts and regions named in the authorisation. "The cloud" is
not a scope; a subscription id and a region are.

## Cloud misconfiguration

- **Public storage**: enumerate buckets/blobs/containers from the outside with
  the provider's list API; test read, list and write separately. Evidence: a
  listing or an object returned to an unauthenticated client, with the URL and
  the object key redacted.
- **Over-broad IAM**: who can assume what. Look for `*:*`, wildcard resource
  policies, cross-account trusts, confused-deputy conditions missing, role
  chaining to admin.
- **Metadata services**: SSRF to `169.254.169.254` / `metadata.google.internal`
  / IMDSv2 enforcement / ECS task credentials. Evidence: a temporary
  credential returned, then the minimal API call it authorises.
- **Exposed services**: databases, caches, orchestration APIs, CI runners,
  serverless URLs with no auth, management consoles with default credentials
  (one attempt).
- **Logging and detection**: CloudTrail/Guardian/activity logs disabled, log
  destinations writable by the workload, retention gaps. Evidence: an action
  that produced no expected event.

**Trap**: a public bucket that contains only intended public assets; a security
group "open" that fronts a CDN with its own auth.

## IAM deep analysis

1. Enumerate identities, roles, policies, trust relationships and permissions
   boundaries. Prefer read-only APIs.
2. Model privilege-escalation paths (`iam:PassRole`, `iam:CreatePolicyVersion`,
   `sts:AssumeRole`, function/instance-profile updates, CI OIDC trusts).
3. Prove one path end-to-end with the minimum action; do not persist.
4. Record the exact policy document and the API call that succeeded.

**Trap**: an escalation primitive that exists but is blocked by an SCP or
permissions boundary; test the effective policy, not the identity policy.

## Kubernetes

- Anonymous API server, dashboard, kubelet read-only/exec, etcd exposure.
- RBAC: `cluster-admin` bindings, wildcard verbs, service-account token
  automount, secrets readable across namespaces, `pods/exec` and `pods/portforward`.
- Admission: privileged pods, hostPath, hostNetwork, capabilities, missing
  Pod Security Standards, image pull secrets.
- Evidence: a namespaced action outside the test namespace or a secret read
  that RBAC should forbid.

**Trap**: a permissive default namespace that is the cluster's intended
design; confirm the tenancy model.

## CI/CD and build infrastructure

- Runner registration tokens, self-hosted runners reachable from PRs, secrets
  in logs, artifact integrity, deploy keys, OIDC trust without subject
  constraints, cache poisoning, branch-protection bypass.
- Evidence: a secret or deploy action obtained from an unauthorised commit/PR,
  with the run id.
- **Trap**: a public workflow file is not a finding; the reachable capability
  is.

## Network and remote access

- **Enterprise VPN**: pre-auth fingerprint, MFA, split tunnel, portal
  exposure, client update integrity.
- **TLS**: protocol/cipher policy, certificate identity, HSTS, STARTTLS
  stripping, SNI routing, internal CA trust.
- **Exposed management**: SSH/RDP/WinRM/SMB/database ports, default creds (one
  attempt), weak algorithms, unauthenticated info leaks.
- **Segmentation**: from an authorised foothold, test whether a lower-trust
  segment reaches a higher-trust service; stop at the first denied/accepted
  boundary that proves the gap.

**Trap**: scanner output without a reachable unauthorised action; a service
that is exposed but authenticated and patched.

## Detection and response during an engagement

- Agree on the blue-team contact and the signal you will generate.
- Prefer canary actions that are visible in logs over stealth.
- If you trip an incident response, stop, identify yourself through the agreed
  channel, and preserve your evidence.
- Record what the defender saw and how long it took; that is a finding about
  detection coverage, not just the vulnerability.
