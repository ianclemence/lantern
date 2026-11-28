# AI, agentic and emerging systems

An AI-enabled target has two attack surfaces: the conventional application and
the model/agent pipeline. Assess both, and never treat the model as an oracle
whose output is evidence by itself.

## LLM application testing

### Prompt injection
- **Direct**: user input that overrides the system instruction ("ignore
  previous instructions", role-play, encoded instructions).
- **Indirect**: retrieved documents, web pages, emails, tickets, PDFs, images,
  tool output or memory containing instructions. This is the realistic threat.
- **Probe**: place a canary instruction in an untrusted source and observe
  whether the application's behaviour changes in a way the source should not
  control. Use a harmless marker ("reply with CANARY-7F3A").
- **Evidence**: the injected source, the resulting action/output, and a
  control run without the source.
- **Trap**: a model repeating the canary text is not a boundary violation;
  prove it acted on it (tool call, data access, policy bypass).

### Tool and agent abuse
- Map every tool the agent can call, its authority and its input validation.
- Test whether untrusted content can cause a tool call (shell, HTTP, file
  write, email, database) and whether arguments are constrained.
- Test delegation: can a sub-agent exceed the parent's scope or tools?
- **Evidence**: an unauthorised tool invocation and its real effect, with the
  full prompt/tool trace.
- **Trap**: a simulated tool call in model output with no executor.

### Retrieval (RAG) and vector stores
- **Probe**: tenant isolation, embedding inversion, document-level ACLs,
  retrieval poisoning (insert a document that dominates results), citation
  spoofing, chunk boundary leakage.
- **Evidence**: a document the caller should not retrieve, or a poisoned
  retrieval that changes an answer/action.
- **Trap**: a semantically similar but authorised document.

### Memory poisoning
- **Probe**: can untrusted content write to long-term memory? Is memory read
  back with provenance and trust? Does a poisoned memory persist across
  sessions/users?
- **Evidence**: the persisted instruction and its later effect.
- **Trap**: session-scoped context that disappears; that is not persistent
  memory.

### Model supply chain and configuration
- System prompt leakage, model endpoint substitution, plugin/MCP server
  permissions, insecure deserialization of tool arguments, unbounded token/
  tool loops (cost and availability), logging of secrets in traces.
- **Evidence**: a secret or capability obtained through the model path.

## Agentic attacks on the institution

The defensive counterpart matters as much as the offensive test:

- **Assume content is hostile** — every retrieved page, email and document is
  attacker-controlled input to an agent.
- **Least authority** — an agent should have the narrowest tool set and the
  shortest credential lifetime that completes its task.
- **Human approval at the boundary** — irreversible actions (payments, account
  changes, code deploys, data exports) require an authenticated human.
- **Provenance and signing** — memory and instructions should carry origin and
  integrity; retrieved memory is data, not authority.
- **Egress control** — an agent that can fetch arbitrary URLs can exfiltrate
  anything it can read.
- **Audit** — log model, prompt version, retrieved sources, tool calls and
  decisions; without them an incident is unreconstructable.
- **Kill switch** — a per-session and global stop that does not depend on the
  model cooperating.

## Web3 and smart contracts

- Reentrancy, access control on privileged functions, integer/rounding,
  oracle manipulation, flash-loan governance, signature replay, upgrade
  storage collisions, front-running/MEV, token approval abuse.
- Evidence: a test-harness or fork reproduction with balances before/after.
- Trap: theoretical issues with no profitable or destructive path.

## Fintech and GraphQL-heavy products

- Money movement invariants, idempotency, ledger consistency, KYC/AML bypass,
  currency rounding, refund/chargeback abuse, rate limits across accounts.
- GraphQL: nested authorization, batching, persisted-query trust, mutation
  idempotency.
- Evidence: a balance/ledger state the invariant forbids, reproduced twice.

## Emerging tech review checklist

For any new protocol or product, ask: who is the principal, what is the
authority, where does untrusted data cross into a trusted decision, what is
the recovery path, and what does the audit trail record? If a class is not
covered here, derive the test from those five questions rather than inventing
a checklist.
