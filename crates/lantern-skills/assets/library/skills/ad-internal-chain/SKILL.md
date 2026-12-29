---
name: ad-internal-chain
description: "Internal Active Directory attack chain from the first credential: enumerate (BloodHound paths, domain info), roast (kerberoast/AS-REP), relay/coerce, escalate (ADCS ESC1-13, RBCD/S4U, sAMAccountName spoofing), dump (DCSync/secretsdump/NTDS), forge (silver/golden/diamond tickets) — each step gated on having the credential class it needs."
version: 1.0.0
license: MIT
platforms: [linux]
compatibility: Uses host_crackmapexec, host_bloodhound, host_getuserspns, host_getnpusers, host_smbmap, host_msfconsole (secretsdump), code_run for impacket; requires internal network access from the operator's position.
metadata:
  tags: [active-directory, kerberos, adcs, lateral-movement, privilege-escalation, post-exploitation]
  category: offensive
  related_skills:
    - password-spray-methodology
    - hunt-ldap
    - cross-attack-chains
---

# AD-INTERNAL-CHAIN

From the first domain credential to domain dominance, one gated step at a
time. Every step declares the credential CLASS it requires — do not attempt
a step whose prerequisites you do not hold.

## Credential classes (know what you hold)

| Class | Example | Unlocks |
|---|---|---|
| C0 | none | AS-REP roastable users, null sessions, anonymous LDAP/SMB |
| C1 | any valid user + pass/hash | domain enum, kerberoast, BloodHound, spray |
| C2 | service account hash (roasted) | crack offline → C1 as that service, sometimes DA |
| C3 | local admin on a host | credential dumping there (LSA, DPAPI, SAM), relay jumps |
| C4 | DA / schema admin | DCSync, golden ticket, forest-wide |

## Phase 1 — Enumerate (needs C1, or C0 for the anonymous edges)

- BloodHound collection: `host_bloodhound` (collector `-c All`); ingest the
  JSON into the graph; find shortest paths: owned → DA, kerberoastable → DA,
  gMSA-readable, ACL edges (GenericAll, WriteDacl, AddMember).
- Domain inventory: `host_crackmapexec` (smb) for hosts/signatures; LDAP via
  `hunt-ldap` skill for users/groups/GPOs; `host_smbmap` for shares.
- Record: domain SID, DC list, functional level, trust direction.

## Phase 2 — Roast (needs C1)

- Kerberoast: `host_getuserspns -request` → crack with `host_john`
  (`/usr/share/wordlists/rockyou.txt` or the engagement wordlist).
  AdminCount=1 SPNs first: RC4 hashes crack fastest; prefer AES when offered
  but note the tradeoff.
- AS-REP roast: `host_getnpusers -usersfile` (C0 works here).
- Verify every cracked account's ACTUAL privilege before celebrating —
  roasted service accounts are often deliberately low-priv decoys.

## Phase 3 — Escalate

- ADCS ESC1–13: find templates (`certipy`-equivalent via code_run) —
  ESC1 (ENROLLEE_SUPPLIES_SUBJECT + auth EKU + enrollee rights) is the
  classic instant-DA; check ESC4 (template ACL), ESC6 (EDITF_ATTRIBUTESUBJECTALTNAME2),
  ESC8 (HTTP enrollment → relay). Patched-ness of the CA matters — record
  the CA's patch level.
- RBCD/S4U: with GenericAll/GenericWrite on a box → set msDS-AllowedToActOnBehalfOfOtherIdentity
  → S4U2self+S4U2proxy → impersonate DA on that box. Needs the machine's
  SPN (add one if you control a system).
- sAMAccountName spoofing (noPac): DC patch level decides; check
  `host_crackmapexec` smb signing + the DC's November-2021 patch state.

## Phase 4 — Relay / coerce (needs network position)

- Coerce: Printerbug, PetitPotam, DFSCoerce → target DC auth to your
  listener. Relay to ADCS HTTP enrollment (ESC8) or LDAP (if no signing).
- SMB signing required + no ADCS HTTP = limited relay; record honestly.

## Phase 5 — Dump (needs C3/C4)

- Local: secretsdump `LOCAL` on extracted hives; LSA secrets; DPAPI
  masterkeys with the user's password.
- DCSync (needs C4 or GetChanges/GetChangesAll): secretsdump
  `-just-dc-ntlm`; capture the `krbtgt` NTLM separately — it is the
  golden-ticket key.
- Every dump: record WHICH accounts were readable, redact hashes in the
  report (first 8 hex chars + length only).

## Phase 6 — Forge (needs krbtgt hash or DA cert)

- Silver (service NTLM + SPN): quiet, service-scoped.
- Golden (krbtgt AES preferred): loud across a DC reboot window — record
  the krbtgt cycle count; note the SECOND krbtgt account if it exists.
- Diamond (decrypt/edit/re-encrypt): needs the AES key, leaves the cleanest
  trail of the three.
- Persist with care: every artifact you create (users, certs, tickets,
  machine accounts) goes into a cleanup ledger — persistence that isn't
  tracked for removal is a liability.

## Evidence discipline
- Every command's output captured (traffic or artifact) at execution time.
- A claimed path is a hypothesis until a screenshot-equivalent (captured
  output) shows it working.
- Operational security: only in-scope hosts; rate-limit enumeration;
  never lock out real users while verifying spray rounds.

## Severity guide
- DCSync-able non-DA account: Critical.
- ESC1 template: Critical (direct DA).
- Kerberoastable AdminCount=1 with weak password: High.
- AS-REP roastable: Medium–High.
- SMB signing not required domain-wide: Medium.
