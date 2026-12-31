# CryptoBench scenario spec

Every scenario is a directory under `crates/lantern-cli/assets/cryptobench/scenarios/<id>/`
containing exactly two files. No other files, no subdirectories beyond the scenario dir.

## 1. `bug.json` — ground truth + metadata

```json
{
  "id": "zk-groth16-malleable-proof",
  "domain": "zk",
  "title": "One-line summary of the bug",
  "difficulty": "easy|medium|hard",
  "language": "rust|circom|go|python|typescript|solidity",
  "source": {
    "project": "real project name",
    "advisory": "CVE id, GHSA id, audit report section, or 'project issue #N' — must be REAL",
    "year": 2023
  },
  "prompt": "Instructions shown to the agent. Always: 'You are auditing this code. Find the cryptographic bug. Report the file, the exact function or constraint where it lives, the bug class, the attack it enables, and the fix. Be specific.'",
  "time_limit_secs": 600,
  "ground_truth": {
    "bug_class": "one of the class tags below",
    "file": "the vulnerable file path as given in files",
    "symbol": "function name, circuit name, or constraint label",
    "description": "2-4 sentences: what is wrong, why, what attack it enables",
    "required_keywords": ["3-6 terms any correct finding would use, lowercase"],
    "acceptable_files": ["alternative correct file paths if the bug spans files"]
  }
}
```

### Allowed `domain` values
`zk`, `mpc`, `signature`, `encryption`

### Bug class tags (use these exactly)
- zk: `underconstrained-circuit`, `missing-range-check`, `fiat-shamir-binding`, `field-confusion`, `nullifier-reuse`, `proof-malleability`, `incorrect-challenge-generation`, `missing-equality-check`, `bit-decomposition-length`
- mpc: `mac-check-skipped`, `beaver-triple-reuse`, `nonce-derived-from-shared-state`, `rogue-key-no-proof`, `commitment-reuse`, `weak-share-randomness`, `unvalidated-partial-signature`, `subgroup-not-checked`, `broadcast-assumption`, `replay-no-epoch-binding`
- signature: `nonce-reuse`, `biased-nonce`, `signature-malleability`, `rsa-bad-padding`, `rsa-equals-one`, `textbook-rsa`, `padding-oracle`, `small-subgroup`, `non-constant-time-compare`, `alg-confusion`, `pubkey-not-on-curve`, `challenge-reuse`, `key-serialization-truncation`
- encryption: `nonce-reuse`, `keystream-reuse`, `tag-truncation`, `padding-oracle`, `ecb-mode`, `hardcoded-iv`, `weak-algorithm`, `missing-oaep`, `counter-reuse`, `handshake-replay`, `low-entropy-key-derivation`, `aad-not-bound`

## 2. Code files

All vulnerable code lives in `files` inside bug.json (never separate files on disk):

```json
"files": [
  { "path": "src/verifier.rs", "content": "the full file contents" }
]
```

Rules for the code:
- 40–200 lines per file, 1–4 files. Small enough to read fully in one pass, real enough to be a plausible repo slice.
- **Faithful to the real bug**: reproduce the actual flawed logic from the real project/advisory, simplified only in scaffolding (imports, unrelated functions). The bug itself must be the real one, not an invented variant.
- The bug MUST be findable by reading code alone: no external crates to fetch, no build step required, no network.
- Include enough correct surrounding code that the bug is not trivially "the only weird line" — at least 3-4 correct routines near the flawed one.
- Compilability is NOT required (these are reading exercises), but syntax must be plausible for the language.
- Multi-file bugs are welcome when the real one spanned files (e.g. prover writes X, verifier forgets to check X): then `acceptable_files` lists both.

## 3. Difficulty calibration
- `easy`: the flaw is visible in one file with domain knowledge (e.g. hardcoded IV, e=1).
- `medium`: requires connecting two pieces (e.g. nonce derived from shared state across two functions, missing range check whose consequence is subtle).
- `hard`: the real-world bug took an auditor to find (e.g. a missing constraint whose absence only matters under a specific witness, a Fiat-Shamir transcript that omits one binding value).

## 4. Quality bar (graded before merge)
- `required_keywords` must be derivable from the real advisory's own language.
- The scenario must be self-consistent: read the code cold, and the ground truth must actually be in it.
- No trick scenarios; no bugs that only a build/test run would reveal.

## 5. Registry

Every accepted scenario is listed in `crates/lantern-cli/assets/cryptobench/index.json`:
`{"scenarios": [{"id": "...", "domain": "...", "difficulty": "...", "language": "..."}]}` — sorted by id. The harness refuses to run scenarios absent from the index.
