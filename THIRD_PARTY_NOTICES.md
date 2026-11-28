# Third-party notices

Lantern is Apache-2.0. The following material is included in, or derived from,
third-party work and is reproduced here with the notices those licenses
require. These notices are kept for license compliance; they do not describe
lantern's own authorship, and nothing in the user-facing documentation claims
the material as original.

## Skill content

The built-in `security-audit` skill (`crates/lantern-skills/assets/security-audit/`)
is derived from the MIT-licensed security-audit skill. The built-in
`socratic-tutor` skill
(`crates/lantern-skills/assets/socratic-tutor/SKILL.md`) is derived from the
MIT-licensed agent skills collection.

### MIT License — security-audit skill

Copyright (c) 2025-2026 Cloudflare, Inc.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

### MIT License — agent skills collection

Copyright (c) 2026 Jane Street Group, LLC <opensource-contacts@janestreet.com>

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

## Layered memory design

The L0/L1/L2/L3 memory model, its extraction/dedup/consolidation lifecycle and
the retrieval fusion in `crates/lantern-tools/src/memory.rs`,
`crates/lantern-agent/src/memory_extract.rs` and
`crates/lantern-core/src/storage/` are a Rust implementation informed by the
MIT-licensed TencentDB Agent Memory design. No TypeScript service code is
included or required at runtime.

### MIT License — TencentDB Agent Memory

Copyright (C) 2026 Tencent. All rights reserved.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

## REA

The `reverse-engineering` skill teaches an operator or an MCP-capable agent to
use REA (https://github.com/morluto/rea, MIT), which is an external tool. REA
is not bundled, linked, or redistributed with lantern; no REA source code is
included. Any REA installation carries its own license and third-party notices.

## Offensive-security skill library (ported)

The following content is ported from **Claude-BugHunter** by **Sachin Sharma**
(https://github.com/elementalsouls/Claude-BugHunter), licensed under
**Creative Commons Attribution 4.0 International (CC BY 4.0)**.

Ported material: the 85 `skills/` playbooks and their companion reference
files/scripts, the 16 `commands/` playbooks, the disclosed-report index
(`cbh/data/skill_index.json`), and the evaluation fixtures
(`eval/challenges.json`, `eval/fp_cases.json`). The content is embedded under
`crates/lantern-skills/assets/ported/`.

Changes made for lantern: files are embedded in the binary and served through
`skill_load`/`lantern skills`; command playbooks are exposed as `lantern
skills show <command>`; the engagement engine's deterministic concepts are
reimplemented in Rust (`lantern scope/recon/report/verify-findings/metrics/
eval/intel`); nothing else about the text was intentionally altered.

License: https://creativecommons.org/licenses/by/4.0/
Upstream notice: https://github.com/elementalsouls/Claude-BugHunter/blob/main/NOTICE

### CC BY 4.0 summary of obligations

You must give appropriate credit, provide a link to the license, and indicate
if changes were made. You may do so in any reasonable manner, but not in any
way that suggests the licensor endorses you or your use.
