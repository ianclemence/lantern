# Third-party notices

Lantern is licensed under Apache-2.0. The following material is included in
or derived from third-party work, and the required notices are reproduced
here. These notices exist for license compliance and do not describe
Lantern's own authorship.

## Skill content

The built-in `security-audit` skill (`crates/lantern-skills/assets/security-audit/`)
is derived from the MIT-licensed security-audit skill. The built-in
`socratic-tutor` skill
(`crates/lantern-skills/assets/socratic-tutor/SKILL.md`) is derived from the
MIT-licensed agent skills collection.

### MIT License: security-audit skill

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

### MIT License: agent skills collection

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

The L0/L1/L2/L3 memory model, its extraction, deduplication, and
consolidation lifecycle, and the retrieval fusion in
`crates/lantern-tools/src/memory.rs`,
`crates/lantern-agent/src/memory_extract.rs` and
`crates/lantern-core/src/storage/` are a Rust implementation informed by the
MIT-licensed TencentDB Agent Memory design. No TypeScript service code is
included or required at runtime.

### MIT License: TencentDB Agent Memory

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
use REA (https://github.com/morluto/rea, MIT), an external tool. REA is not
bundled, linked, or redistributed with Lantern, and no REA source code is
included. Any REA installation carries its own license and third-party
notices.

## Offensive-security skill library (embedded)

The following content is adapted from **Claude-BugHunter** by **Sachin Sharma**
(https://github.com/elementalsouls/Claude-BugHunter), licensed under
**Creative Commons Attribution 4.0 International (CC BY 4.0)**.

Embedded material: 84 of the original 85 `skills/` playbooks (the near-duplicate
`bb-local-toolkit` was removed) and their companion reference files/scripts,
the 16 `commands/` playbooks, the disclosed-report index
(`cbh/data/skill_index.json`), and the evaluation fixtures
(`eval/challenges.json`, `eval/fp_cases.json`). The content is embedded under
`crates/lantern-skills/assets/library/`.

Changes made for Lantern: files are embedded in the binary and served through
`skill_load` and `lantern skills`; command playbooks are exposed through
`lantern skills show <command>`; and the engagement engine's deterministic
concepts are reimplemented in Rust (`lantern scope`, `recon`, `report`,
`verify-findings`, `metrics`, `eval`, and `intel`). No other changes were
intentionally made to the text.

License: https://creativecommons.org/licenses/by/4.0/
Upstream notice: https://github.com/elementalsouls/Claude-BugHunter/blob/main/NOTICE

### CC BY 4.0 attribution requirements

Attribution requires appropriate credit, a link to the license, and an
indication of whether changes were made. It may be provided in any reasonable
manner, but it must not suggest that the licensor endorses Lantern or its use.

## recon-skills playbooks (embedded)

Additional playbooks are adapted from **recon-skills** by **Hiago Felipe**
(https://github.com/uphiago/recon-skills), licensed under the **MIT License**.
Embedded material: 15 selected `SKILL.md` files and their companion reference
files/scripts, plus fuller versions of 13 playbooks that Lantern already
carried. The content is embedded under
`crates/lantern-skills/assets/library/skills/`.

Changes made for Lantern: engagement-specific target names and data were
removed; descriptions were shortened; a `Lantern Tool Mapping` and
authorization note was added; paths were adapted to
`${OUTPUT_DIR:-./output}`; and every playbook remains subject to Lantern's
scope and offensive-testing gates. Some upstream material overlaps with
Claude-BugHunter (CC BY 4.0), attributed above.

### MIT License: recon-skills

Copyright (c) 2025 Hiago Felipe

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
