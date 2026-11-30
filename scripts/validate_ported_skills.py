#!/usr/bin/env python3
"""Audit the embedded ported skills for structure, leakage, ports, and shell syntax.

This is deliberately stricter than the upstream catalog validator: it checks
the rules Lantern relies on when it embeds a playbook and hands it to a model.

Run from the repository root:

    python3 scripts/validate_ported_skills.py
"""

from __future__ import annotations

import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILLS = ROOT / "crates/lantern-skills/assets/ported/skills"

REQUIRED = (
    "When to Use",
    "Prerequisites",
    "How to Run",
    "Procedure",
    "Pitfalls",
    "Verification",
)

FORBIDDEN = (
    "fitness-chain",
    "gov-finance-portal",
    "enterprise-portal",
    "fintech-processor",
    "delivery-platform",
    "dev-agency",
    "IGN Argentina",
    "ITERJ",
    "461K CPFs",
    "10.11.82.75",
)

CORE_SKILLS = {
    "security-audit",
    "offensive-testing",
    "reverse-engineering",
    "socratic-tutor",
}

PORT_LINE = re.compile(
    r"(?:^|\s)(?:-p|--ports?|ports?\s*[:=])\s*[\"']?([0-9][0-9,\-\s]*)",
    re.IGNORECASE,
)
TOP_PORTS = re.compile(r"--top-ports\s+(\d+)", re.IGNORECASE)
CODE_BLOCK = re.compile(r"```(bash|sh)\n(.*?)```", re.DOTALL)


def frontmatter(text: str) -> tuple[dict[str, str], list[str]]:
    if not text.startswith("---\n"):
        return {}, []
    end = text.find("\n---", 4)
    if end == -1:
        return {}, []
    lines = text[4:end].splitlines()
    values: dict[str, str] = {}
    related: list[str] = []
    in_related = False
    for line in lines:
        if in_related:
            item = re.match(r"^\s+-\s+([A-Za-z0-9_-]+)\s*$", line)
            if item:
                related.append(item.group(1))
                continue
            if line.strip():
                in_related = False
        inline = re.match(r"^\s+related_skills:\s*\[(.*)\]\s*$", line)
        if inline:
            related.extend(
                x.strip().strip("\"'")
                for x in inline.group(1).split(",")
                if x.strip()
            )
            continue
        if re.match(r"^\s+related_skills:\s*$", line):
            in_related = True
            continue
        m = re.match(r"^([a-zA-Z_][A-Za-z0-9_]*):\s*(.*?)\s*$", line)
        if m:
            values[m.group(1)] = m.group(2).strip("\"'")
    return values, related


def check_ports(skill: str, text: str) -> list[str]:
    errors: list[str] = []
    for raw in PORT_LINE.findall(text):
        raw = raw.strip().strip(",")
        if not raw or "." in raw:
            # `-p 0.5-2` is ffuf's delay range, not a port list.
            continue
        for chunk in re.split(r"[,\s]+", raw):
            if not chunk or chunk == "-":
                continue
            m = re.fullmatch(r"(\d+)(?:-(\d+))?", chunk)
            if not m:
                continue
            lo = int(m.group(1))
            hi = int(m.group(2)) if m.group(2) else lo
            # `-p 0` is a common "no delay" idiom in ffuf examples, not a
            # request for TCP port 0.
            if lo == 0 and hi == 0:
                continue
            if not (1 <= lo <= 65535 and 1 <= hi <= 65535):
                errors.append(f"{skill}: port out of range {chunk}")
            elif lo > hi:
                errors.append(f"{skill}: reversed port range {chunk}")
    for top in TOP_PORTS.findall(text):
        n = int(top)
        if not 1 <= n <= 65535:
            errors.append(f"{skill}: --top-ports out of range {n}")
    return errors


def check_shell(skill: str, text: str) -> list[str]:
    failures: list[str] = []
    for language, body in CODE_BLOCK.findall(text):
        if not body.strip():
            continue
        with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False) as fh:
            fh.write(body)
            path = fh.name
        try:
            result = subprocess.run(
                ["bash", "-n", path],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if result.returncode != 0:
                first = (body.strip().splitlines() or ["<empty>"])[0][:80]
                failures.append(f"{skill} ({language}): {first}")
        finally:
            Path(path).unlink(missing_ok=True)
    return failures


def main() -> int:
    if not SKILLS.is_dir():
        print(f"missing skill directory: {SKILLS}", file=sys.stderr)
        return 2

    names = {p.name for p in SKILLS.iterdir() if p.is_dir()}
    known = names | CORE_SKILLS
    errors: list[str] = []
    warnings: list[str] = []
    shell_failures: list[str] = []

    for directory in sorted(p for p in SKILLS.iterdir() if p.is_dir()):
        skill_md = directory / "SKILL.md"
        if not skill_md.is_file():
            errors.append(f"{directory.name}: missing SKILL.md")
            continue
        text = skill_md.read_text(encoding="utf-8")
        meta, related = frontmatter(text)
        if meta.get("name") != directory.name:
            errors.append(
                f"{directory.name}: frontmatter name is {meta.get('name')!r}"
            )
        description = meta.get("description", "")
        if not description:
            errors.append(f"{directory.name}: missing description")
        elif len(description) > 300:
            warnings.append(
                f"{directory.name}: description is {len(description)} chars (cap 300)"
            )
        for section in REQUIRED:
            if not re.search(rf"^## {re.escape(section)}\s*$", text, re.MULTILINE):
                warnings.append(f"{directory.name}: missing section {section!r}")
        for token in FORBIDDEN:
            if token in text:
                errors.append(f"{directory.name}: contains engagement data {token!r}")
        errors.extend(check_ports(directory.name, text))
        shell_failures.extend(check_shell(directory.name, text))
        for ref in related:
            if ref not in known:
                warnings.append(
                    f"{directory.name}: related skill {ref!r} is not embedded"
                )

    print(f"Audited {len(names)} ported skills.")
    if warnings:
        print(f"\nWarnings ({len(warnings)}):")
        for warning in warnings:
            print(f"  WARN  {warning}")
    if shell_failures:
        print(f"\nShell syntax failures ({len(shell_failures)}):")
        for failure in shell_failures:
            print(f"  FAIL  {failure}")
    if errors:
        print(f"\nErrors ({len(errors)}):")
        for error in errors:
            print(f"  ERROR {error}")
        return 1

    print(
        f"\nNo structural or leakage errors. "
        f"{len(shell_failures)} shell block(s) need review; "
        f"{len(warnings)} warning(s)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
