#!/usr/bin/env python3
"""Audit the embedded skill library for structure, leakage, ports, and shell syntax.

Run from the repository root:

    python3 scripts/validate_skills.py
    python3 scripts/validate_skills.py --verbose
"""

from __future__ import annotations

import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "crates/lantern-skills/assets"
SKILLS = ASSETS / "library/skills"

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
            continue
        for chunk in re.split(r"[,\s]+", raw):
            if not chunk or chunk == "-":
                continue
            m = re.fullmatch(r"(\d+)(?:-(\d+))?", chunk)
            if not m:
                continue
            lo = int(m.group(1))
            hi = int(m.group(2)) if m.group(2) else lo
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


def check_leakage(skill: str, text: str) -> list[str]:
    errors: list[str] = []
    for token in FORBIDDEN:
        if token in text:
            errors.append(f"{skill}: contains engagement data {token!r}")
    return errors


def main() -> int:
    verbose = "--verbose" in sys.argv[1:] or "-v" in sys.argv[1:]
    if not SKILLS.is_dir():
        print(f"missing skill directory: {SKILLS}", file=sys.stderr)
        return 2

    names = {p.name for p in SKILLS.iterdir() if p.is_dir()}
    known = names | CORE_SKILLS
    errors: list[str] = []
    shell_failures: list[str] = []
    section_warnings: list[str] = []
    related_warnings: list[str] = []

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
        if "## Lantern Tool Mapping" in text:
            for section in REQUIRED:
                if not re.search(rf"^## {re.escape(section)}\s*$", text, re.MULTILINE):
                    section_warnings.append(
                        f"{directory.name}: missing section {section!r}"
                    )
        errors.extend(check_leakage(directory.name, text))
        errors.extend(check_ports(directory.name, text))
        shell_failures.extend(check_shell(directory.name, text))
        for ref in related:
            if ref not in known:
                related_warnings.append(
                    f"{directory.name}: related skill {ref!r} is not embedded"
                )

    core_dirs = sorted(
        p for p in ASSETS.iterdir() if p.is_dir() and p.name not in {"library"}
    )
    core_checked = 0
    for directory in core_dirs:
        skill_md = directory / "SKILL.md"
        if not skill_md.is_file():
            continue
        core_checked += 1
        text = skill_md.read_text(encoding="utf-8")
        errors.extend(check_leakage(directory.name, text))
        errors.extend(check_ports(directory.name, text))
        shell_failures.extend(check_shell(directory.name, text))

    warnings = section_warnings + related_warnings
    print(f"Audited {len(names)} library skills and {core_checked} core skills.")
    if shell_failures:
        print(f"\nShell syntax failures ({len(shell_failures)}):")
        for failure in shell_failures:
            print(f"  FAIL  {failure}")
    if errors:
        print(f"\nErrors ({len(errors)}):")
        for error in errors:
            print(f"  ERROR {error}")
    if warnings:
        print(f"\nWarnings ({len(warnings)}):")
        if verbose:
            for warning in warnings:
                print(f"  WARN  {warning}")
        else:
            if section_warnings:
                print(f"  WARN  {len(section_warnings)} missing required section(s)")
            if related_warnings:
                print(f"  WARN  {len(related_warnings)} unknown related skill reference(s)")
            print("  Use --verbose to list every warning.")
    if errors or shell_failures:
        return 1
    print(
        f"\nNo structural, leakage, port, or shell errors. "
        f"{len(warnings)} warning(s)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
