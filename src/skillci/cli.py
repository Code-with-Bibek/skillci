"""skillci CLI: text / JSON / SARIF output, CI exit codes.

Exit 0 = clean (warnings allowed unless --strict), 1 = errors found,
2 = usage error / nothing to lint (fail closed, never a silent pass).
"""
from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .core import run

RULE_HELP = {
    "frontmatter": "SKILL.md must start with parseable YAML frontmatter",
    "name": "frontmatter name is required and kebab-case",
    "description": "description is the trigger text; required, 20-1024 chars",
    "broken-ref": "referenced local file must exist",
    "ref-escape": "references must stay inside the skills root",
    "duplicate-name": "skill names must be unique in a collection",
    "trigger-collision": "descriptions must be distinguishable",
    "budget": "skill size is context budget",
    "secret": "no secret-shaped values in skill text",
}


def to_sarif(findings):
    rules = sorted({f.rule for f in findings})
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "skillci", "version": __version__,
                                "informationUri": "https://github.com/Code-with-Bibek/skillci",
                                "rules": [{"id": r, "shortDescription":
                                           {"text": RULE_HELP.get(r, r)}} for r in rules]}},
            "results": [{
                "ruleId": f.rule,
                "level": {"error": "error", "warning": "warning", "info": "note"}[f.severity],
                "message": {"text": f.message},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": f.path},
                    "region": {"startLine": max(f.line, 1)}}}],
            } for f in findings],
        }],
    }


def main(argv=None):
    ap = argparse.ArgumentParser(prog="skillci",
                                 description="Deterministic offline linter for agent SKILL.md files.")
    ap.add_argument("paths", nargs="+", help="skill files or directories containing SKILL.md")
    ap.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    ap.add_argument("--strict", action="store_true", help="warnings also fail")
    ap.add_argument("--version", action="version", version=f"skillci {__version__}")
    args = ap.parse_args(argv)

    skills, findings = run(args.paths)
    if not skills:
        print("skillci: no SKILL.md files found (failing closed)", file=sys.stderr)
        return 2
    errors = sum(1 for f in findings if f.severity == "error")
    warnings = sum(1 for f in findings if f.severity == "warning")

    if args.format == "json":
        print(json.dumps({"skills": len(skills), "errors": errors, "warnings": warnings,
                          "findings": [f.to_dict() for f in findings]}, indent=2))
    elif args.format == "sarif":
        print(json.dumps(to_sarif(findings), indent=2))
    else:
        for f in findings:
            print(f"{f.path}:{f.line}: {f.severity} [{f.rule}] {f.message}")
        print(f"\nskillci: {len(skills)} skill(s), {errors} error(s), {warnings} warning(s)")
    if errors or (args.strict and warnings):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
