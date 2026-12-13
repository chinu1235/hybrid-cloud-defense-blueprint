"""Command-line entry point.

    python build.py all         validate, draw the diagram, render docs/BLUEPRINT.md
    python build.py validate    consistency checks + firewall policy test suite
    python build.py diagram     diagrams/topology.drawio and topology.png
    python build.py docs        docs/BLUEPRINT.md
    python build.py simulate --src 10.10.20.15 --dst 10.10.50.10 --proto tcp --port 1433
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from blueprint.diagram import write_drawio, write_png
from blueprint.model import evaluate, load_blueprint
from blueprint.report import render_report
from blueprint.validate import policy_test_results, validate

ROOT = Path(__file__).resolve().parent


def cmd_validate(bp) -> int:
    issues = validate(bp)
    for issue in issues:
        print(f"[{issue.level.upper()}] {issue.message}")
    results = policy_test_results(bp)
    passed = sum(ok for ok, _ in results)
    errors = sum(1 for i in issues if i.level == "error")
    print(f"Rules: {len(bp.rules)} | risks: {len(bp.risks)} | IDS sensors: {len(bp.sensors)} | controls: {len(bp.controls)}")
    print(f"Policy tests: {passed}/{len(results)} passed | errors: {errors} | warnings: {len(issues) - errors}")
    return 1 if errors else 0


def cmd_diagram(_bp) -> int:
    print("Wrote", write_drawio(ROOT / "diagrams" / "topology.drawio"))
    print("Wrote", write_png(ROOT / "diagrams" / "topology.png"))
    return 0


def cmd_docs(bp) -> int:
    print("Wrote", render_report(bp, ROOT / "docs" / "blueprint.template.md", ROOT / "docs" / "BLUEPRINT.md"))
    return 0


def cmd_simulate(bp, args) -> int:
    if not args.src:
        for ok, detail in policy_test_results(bp):
            print(("PASS  " if ok else "FAIL  ") + detail)
        return 0
    d = evaluate(bp, args.src, args.dst, args.proto, args.port)
    print(f"{args.src} ({d.src_zone}) -> {args.dst} ({d.dst_zone}) {args.proto}/{args.port}")
    print(f"Boundary: {d.boundary} - {bp.boundaries[d.boundary].enforcement_point}")
    print(f"Decision: {'ALLOW' if d.allowed else 'DENY'}" + (f" by {d.rule.rule_id} ({d.rule.name})" if d.rule else " (implicit)"))
    if d.rule:
        print(f"Inspection: {d.rule.inspection}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Hybrid cloud defense blueprint tools")
    parser.add_argument("command", choices=["all", "validate", "diagram", "docs", "simulate"])
    parser.add_argument("--src")
    parser.add_argument("--dst")
    parser.add_argument("--proto", default="tcp")
    parser.add_argument("--port", type=int, default=0)
    args = parser.parse_args(argv)
    bp = load_blueprint()

    if args.command == "simulate":
        return cmd_simulate(bp, args)
    if args.command == "validate":
        return cmd_validate(bp)
    if args.command == "diagram":
        return cmd_diagram(bp)
    if args.command == "docs":
        return cmd_docs(bp)
    status = cmd_validate(bp)               # "all": stop before writing outputs if the data is inconsistent
    if status == 0:
        cmd_diagram(bp)
        cmd_docs(bp)
    return status


if __name__ == "__main__":
    sys.exit(main())
