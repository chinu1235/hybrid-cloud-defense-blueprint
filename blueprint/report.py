"""Render docs/BLUEPRINT.md from the template plus the CSV data (single source of truth)."""
from __future__ import annotations

from collections import Counter
from pathlib import Path

from .model import Blueprint, Rule, rating
from .validate import policy_test_results


def md_table(headers: list[str], rows: list[list[str]]) -> str:
    esc = lambda cell: str(cell).replace("|", "\\|").replace("\n", " ")
    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    lines += ["| " + " | ".join(esc(c) for c in row) + " |" for row in rows]
    return "\n".join(lines)


def _endpoint(zones: tuple[str, ...], addresses: tuple[str, ...]) -> str:
    zone_text = "any zone" if zones == ("ANY",) else " + ".join(zones)
    return zone_text if addresses == ("any",) else f"{zone_text} ({', '.join(addresses)})"


def _service(rule: Rule) -> str:
    return rule.protocol if rule.ports == "any" else f"{rule.protocol}/{rule.ports}"


def zones_table(bp: Blueprint) -> str:
    rows = [[z.zone_id, z.name, str(z.cidr), z.location, z.trust_level, z.description] for z in bp.zones.values()]
    return md_table(["Zone", "Name", "CIDR", "Location", "Trust (0-5)", "Contents"], rows)


def boundary_overview(bp: Blueprint) -> str:
    rows = [[b.boundary_id, b.name, b.enforcement_point, len(bp.rules_for(b.boundary_id)), b.description]
            for b in bp.boundaries.values()]
    return md_table(["ID", "Trust boundary", "Enforced by", "Rules", "Purpose"], rows)


def firewall_rules(bp: Blueprint) -> str:
    sections = []
    for boundary in bp.boundaries.values():
        rows = [[r.rule_id, r.name, _endpoint(r.src_zones, r.src), _endpoint(r.dst_zones, r.dst),
                 _service(r), r.action.upper(), r.inspection] for r in bp.rules_for(boundary.boundary_id)]
        sections.append(f"#### {boundary.boundary_id}: {boundary.name}\n\n*Enforced by:* {boundary.enforcement_point}. "
                        f"{boundary.description}\n\n"
                        + md_table(["ID", "Rule", "Source", "Destination", "Service", "Action",
                                    "Stateful / application-layer inspection"], rows))
    return "\n\n".join(sections)


def ids_table(bp: Blueprint) -> str:
    rows = [[s.sensor_id, s.location, f"{s.sensor_type} ({s.mode})", s.traffic_visibility, s.justification,
             s.failure_mode, s.tooling] for s in bp.sensors]
    return md_table(["ID", "Placement", "Type (mode)", "Sees", "Why here", "Failure mode", "Tooling"], rows)


def controls_table(bp: Blueprint) -> str:
    rows = [[c.control_id, c.layer, c.name, c.control_type, c.description] for c in bp.controls.values()]
    return md_table(["ID", "Layer", "Control", "Type", "What it does"], rows)


def risk_table(bp: Blueprint) -> str:
    ordered = sorted(bp.risks, key=lambda r: r.score, reverse=True)
    rows = [[r.risk_id, r.threat, r.attack_path, r.likelihood, r.impact, f"{r.score} ({r.rating})",
             ", ".join(r.controls), f"{r.residual_score} ({r.residual_rating})"] for r in ordered]
    return md_table(["ID", "Threat", "Attack path", "L", "I", "Inherent risk", "Mitigating controls", "Residual risk"], rows)


def risk_summary(bp: Blueprint) -> str:
    inherent = Counter(r.rating for r in bp.risks)
    residual = Counter(r.residual_rating for r in bp.risks)
    levels = ["Critical", "High", "Medium", "Low"]
    rows = [[lvl, inherent.get(lvl, 0), residual.get(lvl, 0)] for lvl in levels]
    return md_table(["Rating", "Threats before controls", "Threats after controls"], rows)


def policy_tests(bp: Blueprint) -> str:
    rows = []
    for scenario, (ok, _) in zip(bp.scenarios, policy_test_results(bp)):
        rows.append([scenario.description, f"{scenario.src_ip} -> {scenario.dst_ip}",
                     f"{scenario.protocol}/{scenario.port}", scenario.expected.upper(), scenario.expected_rule,
                     "PASS" if ok else "FAIL"])
    return md_table(["Scenario", "Flow", "Service", "Expected", "Rule", "Result"], rows)


def render_report(bp: Blueprint, template: Path | str, output: Path | str) -> Path:
    text = Path(template).read_text(encoding="utf-8")
    values = {
        "ZONES_TABLE": zones_table(bp), "BOUNDARY_OVERVIEW": boundary_overview(bp),
        "FIREWALL_RULES": firewall_rules(bp), "IDS_TABLE": ids_table(bp), "CONTROLS_TABLE": controls_table(bp),
        "RISK_TABLE": risk_table(bp), "RISK_SUMMARY": risk_summary(bp), "POLICY_TESTS": policy_tests(bp),
        "N_RULES": str(len(bp.rules)), "N_RISKS": str(len(bp.risks)), "N_SENSORS": str(len(bp.sensors)),
        "N_CONTROLS": str(len(bp.controls)), "N_SCENARIOS": str(len(bp.scenarios)),
        "B4_ALLOWED_FLOWS": str(sum(1 for r in bp.rules_for("B4") if r.action == "allow")),
    }
    for key, value in values.items():
        text = text.replace("{{" + key + "}}", value)
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(text, encoding="utf-8")
    return output
