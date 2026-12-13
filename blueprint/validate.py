"""Consistency checks that keep the blueprint data trustworthy."""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass

from .model import (LIKELIHOOD_IMPACT_RANGE, Blueprint, Rule, boundary_for, evaluate)

ALLOWED_PROTOCOLS = {"any", "tcp", "udp", "tcp/udp", "udp/esp", "icmp"}


@dataclass(frozen=True)
class Issue:
    level: str          # error | warning
    message: str


def _check_rule_fields(rule: Rule, bp: Blueprint, issues: list[Issue]) -> None:
    add = lambda msg: issues.append(Issue("error", f"{rule.rule_id}: {msg}"))
    if rule.boundary not in bp.boundaries:
        add(f"unknown boundary {rule.boundary}")
    if rule.action not in ("allow", "deny"):
        add(f"action must be allow or deny, got '{rule.action}'")
    if rule.protocol not in ALLOWED_PROTOCOLS:
        add(f"unsupported protocol '{rule.protocol}'")
    if rule.control_id not in bp.controls:
        add(f"references unknown control {rule.control_id}")
    if rule.log != "yes":
        add("every rule must be logged")
    if rule.action == "allow" and not rule.inspection.lower().startswith("stateful"):
        add("allow rules must state stateful inspection first")
    if rule.action == "allow" and rule.src == ("any",) and rule.dst == ("any",) and rule.ports == "any":
        add("allow rule is any-any-any (overly permissive)")


def _check_zones_and_addresses(rule: Rule, bp: Blueprint, issues: list[Issue]) -> None:
    for side, zones, addresses in (("source", rule.src_zones, rule.src), ("destination", rule.dst_zones, rule.dst)):
        unknown = [z for z in zones if z != "ANY" and z not in bp.zones]
        if unknown:
            issues.append(Issue("error", f"{rule.rule_id}: unknown {side} zone(s) {unknown}"))
            continue
        if addresses == ("any",) or "ANY" in zones:
            continue
        nets = [bp.zones[z].cidr for z in zones]
        for entry in addresses:
            try:
                net = ipaddress.ip_network(entry, strict=False)
            except ValueError:
                issues.append(Issue("error", f"{rule.rule_id}: bad {side} address '{entry}'"))
                continue
            if not any(net.subnet_of(zone_net) for zone_net in nets):
                issues.append(Issue("error", f"{rule.rule_id}: {side} address {entry} is outside zone(s) {list(zones)}"))


def _check_boundary_assignment(rule: Rule, issues: list[Issue]) -> None:
    if "ANY" in rule.src_zones or "ANY" in rule.dst_zones:
        return
    for src in rule.src_zones:
        for dst in rule.dst_zones:
            expected = boundary_for(src, dst)
            if expected != rule.boundary:
                issues.append(Issue("error", f"{rule.rule_id}: {src}->{dst} crosses {expected}, not {rule.boundary}"))


def _check_boundaries(bp: Blueprint, issues: list[Issue]) -> None:
    ids = [r.rule_id for r in bp.rules]
    for dup in {i for i in ids if ids.count(i) > 1}:
        issues.append(Issue("error", f"duplicate rule id {dup}"))
    for boundary_id in bp.boundaries:
        rules = bp.rules_for(boundary_id)
        if not rules:
            issues.append(Issue("error", f"{boundary_id}: no firewall rules defined"))
        elif not rules[-1].is_default_deny:
            issues.append(Issue("error", f"{boundary_id}: last rule must be a default deny (any/any/any)"))
        if any(r.is_default_deny for r in rules[:-1]):
            issues.append(Issue("error", f"{boundary_id}: default deny appears before the end and shadows later rules"))


def _check_risks_and_controls(bp: Blueprint, issues: list[Issue]) -> None:
    if len(bp.risks) < 5:
        issues.append(Issue("error", f"risk table needs at least 5 threats, has {len(bp.risks)}"))
    used = set()
    for risk in bp.risks:
        used.update(risk.controls)
        for value in (risk.likelihood, risk.impact, risk.residual_likelihood, risk.residual_impact):
            if value not in LIKELIHOOD_IMPACT_RANGE:
                issues.append(Issue("error", f"{risk.risk_id}: likelihood/impact must be 1-5"))
        missing = [c for c in risk.controls if c not in bp.controls]
        if missing:
            issues.append(Issue("error", f"{risk.risk_id}: unknown controls {missing}"))
        if len(risk.controls) < 2:
            issues.append(Issue("warning", f"{risk.risk_id}: only one control (not layered)"))
        if risk.residual_score > risk.score:
            issues.append(Issue("error", f"{risk.risk_id}: residual risk is higher than inherent risk"))
    for control_id in sorted(set(bp.controls) - used - {r.control_id for r in bp.rules}):
        issues.append(Issue("warning", f"control {control_id} is not referenced by any risk or rule"))
    layers = {c.layer for c in bp.controls.values()}
    for needed in ("Firewall", "IDS/IPS", "Malware"):
        if needed not in layers:
            issues.append(Issue("error", f"no controls for required layer '{needed}'"))


def _check_topology(bp: Blueprint, issues: list[Issue]) -> None:
    locations = {z.location for z in bp.zones.values()}
    if "cloud" not in locations:
        issues.append(Issue("error", "topology needs a cloud VPC zone"))
    if "DMZ" not in bp.zones:
        issues.append(Issue("error", "topology needs a DMZ zone"))
    if sum(1 for z in bp.zones.values() if z.location == "on-prem" and z.zone_id not in ("DMZ", "FW_SELF")) < 2:
        issues.append(Issue("error", "topology needs at least two internal subnets"))


def policy_test_results(bp: Blueprint) -> list[tuple[bool, str]]:
    """Run every scenario in test_scenarios.csv; returns (passed, description-of-outcome) pairs."""
    results = []
    for s in bp.scenarios:
        decision = evaluate(bp, s.src_ip, s.dst_ip, s.protocol, s.port)
        action = "allow" if decision.allowed else "deny"
        rule_id = decision.rule.rule_id if decision.rule else "implicit-deny"
        ok = action == s.expected and rule_id == s.expected_rule
        detail = f"{s.description}: {action.upper()} by {rule_id}"
        if not ok:
            detail += f" (expected {s.expected.upper()} by {s.expected_rule})"
        results.append((ok, detail))
    return results


def validate(bp: Blueprint) -> list[Issue]:
    issues: list[Issue] = []
    _check_topology(bp, issues)
    _check_boundaries(bp, issues)
    for rule in bp.rules:
        _check_rule_fields(rule, bp, issues)
        _check_zones_and_addresses(rule, bp, issues)
        _check_boundary_assignment(rule, issues)
    _check_risks_and_controls(bp, issues)
    issues += [Issue("error", f"policy test failed - {detail}") for ok, detail in policy_test_results(bp) if not ok]
    return issues
