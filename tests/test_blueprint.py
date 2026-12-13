"""Run with:  pytest -q"""
import xml.etree.ElementTree as ET
from dataclasses import replace

import pytest

from blueprint.diagram import write_drawio
from blueprint.model import Risk, boundary_for, evaluate, load_blueprint, rating, zone_of
from blueprint.report import md_table, render_report
from blueprint.validate import policy_test_results, validate
from pathlib import Path


@pytest.fixture
def bp():
    return load_blueprint()


def test_shipped_data_is_consistent(bp):
    errors = [i for i in validate(bp) if i.level == "error"]
    assert errors == []


def test_requirements_are_met(bp):
    assert any(z.zone_id == "DMZ" for z in bp.zones.values())
    assert sum(1 for z in bp.zones.values() if z.location == "on-prem" and z.zone_id not in ("DMZ", "FW_SELF")) >= 2
    assert any(z.location == "cloud" for z in bp.zones.values())
    assert len(bp.risks) >= 5
    assert {s.sensor_type.split()[0] for s in bp.sensors} >= {"Network", "Host"}
    assert any("stateful" in r.inspection.lower() for r in bp.rules)
    assert any("app-id" in r.inspection.lower() or "waf" in r.inspection.lower() for r in bp.rules)


def test_all_policy_scenarios_pass(bp):
    failures = [detail for ok, detail in policy_test_results(bp) if not ok]
    assert failures == []


@pytest.mark.parametrize("src,dst,expected", [
    ("INTERNET", "DMZ", "B1"), ("DMZ", "APP", "B2"), ("USER", "DB", "B3"),
    ("CLOUD_APP", "DB", "B4"), ("INTERNET", "FW_SELF", "B4"), ("MGMT", "CLOUD_SEC", "B4"),
    ("INTERNET", "CLOUD_PUB", "B5"), ("CLOUD_APP", "CLOUD_DATA", "B6"), ("DMZ", "MGMT", "B7"),
])
def test_boundary_selection(src, dst, expected):
    assert boundary_for(src, dst) == expected


def test_zone_lookup_uses_most_specific_cidr(bp):
    assert zone_of("192.0.2.10", bp.zones) == "FW_SELF"
    assert zone_of("10.10.30.40", bp.zones) == "APP"
    assert zone_of("8.8.8.8", bp.zones) == "INTERNET"


def test_unlisted_flow_hits_default_deny(bp):
    decision = evaluate(bp, "198.51.100.7", "10.10.10.10", "tcp", 22)
    assert not decision.allowed and decision.rule.rule_id == "FW-110"


def test_validator_catches_broken_data(bp):
    broken_rule = replace(bp.rules[0], src=("any",), dst=("any",), ports="any", action="allow")
    bp.rules[0] = broken_rule
    messages = " ".join(i.message for i in validate(bp))
    assert "overly permissive" in messages

    bp2 = load_blueprint()
    bp2.rules = [r for r in bp2.rules if r.rule_id != "FW-110"]
    assert any("default deny" in i.message for i in validate(bp2))

    bp3 = load_blueprint()
    bp3.risks[0] = replace(bp3.risks[0], controls=("C-NOPE",))
    assert any("unknown controls" in i.message for i in validate(bp3))


def test_risk_scoring():
    risk = Risk("R", "t", "p", 4, 5, ("C-FW-01", "C-IDS-01"), 2, 3)
    assert (risk.score, risk.rating, risk.residual_score, risk.residual_rating) == (20, "Critical", 6, "Medium")
    assert [rating(s) for s in (1, 5, 6, 11, 12, 19, 20, 25)] == ["Low", "Low", "Medium", "Medium", "High", "High", "Critical", "Critical"]


def test_drawio_file_is_valid_xml(tmp_path):
    path = write_drawio(tmp_path / "t.drawio")
    root = ET.parse(path).getroot()
    ids = {c.get("id") for c in root.iter("mxCell")}
    for cell in root.iter("mxCell"):
        for end in ("source", "target"):
            if cell.get(end):
                assert cell.get(end) in ids           # every edge connects two existing shapes
    assert len(ids) > 40


def test_report_renders_without_placeholders(bp, tmp_path):
    out = render_report(bp, Path(__file__).resolve().parents[1] / "docs" / "blueprint.template.md", tmp_path / "B.md")
    text = out.read_text(encoding="utf-8")
    assert "{{" not in text and "FW-401" in text and "R01" in text and "IDS-09" in text


def test_md_table_escapes_pipes():
    assert "a\\|b" in md_table(["h"], [["a|b"]])
