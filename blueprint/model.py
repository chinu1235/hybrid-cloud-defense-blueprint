"""Data model: load the blueprint CSV files and evaluate traffic against the firewall policy."""
from __future__ import annotations

import csv
import ipaddress
from dataclasses import dataclass
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent.parent / "data"

CLOUD_ZONES = frozenset({"CLOUD_PUB", "CLOUD_APP", "CLOUD_DATA", "CLOUD_SEC"})
LIKELIHOOD_IMPACT_RANGE = range(1, 6)


# ---------------------------------------------------------------------------
# Records
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Zone:
    zone_id: str
    name: str
    cidr: ipaddress.IPv4Network
    location: str
    trust_level: int
    description: str


@dataclass(frozen=True)
class Boundary:
    boundary_id: str
    name: str
    enforcement_point: str
    description: str


@dataclass(frozen=True)
class Rule:
    rule_id: str
    boundary: str
    name: str
    src_zones: tuple[str, ...]
    src: tuple[str, ...]
    dst_zones: tuple[str, ...]
    dst: tuple[str, ...]
    protocol: str
    ports: str
    action: str
    inspection: str
    log: str
    control_id: str
    rationale: str

    @property
    def is_default_deny(self) -> bool:
        return (self.action == "deny" and self.src_zones == ("ANY",) and self.dst_zones == ("ANY",)
                and self.src == ("any",) and self.dst == ("any",)
                and self.protocol == "any" and self.ports == "any")


@dataclass(frozen=True)
class Control:
    control_id: str
    layer: str
    name: str
    control_type: str
    description: str


@dataclass(frozen=True)
class IdsSensor:
    sensor_id: str
    location: str
    sensor_type: str
    mode: str
    traffic_visibility: str
    justification: str
    failure_mode: str
    tooling: str


@dataclass(frozen=True)
class Risk:
    risk_id: str
    threat: str
    attack_path: str
    likelihood: int
    impact: int
    controls: tuple[str, ...]
    residual_likelihood: int
    residual_impact: int

    @property
    def score(self) -> int:
        return self.likelihood * self.impact

    @property
    def residual_score(self) -> int:
        return self.residual_likelihood * self.residual_impact

    @property
    def rating(self) -> str:
        return rating(self.score)

    @property
    def residual_rating(self) -> str:
        return rating(self.residual_score)


@dataclass(frozen=True)
class Scenario:
    description: str
    src_ip: str
    dst_ip: str
    protocol: str
    port: int
    expected: str
    expected_rule: str


@dataclass(frozen=True)
class Decision:
    allowed: bool
    rule: Rule | None
    boundary: str
    src_zone: str
    dst_zone: str


def rating(score: int) -> str:
    """Qualitative rating of a likelihood x impact score (1-25)."""
    if score >= 20:
        return "Critical"
    if score >= 12:
        return "High"
    if score >= 6:
        return "Medium"
    return "Low"


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------
def _read(name: str, data_dir: Path) -> list[dict[str, str]]:
    with open(data_dir / name, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def _split(value: str, sep: str) -> tuple[str, ...]:
    return tuple(part.strip() for part in value.split(sep) if part.strip())


@dataclass
class Blueprint:
    zones: dict[str, Zone]
    boundaries: dict[str, Boundary]
    rules: list[Rule]
    sensors: list[IdsSensor]
    controls: dict[str, Control]
    risks: list[Risk]
    scenarios: list[Scenario]

    def rules_for(self, boundary_id: str) -> list[Rule]:
        return [r for r in self.rules if r.boundary == boundary_id]


def load_blueprint(data_dir: Path | str = DATA_DIR) -> Blueprint:
    data_dir = Path(data_dir)
    zones = {r["zone_id"]: Zone(r["zone_id"], r["name"], ipaddress.ip_network(r["cidr"]), r["location"],
                                int(r["trust_level"]), r["description"]) for r in _read("zones.csv", data_dir)}
    boundaries = {r["boundary_id"]: Boundary(**r) for r in _read("boundaries.csv", data_dir)}
    rules = [Rule(r["rule_id"], r["boundary"], r["name"], _split(r["src_zones"], "|"), _split(r["src"], ","),
                  _split(r["dst_zones"], "|"), _split(r["dst"], ","), r["protocol"], r["ports"], r["action"],
                  r["inspection"], r["log"], r["control_id"], r["rationale"])
             for r in _read("firewall_rules.csv", data_dir)]
    sensors = [IdsSensor(**r) for r in _read("ids_placement.csv", data_dir)]
    controls = {r["control_id"]: Control(**r) for r in _read("controls.csv", data_dir)}
    risks = [Risk(r["risk_id"], r["threat"], r["attack_path"], int(r["likelihood"]), int(r["impact"]),
                  _split(r["controls"], ";"), int(r["residual_likelihood"]), int(r["residual_impact"]))
             for r in _read("risks.csv", data_dir)]
    scenarios = [Scenario(r["scenario"], r["src_ip"], r["dst_ip"], r["protocol"], int(r["port"]),
                          r["expected"], r["expected_rule"]) for r in _read("test_scenarios.csv", data_dir)]
    return Blueprint(zones, boundaries, rules, sensors, controls, risks, scenarios)


# ---------------------------------------------------------------------------
# Policy evaluation
# ---------------------------------------------------------------------------
def boundary_for(src_zone: str, dst_zone: str) -> str:
    """Which trust boundary does a flow between two zones cross? (first matching rule wins)"""
    pair = {src_zone, dst_zone}
    clouds = {z for z in pair if z in CLOUD_ZONES}
    if "FW_SELF" in pair:
        return "B4"                                  # VPN termination on the perimeter firewall
    if len(clouds) == 2 or (len(clouds) == 1 and len(pair) == 1):
        return "B6"                                  # inside the VPC
    if clouds and "INTERNET" in pair:
        return "B5"                                  # VPC <-> Internet
    if clouds:
        return "B4"                                  # VPC <-> on-premises
    if "INTERNET" in pair:
        return "B1"
    if "MGMT" in pair:
        return "B7"
    if "DMZ" in pair:
        return "B2"
    return "B3"


def zone_of(ip: str, zones: dict[str, Zone]) -> str:
    """Zone with the most specific CIDR containing the address (INTERNET catches the rest)."""
    address = ipaddress.ip_address(ip)
    matches = [z for z in zones.values() if address in z.cidr]
    return max(matches, key=lambda z: z.cidr.prefixlen).zone_id if matches else "INTERNET"


def _address_matches(entries: tuple[str, ...], ip: str) -> bool:
    if entries == ("any",):
        return True
    address = ipaddress.ip_address(ip)
    return any(address in ipaddress.ip_network(e, strict=False) for e in entries)


def _port_matches(spec: str, port: int) -> bool:
    return spec == "any" or port in {int(p) for p in spec.split(",")}


def _protocol_matches(spec: str, protocol: str) -> bool:
    return spec == "any" or protocol in spec.split("/")


def rule_matches(rule: Rule, src_zone: str, dst_zone: str, src_ip: str, dst_ip: str,
                 protocol: str, port: int) -> bool:
    return (("ANY" in rule.src_zones or src_zone in rule.src_zones)
            and ("ANY" in rule.dst_zones or dst_zone in rule.dst_zones)
            and _address_matches(rule.src, src_ip) and _address_matches(rule.dst, dst_ip)
            and _protocol_matches(rule.protocol, protocol) and _port_matches(rule.ports, port))


def evaluate(bp: Blueprint, src_ip: str, dst_ip: str, protocol: str, port: int) -> Decision:
    """First-match evaluation of one flow, exactly as a stateful firewall would process a new connection."""
    src_zone, dst_zone = zone_of(src_ip, bp.zones), zone_of(dst_ip, bp.zones)
    boundary = boundary_for(src_zone, dst_zone)
    for rule in bp.rules_for(boundary):
        if rule_matches(rule, src_zone, dst_zone, src_ip, dst_ip, protocol, port):
            return Decision(rule.action == "allow", rule, boundary, src_zone, dst_zone)
    return Decision(False, None, boundary, src_zone, dst_zone)     # implicit deny
