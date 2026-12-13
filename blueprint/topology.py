"""Single definition of the network diagram (used for both the draw.io file and the PNG)."""
from __future__ import annotations

from dataclasses import dataclass, field

CANVAS = (1800, 1040)

# (fill, stroke) per visual style
STYLES = {
    "internet": ("#eeeeee", "#666666"),
    "site": ("#ffffff", "#999999"),
    "dmz": ("#ffe6cc", "#d79b00"),
    "internal": ("#dae8fc", "#6c8ebf"),
    "mgmt": ("#e1d5e7", "#9673a6"),
    "cloud": ("#d5e8d4", "#82b366"),
    "host": ("#ffffff", "#333333"),
    "firewall": ("#f8cecc", "#b85450"),
    "sensor": ("#fff2cc", "#d6b656"),
}


@dataclass(frozen=True)
class Box:
    id: str
    label: str
    x: int
    y: int
    w: int
    h: int
    style: str
    container: bool = False     # zone/site boxes: label at the top-left, drawn behind nodes


@dataclass(frozen=True)
class Edge:
    id: str
    src: str
    dst: str
    label: str
    waypoints: tuple[tuple[int, int], ...] = ()
    dashed: bool = False
    thick: bool = False


def _c(id, label, x, y, w, h, style):
    return Box(id, label, x, y, w, h, style, container=True)


def _n(id, label, x, y, w, h, style="host"):
    return Box(id, label, x, y, w, h, style)


BOXES: list[Box] = [
    # ---- containers (zones)
    _c("z_onprem", "ON-PREMISES DATA CENTER  10.10.0.0/16", 200, 50, 1060, 930, "site"),
    _c("z_dmz", "DMZ  10.10.10.0/24  (trust 1)", 380, 90, 260, 430, "dmz"),
    _c("z_user", "USER LAN  10.10.20.0/24", 880, 90, 330, 130, "internal"),
    _c("z_app", "APPLICATION  10.10.30.0/24", 880, 240, 330, 160, "internal"),
    _c("z_core", "CORE SERVICES  10.10.40.0/24", 880, 420, 330, 100, "internal"),
    _c("z_db", "DATABASE  10.10.50.0/24", 880, 540, 330, 110, "internal"),
    _c("z_mgmt", "MANAGEMENT / SECURITY TOOLS  10.10.90.0/24  (trust 5)", 380, 670, 830, 290, "mgmt"),
    _c("z_cloud", "CLOUD VPC  10.20.0.0/16  (AWS)", 1340, 50, 440, 940, "site"),
    _c("z_cpub", "PUBLIC SUBNET  10.20.1.0/24", 1360, 80, 400, 160, "cloud"),
    _c("z_capp", "APP SUBNET  10.20.10.0/24", 1360, 260, 400, 120, "cloud"),
    _c("z_cdata", "DATA SUBNET  10.20.20.0/24", 1360, 400, 400, 100, "cloud"),
    _c("z_csec", "SECURITY TOOLING  10.20.90.0/24", 1360, 520, 400, 240, "cloud"),
    # ---- Internet and perimeter
    _n("inet", "INTERNET\n(customers, attackers,\npartners)", 20, 265, 150, 80, "internet"),
    _n("ngfw", "Perimeter NGFW\npair (HA)\nstateful + App-ID\ninline IPS", 210, 260, 140, 90, "firewall"),
    # ---- DMZ
    _n("rp", "Reverse proxy + WAF\n10.10.10.10", 400, 125, 220, 50),
    _n("mg", "Mail gateway  10.10.10.20\nAV + anti-spam + DMARC", 400, 190, 220, 50),
    _n("dns", "Authoritative DNS\n10.10.10.30", 400, 255, 220, 50),
    _n("vpn", "Remote-access VPN + MFA\n10.10.10.40", 400, 320, 220, 50),
    _n("px", "Secure web proxy  10.10.10.50\nURL filter + TLS inspect", 400, 385, 220, 50),
    _n("nids_dmz", "NIDS sensor (TAP)", 400, 450, 220, 45, "sensor"),
    # ---- internal firewall
    _n("isfw", "Internal firewall\ncluster (ISFW)\nsegmentation +\ninline IPS", 670, 260, 150, 90, "firewall"),
    # ---- internal zones
    _n("ws", "Workstations  [EDR agent]", 900, 120, 290, 40),
    _n("nids_user", "NIDS sensor (SPAN)", 900, 170, 290, 35, "sensor"),
    _n("app", "App servers 10.10.30.32/28  [HIDS]", 900, 270, 290, 35),
    _n("mail", "Mail server .25", 900, 312, 140, 35),
    _n("file", "File server .30", 1050, 312, 140, 35),
    _n("nids_app", "NIDS sensor (TAP)", 900, 355, 290, 35, "sensor"),
    _n("dc", "AD DC .5 / DNS .10\n[HIDS]", 900, 450, 140, 40),
    _n("wsus", "WSUS .20", 1050, 450, 140, 40),
    _n("db", "SQL Server 10.10.50.10  [HIDS + DAM]", 900, 570, 290, 35),
    _n("nids_db", "NIDS sensor (TAP)", 900, 612, 290, 30, "sensor"),
    # ---- management zone
    _n("jump", "Jump host (MFA / PAM)\n10.10.90.5", 395, 710, 170, 55),
    _n("siem", "SIEM  10.10.90.10", 575, 710, 170, 55),
    _n("idsc", "IDS console  10.10.90.15", 755, 710, 170, 55),
    _n("edrc", "EDR / HIDS manager\n10.10.90.20", 935, 710, 170, 55),
    _n("sbx", "Malware sandbox\n10.10.90.30 (isolated)", 395, 800, 170, 60),
    _n("scan", "Vulnerability scanner\n10.10.90.40", 575, 800, 170, 60),
    _n("bak", "Immutable offline\nbackups", 755, 800, 170, 60),
    # ---- cloud
    _n("alb", "ALB + AWS WAF\n10.20.1.10", 1380, 115, 170, 50),
    _n("nat", "NAT gateway\n10.20.1.100", 1570, 115, 170, 50),
    _n("anf", "AWS Network Firewall (inline IPS, egress allow-list)", 1380, 180, 360, 45, "firewall"),
    _n("ec2", "App tier (EC2 / containers)  [HIDS agent]\nSG-to-SG rules only", 1380, 290, 360, 60),
    _n("rds", "RDS PostgreSQL  10.20.20.10\nno internet route", 1380, 435, 360, 50),
    _n("sensor", "Traffic-mirroring NIDS sensor  10.20.90.10", 1380, 555, 360, 45, "sensor"),
    _n("fwd", "Log forwarder  10.20.90.20", 1380, 610, 360, 45),
    _n("gd", "GuardDuty + VPC flow logs + CloudTrail", 1380, 665, 360, 55, "sensor"),
    _n("vgw", "Virtual private gateway\n(Site-to-Site VPN)  203.0.113.50", 1380, 790, 360, 60, "firewall"),
]

EDGES: list[Edge] = [
    Edge("e1", "inet", "ngfw", ""),
    Edge("e2", "ngfw", "z_dmz", "B1"),
    Edge("e3", "z_dmz", "isfw", "B2"),
    Edge("e4", "isfw", "z_user", "B3", ((850, 305), (850, 155))),
    Edge("e5", "isfw", "z_app", "", ((850, 305), (850, 320))),
    Edge("e6", "isfw", "z_core", "", ((850, 305), (850, 470))),
    Edge("e7", "isfw", "z_db", "", ((850, 305), (850, 595))),
    Edge("e8", "z_mgmt", "isfw", "B7: logs, agents, admin", ((750, 520),), dashed=True),
    Edge("e9", "inet", "alb", "B5: HTTPS 443 via AWS WAF", ((95, 8), (1465, 8))),
    Edge("e10", "nat", "inet", "B5: egress (allow-listed domains)", ((1655, 30), (60, 30)), dashed=True),
    Edge("e11", "alb", "ec2", "B6: 8443", ((1370, 140), (1370, 320))),
    Edge("e12", "ec2", "rds", "B6: 5432"),
    Edge("e13", "ec2", "sensor", "mirror", ((1750, 320), (1750, 577)), dashed=True),
    Edge("e14", "fwd", "z_mgmt", "B4: TLS syslog to SIEM", ((1300, 632), (1300, 800)), dashed=True),
    Edge("e15", "ngfw", "vgw", "B4: IPsec IKEv2 tunnel", ((285, 1010), (1560, 1010)), thick=True),
    Edge("e16", "z_app", "ec2", "B4: hybrid API 443 (inside tunnel)", dashed=True),
]

LEGEND: list[tuple[str, str]] = [
    ("firewall", "Firewall / inline IPS"),
    ("sensor", "IDS sensor / agent"),
    ("dmz", "DMZ (trust 1)"),
    ("internal", "Internal zone"),
    ("mgmt", "Management (trust 5)"),
    ("cloud", "Cloud subnet"),
]
LEGEND_ORIGIN = (20, 520)
