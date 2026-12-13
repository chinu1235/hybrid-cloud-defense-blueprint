# Layered Defense Blueprint for a Hybrid Cloud Network

A complete security blueprint for a simulated enterprise (on-premises data centre + AWS VPC) that
integrates **firewalls, IDS/IPS and malware defenses**, delivered as design documents *and* as
data-driven code that checks the design for mistakes.

**Read the blueprint:** [`docs/BLUEPRINT.md`](docs/BLUEPRINT.md)

![Topology](diagrams/topology.png)

## Where each requirement is covered
| Requirement | Where |
|---|---|
| Topology diagram with DMZ, internal subnets and cloud VPC (draw.io) | `diagrams/topology.drawio` (editable) and `topology.png`; blueprint section 2 |
| Firewall rules per boundary, stateful + application-layer filtering | blueprint section 3; source in `data/firewall_rules.csv` (48 rules, 7 boundaries) |
| IDS/IPS deployment, network vs host sensors, placement justified | blueprint section 4; `data/ids_placement.csv` (12 placements) |
| Malware defense: endpoint, email filtering, sandboxing for zero-days | blueprint section 5 |
| Risk assessment, at least five threats with likelihood, impact, mitigation | blueprint section 6; `data/risks.csv` (12 threats, inherent and residual scores) |

## How it works
The design is stored as CSV files in `data/` (zones, boundaries, rules, sensors, controls, risks,
test scenarios). Python code reads them and:

1. **validates** them: every boundary ends in default deny, no any-any allow rule, each rule sits on the correct boundary for its zones, rule addresses lie inside their zones, every risk maps to real controls, residual risk never exceeds inherent risk;
2. **replays 28 attack and business flows** through the same first-match logic a firewall uses (for example "compromised web proxy tries to reach the database" must be denied by FW-207);
3. **draws** the topology (draw.io file and PNG from one definition);
4. **renders** `docs/BLUEPRINT.md` from a template and the data, so the document can never disagree with the rule base.

## Quick start
```bash
python -m venv venv
venv\Scripts\activate            # Linux/macOS: source venv/bin/activate
pip install -r requirements.txt

python build.py all              # validate, redraw diagram, regenerate the blueprint
python build.py validate         # checks + policy test suite only
pytest -q                        # unit tests
```

Try the firewall simulator:
```bash
python build.py simulate --src 10.10.20.15 --dst 10.10.50.10 --proto tcp --port 1433
# 10.10.20.15 (USER) -> 10.10.50.10 (DB) tcp/1433
# Boundary: B3 - Internal firewall cluster (ISFW, ...)
# Decision: DENY by FW-306 (Users never reach the database)

python build.py simulate         # run all scenarios
```

To edit the diagram visually, open `diagrams/topology.drawio` at https://app.diagrams.net
(File > Open from > Device).

## Project layout
```
data/                CSV source of truth (zones, rules, IDS placement, controls, risks, scenarios)
blueprint/           model.py (load + policy engine)  validate.py  topology.py  diagram.py  report.py
docs/                blueprint.template.md  ->  BLUEPRINT.md (generated)
diagrams/            topology.drawio, topology.png (generated)
tests/               test_blueprint.py
build.py             command-line entry point
```

## Changing the design
Edit a CSV (for example add a rule to `data/firewall_rules.csv`), then run `python build.py all`.
The validator tells you if the rule is on the wrong boundary, sits outside its zone, is too broad,
or breaks a scenario in `data/test_scenarios.csv`.

## Notes
- Company, addresses and products are fictional or generic; public IPs use documentation ranges.
- The simulator checks rule logic. It is not a replacement for testing on real firewalls.
