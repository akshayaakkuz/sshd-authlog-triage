"""Score alerts against the generator's ground truth."""

from __future__ import annotations

from dataclasses import dataclass

from .detectors import Alert, Thresholds, detect
from .generate import Scenario, generate
from .parser import parse_lines


@dataclass
class Score:
    scenarios: dict[str, int]  # injected, per scenario type
    detected: dict[str, int]  # scenarios with >= 1 alert of the matching rule and IP
    false_alerts: int  # alerts whose source IP belongs to no injected scenario
    total_alerts: int


def score(alerts: list[Alert], scenarios: list[Scenario]) -> Score:
    injected: dict[str, int] = {}
    detected: dict[str, int] = {}
    attacker_ips = {s.source_ip for s in scenarios}
    for s in scenarios:
        injected[s.rule] = injected.get(s.rule, 0) + 1
        wanted = s.rule.removeprefix("slow_")
        hit = any(a.rule == wanted and a.source_ip == s.source_ip for a in alerts)
        detected[s.rule] = detected.get(s.rule, 0) + int(hit)
    false_alerts = sum(1 for a in alerts if a.source_ip not in attacker_ips)
    return Score(injected, detected, false_alerts, len(alerts))


def run_seeds(seeds: range, thresholds: Thresholds = Thresholds(), year: int = 2026) -> Score:
    """Aggregate :func:`score` over several generated logs."""
    total = Score({}, {}, 0, 0)
    for seed in seeds:
        lines, scenarios = generate(seed=seed)
        s = score(detect(parse_lines(lines, year=year), thresholds), scenarios)
        for k, v in s.scenarios.items():
            total.scenarios[k] = total.scenarios.get(k, 0) + v
        for k, v in s.detected.items():
            total.detected[k] = total.detected.get(k, 0) + v
        total.false_alerts += s.false_alerts
        total.total_alerts += s.total_alerts
    return total
