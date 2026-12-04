"""Sliding-window detections over parsed sshd events.

Each detection is deliberately simple and explainable: a count inside a time
window compared with a threshold. Alerts carry the evidence an analyst needs
(first/last time, counts, line numbers) and a MITRE ATT&CK technique ID.
"""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from typing import Deque, Iterable

from .parser import ACCEPTED, FAILED, AuthEvent

BRUTE_FORCE = "ssh_brute_force"
PASSWORD_SPRAY = "ssh_password_spray"
SUCCESS_AFTER_FAILURES = "ssh_success_after_failures"

ATTACK = {
    BRUTE_FORCE: ("T1110.001", "Brute Force: Password Guessing"),
    PASSWORD_SPRAY: ("T1110.003", "Brute Force: Password Spraying"),
    SUCCESS_AFTER_FAILURES: ("T1078", "Valid Accounts (after T1110 Brute Force)"),
}
SEVERITY = {BRUTE_FORCE: "medium", PASSWORD_SPRAY: "medium", SUCCESS_AFTER_FAILURES: "high"}


@dataclass(frozen=True)
class Thresholds:
    """Tunable detection parameters."""

    window_seconds: int = 300
    brute_force_failures: int = 8  # failures, one source IP -> one user
    spray_distinct_users: int = 6  # distinct users failed from one source IP
    success_prior_failures: int = 5  # failures from the IP before an accepted login

    def __post_init__(self) -> None:
        for name in ("window_seconds", "brute_force_failures", "spray_distinct_users", "success_prior_failures"):
            if getattr(self, name) < 1:
                raise ValueError(f"{name} must be >= 1")


@dataclass
class Alert:
    rule: str
    severity: str
    attack_id: str
    attack_name: str
    source_ip: str
    users: list[str]
    first_seen: datetime
    last_seen: datetime
    count: int
    summary: str
    evidence_lines: list[int] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["first_seen"] = self.first_seen.isoformat()
        d["last_seen"] = self.last_seen.isoformat()
        return d


def _alert(rule: str, ip: str, users: Iterable[str], events: list[AuthEvent], count: int, summary: str) -> Alert:
    attack_id, attack_name = ATTACK[rule]
    return Alert(
        rule=rule,
        severity=SEVERITY[rule],
        attack_id=attack_id,
        attack_name=attack_name,
        source_ip=ip,
        users=sorted(set(users)),
        first_seen=events[0].timestamp,
        last_seen=events[-1].timestamp,
        count=count,
        summary=summary,
        evidence_lines=[e.line_no for e in events][:50],
    )


def detect(events: Iterable[AuthEvent], thresholds: Thresholds = Thresholds()) -> list[Alert]:
    """Run all detections. Events are sorted by time first.

    A (rule, source IP[, user]) pair alerts once per burst: after an alert the
    key is muted until its window drains below the threshold again, so a
    10,000-attempt attack yields one alert, not thousands.
    """
    ordered = sorted(events, key=lambda e: (e.timestamp, e.line_no))
    window = timedelta(seconds=thresholds.window_seconds)

    by_ip_user: dict[tuple[str, str], Deque[AuthEvent]] = defaultdict(deque)
    by_ip: dict[str, Deque[AuthEvent]] = defaultdict(deque)
    muted: set[tuple] = set()
    open_alerts: dict[tuple, Alert] = {}
    alerts: list[Alert] = []

    def trim(q: Deque[AuthEvent], now: datetime) -> None:
        while q and now - q[0].timestamp > window:
            q.popleft()

    for ev in ordered:
        if ev.kind == FAILED:
            q_user = by_ip_user[(ev.ip, ev.user)]
            q_user.append(ev)
            trim(q_user, ev.timestamp)
            q_ip = by_ip[ev.ip]
            q_ip.append(ev)
            trim(q_ip, ev.timestamp)

            # 1) password guessing against a single account
            key = (BRUTE_FORCE, ev.ip, ev.user)
            if len(q_user) >= thresholds.brute_force_failures:
                if key not in muted:
                    muted.add(key)
                    a = _alert(
                        BRUTE_FORCE, ev.ip, [ev.user], list(q_user), len(q_user),
                        f"{len(q_user)} failed logins for '{ev.user}' from {ev.ip} "
                        f"within {thresholds.window_seconds}s",
                    )
                    open_alerts[key] = a
                    alerts.append(a)
                else:  # extend the open alert so it reports the whole burst
                    a = open_alerts[key]
                    a.count += 1
                    a.last_seen = ev.timestamp
            else:
                muted.discard(key)
                open_alerts.pop(key, None)

            # 2) password spraying across many accounts
            users = {e.user for e in q_ip}
            key = (PASSWORD_SPRAY, ev.ip)
            if len(users) >= thresholds.spray_distinct_users:
                if key not in muted:
                    muted.add(key)
                    a = _alert(
                        PASSWORD_SPRAY, ev.ip, users, list(q_ip), len(q_ip),
                        f"failed logins for {len(users)} distinct users from {ev.ip} "
                        f"within {thresholds.window_seconds}s",
                    )
                    open_alerts[key] = a
                    alerts.append(a)
                else:
                    a = open_alerts[key]
                    a.count += 1
                    a.last_seen = ev.timestamp
                    a.users = sorted(set(a.users) | {ev.user})
            else:
                muted.discard(key)
                open_alerts.pop(key, None)

        elif ev.kind == ACCEPTED:
            q_ip = by_ip[ev.ip]
            trim(q_ip, ev.timestamp)
            if len(q_ip) >= thresholds.success_prior_failures:
                prior = list(q_ip)
                alerts.append(
                    _alert(
                        SUCCESS_AFTER_FAILURES, ev.ip, [ev.user], prior + [ev], len(prior),
                        f"accepted {ev.method} login for '{ev.user}' from {ev.ip} after "
                        f"{len(prior)} failures within {thresholds.window_seconds}s - "
                        "possible compromised account",
                    )
                )
                q_ip.clear()  # the next success needs fresh failures to alert again
                for k in [k for k in muted if k[1] == ev.ip]:
                    muted.discard(k)
                    open_alerts.pop(k, None)
                for k in [k for k in by_ip_user if k[0] == ev.ip]:
                    by_ip_user[k].clear()

    return alerts
