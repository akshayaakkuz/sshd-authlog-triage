"""Synthetic, labelled sshd auth.log generator.

The log mixes benign activity (successful logins, occasional typos, lone
internet-noise probes) with injected attack scenarios. Every injected scenario
is returned as ground truth so detection can be scored. The data is synthetic:
scores on it show that the logic works, not how it performs on real traffic.
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from datetime import datetime, timedelta

from .detectors import BRUTE_FORCE, PASSWORD_SPRAY, SUCCESS_AFTER_FAILURES

HOST = "bastion01"
STAFF = ["alice", "bob", "carol", "dave", "erin", "frank"]
COMMON_USERS = ["root", "admin", "ubuntu", "test", "oracle", "postgres", "git", "deploy", "pi", "ftpuser",
                "guest", "jenkins", "user", "support", "mysql", "www-data"]


@dataclass(frozen=True)
class Scenario:
    rule: str
    source_ip: str
    start: datetime
    end: datetime


def _line(ts: datetime, msg: str, pid: int) -> tuple[datetime, str]:
    return ts, f"{ts.strftime('%b')} {ts.day:2d} {ts.strftime('%H:%M:%S')} {HOST} sshd[{pid}]: {msg}"


def generate(seed: int = 0, hours: int = 24, start: datetime | None = None,
             n_brute: int = 2, n_spray: int = 2, n_compromise: int = 1,
             n_slow: int = 1) -> tuple[list[str], list[Scenario]]:
    """Return ``(log_lines, scenarios)``.

    ``n_slow`` adds low-and-slow guessing (one attempt every ~10 minutes) that
    count-in-window rules are *expected to miss*; it is labelled so the miss
    shows up honestly in the evaluation.
    """
    rng = random.Random(seed)
    start = start or datetime(2026, 11, 2, 0, 0, 0)
    span = hours * 3600
    rows: list[tuple[datetime, str]] = []
    scenarios: list[Scenario] = []

    def pid() -> int:
        return rng.randint(1000, 65000)

    def port() -> int:
        return rng.randint(30000, 65000)

    def at(offset: float) -> datetime:
        return start + timedelta(seconds=int(offset))

    office_ips = {u: f"10.20.{rng.randint(0, 9)}.{rng.randint(10, 250)}" for u in STAFF}

    # benign: staff logins, sometimes preceded by one or two typos
    for _ in range(hours * 6):
        user = rng.choice(STAFF)
        ip = office_ips[user]
        t = rng.uniform(0, span - 120)
        for _ in range(rng.choices([0, 1, 2], weights=[75, 20, 5])[0]):
            rows.append(_line(at(t), f"Failed password for {user} from {ip} port {port()} ssh2", pid()))
            t += rng.uniform(3, 15)
        method = rng.choice(["publickey", "password"])
        rows.append(_line(at(t), f"Accepted {method} for {user} from {ip} port {port()} ssh2", pid()))
        rows.append(_line(at(t + 1), f"pam_unix(sshd:session): session opened for user {user}(uid=1001) by (uid=0)", pid()))

    # benign: internet background noise, 1-3 probes per random address
    for _ in range(hours * 4):
        ip = f"{rng.randint(11, 223)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
        t = rng.uniform(0, span - 60)
        for _ in range(rng.randint(1, 3)):
            user = rng.choice(COMMON_USERS)
            rows.append(_line(at(t), f"Invalid user {user} from {ip} port {port()}", pid()))
            rows.append(_line(at(t + 1), f"Failed password for invalid user {user} from {ip} port {port()} ssh2", pid()))
            t += rng.uniform(1, 8)

    def attacker_ip(i: int, block: int) -> str:
        return f"203.0.113.{block + i}"  # TEST-NET-3, documentation range

    # attack: password guessing against one account
    for i in range(n_brute):
        ip, user = attacker_ip(i, 10), rng.choice(["root", "admin"] + STAFF)
        t0 = rng.uniform(0, span - 900)
        t = t0
        for _ in range(rng.randint(40, 120)):
            rows.append(_line(at(t), f"Failed password for {user} from {ip} port {port()} ssh2", pid()))
            t += rng.uniform(0.5, 4)
        scenarios.append(Scenario(BRUTE_FORCE, ip, at(t0), at(t)))

    # attack: password spraying, one or two guesses per account
    for i in range(n_spray):
        ip = attacker_ip(i, 60)
        t0 = rng.uniform(0, span - 900)
        t = t0
        targets = rng.sample(COMMON_USERS + STAFF, k=rng.randint(12, 20))
        for user in targets:
            for _ in range(rng.randint(1, 2)):
                prefix = "" if user in STAFF or user == "root" else "invalid user "
                rows.append(_line(at(t), f"Failed password for {prefix}{user} from {ip} port {port()} ssh2", pid()))
                t += rng.uniform(1, 6)
        scenarios.append(Scenario(PASSWORD_SPRAY, ip, at(t0), at(t)))

    # attack: guessing that ends in a successful login
    for i in range(n_compromise):
        ip, user = attacker_ip(i, 110), rng.choice(STAFF)
        t0 = rng.uniform(0, span - 900)
        t = t0
        for _ in range(rng.randint(15, 40)):
            rows.append(_line(at(t), f"Failed password for {user} from {ip} port {port()} ssh2", pid()))
            t += rng.uniform(1, 5)
        rows.append(_line(at(t), f"Accepted password for {user} from {ip} port {port()} ssh2", pid()))
        scenarios.append(Scenario(SUCCESS_AFTER_FAILURES, ip, at(t0), at(t)))

    # attack: low-and-slow guessing (expected miss for windowed counts)
    for i in range(n_slow):
        ip, user = attacker_ip(i, 160), "root"
        t0 = rng.uniform(0, max(1.0, span - 30 * 660))
        t = t0
        for _ in range(30):
            if t >= span:
                break
            rows.append(_line(at(t), f"Failed password for {user} from {ip} port {port()} ssh2", pid()))
            t += rng.uniform(540, 660)
        scenarios.append(Scenario("slow_" + BRUTE_FORCE, ip, at(t0), at(min(t, span))))

    rows.sort(key=lambda r: r[0])
    return [text for _, text in rows], scenarios
