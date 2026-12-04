"""Command-line interface: ``authlog-triage scan|generate``."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

from .detectors import Thresholds, detect
from .generate import generate
from .parser import parse_lines

_ORDER = {"high": 0, "medium": 1, "low": 2}


def _scan(args: argparse.Namespace) -> int:
    thresholds = Thresholds(args.window, args.brute_force, args.spray_users, args.success_after)
    source = sys.stdin if args.logfile == "-" else open(args.logfile, encoding="utf-8", errors="replace")
    with source:
        events = list(parse_lines(source, year=args.year))
    alerts = sorted(detect(events, thresholds), key=lambda a: (_ORDER[a.severity], a.first_seen))

    if args.format == "json":
        json.dump([a.to_dict() for a in alerts], sys.stdout, indent=2)
        print()
    else:
        kinds = Counter(e.kind for e in events)
        print(f"parsed {len(events)} sshd auth events "
              f"({kinds.get('failed', 0)} failed, {kinds.get('accepted', 0)} accepted, "
              f"{kinds.get('invalid_user', 0)} invalid-user) -> {len(alerts)} alerts\n")
        if alerts:
            print(f"{'SEVERITY':<9}{'RULE':<28}{'ATT&CK':<11}{'SOURCE IP':<17}{'FIRST SEEN':<21}{'COUNT':>5}  USERS")
            for a in alerts:
                users = ",".join(a.users[:4]) + (f",+{len(a.users) - 4}" if len(a.users) > 4 else "")
                print(f"{a.severity:<9}{a.rule:<28}{a.attack_id:<11}{a.source_ip:<17}"
                      f"{a.first_seen.isoformat(sep=' '):<21}{a.count:>5}  {users}")
    # exit code 2 when something high-severity was found, handy in cron/CI
    return 2 if any(a.severity == "high" for a in alerts) and args.fail_on_high else 0


def _generate(args: argparse.Namespace) -> int:
    lines, scenarios = generate(seed=args.seed, hours=args.hours)
    Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    Path(args.output).write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {len(lines)} lines to {args.output} with {len(scenarios)} injected scenarios:")
    for s in scenarios:
        print(f"  {s.rule:<32} {s.source_ip:<16} {s.start} -> {s.end}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="authlog-triage", description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="scan an auth.log and print alerts")
    s.add_argument("logfile", help="path to auth.log / secure, or - for stdin")
    s.add_argument("--format", choices=["table", "json"], default="table")
    s.add_argument("--year", type=int, default=None, help="year for syslog timestamps (default: current year)")
    d = Thresholds()
    s.add_argument("--window", type=int, default=d.window_seconds, help="window in seconds")
    s.add_argument("--brute-force", type=int, default=d.brute_force_failures, help="failures per IP+user")
    s.add_argument("--spray-users", type=int, default=d.spray_distinct_users, help="distinct users per IP")
    s.add_argument("--success-after", type=int, default=d.success_prior_failures,
                   help="failures from an IP before an accepted login")
    s.add_argument("--fail-on-high", action="store_true", help="exit with status 2 if a high-severity alert fires")
    s.set_defaults(func=_scan)

    g = sub.add_parser("generate", help="write a synthetic labelled auth.log")
    g.add_argument("--output", default="examples/demo-auth.log")
    g.add_argument("--seed", type=int, default=0)
    g.add_argument("--hours", type=int, default=24)
    g.set_defaults(func=_generate)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
