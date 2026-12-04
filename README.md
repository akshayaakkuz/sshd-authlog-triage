# sshd-authlog-triage

[![tests](https://github.com/akshayaakkuz/sshd-authlog-triage/actions/workflows/tests.yml/badge.svg)](https://github.com/akshayaakkuz/sshd-authlog-triage/actions/workflows/tests.yml)

**Turn a raw sshd `auth.log` into a short list of MITRE ATT&CK-mapped alerts: password guessing, password spraying, and a successful login that follows a burst of failures.**

## Why it matters

An internet-facing SSH server logs thousands of failed logins a day. Almost all of it is noise; the line an analyst must not miss is the one where the guessing *worked*. This tool reads the log once and answers three triage questions:

| Rule | What it means | ATT&CK | Severity |
| --- | --- | --- | --- |
| `ssh_brute_force` | many failures from one IP against one account | T1110.001 Password Guessing | medium |
| `ssh_password_spray` | one IP failing against many different accounts | T1110.003 Password Spraying | medium |
| `ssh_success_after_failures` | an accepted login from an IP that was just failing | T1078 Valid Accounts | high |

Each rule is a count inside a sliding time window, so every alert can be explained and tuned. One attack burst gives one alert (with the total count and log line numbers as evidence), not one alert per failed attempt. The core has no third-party dependencies.

## Quickstart

Requires Python 3.10+.

```bash
git clone https://github.com/akshayaakkuz/sshd-authlog-triage.git
cd sshd-authlog-triage
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

# write a synthetic labelled example log, then scan it
authlog-triage generate --output examples/demo-auth.log --seed 0
authlog-triage scan examples/demo-auth.log --year 2026

# scan your own server's log (read access to the file is needed)
authlog-triage scan /var/log/auth.log
authlog-triage scan /var/log/auth.log --format json > alerts.json

pytest
```

Output for the example log (seed 0):

```
parsed 811 sshd auth events (473 failed, 145 accepted, 193 invalid-user) -> 6 alerts

SEVERITY RULE                        ATT&CK     SOURCE IP        FIRST SEEN           COUNT  USERS
high     ssh_success_after_failures  T1078      203.0.113.110    2026-11-02 13:14:11     16  dave
medium   ssh_password_spray          T1110.003  203.0.113.61     2026-11-02 03:12:18     19  admin,bob,carol,dave,+9
medium   ssh_brute_force             T1110.001  203.0.113.10     2026-11-02 03:25:27     73  frank
medium   ssh_brute_force             T1110.001  203.0.113.11     2026-11-02 05:37:34     73  carol
medium   ssh_brute_force             T1110.001  203.0.113.110    2026-11-02 13:14:11     16  dave
medium   ssh_password_spray          T1110.003  203.0.113.60     2026-11-02 16:31:10     23  bob,deploy,erin,frank,+11
```

Useful options: `--window 300`, `--brute-force 8`, `--spray-users 6`, `--success-after 5`, and `--fail-on-high` (exit status 2 when a high-severity alert fires, for cron or CI). Use `-` as the file name to read from stdin. Classic syslog timestamps have no year; pass `--year` for old logs.

## Results

Measured with `python scripts/make_results.py --plot` on **synthetic** logs produced by the bundled generator (benign staff logins with typos, internet background probes, and injected attacks with ground truth).

Default thresholds, 50 synthetic 24-hour logs (seeds 0-49), 49,029 lines in total.

| Injected scenario | Injected | Detected |
| --- | ---: | ---: |
| Password guessing, one account (T1110.001) | 100 | 100 |
| Password spraying (T1110.003) | 100 | 100 |
| Successful login after failures (T1078) | 50 | 50 |
| Low-and-slow guessing, ~1 try / 10 min (expected miss) | 50 | 0 |

Alerts raised on non-attacker IPs (false alerts): **0** of 300 alerts. Throughput was about 50k log lines per second in a single process on a small cloud VM.

![Brute-force threshold sweep](docs/threshold_sweep.png)

The sweep shows where false alerts start: requiring only 2 failures per IP and user flags ordinary typos (about 16 false alerts per day of log), 3 still gives an occasional one, and from 5 upwards there are none on this data. The default of 8 leaves a margin.

**Read these numbers for what they are.** The generator's attacks are fast and loud, so finding all of them is a correctness check of the logic, not evidence of real-world detection quality. The low-and-slow row is in the table on purpose: a count-in-window rule cannot see it.

## Limitations

- Evaluated on synthetic data only; no claim is made about performance on real traffic.
- Low-and-slow and distributed attacks (many source IPs, few attempts each) are not detected.
- Source IPs behind NAT or a shared proxy can make a busy office look like one attacker; tune `--brute-force` for that.
- Parses OpenSSH `Failed`, `Accepted` and `Invalid user` messages in classic syslog and ISO 8601 formats. Journald JSON export and other daemons are not parsed.
- This is triage after the fact. It does not block anything; use fail2ban or firewall rules for that.

## Layout

```
src/authlog_triage/
  parser.py      sshd line -> AuthEvent (syslog and ISO 8601 timestamps)
  detectors.py   sliding-window rules -> Alert with ATT&CK ID and evidence
  generate.py    synthetic labelled log generator
  evaluate.py    scoring against the generator's ground truth
  cli.py         authlog-triage scan | generate
scripts/make_results.py   regenerates the results table and plot
tests/                    22 pytest tests (parser, rules, end to end)
```

## Next steps

- A per-user rule for distributed guessing (many IPs, one account) and a long-window rule for low-and-slow attempts.
- Export alerts as Sigma-style correlation rules and as ECS-shaped JSON for a SIEM.
- Test against a public labelled SSH log set instead of only synthetic data.

## Responsible use

Run it on logs of systems you operate or are authorised to monitor. Addresses in the examples are from the documentation ranges (RFC 5737) and private ranges; no real log data is included.

## License

MIT
