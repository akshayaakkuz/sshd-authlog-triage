from datetime import datetime

from authlog_triage.parser import ACCEPTED, FAILED, INVALID_USER, parse_line, parse_lines


def test_failed_password_syslog():
    ev = parse_line("Nov  2 09:34:01 bastion01 sshd[1234]: Failed password for root from 203.0.113.7 port 51234 ssh2", 2026)
    assert ev.kind == FAILED and ev.user == "root" and ev.ip == "203.0.113.7"
    assert ev.timestamp == datetime(2026, 11, 2, 9, 34, 1)
    assert ev.invalid_user is False and ev.method == "password"


def test_failed_invalid_user():
    ev = parse_line("Nov 12 23:00:00 h sshd[1]: Failed password for invalid user oracle from 198.51.100.4 port 4000 ssh2", 2026)
    assert ev.kind == FAILED and ev.user == "oracle" and ev.invalid_user is True


def test_accepted_publickey_iso_timestamp():
    line = "2026-11-02T09:34:01.123456+01:00 bastion01 sshd[77]: Accepted publickey for alice from 10.20.1.5 port 50000 ssh2: ED25519 SHA256:abc"
    ev = parse_line(line, 1999)
    assert ev.kind == ACCEPTED and ev.user == "alice" and ev.method == "publickey"
    assert ev.timestamp == datetime(2026, 11, 2, 9, 34, 1, 123456)


def test_invalid_user_line_and_ipv6():
    ev = parse_line("Nov  2 09:34:01 h sshd[1]: Invalid user test from 2001:db8::1 port 2222", 2026)
    assert ev.kind == INVALID_USER and ev.ip == "2001:db8::1"


def test_username_cannot_spoof_source_ip():
    # attacker picks the user name "x from 10.0.0.1 port 1"; the real source is the last one
    line = "Nov  2 09:34:01 h sshd[1]: Failed password for invalid user x from 10.0.0.1 port 1 from 203.0.113.9 port 4444 ssh2"
    ev = parse_line(line, 2026)
    assert ev.ip == "203.0.113.9"
    assert ev.user == "x from 10.0.0.1 port 1"


def test_irrelevant_lines_are_skipped():
    lines = [
        "Nov  2 09:34:01 h sshd[1]: pam_unix(sshd:session): session opened for user alice(uid=1001) by (uid=0)",
        "Nov  2 09:34:01 h CRON[9]: (root) CMD (run-parts /etc/cron.hourly)",
        "garbage",
        "",
        "Nov 31 09:34:01 h sshd[1]: Failed password for root from 1.2.3.4 port 1 ssh2",  # impossible date
    ]
    assert list(parse_lines(lines, year=2026)) == []


def test_year_rollover():
    lines = [
        "Dec 31 23:59:58 h sshd[1]: Failed password for root from 1.2.3.4 port 1 ssh2",
        "Jan  1 00:00:02 h sshd[1]: Failed password for root from 1.2.3.4 port 1 ssh2",
    ]
    a, b = parse_lines(lines, year=2026)
    assert (a.timestamp.year, b.timestamp.year) == (2026, 2027)
    assert (b.timestamp - a.timestamp).total_seconds() == 4
    assert (a.line_no, b.line_no) == (1, 2)
