"""Parse OpenSSH server (sshd) authentication lines from auth.log / secure.

Two timestamp styles are supported:

* classic syslog:  ``Nov 30 09:34:01 host sshd[1234]: ...`` (no year, so the
  caller supplies one)
* ISO 8601:        ``2026-11-30T09:34:01.123456+01:00 host sshd[1234]: ...``

Only the events needed for login triage are extracted; everything else is
skipped and counted by the caller.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from typing import Iterable, Iterator, Optional

FAILED = "failed"
ACCEPTED = "accepted"
INVALID_USER = "invalid_user"

_SYSLOG_PREFIX = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sshd(?:\[\d+\])?:\s+(?P<msg>.*)$"
)
_ISO_PREFIX = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<host>\S+)\s+sshd(?:\[\d+\])?:\s+(?P<msg>.*)$"
)

# The user name is matched lazily up to the *last* " from <ip> port" so that a
# hostile user name containing " from " cannot spoof the source address.
_FAILED = re.compile(
    r"^Failed (?P<method>password|keyboard-interactive/pam|publickey|none) for "
    r"(?P<invalid>invalid user )?(?P<user>.*) from (?P<ip>\S+) port \d+"
)
_ACCEPTED = re.compile(
    r"^Accepted (?P<method>password|keyboard-interactive/pam|publickey|gssapi-with-mic|hostbased) for "
    r"(?P<user>.*) from (?P<ip>\S+) port \d+"
)
_INVALID = re.compile(r"^Invalid user (?P<user>.*) from (?P<ip>\S+)(?: port \d+)?\s*$")

_MONTHS = {
    m: i
    for i, m in enumerate(
        ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1
    )
}


@dataclass(frozen=True)
class AuthEvent:
    """One authentication-relevant sshd log line."""

    timestamp: datetime
    host: str
    kind: str  # FAILED | ACCEPTED | INVALID_USER
    user: str
    ip: str
    method: str = ""
    invalid_user: bool = False
    line_no: int = 0


def _parse_prefix(line: str, year: int) -> Optional[tuple[datetime, str, str]]:
    m = _ISO_PREFIX.match(line)
    if m:
        raw = m.group("ts").replace("Z", "+00:00")
        try:
            ts = datetime.fromisoformat(raw)
        except ValueError:
            return None
        # Compare everything as naive local wall-clock time of the log source.
        return ts.replace(tzinfo=None), m.group("host"), m.group("msg")
    m = _SYSLOG_PREFIX.match(line)
    if m:
        month = _MONTHS.get(m.group("mon"))
        if month is None:
            return None
        try:
            ts = datetime.strptime(
                f"{year}-{month:02d}-{int(m.group('day')):02d} {m.group('time')}", "%Y-%m-%d %H:%M:%S"
            )
        except ValueError:
            return None
        return ts, m.group("host"), m.group("msg")
    return None


def parse_line(line: str, year: int, line_no: int = 0) -> Optional[AuthEvent]:
    """Return an :class:`AuthEvent` for a relevant sshd line, else ``None``."""
    prefix = _parse_prefix(line.rstrip("\n"), year)
    if prefix is None:
        return None
    ts, host, msg = prefix

    m = _FAILED.match(msg)
    if m:
        return AuthEvent(ts, host, FAILED, m.group("user"), m.group("ip"), m.group("method"),
                         bool(m.group("invalid")), line_no)
    m = _ACCEPTED.match(msg)
    if m:
        return AuthEvent(ts, host, ACCEPTED, m.group("user"), m.group("ip"), m.group("method"), False, line_no)
    m = _INVALID.match(msg)
    if m:
        return AuthEvent(ts, host, INVALID_USER, m.group("user"), m.group("ip"), "", True, line_no)
    return None


def parse_lines(lines: Iterable[str], year: Optional[int] = None) -> Iterator[AuthEvent]:
    """Yield events from an iterable of log lines, in file order.

    Classic syslog lines carry no year. ``year`` defaults to the current year;
    if the month goes backwards by more than six months between consecutive
    lines (Dec -> Jan), the year is advanced so windows across New Year work.
    """
    current_year = year if year is not None else datetime.now().year
    last_month: Optional[int] = None
    for line_no, line in enumerate(lines, start=1):
        m = _SYSLOG_PREFIX.match(line)
        if m:
            month = _MONTHS.get(m.group("mon"))
            if month is not None:
                if last_month is not None and last_month - month > 6:
                    current_year += 1
                last_month = month
        event = parse_line(line, current_year, line_no)
        if event is not None:
            yield event
