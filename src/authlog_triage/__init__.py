"""Triage sshd authentication logs into ATT&CK-mapped alerts."""

from .detectors import Alert, Thresholds, detect
from .parser import AuthEvent, parse_line, parse_lines

__all__ = ["Alert", "AuthEvent", "Thresholds", "detect", "parse_line", "parse_lines"]
__version__ = "0.1.0"
