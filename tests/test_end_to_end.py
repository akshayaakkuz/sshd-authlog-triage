import json

from authlog_triage.cli import main
from authlog_triage.detectors import detect
from authlog_triage.evaluate import score
from authlog_triage.generate import generate
from authlog_triage.parser import parse_lines


def test_generator_is_deterministic():
    assert generate(seed=3) == generate(seed=3)
    assert generate(seed=3)[0] != generate(seed=4)[0]


def test_injected_attacks_are_found_without_false_alerts():
    lines, scenarios = generate(seed=1)
    s = score(detect(parse_lines(lines, year=2026)), scenarios)
    for rule in ("ssh_brute_force", "ssh_password_spray", "ssh_success_after_failures"):
        assert s.detected[rule] == s.scenarios[rule], rule
    assert s.false_alerts == 0


def test_slow_guessing_is_a_known_miss():
    lines, scenarios = generate(seed=1)
    s = score(detect(parse_lines(lines, year=2026)), scenarios)
    assert s.detected["slow_ssh_brute_force"] == 0


def test_cli_generate_then_scan_json(tmp_path, capsys):
    log = tmp_path / "auth.log"
    assert main(["generate", "--output", str(log), "--seed", "0"]) == 0
    capsys.readouterr()
    assert main(["scan", str(log), "--year", "2026", "--format", "json"]) == 0
    alerts = json.loads(capsys.readouterr().out)
    assert {a["rule"] for a in alerts} >= {"ssh_brute_force", "ssh_password_spray", "ssh_success_after_failures"}
    assert main(["scan", str(log), "--year", "2026", "--fail-on-high"]) == 2
