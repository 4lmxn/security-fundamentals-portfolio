#!/usr/bin/env python3
"""Self-checks for authlog_triage. Run: python3 tests/test_authlog_triage.py"""

import io
import sys
from argparse import Namespace
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import authlog_triage as triage  # noqa: E402

SAMPLE = Path(__file__).resolve().parent.parent / "samples" / "auth.log"

DEFAULTS = Namespace(
    threshold=5, window=600, min_failures=3,
    start_hour=8, end_hour=18, workdays={0, 1, 2, 3, 4},
)


def load_sample():
    with open(SAMPLE) as handle:
        events, malformed = triage.parse_log(handle, year=2026)
    return events, malformed


def test_parsing():
    events, malformed = load_sample()
    assert malformed == 0, f"expected clean parse, got {malformed} malformed"
    # Only "Failed password"/"Accepted ..." lines count; "Invalid user", sudo, CRON,
    # systemd-logind and preauth errors must be ignored so counts are not inflated.
    assert len(events) == 30, f"expected 30 auth events, got {len(events)}"
    assert sum(e.outcome == "accepted" for e in events) == 9
    assert sum(e.outcome == "failed" for e in events) == 21
    assert events[0].timestamp.year == 2026


def test_internal_vs_external():
    assert triage.is_external("10.20.0.31") is False
    assert triage.is_external("192.168.1.7") is False
    assert triage.is_external("172.16.4.9") is False
    # ipaddress.is_private would call these private; for triage they are external.
    assert triage.is_external("203.0.113.45") is True
    assert triage.is_external("198.51.100.23") is True
    assert triage.is_external("badhost") is True


def test_brute_force():
    events, _ = load_sample()
    findings = triage.detect_brute_force(events, DEFAULTS.threshold, DEFAULTS.window)
    by_ip = {f.source_ip: f for f in findings}
    assert set(by_ip) == {"203.0.113.45", "198.51.100.23"}, by_ip.keys()
    assert by_ip["198.51.100.23"].risk == "High"   # 12 failures >= 2x threshold
    assert by_ip["203.0.113.45"].risk == "Medium"  # 8 failures
    assert len(by_ip["198.51.100.23"].evidence) == 12
    # 10.20.0.31 has a single failure - must not be flagged.
    assert "10.20.0.31" not in by_ip


def test_success_after_failures():
    events, _ = load_sample()
    findings = triage.detect_success_after_failures(
        events, DEFAULTS.min_failures, DEFAULTS.window)
    assert len(findings) == 1, [f.detail for f in findings]
    hit = findings[0]
    assert hit.source_ip == "203.0.113.45"
    assert hit.risk == "High"
    assert hit.timestamp == "2026-08-17 11:14:50"
    # One failure then success (10.20.0.31 at 10:03) is below min_failures.
    assert all(f.source_ip != "10.20.0.31" for f in findings)


def test_off_hours():
    events, _ = load_sample()
    findings = triage.detect_off_hours(
        events, DEFAULTS.start_hour, DEFAULTS.end_hour, DEFAULTS.workdays)
    stamps = {f.timestamp: f for f in findings}
    assert set(stamps) == {
        "2026-08-15 14:22:07",  # Saturday
        "2026-08-17 21:40:16",  # after hours
        "2026-08-18 02:47:33",  # 02:47 root from an external IP
    }, set(stamps)
    assert stamps["2026-08-18 02:47:33"].risk == "Medium"  # privileged + external
    assert stamps["2026-08-15 14:22:07"].risk == "Low"     # internal, unprivileged


def test_controls_attached():
    events, _ = load_sample()
    findings = triage.analyse(events, DEFAULTS)
    assert findings, "sample log must produce findings"
    for f in findings:
        assert f.controls and f.control_objective == f.controls[0]
        assert any("ISO/IEC 27001" in c for c in f.controls)
        assert any("NCA ECC" in c for c in f.controls)
    risks = [f.risk for f in findings]
    assert risks == sorted(risks, key=lambda r: -triage.RISK_ORDER[r]), "not sorted by risk"


def test_year_rollover():
    log = [
        "Dec 31 23:59:01 host sshd[1]: Failed password for root from 203.0.113.9 port 22 ssh2",
        "Jan 01 00:01:02 host sshd[2]: Failed password for root from 203.0.113.9 port 22 ssh2",
    ]
    events, _ = triage.parse_log(log, year=2025)
    assert [e.timestamp.year for e in events] == [2025, 2026]


def run_cli(*argv) -> int:
    with io.StringIO() as sink, redirect_stdout(sink):
        return triage.main(list(argv))


def test_cli_exit_code():
    assert run_cli(str(SAMPLE), "--json", "--year", "2026") == 0
    assert run_cli(str(SAMPLE), "--year", "2026", "--fail-on", "high") == 1
    clean = Path(__file__).parent / "_clean.log"
    clean.write_text("Aug 17 09:00:00 host sshd[1]: Accepted publickey for ops "
                     "from 10.0.0.5 port 22 ssh2\n")
    try:
        assert run_cli(str(clean), "--year", "2026", "--fail-on", "low") == 0
    finally:
        clean.unlink()


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for test in tests:
        test()
        print(f"ok  {test.__name__}")
    print(f"\n{len(tests)} passed")
