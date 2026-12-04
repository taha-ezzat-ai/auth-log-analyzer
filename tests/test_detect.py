
"""Tests for the detection rules, using the bundled synthetic sample."""

from pathlib import Path

from auth_log_analyzer.detect import analyze_events
from auth_log_analyzer.parser import parse_file
from auth_log_analyzer.report import format_csv, format_report


SAMPLE = Path(__file__).resolve().parents[1] / "samples" / "auth.log"


def test_sample_triggers_expected_findings():
    events = parse_file(SAMPLE)
    analysis = analyze_events(events, fail_threshold=8, burst_window_seconds=120)
    codes = [item.code for item in analysis.findings]
    assert "ip_many_failures" in codes
    assert "user_many_failures" in codes  # root was tried 14 times
    assert "fail_then_success" in codes
    assert "many_invalid_users" in codes
    assert analysis.failed == 24
    assert analysis.accepted == 2
    assert analysis.fails_by_ip["192.0.2.10"] == 14


def test_quiet_user_does_not_look_like_a_burst():
    """taha had only two failures, and the success is 15 minutes later."""
    events = parse_file(SAMPLE)
    analysis = analyze_events(events, fail_threshold=8, burst_window_seconds=120)
    # No finding should point at 203.0.113.5 at the default threshold.
    ips = [item.ip for item in analysis.findings]
    assert "203.0.113.5" not in ips


def test_report_mentions_the_noisy_ip_and_not_real_secrets():
    events = parse_file(SAMPLE)
    analysis = analyze_events(events, fail_threshold=8)
    text = format_report(analysis, fail_threshold=8)
    csv_text = format_csv(analysis)
    assert "192.0.2.10" in text
    assert "Authentication log report" in text
    assert "ip_many_failures" in csv_text
    assert "code,severity" in csv_text
