
"""Tests for the log line parser."""

from auth_log_analyzer.parser import parse_file, parse_line


def test_parses_a_failed_login():
    line = (
        "2026-12-01T02:01:15Z testhost sshd[1101]: "
        "Failed password for root from 192.0.2.10 port 54000 ssh2"
    )
    event = parse_line(line)
    assert event is not None
    assert event.action == "Failed"
    assert event.username == "root"
    assert event.ip == "192.0.2.10"
    assert event.port == 54000
    assert event.pid == 1101
    assert event.success is False
    assert event.invalid_user is False
    assert event.timestamp.year == 2026
    assert event.timestamp.tzinfo is not None


def test_parses_invalid_user_and_accepted_login():
    failed = parse_line(
        "2026-12-01T03:10:00Z testhost sshd[2000]: "
        "Failed password for invalid user oracle from 198.51.100.20 port 22 ssh2"
    )
    accepted = parse_line(
        "2026-12-01T02:07:01Z testhost sshd[1200]: "
        "Accepted password for root from 192.0.2.10 port 54100 ssh2"
    )
    assert failed is not None and failed.invalid_user is True
    assert failed.username == "oracle"
    assert accepted is not None and accepted.success is True


def test_skips_comments_blanks_and_unrelated_lines():
    assert parse_line("") is None
    assert parse_line("# just a comment") is None
    assert parse_line("2026-12-01T02:08:00Z testhost kernel: something else") is None


def test_sample_file_parses_expected_counts():
    from pathlib import Path

    path = Path(__file__).resolve().parents[1] / "samples" / "auth.log"
    events = parse_file(path)
    # 14 root failures + 1 root success + 8 invalid users + 2 taha fails + 1 taha success
    assert len(events) == 26
    assert sum(1 for e in events if e.success) == 2
    assert sum(1 for e in events if e.invalid_user) == 8
