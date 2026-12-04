
"""Tests for the command-line interface."""

from pathlib import Path

from auth_log_analyzer.cli import main

SAMPLE = Path(__file__).resolve().parents[1] / "samples" / "auth.log"


def test_cli_prints_report(capsys):
    code = main([str(SAMPLE), "--threshold-fails", "8"])
    captured = capsys.readouterr()
    assert code == 0
    assert "Authentication log report" in captured.out
    assert "192.0.2.10" in captured.out


def test_cli_writes_csv(tmp_path, capsys):
    target = tmp_path / "findings.csv"
    code = main([str(SAMPLE), "--csv", str(target)])
    assert code == 0
    text = target.read_text(encoding="utf-8")
    assert "fail_then_success" in text


def test_cli_missing_file_returns_error(capsys, tmp_path):
    missing = tmp_path / "nope.log"
    code = main([str(missing)])
    captured = capsys.readouterr()
    assert code == 1
    assert "not found" in captured.err
