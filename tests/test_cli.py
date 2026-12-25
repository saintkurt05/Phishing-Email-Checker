from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def run_cli(*args: object, cwd: Path = ROOT) -> "subprocess.CompletedProcess[str]":
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src"), "PYTHONIOENCODING": "utf-8"}
    return subprocess.run(
        [sys.executable, "-m", "phishing_checker", *map(str, args)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        cwd=cwd,
        timeout=60,
    )


@pytest.fixture
def scam(samples_dir) -> Path:
    return samples_dir / "01_gcash_verification.eml"


@pytest.fixture
def legit(samples_dir) -> Path:
    return samples_dir / "05_legitimate_newsletter.eml"


def test_terminal_report(scam):
    result = run_cli(scam)
    assert result.returncode == 0, result.stderr
    assert "high" in result.stdout.lower()


def test_fail_on_threshold(scam, legit):
    assert run_cli(scam, "--fail-on", "high").returncode == 1
    assert run_cli(legit, "--fail-on", "medium").returncode == 0


def test_json_to_stdout_is_pure_json(scam):
    result = run_cli(scam, "--json", "-")
    assert result.returncode == 0
    assert json.loads(result.stdout)["risk"]["level"] == "High"


def test_markdown_to_stdout(scam):
    result = run_cli(scam, "--markdown", "-")
    assert result.returncode == 0
    assert "#" in result.stdout
    assert "http://gcash-verify.invalid" not in result.stdout


def test_export_files(scam, tmp_path):
    json_path, md_path = tmp_path / "report.json", tmp_path / "report.md"
    result = run_cli(scam, "--json", json_path, "--markdown", md_path)
    assert result.returncode == 0, result.stderr
    assert json.loads(json_path.read_text(encoding="utf-8"))["risk"]["level"] == "High"
    assert "High" in md_path.read_text(encoding="utf-8")


def test_multiple_files(scam, legit):
    result = run_cli(scam, legit)
    assert result.returncode == 0, result.stderr
    assert "gcash" in result.stdout.lower()
    assert "coffee" in result.stdout.lower()


def test_multiple_files_as_json(scam, legit):
    result = run_cli(scam, legit, "--json", "-")
    assert result.returncode == 0, result.stderr
    assert len(json.loads(result.stdout)) == 2


def test_unreadable_input(tmp_path):
    result = run_cli(tmp_path / "missing.eml")
    assert result.returncode == 2
    assert "Traceback" not in result.stderr


def test_empty_file(tmp_path):
    empty = tmp_path / "empty.eml"
    empty.write_bytes(b"")
    result = run_cli(empty)
    assert result.returncode == 2
    assert "Traceback" not in result.stderr


def test_email_text_cannot_control_the_terminal(tmp_path, build_eml):
    """Markup and escape codes in a hostile subject must be shown as text or removed."""
    mail = tmp_path / "hostile.eml"
    mail.write_bytes(build_eml(subject="[/bold] [red]hi =?utf-8?B?G1szMW1SRUQ=?="))
    result = run_cli(mail)
    assert result.returncode == 0, result.stderr
    assert "\x1b" not in result.stdout
    assert "[/bold]" in result.stdout
