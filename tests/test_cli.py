from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Optional

import pytest

ROOT = Path(__file__).resolve().parent.parent


def run_cli(
    *args: object, cwd: Path = ROOT, stdin: Optional[str] = None, path: str = ""
) -> subprocess.CompletedProcess[str]:
    search = os.pathsep.join(filter(None, [path, str(ROOT / "src")]))
    env = {**os.environ, "PYTHONPATH": search, "PYTHONIOENCODING": "utf-8"}
    return subprocess.run(
        [sys.executable, "-m", "phishing_checker", *map(str, args)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        cwd=cwd,
        input=stdin,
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


# --- standard input ---


def test_reads_one_email_from_stdin(scam):
    piped = run_cli("-", "--json", "-", stdin=scam.read_text(encoding="utf-8"))
    assert piped.returncode == 0, piped.stderr
    data = json.loads(piped.stdout)
    assert data["source"] == "stdin"
    assert data["flags"] == json.loads(run_cli(scam, "--json", "-").stdout)["flags"]


def test_stdin_and_files_together(scam, legit):
    result = run_cli("-", legit, "--json", "-", stdin=scam.read_text(encoding="utf-8"))
    assert result.returncode == 0, result.stderr
    assert [r["risk"]["level"] for r in json.loads(result.stdout)] == ["High", "Low"]


def test_stdin_works_with_fail_on(scam):
    text = scam.read_text(encoding="utf-8")
    assert run_cli("-", "--fail-on", "high", stdin=text).returncode == 1


@pytest.mark.parametrize("text", ["", "\n \n"])
def test_empty_stdin_is_an_error(text):
    result = run_cli("-", stdin=text)
    assert result.returncode == 2
    assert "Traceback" not in result.stderr
    assert result.stderr.strip()


# --- language, .msg and exit codes ---


def test_filipino_report(scam):
    result = run_cli(scam, "--lang", "tl")
    assert result.returncode == 0, result.stderr
    assert "MATAAS" in result.stdout
    assert "Why it matters" not in result.stdout
    data = json.loads(run_cli(scam, "--lang", "tl", "--json", "-").stdout)
    english = json.loads(run_cli(scam, "--json", "-").stdout)
    assert data["lang"] == "tl"
    assert data["risk"]["level"] == "High"  # a fixed value, so other programs can rely on it
    assert data["risk"]["score"] == english["risk"]["score"]
    assert data["risk"]["summary"] != english["risk"]["summary"]


def test_critical_sign_is_named_in_the_terminal(tmp_path, build_eml):
    mail = tmp_path / "mail.eml"
    mail.write_bytes(build_eml(attachments=[("invoice.pdf.exe", b"harmless test text")]))
    result = run_cli(mail, "--fail-on", "high")
    assert result.returncode == 1
    assert "CRITICAL" in result.stdout


def test_msg_without_the_extra_package_explains_what_to_install(tmp_path):
    blocker = tmp_path / "blocker"
    blocker.mkdir()
    (blocker / "extract_msg.py").write_text("raise ImportError('blocked by the test')\n")
    mail = tmp_path / "mail.msg"
    mail.write_bytes(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 2000)
    result = run_cli(mail, path=str(blocker))
    assert result.returncode == 2
    assert 'pip install -e ".[msg]"' in result.stderr
    assert "Traceback" not in result.stderr


@pytest.mark.parametrize(
    "arguments",
    [
        [],
        ["a.eml", "--json", "-", "--markdown", "-"],
        ["-", "-"],
        ["a.eml", "--lang", "fr"],
        ["a.eml", "--fail-on", "never"],
    ],
)
def test_wrong_usage_exits_with_2(arguments):
    result = run_cli(*arguments, stdin="")
    assert result.returncode == 2
    assert "usage" in result.stderr


def test_error_wins_over_fail_on(scam, tmp_path):
    result = run_cli(scam, tmp_path / "missing.eml", "--fail-on", "low")
    assert result.returncode == 2
    assert "HIGH" in result.stdout  # the readable email is still reported


def test_report_cannot_be_saved(scam, tmp_path):
    result = run_cli(scam, "--json", tmp_path / "no" / "folder.json")
    assert result.returncode == 2
    assert "Traceback" not in result.stderr


def test_report_cannot_replace_the_email(tmp_path, build_eml):
    mail = tmp_path / "mail.eml"
    mail.write_bytes(build_eml())
    assert run_cli(mail, "--json", mail).returncode == 2
    assert mail.read_bytes() == build_eml()
