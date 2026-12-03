from __future__ import annotations

import os
import subprocess

import pytest
from typer.testing import CliRunner

runner = CliRunner()


@pytest.fixture(autouse=True)
def _isolated_data_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_DATA_DIR", str(tmp_path / "data"))
    yield


def _app():
    # Imported lazily, after SENTINEL_DATA_DIR is patched for each test,
    # since sentinel.cli reads settings lazily inside each command (not at
    # import time) this is safe to import once per test module.
    from sentinel.cli import app
    return app


def test_tools_command_runs():
    result = runner.invoke(_app(), ["tools"])
    assert result.exit_code == 0
    assert "nmap" in result.stdout


def test_status_with_no_assessments_reports_cleanly():
    result = runner.invoke(_app(), ["status"])
    assert result.exit_code != 0
    assert "No assessments found" in result.stdout


def test_findings_with_no_assessments_reports_cleanly():
    result = runner.invoke(_app(), ["findings"])
    assert result.exit_code != 0


@pytest.mark.parametrize(
    "text",
    [
        "what did you find?", "what did you found", "what you found",
        "summary", "show results", "open ports",
    ],
)
def test_natural_language_summary_requests_do_not_trigger_tools(text):
    from sentinel.cli import _is_summary_request

    assert _is_summary_request(text)


def test_investigation_request_is_not_mistaken_for_summary():
    from sentinel.cli import _is_summary_request

    assert not _is_summary_request("inspect the web service")


@pytest.mark.parametrize(
    "text",
    ["can I see it myself", "no, like the web page", "open it in browser"],
)
def test_browser_requests_are_conversational(text):
    from sentinel.cli import _is_browser_request

    assert _is_browser_request(text)


def test_inspect_request_still_uses_the_http_worker():
    from sentinel.cli import _is_browser_request

    assert not _is_browser_request("open and inspect the website on port 80")


def test_wireshark_question_is_capability_request():
    from sentinel.cli import _is_capability_question

    assert _is_capability_question("can you use wireshark?")


def test_ssh_authentication_request_is_not_sent_to_model_planner():
    from sentinel.cli import _is_ssh_auth_request

    assert _is_ssh_auth_request("test the recovered nathan credentials against SSH")
    assert _is_ssh_auth_request("use ssh nathan@10.10.10.5 and the recovered password")
    assert not _is_ssh_auth_request("inspect the SSH banner")


def test_flag_style_self_test_is_rewritten():
    from sentinel.cli import _rewrite_argv

    assert _rewrite_argv(["-test"]) == ["test"]


def test_tool_self_test_command_runs_local_smoke_checks(monkeypatch):
    from sentinel import cli

    monkeypatch.setattr(
        cli.subprocess,
        "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(args[0], 0, "tool version\n", ""),
    )
    result = runner.invoke(_app(), ["test"])

    assert result.exit_code == 0
    assert "Sentinel Tool Self-Test" in result.stdout
    assert "OK" in result.stdout


def test_rounds_is_not_a_public_assess_or_resume_option():
    assess_help = runner.invoke(_app(), ["assess", "--help"])
    resume_help = runner.invoke(_app(), ["resume", "--help"])

    assert assess_help.exit_code == 0
    assert resume_help.exit_code == 0
    assert "--rounds" not in assess_help.stdout
    assert "--rounds" not in resume_help.stdout
