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


def test_assessments_command_handles_empty_store():
    result = runner.invoke(_app(), ["assessments"])

    assert result.exit_code == 0
    assert "No assessments found" in result.stdout


def test_assessments_command_lists_saved_assessments():
    from sentinel.config import get_settings
    from sentinel.schemas import Assessment, AssessmentPhase
    from sentinel.state_store import StateStore

    assessment = Assessment(
        target="10.10.10.5",
        scope_id="scope_test",
        phase=AssessmentPhase.INVESTIGATION,
    )
    StateStore(get_settings().db_path).save_assessment(assessment)

    result = runner.invoke(_app(), ["assessments"])

    assert result.exit_code == 0
    assert "Saved Assessments" in result.stdout
    assert assessment.assessment_id in result.stdout
    assert "10.10.10.5" in result.stdout
    assert "investigation" in result.stdout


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


def test_short_r_rewrites_to_hidden_resume_command():
    from sentinel.cli import _rewrite_argv

    assert _rewrite_argv(["-r", "assess_123"]) == ["_resume", "assess_123"]
    assert _rewrite_argv(["resume", "assess_123"]) == ["resume", "assess_123"]
    assert _rewrite_argv(["-resume", "assess_123"]) == ["-resume", "assess_123"]


def test_short_g_rewrites_to_hidden_report_command():
    from sentinel.cli import _rewrite_argv

    assert _rewrite_argv(["-g", "assess_123"]) == ["_report", "assess_123"]


def test_short_l_rewrites_to_assessments_command():
    from sentinel.cli import _rewrite_argv

    assert _rewrite_argv(["-l"]) == ["assessments"]


def test_config_shortcut_rewrites_to_hidden_config_command():
    from sentinel.cli import _rewrite_argv

    assert _rewrite_argv(["-config"]) == ["_config"]


def test_config_command_creates_editable_user_env(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_CONFIG_DIR", str(tmp_path / "config"))

    result = runner.invoke(_app(), ["_config"])

    assert result.exit_code == 0
    config_path = tmp_path / "config" / ".env"
    assert config_path.is_file()
    assert "Created:" in result.stdout
    assert ".env" in result.stdout
    assert "OPENROUTER_API_KEY=" in config_path.read_text(encoding="utf-8")


@pytest.mark.parametrize("argv", [["resume", "assess_123"], ["-resume", "assess_123"]])
def test_legacy_resume_commands_are_removed(argv):
    result = runner.invoke(_app(), argv)

    assert result.exit_code != 0


def test_standalone_report_command_is_removed():
    result = runner.invoke(_app(), ["report", "assess_123"])

    assert result.exit_code != 0


def test_root_help_lists_only_current_public_syntax():
    result = runner.invoke(_app(), ["--help"])

    assert result.exit_code == 0
    assert "-a TARGET" in result.stdout
    assert "-c -a TARGET" in result.stdout
    assert "-r ID" in result.stdout
    assert "-g ID" in result.stdout
    assert "-l" in result.stdout
    assert "-resume" not in result.stdout
    assert "report --assessment" not in result.stdout
    assert "resume <" not in result.stdout


def test_short_help_alias_is_removed():
    result = runner.invoke(_app(), ["-h"])

    assert result.exit_code != 0


def test_report_format_rejects_unsupported_value():
    result = runner.invoke(_app(), ["_report", "assess_123", "--format", "json"])

    assert result.exit_code != 0


def test_combined_chat_assess_flags_start_interactive_assessment():
    from sentinel.cli import _rewrite_argv

    assert _rewrite_argv(["-c", "-a", "10.10.10.5"]) == [
        "assess", "10.10.10.5", "-session",
    ]


def test_startup_art_contains_brand_without_paste_escapes():
    from sentinel.cli import _STARTUP_ART

    assert "███████╗███████╗" in _STARTUP_ART
    assert "\\" not in _STARTUP_ART


def test_custom_cli_help_is_compact_and_branded(monkeypatch):
    from io import StringIO
    from rich.console import Console
    from sentinel import cli

    buffer = StringIO()
    monkeypatch.setattr(cli, "console", Console(file=buffer, force_terminal=False))

    cli._print_cli_help()

    output = buffer.getvalue()
    assert output.startswith("\n")
    assert "REASON. EXECUTE. SECURE." in output
    assert "AUTHORIZED SECURITY ASSESSMENT ASSISTANT" in output
    assert "-a <target>" in output
    assert "-r <id>" in output
    assert "-g <id>" in output
    assert "AUTHORIZED USE ONLY" in output
    assert "Options" not in output


@pytest.mark.parametrize(
    ("argv", "expected"),
    [
        (["chat"], True),
        (["chat", "-id", "assess_1"], True),
        (["_resume", "assess_1"], True),
        (["assess", "10.10.10.5"], False),
        (["assess", "10.10.10.5", "-session"], True),
        (["assess", "10.10.10.5", "-no-session"], False),
        (["tools"], False),
        (["test"], False),
        ([], False),
    ],
)
def test_startup_art_is_shown_for_conversational_modes(argv, expected):
    from sentinel.cli import _show_startup_art

    assert _show_startup_art(argv) is expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("resume assessment <assess_123>", (True, "assess_123")),
        ("resume assessment <   >", (True, None)),
        ("resume assessment", (True, None)),
        ("some new command", (False, None)),
    ],
)
def test_chat_resume_command_parsing(text, expected):
    from sentinel.cli import _parse_chat_resume_request

    assert _parse_chat_resume_request(text) == expected


def test_resume_summary_lists_recent_steps_without_arguments():
    from sentinel.cli import _build_resume_summary
    from sentinel.config import get_settings
    from sentinel.schemas import Assessment, ToolInvocation
    from sentinel.state_store import StateStore

    store = StateStore(get_settings().db_path)
    assessment = Assessment(target="10.10.10.5", scope_id="scope_x")
    store.save_assessment(assessment)
    store.save_invocation(ToolInvocation(
        assessment_id=assessment.assessment_id,
        tool_name="ssh",
        operation="verify_credentials",
        args=["ssh", "user:secret@10.10.10.5"],
        exit_code=0,
    ))

    summary = _build_resume_summary(assessment, store)

    assert "ssh.verify_credentials: exit 0" in summary
    assert "secret" not in summary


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
    resume_help = runner.invoke(_app(), ["_resume", "--help"])

    assert assess_help.exit_code == 0
    assert resume_help.exit_code == 0
    assert "--rounds" not in assess_help.stdout
    assert "--rounds" not in resume_help.stdout
