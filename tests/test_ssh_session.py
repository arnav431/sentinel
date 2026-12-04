from pathlib import Path
from types import SimpleNamespace
from io import StringIO

from rich.console import Console

from sentinel.agent import StepOutcome
from sentinel.cli import _handle_ssh_auth_request, _recovered_ftp_credentials
from sentinel.schemas import Assessment, ProposedAction, ToolInvocation
from sentinel.tools.base import default_registry


def test_recovered_ftp_credentials_are_read_only_from_assessment_evidence(store, tmp_path):
    evidence_dir = tmp_path / "evidence"
    assessment = Assessment(target="10.10.10.5", scope_id="scope_test")
    store.save_assessment(assessment)
    assessment_dir = evidence_dir / assessment.assessment_id
    assessment_dir.mkdir(parents=True)
    capture_output = assessment_dir / "ftp.stdout.txt"
    capture_output.write_text(
        "frame.number,ip.src,ip.dst,ftp.request.command,ftp.request.arg\n"
        "1,1.1.1.1,2.2.2.2,USER,nathan\n"
        "2,1.1.1.1,2.2.2.2,PASS,lab-password!\n",
        encoding="utf-8",
    )
    store.save_invocation(ToolInvocation(
        assessment_id=assessment.assessment_id,
        tool_name="tshark",
        operation="protocol_details",
        stdout_path=str(capture_output),
        exit_code=0,
    ))

    assert _recovered_ftp_credentials(assessment, store, evidence_dir) == (
        "nathan", "lab-password!",
    )


def test_credentials_outside_assessment_evidence_are_ignored(store, tmp_path):
    evidence_dir = tmp_path / "evidence"
    assessment = Assessment(target="10.10.10.5", scope_id="scope_test")
    store.save_assessment(assessment)
    outside = tmp_path / "outside.pcap.txt"
    outside.write_text("ftp.request.command,ftp.request.arg\nUSER,nathan\nPASS,secret\n")
    store.save_invocation(ToolInvocation(
        assessment_id=assessment.assessment_id,
        tool_name="tshark", operation="protocol_details",
        stdout_path=str(outside), exit_code=0,
    ))

    assert _recovered_ftp_credentials(assessment, store, evidence_dir) is None


def test_ssh_request_routes_directly_without_model_or_secret_output(store, tmp_path, monkeypatch):
    from sentinel import cli

    evidence_dir = tmp_path / "evidence"
    assessment = Assessment(target="10.10.10.5", scope_id="scope_test")
    store.save_assessment(assessment)
    assessment_dir = evidence_dir / assessment.assessment_id
    assessment_dir.mkdir(parents=True)
    output = assessment_dir / "ftp.stdout.txt"
    output.write_text(
        "ftp.request.command,ftp.request.arg\nUSER,nathan\nPASS,lab-password!\n",
        encoding="utf-8",
    )
    store.save_invocation(ToolInvocation(
        assessment_id=assessment.assessment_id, tool_name="tshark",
        operation="protocol_details", stdout_path=str(output), exit_code=0,
    ))

    class FakeAgent:
        settings = SimpleNamespace(evidence_dir=evidence_dir)
        proposed = None

        def run_direct_action(self, _assessment, proposed, approval_cb=None):
            self.proposed = proposed
            return StepOutcome(
                step=SimpleNamespace(proposed_action=proposed),
                executed=False,
                skipped_reason="test stopped before network",
            )

    agent = FakeAgent()
    console_output = StringIO()
    monkeypatch.setattr(cli, "console", Console(file=console_output, force_terminal=False))

    handled = _handle_ssh_auth_request(
        "test the recovered nathan credentials against SSH", agent, assessment, store,
    )

    assert handled is True
    assert agent.proposed.operation == "verify_credentials"
    assert agent.proposed.arguments["password"] == "lab-password!"
    assert "lab-password!" not in console_output.getvalue()


def test_explicit_out_of_scope_ssh_host_is_refused_before_action(store, tmp_path, monkeypatch):
    from sentinel import cli

    assessment = Assessment(target="10.10.10.5", scope_id="scope_test")
    store.save_assessment(assessment)

    class FakeAgent:
        settings = SimpleNamespace(evidence_dir=tmp_path / "evidence")

        def run_direct_action(self, *_args, **_kwargs):
            raise AssertionError("out-of-scope request reached execution")

    monkeypatch.setattr(cli, "console", Console(file=StringIO(), force_terminal=False))
    assert _handle_ssh_auth_request(
        "use ssh nathan@10.10.10.99 with the recovered password",
        FakeAgent(), assessment, store,
    ) is True


def test_model_selected_ssh_operation_receives_backend_credentials(store, tmp_path):
    from sentinel.agent import Agent

    evidence_dir = tmp_path / "evidence"
    assessment = Assessment(target="10.10.10.5", scope_id="scope_test")
    store.save_assessment(assessment)
    assessment_dir = evidence_dir / assessment.assessment_id
    assessment_dir.mkdir(parents=True)
    output = assessment_dir / "ftp.stdout.txt"
    output.write_text(
        "ftp.request.command,ftp.request.arg\nUSER,nathan\nPASS,lab-password!\n",
        encoding="utf-8",
    )
    store.save_invocation(ToolInvocation(
        assessment_id=assessment.assessment_id, tool_name="tshark",
        operation="protocol_details", stdout_path=str(output), exit_code=0,
    ))

    agent = object.__new__(Agent)
    agent.store = store
    agent.settings = SimpleNamespace(evidence_dir=evidence_dir)
    agent.registry = default_registry()
    proposed = ProposedAction(
        tool_name="ssh", operation="find_flags", rationale="model-selected",
        arguments={"host": "10.10.10.5", "port": 22},
    )

    arguments = agent._action_args(assessment, proposed)

    assert arguments["username"] == "nathan"
    assert arguments["password"] == "lab-password!"
