from io import StringIO

from rich.console import Console

from sentinel.agent import StepOutcome
from sentinel.schemas import PlanStep, ProposedAction


def test_action_output_prints_specific_interpretation(monkeypatch):
    from sentinel import cli

    buffer = StringIO()
    monkeypatch.setattr(cli, "console", Console(file=buffer, force_terminal=False))
    step = PlanStep(
        step_number=1,
        proposed_action=ProposedAction(
            tool_name="http",
            operation="fetch_page",
            rationale="Inspect the homepage",
            arguments={"url": "http://10.10.10.5/"},
        ),
    )
    outcome = StepOutcome(
        step=step,
        executed=True,
        exit_code=0,
        interpretation_summary="The homepage links to /netstat.",
        new_hypotheses=("The /netstat endpoint may disclose connections.",),
    )

    cli._print_outcomes([outcome])

    output = buffer.getvalue()
    assert "The homepage links to /netstat." in output
    assert "The /netstat endpoint may disclose connections." in output
    assert "I found 3 open services" not in output
    assert "[Sentinel] : Completed http.fetch_page." in output


def test_one_shot_assessment_result_is_compact(monkeypatch):
    from types import SimpleNamespace
    from sentinel import cli

    buffer = StringIO()
    monkeypatch.setattr(cli, "console", Console(file=buffer, force_terminal=False))
    assessment = SimpleNamespace(assessment_id="assess_123")
    service = SimpleNamespace(
        port=80,
        protocol="tcp",
        service_name="http",
        product="Gunicorn",
        version=None,
    )
    store = SimpleNamespace(list_services=lambda _assessment_id: [service])

    cli._print_assessment_start_result(assessment, store)

    assert buffer.getvalue() == (
        "Found 1 open service:\n"
        "  80/tcp http — Gunicorn\n"
        "assessment started assess_123\n"
    )
