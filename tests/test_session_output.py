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
    assert "[sentinel] : Completed http.fetch_page." in output
