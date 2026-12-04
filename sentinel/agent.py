"""The core agent loop.

Implements the read -> plan -> validate -> approve -> execute -> parse ->
update -> decide-next -> stop cycle described in the design. Every step
that touches policy, scope, or execution goes through the dedicated
modules for those concerns — this file is orchestration only.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
from typing import Callable, Optional

from rich.console import Console

from sentinel.config import Settings
from sentinel.credentials import recovered_ftp_credentials
from sentinel.executor import Executor
from sentinel.flag_capture import parse_flag_capture
from sentinel.findings import apply_interpretation
from sentinel.model_runtime import ModelRuntime, ModelRuntimeError
from sentinel.planner import build_context, next_plan
from sentinel.policy import PolicyEngine, PolicyViolation
from sentinel.schemas import Assessment, AssessmentPhase, OutputRecord, PlanStep, ProposedAction, Service
from sentinel.scope import ScopeManager
from sentinel.state_store import StateStore
from sentinel.tools.base import ToolRegistry

ApprovalCallback = Callable[[PlanStep], bool]


@dataclass
class StepOutcome:
    step: PlanStep
    executed: bool
    skipped_reason: Optional[str] = None
    exit_code: Optional[int] = None
    timed_out: bool = False
    interpretation_summary: str = ""
    new_hypotheses: tuple[str, ...] = ()
    stdout_excerpt: str = ""
    stderr_excerpt: str = ""


class Agent:
    def __init__(
        self,
        store: StateStore,
        registry: ToolRegistry,
        scope: ScopeManager,
        model: ModelRuntime,
        settings: Settings,
        console: Optional[Console] = None,
    ):
        self.store = store
        self.registry = registry
        self.scope = scope
        self.model = model
        self.settings = settings
        self.policy = PolicyEngine(registry, scope, store, settings)
        self.executor = Executor(store, settings)
        self.console = console or Console()

    def start_assessment(self, target: str, max_iterations: int | None = None) -> Assessment:
        scope_entry = self.scope.require_in_scope(target)
        assessment = Assessment(
            target=target,
            scope_id=scope_entry.scope_id,
            phase=AssessmentPhase.RECON,
            max_iterations=max_iterations or self.settings.max_iterations_default,
        )
        self.store.save_assessment(assessment)
        return assessment

    def run_iteration(
        self,
        assessment: Assessment,
        approval_cb: Optional[ApprovalCallback] = None,
        auto_approve: bool = False,
        user_request: str | None = None,
    ) -> list[StepOutcome]:
        """Run exactly one plan -> execute cycle. Returns what happened so
        the CLI can render it. Raises PolicyViolation if the iteration
        budget is exhausted."""
        self.policy.check_iteration_budget(assessment)

        if user_request:
            self.store.save_output(OutputRecord(
                assessment_id=assessment.assessment_id,
                kind="session_request", role="user", content=user_request,
            ))

        try:
            plan = next_plan(
                assessment, self.store, self.registry, self.model,
                user_request=user_request,
            )
        except ModelRuntimeError as exc:
            self.store.save_output(OutputRecord(
                assessment_id=assessment.assessment_id,
                kind="model_error", role="system", content=str(exc),
            ))
            self.console.print(f"[red]Model error:[/red] {exc}")
            return []

        self.store.save_output(OutputRecord(
            assessment_id=assessment.assessment_id,
            kind="model_plan", role="assistant", content=plan.model_dump_json(),
        ))

        outcomes: list[StepOutcome] = []
        for step in plan.steps:
            outcome = self._run_step(assessment, step, approval_cb, auto_approve)
            outcomes.append(outcome)

        assessment.iteration_count += 1
        self.store.save_assessment(assessment)
        return outcomes

    def run_direct_action(
        self,
        assessment: Assessment,
        proposed: ProposedAction,
        approval_cb: Optional[ApprovalCallback] = None,
    ) -> StepOutcome:
        """Execute one explicitly user-directed registered action.

        This bypasses model planning, never policy/scope/approval validation.
        It is used for unambiguous session intents such as a supplied SSH
        credential check, where asking the model to choose an alternative is
        both surprising and unsafe.
        """
        self.policy.check_iteration_budget(assessment)
        step = PlanStep(
            step_number=assessment.iteration_count + 1,
            proposed_action=proposed,
            expected_evidence="Result of the explicitly requested validated action.",
        )
        outcome = self._run_step(assessment, step, approval_cb, auto_approve=False)
        assessment.iteration_count += 1
        self.store.save_assessment(assessment)
        return outcome

    def _run_step(
        self,
        assessment: Assessment,
        step: PlanStep,
        approval_cb: Optional[ApprovalCallback],
        auto_approve: bool,
    ) -> StepOutcome:
        proposed = step.proposed_action
        try:
            validated = self.policy.validate_action(
                assessment, proposed, self._action_args(assessment, proposed)
            )
        except PolicyViolation as exc:
            self.console.print(f"[yellow]Skipped step {step.step_number}:[/yellow] {exc}")
            return StepOutcome(step=step, executed=False, skipped_reason=str(exc))

        if validated.needs_approval and not auto_approve:
            approval = self.policy.request_approval(
                assessment.assessment_id,
                invocation_id="pending",
                summary=f"{validated.tool.name}.{validated.operation.name} -> {' '.join(validated.argv)}",
            )
            approved = approval_cb(step) if approval_cb else False
            self.policy.decide_approval(approval, approved)
            if not approved:
                return StepOutcome(step=step, executed=False, skipped_reason="approval denied")

        inv = self.executor.run(assessment.assessment_id, validated)
        interpretation_summary = ""
        new_hypotheses: tuple[str, ...] = ()

        stdout, stderr = self.executor.read_output(inv)
        if (
            inv.exit_code == 0 and not inv.timed_out and not inv.error
            and validated.tool.name == "ssh"
            and validated.operation.name == "execute_command"
        ):
            capture = parse_flag_capture(
                validated.args.command,
                stdout,
                host=validated.args.host,
                username=validated.args.username,
            )
            if capture is not None:
                self.store.save_output(OutputRecord(
                    assessment_id=assessment.assessment_id,
                    kind="flag_capture",
                    role="system",
                    content=json.dumps(capture, sort_keys=True),
                ))
        if (
            inv.exit_code == 0 and not inv.timed_out and not inv.error
            and not validated.operation.interactive
        ):
            if validated.operation.parse_output:
                try:
                    parsed = validated.operation.parse_output(stdout, stderr, inv.exit_code)
                    for service in parsed.get("services", []):
                        self.store.upsert_service(assessment.assessment_id, Service(**service))
                except Exception as exc:
                    self.console.print(f"[yellow]Could not parse tool output:[/yellow] {exc}")
            try:
                interpretation = self.model.interpret_result({
                    "tool": validated.tool.name,
                    "operation": validated.operation.name,
                    "argv": validated.argv,
                    "exit_code": inv.exit_code,
                    "stdout_excerpt": stdout[:8000],
                })
                self.store.save_output(OutputRecord(
                    assessment_id=assessment.assessment_id,
                    kind="model_interpretation", role="assistant",
                    content=interpretation.model_dump_json(),
                ))
                apply_interpretation(assessment.assessment_id, self.store, interpretation)
                interpretation_summary = interpretation.summary.strip()
                new_hypotheses = tuple(interpretation.new_hypotheses)
            except ModelRuntimeError as exc:
                self.store.save_output(OutputRecord(
                    assessment_id=assessment.assessment_id,
                    kind="model_error", role="system", content=str(exc),
                ))
                self.console.print(f"[yellow]Could not interpret output:[/yellow] {exc}")

        return StepOutcome(
            step=step, executed=True,
            exit_code=inv.exit_code, timed_out=inv.timed_out,
            interpretation_summary=interpretation_summary,
            new_hypotheses=new_hypotheses,
            stdout_excerpt=stdout[:8000],
            stderr_excerpt=stderr[:2000],
        )

    def _action_args(self, assessment: Assessment, proposed) -> dict:
        args = dict(proposed.arguments)
        if proposed.target_hint and not any(key in args for key in ("target", "host", "url", "name")):
            tool = self.registry.get(proposed.tool_name)
            operation = tool.get_operation(proposed.operation) if tool else None
            fields = operation.args_model.model_fields if operation else {}
            target_field = next((key for key in ("target", "host", "url", "name") if key in fields), "target")
            args[target_field] = proposed.target_hint
        if proposed.tool_name == "ssh" and proposed.operation in {
            "verify_credentials", "find_flags", "interactive_shell", "execute_command",
        }:
            args.setdefault("host", assessment.target)
            args.setdefault("port", 22)
            if "username" not in args or "password" not in args:
                recovered = recovered_ftp_credentials(
                    assessment, self.store, self.settings.evidence_dir,
                )
                if recovered is not None:
                    username, password = recovered
                    args.setdefault("username", username)
                    args.setdefault("password", password)
        return args

    def resume_assessment(self, assessment_id: str) -> Assessment:
        assessment = self.store.get_assessment(assessment_id)
        if assessment is None:
            raise ValueError(f"No such assessment: {assessment_id}")
        # Revalidate scope before continuing — an entry may have been removed
        # since the assessment was paused.
        self.scope.require_in_scope(assessment.target)
        if assessment.status == "cancelled":
            raise ValueError(f"Assessment {assessment_id} was cancelled and cannot be resumed.")
        assessment.status = "active"
        assessment.updated_at = datetime.now(timezone.utc)
        self.store.save_assessment(assessment)
        return assessment
