"""Planning layer.

Builds the context handed to the model and turns the model's structured
`Plan` into a queue of `ProposedAction`s for the agent loop. Deciding
which operations even *exist* to propose comes from the tool registry,
not from the model's imagination.
"""
from __future__ import annotations

from typing import Any

from sentinel.model_runtime import ModelRuntime
from sentinel.schemas import Assessment, Plan
from sentinel.state_store import StateStore
from sentinel.tools.base import ToolRegistry


def build_context(assessment: Assessment, store: StateStore, registry: ToolRegistry) -> dict[str, Any]:
    services = store.list_services(assessment.assessment_id)
    hypotheses = store.list_hypotheses(assessment.assessment_id)
    findings = store.list_findings(assessment.assessment_id)
    invocations = store.list_invocations(assessment.assessment_id)

    available_operations = []
    for tool in registry.all():
        for op in tool.operations().values():
            if not tool.is_operation_installed(op):
                continue
            schema = op.args_model.model_json_schema()
            properties = dict(schema.get("properties", {}))
            required = list(schema.get("required", []))
            backend_supplied: list[str] = []
            if tool.name == "ssh" and op.name in {
                "verify_credentials", "find_flags", "interactive_shell", "execute_command",
            }:
                for field in ("username", "password"):
                    if field in properties:
                        properties.pop(field)
                        backend_supplied.append(field)
                    if field in required:
                        required.remove(field)
            available_operations.append({
                "tool_name": tool.name,
                "operation": op.name,
                "description": op.description,
                "risk": op.risk.value,
                "arguments_schema": {
                    "type": "object",
                    "properties": properties,
                    "required": required,
                },
                "backend_supplied_arguments": backend_supplied,
            })

    return {
        "assessment_id": assessment.assessment_id,
        "target": assessment.target,
        "phase": assessment.phase.value,
        "iteration_count": assessment.iteration_count,
        "max_iterations": assessment.max_iterations,
        "services": [s.model_dump(mode="json") for s in services],
        "hypotheses": [h.model_dump(mode="json") for h in hypotheses],
        "findings": [f.model_dump(mode="json") for f in findings],
        "completed_operations": [
            {
                "tool": i.tool_name,
                "operation": i.operation,
                "args": i.args,
                "exit_code": i.exit_code,
            }
            for i in invocations
        ],
        "available_operations": available_operations,
    }


def next_plan(
    assessment: Assessment,
    store: StateStore,
    registry: ToolRegistry,
    model: ModelRuntime,
    user_request: str | None = None,
) -> Plan:
    context = build_context(assessment, store, registry)
    if user_request:
        context["user_request"] = user_request
    return model.create_plan(context)
