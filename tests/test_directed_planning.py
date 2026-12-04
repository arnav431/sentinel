from sentinel.planner import build_context, next_plan
from sentinel.schemas import Assessment, Plan


class CapturingModel:
    def __init__(self):
        self.context = None

    def create_plan(self, context):
        self.context = context
        return Plan(assessment_id=context["assessment_id"], phase=context["phase"])


def test_user_request_is_added_to_planning_context(store, registry):
    assessment = Assessment(target="10.10.10.5", scope_id="scope_test")
    store.save_assessment(assessment)
    model = CapturingModel()

    next_plan(
        assessment, store, registry, model,
        user_request="investigate the MySQL service",
    )

    assert model.context["user_request"] == "investigate the MySQL service"


def test_ssh_credentials_are_backend_supplied_not_exposed_to_model(store, registry, monkeypatch):
    assessment = Assessment(target="10.10.10.5", scope_id="scope_test")
    store.save_assessment(assessment)
    ssh = registry.get("ssh")
    monkeypatch.setattr(ssh, "is_operation_installed", lambda _operation: True)

    context = build_context(assessment, store, registry)
    operation = next(
        item for item in context["available_operations"]
        if item["tool_name"] == "ssh" and item["operation"] == "find_flags"
    )

    assert operation["backend_supplied_arguments"] == ["username", "password"]
    assert "username" not in operation["arguments_schema"]["properties"]
    assert "password" not in operation["arguments_schema"]["properties"]
