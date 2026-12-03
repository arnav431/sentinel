from sentinel.planner import next_plan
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
