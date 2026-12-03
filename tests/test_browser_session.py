from sentinel.schemas import Assessment, ToolInvocation


def test_latest_http_url_uses_last_validated_http_invocation(store):
    from sentinel.cli import _latest_http_url

    assessment = Assessment(target="10.10.10.5", scope_id="scope_test")
    store.save_assessment(assessment)
    store.save_invocation(ToolInvocation(
        assessment_id=assessment.assessment_id,
        tool_name="http",
        operation="fetch_page",
        args=["curl", "-s", "http://10.10.10.5/capture"],
        exit_code=0,
    ))

    assert _latest_http_url(assessment, store) == "http://10.10.10.5/capture"
