from __future__ import annotations

import json

import pytest

from sentinel.reports import SENTINEL_ASCII_ART, generate_json_report, generate_markdown_report, generate_pdf_report
from sentinel.schemas import Assessment, AssessmentPhase, Finding, FindingSeverity, OutputRecord, VerificationStatus
from sentinel.state_store import StateStore


def _assessment_with_finding(store: StateStore) -> Assessment:
    a = Assessment(target="10.10.10.5", scope_id="scope_x", phase=AssessmentPhase.REPORTING)
    store.save_assessment(a)
    f = Finding(
        assessment_id=a.assessment_id,
        title="Anonymous FTP login",
        description="FTP allows anonymous access.",
        severity=FindingSeverity.MEDIUM,
        confidence=0.9,
        verification_status=VerificationStatus.CONFIRMED,
        remediation="Disable anonymous FTP access.",
    )
    store.save_finding(f)
    return a


def test_markdown_report_contains_finding(store: StateStore, tmp_settings):
    a = _assessment_with_finding(store)
    path = generate_markdown_report(a, store, tmp_settings.reports_dir)
    text = path.read_text()
    assert "Anonymous FTP login" in text
    assert "Disable anonymous FTP access" in text
    assert a.assessment_id in text


def test_json_report_round_trips(store: StateStore, tmp_settings):
    a = _assessment_with_finding(store)
    path = generate_json_report(a, store, tmp_settings.reports_dir)
    data = json.loads(path.read_text())
    assert data["assessment"]["assessment_id"] == a.assessment_id
    assert len(data["findings"]) == 1
    assert data["findings"][0]["title"] == "Anonymous FTP login"


def test_reports_include_saved_outputs(store: StateStore, tmp_settings):
    a = _assessment_with_finding(store)
    store.save_output(OutputRecord(
        assessment_id=a.assessment_id,
        kind="model_interpretation",
        role="assistant",
        content="Saved model output",
    ))

    json_path = generate_json_report(a, store, tmp_settings.reports_dir)
    markdown_path = generate_markdown_report(a, store, tmp_settings.reports_dir)

    assert json.loads(json_path.read_text())["outputs"][0]["content"] == "Saved model output"
    assert "Saved model output" in markdown_path.read_text()


def test_pdf_report_contains_assessment_content_and_art_once(store: StateStore, tmp_settings):
    pytest.importorskip("reportlab")
    pypdf = pytest.importorskip("pypdf")
    a = _assessment_with_finding(store)

    path = generate_pdf_report(a, store, tmp_settings.reports_dir)
    text = "\n".join(page.extract_text() or "" for page in pypdf.PdfReader(path).pages)

    assert path.read_bytes().startswith(b"%PDF-")
    assert "Sentinel Assessment Report" in text
    assert "Anonymous FTP login" in text
    assert text.count(SENTINEL_ASCII_ART.splitlines()[0].strip()) == 1


def test_markdown_and_pdf_reports_highlight_captured_flag(store: StateStore, tmp_settings):
    pytest.importorskip("reportlab")
    pypdf = pytest.importorskip("pypdf")
    a = _assessment_with_finding(store)
    store.save_output(OutputRecord(
        assessment_id=a.assessment_id,
        kind="flag_capture",
        role="system",
        content=json.dumps({
            "filename": "user.txt",
            "path": "user.txt",
            "value": "cfb6013a31bf775e78236aaee5dd80f9",
            "host": "10.129.160.190",
            "username": "nathan",
            "method": "TShark credential recovery -> SSH authentication -> approved file read",
        }),
    ))

    markdown = generate_markdown_report(a, store, tmp_settings.reports_dir).read_text()
    pdf_path = generate_pdf_report(a, store, tmp_settings.reports_dir)
    pdf_text = "\n".join(page.extract_text() or "" for page in pypdf.PdfReader(pdf_path).pages)

    for text in (markdown, pdf_text):
        assert "Captured Flags" in text
        assert "user.txt" in text
        assert "cfb6013a31bf775e78236aaee5dd80f9" in text
        assert "nathan" in text
