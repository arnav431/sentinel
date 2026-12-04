"""Markdown, PDF, and JSON reports for completed or in-progress assessments."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from sentinel.flag_capture import extract_flag_captures
from sentinel.schemas import Assessment
from sentinel.state_store import StateStore


SENTINEL_ASCII_ART = r"""
  _____ _____ _   _ _____ ___ _   _ _____ _
 / ____|  ___| \ | |_   _|_ _| \ | |  ___| |
 \____ \ |__ |  \| | | |  | ||  \| | |__ | |
  ___) |  __|| |\  | | |  | || |\  |  __|| |
 |____/|_____|_| \_| |_| |___|_| \_|_____|_____|
""".strip("\n")


def _gather(assessment: Assessment, store: StateStore) -> dict:
    return {
        "assessment": assessment.model_dump(mode="json"),
        "services": [s.model_dump(mode="json") for s in store.list_services(assessment.assessment_id)],
        "hypotheses": [h.model_dump(mode="json") for h in store.list_hypotheses(assessment.assessment_id)],
        "findings": [f.model_dump(mode="json") for f in store.list_findings(assessment.assessment_id)],
        "invocations": [i.model_dump(mode="json") for i in store.list_invocations(assessment.assessment_id)],
        "outputs": [o.model_dump(mode="json") for o in store.list_outputs(assessment.assessment_id)],
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }


def generate_json_report(assessment: Assessment, store: StateStore, out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{assessment.assessment_id}.json"
    data = _gather(assessment, store)
    data["captured_flags"] = extract_flag_captures(data["outputs"])
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return path


def generate_markdown_report(assessment: Assessment, store: StateStore, out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{assessment.assessment_id}.md"
    data = _gather(assessment, store)
    captures = extract_flag_captures(data["outputs"])

    lines: list[str] = []
    lines.append(f"# Sentinel Assessment Report — {assessment.target}")
    lines.append("")
    lines.append(f"- **Assessment ID:** {assessment.assessment_id}")
    lines.append(f"- **Phase:** {assessment.phase.value}")
    lines.append(f"- **Status:** {assessment.status}")
    lines.append(f"- **Created:** {assessment.created_at.isoformat()}")
    lines.append(f"- **Iterations used:** {assessment.iteration_count}/{assessment.max_iterations}")
    lines.append("")

    lines.append("## Discovered Services")
    if data["services"]:
        lines.append("")
        lines.append("| Host | Port | Protocol | Service | Product/Version |")
        lines.append("|---|---|---|---|---|")
        for s in data["services"]:
            pv = " / ".join(x for x in [s.get("product"), s.get("version")] if x)
            lines.append(f"| {s['host']} | {s['port']} | {s['protocol']} | {s.get('service_name') or '-'} | {pv or '-'} |")
    else:
        lines.append("_No services recorded yet._")
    lines.append("")

    if captures:
        lines.append("## Captured Flags")
        lines.append("")
        lines.append("| Flag file | Captured value | SSH user | Host |")
        lines.append("|---|---|---|---|")
        for capture in captures:
            lines.append(
                f"| `{capture['filename']}` | `{capture['value']}` | "
                f"`{capture['username']}` | `{capture['host']}` |"
            )
        lines.append("")
        lines.append("### Capture Path")
        lines.append("")
        lines.append(
            "TShark recovered a username and password from captured FTP traffic. "
            "Sentinel correlated those credentials with the target's open SSH service, "
            "validated one credential pair, enumerated the authenticated user's accessible "
            "files, and retrieved the flag through an explicitly approved SSH command."
        )
        lines.append("")
        lines.append(
            "This confirms user-level flag capture only. It does not by itself demonstrate "
            "root access or privilege escalation."
        )
        lines.append("")

    lines.append("## Investigation Timeline")
    lines.append("")
    if data["invocations"]:
        lines.append("| # | Tool | Operation | Exit Code | Timed Out |")
        lines.append("|---|---|---|---|---|")
        for idx, inv in enumerate(data["invocations"], start=1):
            lines.append(f"| {idx} | {inv['tool_name']} | {inv['operation']} | {inv.get('exit_code')} | {inv.get('timed_out')} |")
    else:
        lines.append("_No tool invocations recorded yet._")
    lines.append("")

    lines.append("## Saved Output Journal")
    lines.append("")
    if data["outputs"]:
        for output in data["outputs"]:
            lines.append(f"### {output['created_at']} — {output['kind']} ({output['role']})")
            lines.append("")
            lines.append("```text")
            lines.append(output["content"].replace("```", "` ` `"))
            lines.append("```")
            lines.append("")
    else:
        lines.append("_No generated outputs recorded yet._")
        lines.append("")

    lines.append("## Hypotheses Tested")
    lines.append("")
    if data["hypotheses"]:
        for h in data["hypotheses"]:
            lines.append(f"- **[{h['status'].upper()}]** {h['description']}")
            if h.get("rationale"):
                lines.append(f"  - Rationale: {h['rationale']}")
    else:
        lines.append("_No hypotheses recorded yet._")
    lines.append("")

    lines.append("## Findings")
    lines.append("")
    confirmed = [f for f in data["findings"] if f["verification_status"] == "confirmed"]
    unresolved = [f for f in data["findings"] if f["verification_status"] != "confirmed"]

    lines.append("### Confirmed")
    if confirmed:
        for f in confirmed:
            lines.append(f"- **[{f['severity'].upper()}] {f['title']}** (confidence {f['confidence']:.2f})")
            lines.append(f"  - {f['description']}")
            if f.get("remediation"):
                lines.append(f"  - Remediation: {f['remediation']}")
    else:
        lines.append("_None confirmed yet._")
    lines.append("")

    lines.append("### Unresolved / Unverified")
    if unresolved:
        for f in unresolved:
            lines.append(f"- **[{f['verification_status']}] {f['title']}** (confidence {f['confidence']:.2f})")
            lines.append(f"  - {f['description']}")
    else:
        lines.append("_None._")
    lines.append("")

    lines.append("---")
    lines.append(f"_Generated by Sentinel at {data['generated_at']}._")

    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def generate_pdf_report(assessment: Assessment, store: StateStore, out_dir: Path) -> Path:
    """Generate a branded, reviewer-friendly PDF from the same report data."""
    try:
        from reportlab.lib import colors
        from reportlab.lib.enums import TA_LEFT
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.platypus import (
            BaseDocTemplate, Frame, KeepTogether, PageBreak, PageTemplate,
            Paragraph, Preformatted, Spacer, Table, TableStyle,
        )
    except ImportError as exc:  # pragma: no cover - exercised in minimal installs
        raise RuntimeError(
            "PDF reporting requires reportlab. Install Sentinel's project dependencies first."
        ) from exc

    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{assessment.assessment_id}.pdf"
    data = _gather(assessment, store)
    captures = extract_flag_captures(data["outputs"])
    page_w, page_h = A4
    navy = colors.HexColor("#0B1739")
    cyan = colors.HexColor("#00B8D9")
    ink = colors.HexColor("#172033")
    muted = colors.HexColor("#667085")
    pale = colors.HexColor("#F4F7FB")
    line = colors.HexColor("#D7DFEA")
    severity_colors = {
        "critical": colors.HexColor("#B42318"), "high": colors.HexColor("#D92D20"),
        "medium": colors.HexColor("#DC6803"), "low": colors.HexColor("#1570EF"),
        "info": colors.HexColor("#475467"),
    }

    styles = getSampleStyleSheet()
    title = ParagraphStyle("SentinelTitle", parent=styles["Title"], fontName="Helvetica-Bold",
                           fontSize=25, leading=29, textColor=navy, alignment=TA_LEFT)
    subtitle = ParagraphStyle("SentinelSubtitle", parent=styles["Normal"], fontName="Helvetica",
                              fontSize=10, leading=14, textColor=muted)
    heading = ParagraphStyle("SentinelHeading", parent=styles["Heading2"], fontName="Helvetica-Bold",
                             fontSize=14, leading=18, textColor=navy, spaceBefore=8, spaceAfter=8)
    body = ParagraphStyle("SentinelBody", parent=styles["BodyText"], fontName="Helvetica",
                          fontSize=8.5, leading=12, textColor=ink, spaceAfter=5)
    small = ParagraphStyle("SentinelSmall", parent=body, fontSize=7.2, leading=9.5, textColor=muted)
    label = ParagraphStyle("SentinelLabel", parent=body, fontName="Helvetica-Bold", textColor=navy)
    code = ParagraphStyle("SentinelCode", parent=styles["Code"], fontName="Courier", fontSize=6.6,
                          leading=8.4, textColor=ink, backColor=pale, borderColor=line,
                          borderWidth=0.5, borderPadding=7, spaceAfter=8)

    def safe(value: object) -> str:
        import html
        return html.escape(str(value)).replace("\n", "<br/>")

    def header_footer(canvas, doc) -> None:
        canvas.saveState()
        canvas.setFillColor(navy)
        canvas.rect(0, page_h - 18 * mm, page_w, 18 * mm, stroke=0, fill=1)
        canvas.setFillColor(colors.white)
        canvas.setFont("Helvetica-Bold", 9)
        canvas.drawString(18 * mm, page_h - 11 * mm, "SENTINEL  /  SECURITY ASSESSMENT")
        canvas.setStrokeColor(line)
        canvas.line(18 * mm, 15 * mm, page_w - 18 * mm, 15 * mm)
        canvas.setFillColor(muted)
        canvas.setFont("Helvetica", 7)
        canvas.drawString(18 * mm, 10 * mm, "Authorized security assessment report")
        canvas.drawRightString(page_w - 18 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    frame = Frame(18 * mm, 19 * mm, page_w - 36 * mm, page_h - 43 * mm, id="report")
    doc = BaseDocTemplate(str(path), pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm,
                          topMargin=24 * mm, bottomMargin=19 * mm,
                          title=f"Sentinel Assessment - {assessment.target}", author="Sentinel")
    doc.addPageTemplates(PageTemplate(id="sentinel", frames=[frame], onPage=header_footer))

    story = [Spacer(1, 9 * mm), Paragraph("Sentinel Assessment Report", title),
             Paragraph(f"Target: {safe(assessment.target)}", subtitle), Spacer(1, 7 * mm)]
    # The terminal identity is intentionally used once, on the report cover.
    story += [Preformatted(SENTINEL_ASCII_ART, ParagraphStyle(
        "SentinelArt", parent=code, fontName="Courier-Bold", fontSize=7.2, leading=8.2,
        textColor=cyan, backColor=navy, borderColor=navy, borderPadding=10,
    )), Spacer(1, 4 * mm)]

    confirmed = [f for f in data["findings"] if f["verification_status"] == "confirmed"]
    metrics = [
        ["Assessment ID", safe(assessment.assessment_id), "Status", safe(assessment.status)],
        ["Phase", safe(assessment.phase.value), "Iterations", f"{assessment.iteration_count}/{assessment.max_iterations}"],
        ["Services", str(len(data["services"])), "Confirmed findings", str(len(confirmed))],
        ["Created", safe(assessment.created_at.isoformat()), "Generated", safe(data["generated_at"])],
    ]
    summary = Table(metrics, colWidths=[31 * mm, 55 * mm, 36 * mm, 48 * mm], hAlign="LEFT")
    summary.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), pale), ("BOX", (0, 0), (-1, -1), 0.6, line),
        ("INNERGRID", (0, 0), (-1, -1), 0.35, line), ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"), ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
        ("TEXTCOLOR", (0, 0), (0, -1), navy), ("TEXTCOLOR", (2, 0), (2, -1), navy),
        ("FONTSIZE", (0, 0), (-1, -1), 7.5), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story += [summary, Spacer(1, 5 * mm), Paragraph(
        "This report records observed evidence and Sentinel's assessment state. Unverified items are not confirmed vulnerabilities; validate material findings before operational use.", small),
        PageBreak()]

    if captures:
        story += [Paragraph("Captured Flags", heading)]
        capture_rows = [["Flag file", "Captured value", "SSH user", "Host"]]
        for capture in captures:
            capture_rows.append([
                safe(capture["filename"]), safe(capture["value"]),
                safe(capture["username"]), safe(capture["host"]),
            ])
        capture_table = Table(
            capture_rows, colWidths=[27 * mm, 78 * mm, 28 * mm, 37 * mm], repeatRows=1,
        )
        capture_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#067647")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTNAME", (0, 1), (-1, -1), "Courier"),
            ("FONTSIZE", (0, 0), (-1, -1), 7.2),
            ("GRID", (0, 0), (-1, -1), 0.4, line),
            ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#ECFDF3")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ]))
        story += [capture_table, Spacer(1, 3 * mm), Paragraph(
            "<b>Capture path:</b> TShark recovered credentials from FTP traffic; Sentinel "
            "validated the pair against the target's open SSH service, enumerated accessible "
            "files, and retrieved the flag through an explicitly approved SSH command.", body),
            Paragraph(
                "This confirms user-level flag capture only and does not by itself demonstrate "
                "root access or privilege escalation.", small), Spacer(1, 4 * mm)]

    story += [Paragraph("Discovered Services", heading)]

    if data["services"]:
        rows = [["Host", "Port", "Proto", "Service", "Product / version"]]
        for service in data["services"]:
            pv = " / ".join(x for x in [service.get("product"), service.get("version")] if x) or "-"
            rows.append([safe(service["host"]), str(service["port"]), safe(service["protocol"]),
                         safe(service.get("service_name") or "-"), safe(pv)])
        services_table = Table(rows, colWidths=[35 * mm, 16 * mm, 18 * mm, 35 * mm, 66 * mm], repeatRows=1)
        services_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), navy), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"), ("FONTNAME", (0, 1), (-1, -1), "Helvetica"),
            ("FONTSIZE", (0, 0), (-1, -1), 7.2), ("GRID", (0, 0), (-1, -1), 0.4, line),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, pale]), ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]))
        story += [services_table]
    else:
        story += [Paragraph("No services recorded yet.", body)]

    story += [Spacer(1, 4 * mm), Paragraph("Findings", heading)]
    if data["findings"]:
        ordered = sorted(data["findings"], key=lambda f: ["critical", "high", "medium", "low", "info"].index(f["severity"]))
        for finding in ordered:
            sev = finding["severity"]
            badge = Table([[sev.upper(), safe(finding["title"])],
                           [safe(finding["verification_status"].replace("_", " ")), f"Confidence {finding['confidence']:.2f}"]],
                          colWidths=[32 * mm, 138 * mm])
            badge.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (0, 0), severity_colors[sev]), ("TEXTCOLOR", (0, 0), (0, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"), ("FONTSIZE", (0, 0), (-1, -1), 7.6),
                ("BOX", (0, 0), (-1, -1), 0.5, line), ("BACKGROUND", (1, 0), (-1, -1), pale),
                ("TEXTCOLOR", (0, 1), (0, 1), muted), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]))
            detail = [badge, Spacer(1, 2 * mm), Paragraph(safe(finding["description"]), body)]
            if finding.get("affected_service"):
                detail.append(Paragraph(f"<b>Affected service:</b> {safe(finding['affected_service'])}", small))
            if finding.get("remediation"):
                detail.append(Paragraph(f"<b>Remediation:</b> {safe(finding['remediation'])}", body))
            story += [KeepTogether(detail), Spacer(1, 3 * mm)]
    else:
        story += [Paragraph("No findings recorded yet.", body)]

    story += [PageBreak(), Paragraph("Investigation Record", heading), Paragraph("Hypotheses tested", label)]
    if data["hypotheses"]:
        for hypothesis in data["hypotheses"]:
            story += [Paragraph(f"<b>[{safe(hypothesis['status'].upper())}]</b> {safe(hypothesis['description'])}", body)]
            if hypothesis.get("rationale"):
                story += [Paragraph(f"Rationale: {safe(hypothesis['rationale'])}", small)]
    else:
        story += [Paragraph("No hypotheses recorded yet.", body)]

    story += [Spacer(1, 3 * mm), Paragraph("Tool timeline", label)]
    if data["invocations"]:
        rows = [["#", "Tool", "Operation", "Exit", "Timed out"]]
        for index, invocation in enumerate(data["invocations"], 1):
            rows.append([str(index), safe(invocation["tool_name"]), safe(invocation["operation"]),
                         safe(invocation.get("exit_code")), "yes" if invocation.get("timed_out") else "no"])
        timeline = Table(rows, colWidths=[10 * mm, 34 * mm, 82 * mm, 18 * mm, 26 * mm], repeatRows=1)
        timeline.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), navy), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"), ("FONTSIZE", (0, 0), (-1, -1), 7.2),
            ("GRID", (0, 0), (-1, -1), 0.4, line), ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, pale]),
            ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        story += [timeline]
    else:
        story += [Paragraph("No tool invocations recorded yet.", body)]

    story += [Spacer(1, 4 * mm), Paragraph("Saved Output Journal", heading)]
    if data["outputs"]:
        for output in data["outputs"]:
            text = str(output["content"])
            if len(text) > 6000:
                text = text[:6000] + "\n[output truncated in PDF]"
            story += [Paragraph(f"<b>{safe(output['created_at'])}</b> - {safe(output['kind'])} ({safe(output['role'])})", small),
                      Preformatted(text, code)]
    else:
        story += [Paragraph("No generated outputs recorded yet.", body)]

    story += [Spacer(1, 5 * mm), Paragraph("Report Limitations", heading), Paragraph(
        "Sentinel is an assistant for authorized testing. Results depend on available evidence and tool output. Scanner alerts and hypotheses require independent validation. This report is not a guarantee that the target is secure and does not authorize activity outside the recorded scope.", body)]
    doc.build(story)
    return path
