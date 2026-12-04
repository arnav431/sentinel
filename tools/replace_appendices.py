from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Pt, RGBColor

path = r"C:\Users\arnav\Downloads\sentinel\Sentinel_MDC_Project_Report.docx"
doc = Document(path)

def shade(cell, fill):
    tcPr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:fill"), fill)
    tcPr.append(shd)

def set_cell(cell, text, bold=False, color="000000"):
    cell.text = ""
    p = cell.paragraphs[0]
    p.paragraph_format.space_after = Pt(0)
    r = p.add_run(str(text))
    r.bold = bold
    r.font.name = "Times New Roman"
    r.font.size = Pt(9)
    r.font.color.rgb = RGBColor.from_string(color)

def add_table(headers, rows):
    table = doc.add_table(rows=1, cols=len(headers))
    table.style = "Table Grid"
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    for i, header in enumerate(headers):
        set_cell(table.rows[0].cells[i], header, True, "FFFFFF")
        shade(table.rows[0].cells[i], "1F4E78")
    for row_index, row in enumerate(rows):
        cells = table.add_row().cells
        for i, value in enumerate(row):
            set_cell(cells[i], value)
            if row_index % 2:
                shade(cells[i], "EAF2F8")
    return table

appendix = next(p for p in doc.paragraphs if p.text.strip() == "APPENDIX A: COMMAND REFERENCE")
body = doc._element.body
node = appendix._p
while node is not None and node.tag != qn("w:sectPr"):
    nxt = node.getnext()
    body.remove(node)
    node = nxt

heading = doc.add_heading("APPENDIX A: SYSTEM ARCHITECTURE DIAGRAM", level=1)
heading.alignment = WD_ALIGN_PARAGRAPH.LEFT
p = doc.add_paragraph("The following diagram presents Sentinel’s controlled agentic workflow from authorization through evidence persistence.")
p.style = "Body Text"
add_table(["Stage", "Component", "Responsibility"], [
    ("1", "CLI and authorization", "Receives the target, confirms permission, and creates or resumes an assessment."),
    ("2", "Assessment state", "Provides target, scope, services, hypotheses, findings, history, and iteration budget."),
    ("3", "Planner and model runtime", "Selects one evidence-gathering operation and returns a structured decision."),
    ("4", "Policy engine", "Validates registry membership, typed arguments, target scope, risk, approvals, and budget."),
    ("5", "Executor and tool adapter", "Runs the validated argv list with timeouts and output limits."),
    ("6", "Interpreter", "Converts raw output into summaries, hypotheses, findings, or stop conditions."),
    ("7", "SQLite state and report", "Persists the result and makes it available for the next decision and final report."),
])
doc.add_paragraph("\nFlow: Authorization → Assessment State → Model Decision → Policy Validation → Approval (when required) → Tool Execution → Evidence Interpretation → Persistence → Next Decision", style="Body Text")
doc.add_page_break()

heading = doc.add_heading("APPENDIX B: CONFIGURATION AND INSTALLATION REFERENCE", level=1)
heading.alignment = WD_ALIGN_PARAGRAPH.LEFT
doc.add_paragraph("Sentinel is distributed as a full repository so users receive the source code, tests, training pipeline, datasets, curated knowledge, and documentation. Runtime databases, evidence, reports, caches, and API secrets are created locally and are not copied from Git.", style="Body Text")
doc.add_heading("Installation", level=2)
doc.add_paragraph("Windows PowerShell:", style="Body Text")
doc.add_paragraph("py -m pip install --user pipx\npy -m pipx ensurepath\ngit clone https://github.com/arnav431/sentinel.git\ncd sentinel\npipx install --editable \".[dev]\"", style="Body Text")
doc.add_paragraph("Linux:", style="Body Text")
doc.add_paragraph("python3 -m pip install --user pipx\npython3 -m pipx ensurepath\ngit clone https://github.com/arnav431/sentinel.git\ncd sentinel\npipx install --editable \".[dev]\"", style="Body Text")
doc.add_heading("Configuration command", level=2)
doc.add_paragraph("Run sentinel -config to create or locate the editable user configuration file. Replace the API key in that file whenever it expires; reinstalling Sentinel is not required.", style="Body Text")
add_table(["Platform", "Configuration file", "Runtime data"], [
    ("Windows", "%APPDATA%\\Sentinel\\.env", "%LOCALAPPDATA%\\Sentinel\\data"),
    ("Linux", "$XDG_CONFIG_HOME/sentinel/.env or ~/.config/sentinel/.env", "$XDG_DATA_HOME/sentinel or ~/.local/share/sentinel"),
    ("macOS", "~/Library/Application Support/Sentinel/.env", "~/Library/Application Support/Sentinel/data"),
])
doc.add_heading("Configuration example", level=2)
doc.add_paragraph("OPENROUTER_API_KEY=your-key-here\nOPENROUTER_MODEL=nvidia/nemotron-3.5-lightning:free\nOPENROUTER_BASE_URL=https://openrouter.ai/api/v1", style="Body Text")
doc.add_heading("External tools", level=2)
doc.add_paragraph("Users install their own security tools. Common dependencies are Nmap, curl, TShark/Wireshark, smbclient, an FTP client, an SSH client, dig, Nuclei, and OWASP ZAP. Run sentinel -t to inspect availability and sentinel -test to run bounded local smoke tests.", style="Body Text")
doc.add_heading("Configuration precedence", level=2)
doc.add_paragraph("Process environment variables override the user .env file, which overrides a repository-local .env file, which overrides built-in defaults.", style="Body Text")

doc.save(path)
print(path)
