"""Sentinel CLI.

Implements the exact primary commands from the spec:
  sentinel -c | -t | -a <target> | -s | -f | -r | -resume <id>

Typer's `-x` short-flag style is emulated with explicit `--c/-c` style
boolean/callback options on a single-command app, since Typer/Click
model subcommands as words, not switches. We implement each as its own
Click-level option on the root callback to keep compatibility with the
literal requested syntax (`sentinel -c`, `sentinel -a target.htb`, ...).
"""
from __future__ import annotations

import csv
import re
import subprocess
import webbrowser
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

from sentinel.agent import Agent
from sentinel.config import get_settings
from sentinel.knowledge import KnowledgeBase
from sentinel.model_runtime import ModelRuntimeError, get_model_runtime
from sentinel.planner import build_context
from sentinel.policy import PolicyViolation
from sentinel.reports import generate_json_report, generate_markdown_report
from sentinel.schemas import ActionRisk, AssessmentPhase, PlanStep, ProposedAction, ToolInvocation
from sentinel.scope import ScopeError, ScopeManager
from sentinel.state_store import StateStore
from sentinel.tools.base import default_registry

app = typer.Typer(
    add_completion=False,
    help="Sentinel — local-first agentic penetration-testing assistant for authorized lab targets.",
)
console = Console()

_SENTINEL_PREFIX = "[bold cyan]\\[sentinel][/bold cyan] : "
_USER_PREFIX = "[bold #af5fff]\\[User][/bold #af5fff] : "


def _print_sentinel_prefix() -> None:
    """Begin a Sentinel reply with consistent chat spacing and styling."""
    console.print()
    console.print(_SENTINEL_PREFIX, end="")

# Internal orchestration policy, deliberately not exposed as user-controlled
# CLI flags. A new assessment gets a short reconnaissance bootstrap; resuming
# returns directly to the human-directed investigation session.
_INITIAL_RECON_ROUNDS = 3
_RESUME_RECON_ROUNDS = 0


knowledge_app = typer.Typer(help="Manage local security references used for retrieval augmented generation.")
app.add_typer(knowledge_app, name="knowledge")


@knowledge_app.command("ingest")
def knowledge_ingest(path: Optional[Path] = typer.Argument(None, help="A file or folder of PDF, Markdown, RST, or text references.")):
    settings = get_settings()
    path = path or settings.knowledge_dir
    if not path.exists():
        console.print(f"[red]Reference path does not exist: {path}[/red]")
        raise typer.Exit(code=1)
    db_path = settings.knowledge_db_path or settings.data_dir / "knowledge.db"
    result = KnowledgeBase(db_path).ingest(path)
    console.print(f"Indexed {result['chunks_added']} chunks from {result['files']} files; skipped {result['files_skipped']}.")
    for error in result["errors"]:
        console.print(f"[yellow]{error}[/yellow]")


@knowledge_app.command("search")
def knowledge_search(query: str = typer.Argument(...), limit: int = typer.Option(5, min=1, max=20)):
    settings = get_settings()
    db_path = settings.knowledge_db_path or settings.data_dir / "knowledge.db"
    matches = KnowledgeBase(db_path).search(query, limit=limit)
    for item in matches:
        console.print(f"[bold cyan][{item['source']}#{item['chunk']}][/bold cyan] {item['content']}")
    if not matches:
        console.print("No matching references found. Add material with 'sentinel knowledge ingest <path>'.")


def _context():
    settings = get_settings()
    store = StateStore(settings.db_path)
    registry = default_registry()
    scope = ScopeManager(store)
    return settings, store, registry, scope


def _resolve_assessment(store: StateStore, assessment_id: Optional[str]):
    if assessment_id:
        assessment = store.get_assessment(assessment_id)
        if assessment is None:
            console.print(f"[red]No such assessment: {assessment_id}[/red]")
            raise typer.Exit(code=1)
        return assessment
    assessment = store.latest_assessment()
    if assessment is None:
        console.print("[yellow]No assessments found. Start one with 'sentinel -a <target>'.[/yellow]")
        raise typer.Exit(code=1)
    return assessment


def _print_assessment_summary(assessment, store: StateStore) -> None:
    services = store.list_services(assessment.assessment_id)
    findings = store.list_findings(assessment.assessment_id)
    hypotheses = store.list_hypotheses(assessment.assessment_id)
    invocations = store.list_invocations(assessment.assessment_id)
    failed = [i for i in invocations if i.error or i.timed_out or i.exit_code not in (0, None)]

    console.print("\n[bold]Assessment recap[/bold]")
    console.print(f"Target: {assessment.target} | Status: {assessment.status} | Steps: {assessment.iteration_count}/{assessment.max_iterations}")
    if services:
        console.print(f"[bold]Services observed ({len(services)}):[/bold]")
        for service in services:
            product = " ".join(x for x in (service.product, service.version) if x)
            details = f" — {product}" if product else ""
            extra = f" ({service.extra_info})" if service.extra_info else ""
            console.print(f"  {service.port}/{service.protocol} {service.service_name or 'unknown'}{details}{extra}")
    else:
        console.print("[yellow]Services observed: none. This does not prove the target has no open ports.[/yellow]")

    console.print(f"Findings: {len(findings)} recorded. Hypotheses to review: {len(hypotheses)}.")
    if failed:
        console.print(f"[yellow]Tool steps with errors, nonzero exit, or timeout: {len(failed)}.[/yellow]")
    else:
        console.print("Tool steps completed without reported execution errors.")

    if services:
        console.print("[bold]Possible directions:[/bold]")
        shown: set[str] = set()
        for service in services:
            name = (service.service_name or "").lower()
            if "mysql" in name and "mysql" not in shown:
                console.print("  - Ask: investigate the MySQL service and authentication posture")
                shown.add("mysql")
            elif name in {"http", "https", "http-alt"} and "http" not in shown:
                console.print("  - Ask: inspect the web service, headers, and exposed content")
                shown.add("http")
            elif "ssh" in name and "ssh" not in shown:
                console.print("  - Ask: inspect the SSH banner and supported service details")
                shown.add("ssh")
            elif "ftp" in name and "ftp" not in shown:
                console.print("  - Ask: check the FTP banner and anonymous-access posture")
                shown.add("ftp")
            elif "smb" in name and "smb" not in shown:
                console.print("  - Ask: enumerate the SMB service and visible shares")
                shown.add("smb")
    console.print("Review status/findings or save a report:")
    console.print(f"  sentinel -s --assessment {assessment.assessment_id}")
    console.print(f"  sentinel -f --assessment {assessment.assessment_id}")
    console.print(f"  sentinel -r --assessment {assessment.assessment_id}")


def _approval_prompt(step: PlanStep) -> bool:
    action = step.proposed_action
    console.print(
        f"[yellow]Approval required:[/yellow] {action.tool_name}.{action.operation} — {action.rationale}"
    )
    return typer.confirm("Approve this intrusive action?", default=False)


def _is_summary_request(text: str) -> bool:
    normalized = " ".join(text.lower().strip(" ?.!\t\r\n").split())
    words = set(normalized.split())
    phrases = (
        "what did you find",
        "what have you found",
        "what you found",
        "what was found",
        "show findings",
        "show results",
        "assessment summary",
        "open ports",
        "list services",
    )
    discovery_question = bool(words & {"what", "show", "tell", "list"}) and bool(
        words & {"find", "found", "finding", "findings", "discover", "discovered", "results"}
    )
    return discovery_question or normalized in {"summary", "results", "findings"} or any(
        phrase in normalized for phrase in phrases
    )


def _print_discovery_summary(assessment, store: StateStore) -> None:
    services = store.list_services(assessment.assessment_id)
    findings = store.list_findings(assessment.assessment_id)
    hypotheses = store.list_hypotheses(assessment.assessment_id)
    _print_sentinel_prefix()
    if not services:
        console.print(
            "I have not observed any open services yet. That does not prove all ports are closed."
        )
        return

    noun = "service" if len(services) == 1 else "services"
    console.print(f"I found [bold]{len(services)} open {noun}[/bold]:")
    for service in services:
        product = " ".join(x for x in (service.product, service.version) if x)
        details = f" — {product}" if product else ""
        console.print(
            f"  [cyan]{service.port}/{service.protocol}[/cyan] "
            f"[bold]{service.service_name or 'unknown'}[/bold]{details}"
        )
    if findings:
        console.print(f"I also have {len(findings)} recorded finding(s).")
    else:
        console.print(
            "No vulnerability is confirmed yet. Tell me which service you want to investigate next."
        )
    unique_leads: list[str] = []
    seen: set[str] = set()
    for hypothesis in reversed(hypotheses):
        description = hypothesis.description.strip()
        key = description.casefold()
        if description and key not in seen:
            seen.add(key)
            unique_leads.append(description)
        if len(unique_leads) == 3:
            break
    if unique_leads:
        console.print("[bold]Current leads:[/bold]")
        for lead in unique_leads:
            console.print(f"  - {lead}")


def _read_session_input() -> str:
    console.print()
    console.print(_USER_PREFIX, end="")
    console.file.write("\x1b[92m")
    try:
        return input().strip()
    finally:
        console.file.write("\x1b[0m")
        console.file.flush()


def _is_browser_request(text: str) -> bool:
    normalized = " ".join(text.lower().strip(" ?.!\t\r\n").split())
    if "inspect" in normalized or "analyze" in normalized:
        return False
    phrases = (
        "see it myself",
        "see the page",
        "show me the page",
        "open the page",
        "open it in browser",
        "open in browser",
        "the web page",
        "website in browser",
    )
    return any(phrase in normalized for phrase in phrases)


def _latest_http_url(assessment, store: StateStore) -> str:
    for invocation in reversed(store.list_invocations(assessment.assessment_id)):
        if invocation.tool_name != "http":
            continue
        for argument in reversed(invocation.args):
            if argument.startswith(("http://", "https://")):
                return argument
    return f"http://{assessment.target}/"


def _open_latest_page(assessment, store: StateStore) -> None:
    url = _latest_http_url(assessment, store)
    _print_sentinel_prefix()
    if webbrowser.open(url):
        console.print(f"Opened [underline]{url}[/underline] in your default browser.")
    else:
        console.print(f"I could not launch the browser. Open this URL manually: {url}")


def _is_capability_question(text: str) -> bool:
    normalized = " ".join(text.lower().strip(" ?.!\t\r\n").split())
    asks_ability = any(
        phrase in normalized
        for phrase in ("can you use", "do you have", "is available", "is installed")
    )
    return asks_ability and any(name in normalized for name in ("wireshark", "tshark"))


def _is_ssh_auth_request(text: str) -> bool:
    normalized = " ".join(text.lower().strip(" ?.!\t\r\n").split())
    return "ssh" in normalized and any(
        word in normalized
        for word in ("credential", "password", "login", "log in", "connect", "test", "use ssh")
    )


def _recovered_ftp_credentials(assessment, store: StateStore, evidence_dir: Path) -> tuple[str, str] | None:
    allowed_root = (evidence_dir / assessment.assessment_id).resolve()
    for invocation in reversed(store.list_invocations(assessment.assessment_id)):
        if invocation.tool_name != "tshark" or invocation.operation != "protocol_details":
            continue
        if not invocation.stdout_path:
            continue
        path = Path(invocation.stdout_path).resolve()
        if not path.is_relative_to(allowed_root) or not path.is_file() or path.stat().st_size > 5 * 1024 * 1024:
            continue
        username: str | None = None
        try:
            with path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
                for row in csv.DictReader(handle):
                    command = (row.get("ftp.request.command") or "").upper()
                    argument = row.get("ftp.request.arg") or ""
                    if command == "USER":
                        username = argument
                    elif command == "PASS" and username and argument:
                        return username, argument
        except (OSError, csv.Error):
            continue
    return None


def _handle_ssh_auth_request(
    request: str, agent: Agent, assessment, store: StateStore,
) -> bool:
    if not _is_ssh_auth_request(request):
        return False

    explicit = re.search(
        r"\bssh\s+([A-Za-z0-9_.-]{1,64})@([A-Za-z0-9.-]+)", request, re.IGNORECASE,
    )
    requested_user = explicit.group(1) if explicit else None
    requested_host = explicit.group(2) if explicit else assessment.target
    if requested_host != assessment.target:
        console.print(
            f"\n{_SENTINEL_PREFIX}[red]Refused:[/red] "
            f"{requested_host} is not the target of this assessment ({assessment.target}). "
            "Start or resume the assessment for the current HTB target instead."
        )
        return True

    recovered = _recovered_ftp_credentials(
        assessment, store, agent.settings.evidence_dir,
    )
    if recovered is None:
        console.print(
            f"\n{_SENTINEL_PREFIX}I could not find a USER/PASS pair in this "
            "assessment's validated TShark evidence. Analyze FTP protocol details first."
        )
        return True
    username, password = recovered
    if requested_user and requested_user != username:
        console.print(
            f"\n{_SENTINEL_PREFIX}[red]Refused:[/red] the requested username "
            "does not match the credential recovered from this assessment."
        )
        return True

    proposed = ProposedAction(
        tool_name="ssh",
        operation="verify_credentials",
        rationale=(
            f"Attempt the single recovered credential pair for user {username!r} against "
            "the authorized assessment target and run only `id`."
        ),
        arguments={
            "host": assessment.target,
            "port": 22,
            "username": username,
            "password": password,
        },
        risk=ActionRisk.INTRUSIVE,
    )
    try:
        outcome = agent.run_direct_action(
            assessment, proposed, approval_cb=_approval_prompt,
        )
    except PolicyViolation as exc:
        console.print(f"\n{_SENTINEL_PREFIX}[red]{exc}[/red]")
        return True
    _print_outcomes([outcome])
    return True


def _handle_ssh_command_request(
    request: str, agent: Agent, assessment, store: StateStore,
) -> bool:
    match = re.fullmatch(r"\s*ssh\s+(?:run|exec(?:ute)?)\s+(.+?)\s*", request, re.IGNORECASE)
    if match is None:
        return False
    command = match.group(1).strip()
    recovered = _recovered_ftp_credentials(assessment, store, agent.settings.evidence_dir)
    if recovered is None:
        console.print(
            f"\n{_SENTINEL_PREFIX}I need a validated credential pair before I "
            "can open an SSH command channel. Analyze FTP protocol details first."
        )
        return True
    username, password = recovered
    proposed = ProposedAction(
        tool_name="ssh",
        operation="execute_command",
        rationale=f"Run the operator-supplied SSH command as {username!r} on the authorized target.",
        arguments={
            "host": assessment.target, "port": 22, "username": username,
            "password": password, "command": command,
        },
        risk=ActionRisk.INTRUSIVE,
    )
    try:
        outcome = agent.run_direct_action(assessment, proposed, approval_cb=_approval_prompt)
    except PolicyViolation as exc:
        console.print(f"\n{_SENTINEL_PREFIX}[red]{exc}[/red]")
        return True
    _print_outcomes([outcome])
    return True


def _handle_ssh_shell_request(
    request: str, agent: Agent, assessment, store: StateStore,
) -> bool:
    if not re.fullmatch(r"\s*ssh\s+(?:shell|terminal|interactive)\s*", request, re.IGNORECASE):
        return False
    recovered = _recovered_ftp_credentials(assessment, store, agent.settings.evidence_dir)
    if recovered is None:
        console.print(
            f"\n{_SENTINEL_PREFIX}I need a validated credential pair before I "
            "can open an interactive SSH terminal. Analyze FTP protocol details first."
        )
        return True
    username, password = recovered
    proposed = ProposedAction(
        tool_name="ssh", operation="interactive_shell",
        rationale=f"Open a user-controlled SSH terminal as {username!r} on the authorized target.",
        arguments={
            "host": assessment.target, "port": 22,
            "username": username, "password": password,
        },
        risk=ActionRisk.INTRUSIVE,
    )
    try:
        outcome = agent.run_direct_action(assessment, proposed, approval_cb=_approval_prompt)
    except PolicyViolation as exc:
        console.print(f"\n{_SENTINEL_PREFIX}[red]{exc}[/red]")
        return True
    _print_outcomes([outcome])
    return True


def _print_packet_tool_capability() -> None:
    tshark = default_registry().get("tshark")
    installed = bool(tshark and tshark.is_installed())
    _print_sentinel_prefix()
    if installed:
        console.print(
            "TShark is installed and registered. I can list interfaces, summarize bounded "
            "live traffic for the authorized target, summarize a PCAP/PCAPNG file, or inspect "
            "bounded HTTP, FTP, DNS, and TCP fields after any required approval."
        )
    else:
        console.print(
            "TShark support is registered, but tshark.exe is not installed or discoverable. "
            "Install Wireshark with the TShark component, then restart the terminal."
        )


def _print_outcomes(outcomes) -> None:
    for outcome in outcomes:
        action = outcome.step.proposed_action
        if outcome.executed:
            _print_sentinel_prefix()
            if outcome.exit_code == 0 and not outcome.timed_out:
                console.print(f"Completed [bold]{action.tool_name}.{action.operation}[/bold].")
            else:
                console.print(
                    f"[yellow]{action.tool_name}.{action.operation} finished with "
                    f"exit={outcome.exit_code}, timed_out={outcome.timed_out}.[/yellow]"
                )
            if outcome.interpretation_summary:
                console.print(outcome.interpretation_summary)
            if action.tool_name == "ssh" and action.operation == "interactive_shell":
                console.print("Returned from the manual SSH terminal.")
            elif action.tool_name == "ssh" and action.operation == "execute_command":
                if outcome.stdout_excerpt:
                    console.print("[bold]Remote stdout:[/bold]")
                    console.print(outcome.stdout_excerpt, markup=False)
                if outcome.stderr_excerpt:
                    console.print("[bold yellow]Remote stderr:[/bold yellow]")
                    console.print(outcome.stderr_excerpt, markup=False)
            elif (
                outcome.exit_code == 0 and not outcome.timed_out
                and not outcome.interpretation_summary
            ):
                console.print("The tool completed, but no interpretation was returned.")
            if outcome.new_hypotheses:
                console.print("[bold]New leads:[/bold]")
                for lead in outcome.new_hypotheses[:3]:
                    console.print(f"  - {lead}")
        else:
            _print_sentinel_prefix()
            console.print(
                f"[dim]Skipped {action.tool_name}.{action.operation}: "
                f"{outcome.skipped_reason}[/dim]"
            )


def _assessment_session(agent: Agent, assessment, store: StateStore) -> None:
    console.print("\n[bold cyan]Investigation session[/bold cyan]")
    console.print(
        "Tell Sentinel what to investigate next in plain English. "
        "Commands: status, report, help, exit."
    )
    while True:
        try:
            request = _read_session_input()
        except (EOFError, KeyboardInterrupt):
            break
        if not request:
            continue
        command = request.lower()
        if command in {"exit", "quit"}:
            break
        if command == "help":
            _print_sentinel_prefix()
            console.print(
                "Examples: 'investigate the MySQL service', 'inspect the web server', "
                "or 'check the SSH banner'. Sentinel only executes registered operations; "
                "intrusive actions still require approval."
            )
            continue
        if command == "status":
            _print_sentinel_prefix()
            _print_assessment_summary(assessment, store)
            continue
        if _handle_ssh_shell_request(request, agent, assessment, store):
            continue
        if _handle_ssh_command_request(request, agent, assessment, store):
            continue
        if _handle_ssh_auth_request(request, agent, assessment, store):
            continue
        if _is_browser_request(request):
            _open_latest_page(assessment, store)
            continue
        if _is_capability_question(request):
            _print_packet_tool_capability()
            continue
        if "htb lab" in command or "hack the box lab" in command:
            console.print(
                f"\n{_SENTINEL_PREFIX}Understood. I will keep all actions scoped "
                f"to the authorized HTB target {assessment.target}."
            )
            continue
        if _is_summary_request(request):
            _print_discovery_summary(assessment, store)
            continue
        if command == "report":
            path = generate_markdown_report(assessment, store, agent.settings.reports_dir)
            console.print(f"\n{_SENTINEL_PREFIX}[green]Report written:[/green] {path}")
            continue
        try:
            outcomes = agent.run_iteration(
                assessment,
                approval_cb=_approval_prompt,
                user_request=request,
            )
        except PolicyViolation as exc:
            console.print(f"\n{_SENTINEL_PREFIX}[red]{exc}[/red]")
            continue
        _print_outcomes(outcomes)


# --------------------------------------------------------------------------
# sentinel -c   Chat
# --------------------------------------------------------------------------
@app.command("chat", help="Ask the model about findings, lab concepts, SQL, Bash, or basic Kali tools.")
def chat_cmd(
    assessment_id: Optional[str] = typer.Option(None, "--assessment", "-id", help="Assessment to discuss."),
):
    settings, store, registry, scope = _context()
    try:
        model = get_model_runtime(settings)
    except Exception as exc:
        console.print(f"[red]Could not initialize model runtime:[/red] {exc}")
        raise typer.Exit(code=1)

    assessment = store.latest_assessment() if assessment_id is None else store.get_assessment(assessment_id)
    history: list[dict[str, str]] = []
    console.print("[bold]Sentinel chat.[/bold] Type 'exit' to quit. Ask about findings, lab concepts, "
                  "SQL, Bash, or basic Kali tools. Chat explains commands but does not execute them; "
                  "use 'sentinel -a <IP>' to start an assessment.")
    while True:
        try:
            user_input = typer.prompt(">")
        except (EOFError, KeyboardInterrupt):
            break
        if user_input.strip().lower() in {"exit", "quit"}:
            break
        context_note = ""
        if assessment is not None:
            ctx = build_context(assessment, store, registry)
            context_note = f"\n\n[Current assessment context: {ctx}]"
        history.append({"role": "user", "content": user_input + context_note})
        try:
            reply = model.chat(history)
        except ModelRuntimeError as exc:
            console.print(f"[red]Model error:[/red] {exc}")
            continue
        history.append({"role": "assistant", "content": reply})
        console.print(reply)


# --------------------------------------------------------------------------
# sentinel -t   Tools
# --------------------------------------------------------------------------
@app.command("tools", help="List registered security tools, install status, and operations.")
def tools_cmd():
    _, store, registry, _ = _context()
    tested_tools = store.successful_tool_names()
    for tool_name, passed in store.latest_tool_self_test_results().items():
        if passed:
            tested_tools.add(tool_name)
        else:
            tested_tools.discard(tool_name)
    table = Table(title="Registered Tools")
    table.add_column("Tool")
    table.add_column("Binary")
    table.add_column("Installed")
    table.add_column("Version")
    table.add_column("Tested OK")
    table.add_column("Operations")
    for tool in registry.all():
        status = tool.status()
        status.tested_ok = tool.name in tested_tools
        table.add_row(
            status.tool_name,
            status.binary,
            "[green]yes[/green]" if status.installed else "[red]no[/red]",
            status.version or "-",
            "[green]yes[/green]" if status.tested_ok else "[yellow]untested[/yellow]",
            ", ".join(
                f"{name} ({'yes' if tool.is_operation_installed(op) else 'no'})"
                for name, op in tool.operations().items()
            ),
        )
    console.print(table)
    console.print(
        "[dim]'Tested OK' reflects a successful real invocation or the latest local "
        "'sentinel -test' smoke test, not merely that the binary is present.[/dim]"
    )


@app.command("test", help="Run bounded local smoke tests for installed tool adapters.")
def test_tools_cmd(
    timeout: int = typer.Option(10, "--timeout", min=1, max=30, help="Per-tool timeout in seconds."),
):
    _, store, registry, _ = _context()
    table = Table(title="Sentinel Tool Self-Test")
    table.add_column("Tool")
    table.add_column("Result")
    table.add_column("Detail")

    for tool in registry.all():
        if not tool.is_installed():
            table.add_row(tool.name, "[yellow]skipped[/yellow]", f"{tool.binary} is not installed")
            continue

        argv = tool.self_test_argv()
        invocation = ToolInvocation(
            assessment_id="__tool_self_test__",
            tool_name=tool.name,
            operation="self_test",
            args=argv,
            risk=ActionRisk.SAFE,
            approved=True,
            started_at=datetime.now(timezone.utc),
        )
        detail = ""
        try:
            result = subprocess.run(
                argv, capture_output=True, text=True, timeout=timeout, shell=False,
            )
            invocation.exit_code = result.returncode
            output = (result.stdout or result.stderr or "").strip().splitlines()
            detail = output[0][:140] if output else f"exit {result.returncode}"
            if result.returncode != 0:
                invocation.error = f"self-test exited with {result.returncode}"
        except subprocess.TimeoutExpired:
            invocation.timed_out = True
            invocation.error = f"self-test timed out after {timeout}s"
            detail = invocation.error
        except Exception as exc:
            invocation.error = f"self-test failed: {exc}"
            detail = invocation.error
        finally:
            invocation.completed_at = datetime.now(timezone.utc)
            store.save_invocation(invocation)

        passed = invocation.exit_code == 0 and not invocation.error and not invocation.timed_out
        table.add_row(
            tool.name,
            "[green]OK[/green]" if passed else "[red]failed[/red]",
            detail or "completed",
        )

    console.print(table)
    console.print("Run [bold]sentinel -t[/bold] to view the updated Tested OK status.")


# --------------------------------------------------------------------------
# sentinel -a <target>   Start assessment
# --------------------------------------------------------------------------
@app.command("assess", help="Start an assessment by IP; confirm authorization when prompted.")
def assess_cmd(
    target: str = typer.Argument(..., help="Lab machine IP or authorized hostname."),
    iterations: Optional[int] = typer.Option(None, "--max-iterations", help="Override the default iteration budget."),
    auto_approve: bool = typer.Option(
        False, "--auto-approve",
        help="Automatically approve intrusive actions (NOT recommended; use for scripted lab runs only).",
    ),
    session: bool = typer.Option(
        True, "--session/--no-session",
        help="Enter the interactive investigation prompt after initial reconnaissance.",
    ),
):
    settings, store, registry, scope = _context()
    confirmed = typer.confirm(
        f"I confirm I am authorized to perform security testing against '{target}' "
        "(for example, my own machine or an HTB lab)."
    )
    if not confirmed:
        console.print("[yellow]Assessment cancelled.[/yellow]")
        raise typer.Exit(code=1)
    if not scope.check(target).allowed:
        try:
            scope.add(target, confirmed=True)
        except ScopeError as exc:
            console.print(f"[red]{exc}[/red]")
            raise typer.Exit(code=1)

    try:
        model = get_model_runtime(settings)
    except Exception as exc:
        console.print(f"[red]Could not initialize model runtime:[/red] {exc}")
        raise typer.Exit(code=1)

    agent = Agent(store, registry, scope, model, settings, console)
    try:
        assessment = agent.start_assessment(target, max_iterations=iterations)
    except ScopeError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1)

    console.print(f"[bold green]Started assessment {assessment.assessment_id}[/bold green] for target {target}")

    for _ in range(_INITIAL_RECON_ROUNDS):
        try:
            outcomes = agent.run_iteration(
                assessment, approval_cb=_approval_prompt, auto_approve=auto_approve
            )
        except PolicyViolation as exc:
            console.print(f"[red]{exc}[/red]")
            break
        _print_outcomes(outcomes)

    _print_assessment_summary(assessment, store)
    if session:
        _assessment_session(agent, assessment, store)


# --------------------------------------------------------------------------
# sentinel -s   Status
# --------------------------------------------------------------------------
@app.command("status", help="Show the current or specified assessment's status.")
def status_cmd(assessment_id: Optional[str] = typer.Option(None, "--assessment", "-id")):
    _, store, registry, _ = _context()
    assessment = _resolve_assessment(store, assessment_id)

    services = store.list_services(assessment.assessment_id)
    findings = store.list_findings(assessment.assessment_id)
    invocations = store.list_invocations(assessment.assessment_id)
    pending = store.list_pending_approvals(assessment.assessment_id)

    console.print(f"[bold]Assessment {assessment.assessment_id}[/bold] — target {assessment.target}")
    console.print(f"  Phase: {assessment.phase.value}   Status: {assessment.status}")
    console.print(f"  Iterations: {assessment.iteration_count}/{assessment.max_iterations}")
    console.print(f"  Services discovered: {len(services)}")
    console.print(f"  Findings: {len(findings)}")
    console.print(f"  Tool invocations: {len(invocations)}")
    console.print(f"  Pending approvals: {len(pending)}")
    running_or_failed = [i for i in invocations if i.error or i.timed_out]
    if running_or_failed:
        console.print(f"  [yellow]Failed/timed-out invocations: {len(running_or_failed)}[/yellow]")
    if pending:
        for p in pending:
            console.print(f"    [yellow]Pending approval {p.approval_id}:[/yellow] {p.summary}")


# --------------------------------------------------------------------------
# sentinel -f   Findings
# --------------------------------------------------------------------------
@app.command("findings", help="Show findings for the selected assessment.")
def findings_cmd(assessment_id: Optional[str] = typer.Option(None, "--assessment", "-id")):
    _, store, _, _ = _context()
    assessment = _resolve_assessment(store, assessment_id)
    findings = store.list_findings(assessment.assessment_id)
    if not findings:
        console.print("[dim]No findings recorded yet.[/dim]")
        return
    table = Table(title=f"Findings — {assessment.target}")
    table.add_column("Severity")
    table.add_column("Title")
    table.add_column("Confidence")
    table.add_column("Status")
    table.add_column("Service")
    for f in findings:
        table.add_row(
            f.severity.value, f.title, f"{f.confidence:.2f}",
            f.verification_status.value, f.affected_service or "-",
        )
    console.print(table)


# --------------------------------------------------------------------------
# sentinel -r   Report
# --------------------------------------------------------------------------
@app.command("report", help="Generate a Markdown and/or JSON report for the selected assessment.")
def report_cmd(
    assessment_id: Optional[str] = typer.Option(None, "--assessment", "-id"),
    fmt: str = typer.Option("markdown", "--format", help="markdown | json | both"),
    out_dir: Optional[Path] = typer.Option(None, "--out", help="Output directory (defaults to configured reports dir)."),
):
    settings, store, _, _ = _context()
    assessment = _resolve_assessment(store, assessment_id)
    target_dir = out_dir or settings.reports_dir

    paths = []
    if fmt in ("markdown", "both"):
        paths.append(generate_markdown_report(assessment, store, target_dir))
    if fmt in ("json", "both"):
        paths.append(generate_json_report(assessment, store, target_dir))
    if not paths:
        console.print("[red]Unknown --format. Use markdown, json, or both.[/red]")
        raise typer.Exit(code=1)

    assessment.report_paths.extend(str(p) for p in paths)
    store.save_assessment(assessment)
    for p in paths:
        console.print(f"[green]Report written:[/green] {p}")


# --------------------------------------------------------------------------
# sentinel -resume <assessment_id>
# --------------------------------------------------------------------------
@app.command("resume", help="Resume a previously saved assessment.")
def resume_cmd(
    assessment_id: str = typer.Argument(...),
    auto_approve: bool = typer.Option(False, "--auto-approve"),
    session: bool = typer.Option(True, "--session/--no-session"),
):
    settings, store, registry, scope = _context()
    try:
        model = get_model_runtime(settings)
    except Exception as exc:
        console.print(f"[red]Could not initialize model runtime:[/red] {exc}")
        raise typer.Exit(code=1)

    agent = Agent(store, registry, scope, model, settings, console)
    try:
        assessment = agent.resume_assessment(assessment_id)
    except (ValueError, ScopeError) as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1)

    console.print(f"[bold green]Resumed assessment {assessment.assessment_id}[/bold green] (target {assessment.target})")
    pending = store.list_pending_approvals(assessment.assessment_id)
    if pending:
        console.print(f"[yellow]{len(pending)} pending approval(s) from before the pause — re-review before continuing.[/yellow]")

    for _ in range(_RESUME_RECON_ROUNDS):
        try:
            outcomes = agent.run_iteration(
                assessment, approval_cb=_approval_prompt, auto_approve=auto_approve
            )
        except PolicyViolation as exc:
            console.print(f"[red]{exc}[/red]")
            break
        _print_outcomes(outcomes)

    _print_assessment_summary(assessment, store)
    if session:
        _assessment_session(agent, assessment, store)


# --------------------------------------------------------------------------
# Compatibility shim for the exact requested flag-style syntax:
#   sentinel -c | -t | -a <target> | -s | -f | -r | -resume <id>
# Typer/Click model subcommands as words; this rewrites argv before Click
# ever sees it so both styles work: `sentinel -c` and `sentinel chat`.
# --------------------------------------------------------------------------
_FLAG_TO_COMMAND = {
    "-c": "chat",
    "-t": "tools",
    "-a": "assess",
    "-s": "status",
    "-f": "findings",
    "-r": "report",
    "-resume": "resume",
    "-test": "test",
}


def _rewrite_argv(argv: list[str]) -> list[str]:
    if not argv:
        return argv
    head, rest = argv[0], argv[1:]
    mapped = _FLAG_TO_COMMAND.get(head)
    if mapped is None:
        return argv
    return [mapped] + rest


def main() -> None:
    import sys

    sys.argv = [sys.argv[0]] + _rewrite_argv(sys.argv[1:])
    app()


if __name__ == "__main__":
    main()
