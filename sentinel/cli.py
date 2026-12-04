"""Sentinel CLI.

Implements the exact primary commands from the spec:
  sentinel -c | -t | -a <target> | -s | -f | -r <assessment_id> | -g <assessment_id>

Typer's `-x` short-flag style is emulated with explicit `--c/-c` style
boolean/callback options on a single-command app, since Typer/Click
model subcommands as words, not switches. We implement each as its own
Click-level option on the root callback to keep compatibility with the
literal requested syntax (`sentinel -c`, `sentinel -a target.htb`, ...).
"""
from __future__ import annotations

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
from sentinel.config import ensure_user_config, get_settings
from sentinel.credentials import recovered_ftp_credentials
from sentinel.knowledge import KnowledgeBase
from sentinel.model_runtime import ModelRuntimeError, get_model_runtime
from sentinel.planner import build_context
from sentinel.policy import PolicyViolation
from sentinel.reports import generate_markdown_report, generate_pdf_report
from sentinel.schemas import ActionRisk, AssessmentPhase, OutputRecord, PlanStep, ProposedAction, ToolDependencyResult, ToolInvocation
from sentinel.scope import ScopeError, ScopeManager
from sentinel.state_store import StateStore
from sentinel.tools.base import default_registry

_CLI_HELP = """Sentinel — agentic penetration-testing assistant for authorized lab targets.

Current commands:

- `-a TARGET` — start an assessment, print discovered services and its ID, then exit.
- `-c -a TARGET` — start an assessment and enter the interactive session.
- `-r ID` — resume a saved assessment.
- `-g ID [--format markdown|pdf]` — generate an assessment report.
- `-l` — list saved assessments.
- `-c` — open general Sentinel chat.
- `-s [-id ID]` — show assessment status.
- `-f [-id ID]` — show recorded findings.
- `-t` — list registered tools and installation status.
- `-test` — run local tool-adapter smoke tests.
- `-config` — create or locate the editable user configuration file.
- `knowledge ingest [PATH]` — index authorized reference material.
- `knowledge search QUERY` — search indexed references.

Only assess systems you own or are explicitly authorized to test.
"""

app = typer.Typer(
    add_completion=False,
    help=_CLI_HELP,
    rich_markup_mode="markdown",
    context_settings={"help_option_names": ["--help"]},
)
console = Console()

_SENTINEL_PREFIX = "[bold cyan]\\[Sentinel][/bold cyan] : "
_USER_PREFIX = "[bold #af5fff]\\[User][/bold #af5fff] : "
_STARTUP_ART = r"""
███████╗███████╗███╗   ██╗████████╗██╗███╗   ██╗███████╗██╗
██╔════╝██╔════╝████╗  ██║╚══██╔══╝██║████╗  ██║██╔════╝██║
███████╗█████╗  ██╔██╗ ██║   ██║   ██║██╔██╗ ██║█████╗  ██║
╚════██║██╔══╝  ██║╚██╗██║   ██║   ██║██║╚██╗██║██╔══╝  ██║
███████║███████╗██║ ╚████║   ██║   ██║██║ ╚████║███████╗███████╗
╚══════╝╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚═╝╚═╝  ╚═══╝╚══════╝╚══════╝
""".strip("\n")


def _print_sentinel_prefix() -> None:
    """Begin a Sentinel reply with consistent chat spacing and styling."""
    console.print()
    console.print(_SENTINEL_PREFIX, end="")


def _print_startup_art() -> None:
    """Render Sentinel's terminal identity once when the CLI starts."""
    console.print()
    console.print(_STARTUP_ART, style="bold cyan", markup=False)
    console.print("\n              REASON. EXECUTE. SECURE.\n\n", style="bold white")


def _print_cli_help() -> None:
    """Render the public CLI without exposing Typer's internal commands."""
    _print_startup_art()
    console.print("[bold cyan]AUTHORIZED SECURITY ASSESSMENT ASSISTANT[/bold cyan]")
    console.print("[dim]Autonomous reconnaissance, evidence tracking, and reporting.[/dim]\n")
    console.print("[bold white]USAGE[/bold white]")
    console.print("  [cyan]python -m sentinel.cli[/cyan] [bold]<command>[/bold]\n")

    commands = Table.grid(padding=(0, 3))
    commands.add_column(style="bold cyan", no_wrap=True)
    commands.add_column(style="white")
    commands.add_row("-a <target>", "Start an assessment and print the discovered services.")
    commands.add_row("-c -a <target>", "Start an assessment in interactive mode.")
    commands.add_row("-r <id>", "Resume a saved assessment.")
    commands.add_row("-g <id>", "Generate the assessment report.")
    commands.add_row("-l", "List saved assessments.")
    commands.add_row("-c", "Open general Sentinel chat.")
    commands.add_row("-s [-id <id>]", "Show assessment status.")
    commands.add_row("-f [-id <id>]", "Show recorded findings.")
    commands.add_row("-t", "List registered tools and installation status.")
    commands.add_row("-test", "Run local tool-adapter smoke tests.")
    commands.add_row("-config", "Create or locate the editable user configuration file.")
    commands.add_row("knowledge ingest <path>", "Index authorized reference material.")
    commands.add_row("knowledge search <query>", "Search indexed references.")

    console.print("[bold white]COMMANDS[/bold white]")
    console.print(commands)
    console.print(
        "\n[bold yellow]AUTHORIZED USE ONLY[/bold yellow]  "
        "[dim]Assess only systems you own or have explicit permission to test.[/dim]"
    )

# Internal orchestration policy, deliberately not exposed as user-controlled
# CLI flags. A new assessment gets a short reconnaissance bootstrap; resuming
# returns directly to the human-directed investigation session.
_INITIAL_RECON_ROUNDS = 3
_RESUME_RECON_ROUNDS = 0


knowledge_app = typer.Typer(help="Manage local security references used for retrieval augmented generation.")
app.add_typer(knowledge_app, name="knowledge", hidden=True)


@app.command("_config", hidden=True)
def config_cmd() -> None:
    path, created = ensure_user_config()
    status = "Created" if created else "Configuration file"
    console.print(f"[green]{status}:[/green] {path}")
    if created:
        console.print("Add your OPENROUTER_API_KEY, then run Sentinel again.")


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
    console.print(f"  sentinel -s -id {assessment.assessment_id}")
    console.print(f"  sentinel -f -id {assessment.assessment_id}")
    console.print(f"  sentinel -g {assessment.assessment_id}")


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


def _print_discovery_summary(
    assessment,
    store: StateStore,
    *,
    include_leads: bool = True,
) -> None:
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
    if not include_leads:
        return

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


def _print_assessment_start_result(assessment, store: StateStore) -> None:
    """Print the intentionally small result for one-shot `-a` mode."""
    services = store.list_services(assessment.assessment_id)
    if services:
        noun = "service" if len(services) == 1 else "services"
        console.print(f"Found {len(services)} open {noun}:")
        for service in services:
            product = " ".join(x for x in (service.product, service.version) if x)
            details = f" — {product}" if product else ""
            console.print(
                f"  {service.port}/{service.protocol} "
                f"{service.service_name or 'unknown'}{details}"
            )
    else:
        console.print("Found no open services in the initial scan.")
    console.print(f"assessment started {assessment.assessment_id}")


def _read_session_input() -> str:
    console.print()
    console.print(_USER_PREFIX, end="")
    console.file.write("\x1b[92m")
    try:
        return input().strip()
    finally:
        console.file.write("\x1b[0m")
        console.file.flush()


def _parse_chat_resume_request(text: str) -> tuple[bool, Optional[str]]:
    """Parse `resume assessment <id>`; an empty/missing ID means latest."""
    match = re.fullmatch(
        r"\s*resume\s+assessment(?:\s+(?:<\s*([^>]*)\s*>|(\S+)))?\s*",
        text,
        re.IGNORECASE,
    )
    if match is None:
        return False, None
    assessment_id = (match.group(1) or match.group(2) or "").strip()
    return True, assessment_id or None


def _build_resume_summary(assessment, store: StateStore, last_step_count: int = 5) -> str:
    """Build a safe recap without replaying tool arguments or raw secrets."""
    services = store.list_services(assessment.assessment_id)
    findings = store.list_findings(assessment.assessment_id)
    hypotheses = store.list_hypotheses(assessment.assessment_id)
    invocations = store.list_invocations(assessment.assessment_id)

    lines = [
        f"Resumed assessment {assessment.assessment_id} for {assessment.target}.",
        f"Previous summary: status={assessment.status}, phase={assessment.phase.value}, "
        f"iterations={assessment.iteration_count}/{assessment.max_iterations}.",
        f"Saved results: {len(services)} service(s), {len(findings)} finding(s), "
        f"{len(hypotheses)} hypothesis/hypotheses.",
        "Last steps executed:",
    ]
    recent = invocations[-last_step_count:]
    if not recent:
        lines.append("  - No tool steps have been executed yet.")
    for invocation in recent:
        if invocation.timed_out:
            result = "timed out"
        elif invocation.error:
            result = "error"
        elif invocation.exit_code is None:
            result = "incomplete"
        else:
            result = f"exit {invocation.exit_code}"
        lines.append(f"  - {invocation.tool_name}.{invocation.operation}: {result}")
    lines.append("Ready for your next command.")
    return "\n".join(lines)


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
    return recovered_ftp_credentials(assessment, store, evidence_dir)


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
    if outcome.executed and outcome.exit_code == 0 and not outcome.timed_out:
        flag_search = ProposedAction(
            tool_name="ssh",
            operation="find_flags",
            rationale=(
                f"Search common lab directories as {username!r} for user.txt and root.txt "
                "without reading their contents."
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
            search_outcome = agent.run_direct_action(
                assessment, flag_search, approval_cb=_approval_prompt,
            )
        except PolicyViolation as exc:
            console.print(f"\n{_SENTINEL_PREFIX}[red]{exc}[/red]")
            return True
        _print_outcomes([search_outcome])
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


def _handle_ssh_flag_search_request(
    request: str, agent: Agent, assessment, store: StateStore,
) -> bool:
    normalized = " ".join(request.lower().strip(" ?. !\t\r\n").split())
    asks_search = any(word in normalized for word in ("find", "search", "locate", "look for"))
    names_flag = any(term in normalized for term in ("flag", "user.txt", "root.txt"))
    if not (asks_search and names_flag):
        return False

    recovered = _recovered_ftp_credentials(assessment, store, agent.settings.evidence_dir)
    if recovered is None:
        console.print(
            f"\n{_SENTINEL_PREFIX}I need a validated credential pair before I "
            "can search the authorized target for lab flag files."
        )
        return True
    username, password = recovered
    proposed = ProposedAction(
        tool_name="ssh",
        operation="find_flags",
        rationale=(
            f"Search common lab directories as {username!r} for files named user.txt "
            "or root.txt without reading their contents."
        ),
        arguments={
            "host": assessment.target, "port": 22, "username": username,
            "password": password,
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
            elif action.tool_name == "ssh" and action.operation in {"execute_command", "find_flags"}:
                if outcome.stdout_excerpt:
                    label = "Flag paths" if action.operation == "find_flags" else "Remote stdout"
                    console.print(f"[bold]{label}:[/bold]")
                    console.print(outcome.stdout_excerpt, markup=False)
                elif action.operation == "find_flags":
                    console.print("No readable user.txt or root.txt files were found in the bounded search paths.")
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
        if command in {"report", "report markdown", "report pdf"}:
            generator = generate_pdf_report if command == "report pdf" else generate_markdown_report
            path = generator(assessment, store, agent.settings.reports_dir)
            assessment.report_paths.append(str(path))
            store.save_assessment(assessment)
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
@app.command("chat", hidden=True)
def chat_cmd(
    assessment_id: Optional[str] = typer.Option(None, "-id", help="Assessment to discuss."),
):
    settings, store, registry, scope = _context()
    try:
        model = get_model_runtime(settings)
    except Exception as exc:
        console.print(f"[red]Could not initialize model runtime:[/red] {exc}")
        raise typer.Exit(code=1)

    assessment = store.latest_assessment() if assessment_id is None else store.get_assessment(assessment_id)
    transcript_id = assessment.assessment_id if assessment is not None else "__global_chat__"
    history: list[dict[str, str]] = [
        {"role": item.role, "content": item.content}
        for item in store.list_outputs(transcript_id)
        if item.kind in {"chat_user", "chat_assistant"}
        and item.role in {"user", "assistant"}
    ]
    console.print(
        "[bold]Sentinel chat.[/bold] Type [cyan]resume assessment <id>[/cyan] "
        "(or [cyan]resume assessment <>[/cyan] for the latest), then enter your next command. "
        "Type 'exit' to quit."
    )
    while True:
        try:
            user_input = _read_session_input()
        except (EOFError, KeyboardInterrupt):
            break
        if user_input.strip().lower() in {"exit", "quit"}:
            break
        is_resume, requested_id = _parse_chat_resume_request(user_input)
        if is_resume:
            resumed = (
                store.get_assessment(requested_id)
                if requested_id is not None
                else store.latest_assessment()
            )
            if resumed is None:
                _print_sentinel_prefix()
                if requested_id:
                    console.print(f"[red]No such assessment: {requested_id}[/red]")
                else:
                    console.print(
                        "[yellow]No saved assessment found. Start one with "
                        "'sentinel -a <target>'.[/yellow]"
                    )
                continue
            assessment = resumed
            transcript_id = assessment.assessment_id
            history = [
                {"role": item.role, "content": item.content}
                for item in store.list_outputs(transcript_id)
                if item.kind in {"chat_user", "chat_assistant"}
                and item.role in {"user", "assistant"}
            ]
            recap = _build_resume_summary(assessment, store)
            store.save_output(OutputRecord(
                assessment_id=transcript_id,
                kind="chat_user",
                role="user",
                content=user_input,
            ))
            store.save_output(OutputRecord(
                assessment_id=transcript_id,
                kind="resume_summary",
                role="assistant",
                content=recap,
            ))
            _print_sentinel_prefix()
            console.print(recap)
            continue
        context_note = ""
        if assessment is not None:
            ctx = build_context(assessment, store, registry)
            context_note = f"\n\n[Current assessment context: {ctx}]"
        store.save_output(OutputRecord(
            assessment_id=transcript_id, kind="chat_user",
            role="user", content=user_input,
        ))
        history.append({"role": "user", "content": user_input + context_note})
        try:
            reply = model.chat(history)
        except ModelRuntimeError as exc:
            store.save_output(OutputRecord(
                assessment_id=transcript_id, kind="model_error",
                role="system", content=str(exc),
            ))
            console.print(f"[red]Model error:[/red] {exc}")
            continue
        history.append({"role": "assistant", "content": reply})
        store.save_output(OutputRecord(
            assessment_id=transcript_id, kind="chat_assistant",
            role="assistant", content=reply,
        ))
        _print_sentinel_prefix()
        console.print(reply)


# --------------------------------------------------------------------------
# sentinel -t   Tools
# --------------------------------------------------------------------------
@app.command("tools", hidden=True)
def tools_cmd():
    _, store, registry, _ = _context()
    tested_tools = store.successful_tool_names()
    saved_tests = store.latest_tool_self_tests()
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
        saved = saved_tests.get(tool.name)
        dependencies = saved.dependency_results if saved and saved.dependency_results else []
        if dependencies:
            binaries = "\n".join(Path(item.binary).name for item in dependencies)
            installed = "\n".join(
                "[green]yes[/green]" if item.installed else "[red]no[/red]"
                for item in dependencies
            )
            versions = "\n".join(item.version or "-" for item in dependencies)
            passed_count = sum(item.tested_ok for item in dependencies)
            tested = (
                f"[green]{passed_count}/{len(dependencies)}[/green]"
                if passed_count == len(dependencies)
                else f"[yellow]{passed_count}/{len(dependencies)}[/yellow]"
            )
        else:
            binaries = "\n".join(Path(item).name for item in tool.dependency_binaries())
            installed = "\n".join(
                "[green]yes[/green]" if tool.is_binary_installed(item) else "[red]no[/red]"
                for item in tool.dependency_binaries()
            )
            versions = status.version or "-"
            tested = "[green]yes[/green]" if status.tested_ok else "[yellow]untested[/yellow]"
        table.add_row(
            status.tool_name,
            binaries,
            installed,
            versions,
            tested,
            ", ".join(
                f"{name} ({'yes' if tool.is_operation_installed(op) else 'no'})"
                for name, op in tool.operations().items()
            ),
        )
    console.print(table)
    console.print(
        "[dim]After 'sentinel -test', Binary, Installed, Version, and Tested OK come from "
        "the saved result for each executable dependency. Tested OK is shown as passed/total.[/dim]"
    )


@app.command("test", hidden=True)
def test_tools_cmd(
    timeout: int = typer.Option(10, "--timeout", min=1, max=30, help="Per-tool timeout in seconds."),
):
    _, store, registry, _ = _context()
    table = Table(title="Sentinel Tool Self-Test")
    table.add_column("Tool")
    table.add_column("Result")
    table.add_column("Detail")

    for tool in registry.all():
        invocation = ToolInvocation(
            assessment_id="__tool_self_test__",
            tool_name=tool.name,
            operation="self_test",
            args=[],
            risk=ActionRisk.SAFE,
            approved=True,
            started_at=datetime.now(timezone.utc),
        )
        details: list[str] = []
        for binary in tool.dependency_binaries():
            resolved_binary = tool.resolve_binary(binary)
            dependency = ToolDependencyResult(
                binary=resolved_binary,
                installed=tool.is_binary_installed(binary),
            )
            if not dependency.installed:
                dependency.error = "not installed"
                details.append(f"{Path(binary).name}: not installed")
                invocation.dependency_results.append(dependency)
                continue
            argv = tool.dependency_self_test_argv(binary)
            try:
                result = subprocess.run(
                    argv, capture_output=True, text=True, timeout=timeout, shell=False,
                )
                output = (result.stdout or result.stderr or "").strip().splitlines()
                dependency.version = output[0][:140] if output else None
                dependency.tested_ok = result.returncode == 0
                if result.returncode != 0:
                    dependency.error = f"exit {result.returncode}"
            except subprocess.TimeoutExpired:
                dependency.error = f"timed out after {timeout}s"
            except Exception as exc:
                dependency.error = str(exc)
            invocation.dependency_results.append(dependency)
            details.append(
                f"{Path(binary).name}: "
                f"{dependency.version or dependency.error or 'completed'}"
            )

        primary = invocation.dependency_results[0]
        invocation.exit_code = 0 if primary.tested_ok else 1
        if not primary.tested_ok:
            invocation.error = primary.error or "primary dependency self-test failed"
        invocation.completed_at = datetime.now(timezone.utc)
        store.save_invocation(invocation)

        passed_count = sum(item.tested_ok for item in invocation.dependency_results)
        total = len(invocation.dependency_results)
        table.add_row(
            tool.name,
            f"[green]{passed_count}/{total} OK[/green]" if passed_count == total
            else f"[yellow]{passed_count}/{total} available[/yellow]",
            "\n".join(details),
        )

    console.print(table)
    console.print("Run [bold]sentinel -t[/bold] to view the updated Tested OK status.")


# --------------------------------------------------------------------------
# sentinel -a <target>   Start assessment
# --------------------------------------------------------------------------
@app.command("assess", hidden=True)
def assess_cmd(
    target: str = typer.Argument(..., help="Lab machine IP or authorized hostname."),
    iterations: Optional[int] = typer.Option(None, "--max-iterations", help="Override the default iteration budget."),
    auto_approve: bool = typer.Option(
        False, "--auto-approve",
        help="Automatically approve intrusive actions (NOT recommended; use for scripted lab runs only).",
    ),
    session: bool = typer.Option(
        False, "-session/-no-session",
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

    for _ in range(_INITIAL_RECON_ROUNDS):
        try:
            outcomes = agent.run_iteration(
                assessment, approval_cb=_approval_prompt, auto_approve=auto_approve
            )
        except PolicyViolation as exc:
            console.print(f"[red]{exc}[/red]")
            break
        # Bootstrap reconnaissance is intentionally quiet. Its individual
        # tool invocations and evidence remain persisted for status, reports,
        # and later agent decisions; the interactive UI gets one concise
        # evidence summary instead of streaming internal orchestration.

    if session:
        _print_discovery_summary(assessment, store, include_leads=False)
        _assessment_session(agent, assessment, store)
    else:
        _print_assessment_start_result(assessment, store)


# --------------------------------------------------------------------------
# sentinel -l   Saved assessments
# --------------------------------------------------------------------------
@app.command("assessments", hidden=True)
def assessments_cmd() -> None:
    """List saved assessments, newest first."""
    _, store, _, _ = _context()
    assessments = store.list_assessments()
    if not assessments:
        console.print("[dim]No assessments found. Start one with 'sentinel -a <target>'.[/dim]")
        return

    table = Table(title="Saved Assessments")
    table.add_column("Assessment ID", style="bold cyan", no_wrap=True)
    table.add_column("Target")
    table.add_column("Phase")
    table.add_column("Status")
    table.add_column("Findings", justify="right")
    for assessment in assessments:
        table.add_row(
            assessment.assessment_id,
            assessment.target,
            assessment.phase.value,
            assessment.status,
            str(len(store.list_findings(assessment.assessment_id))),
        )
    console.print(table)


# --------------------------------------------------------------------------
# sentinel -s   Status
# --------------------------------------------------------------------------
@app.command("status", hidden=True)
def status_cmd(assessment_id: Optional[str] = typer.Option(None, "-id")):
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
@app.command("findings", hidden=True)
def findings_cmd(assessment_id: Optional[str] = typer.Option(None, "-id")):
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
# Internal target for the public `-g <assessment_id>` shortcut.
# --------------------------------------------------------------------------
@app.command("_report", hidden=True)
def report_cmd(
    assessment_id: str = typer.Argument(...),
    out_dir: Optional[Path] = typer.Option(None, "--out", help="Output directory (defaults to configured reports dir)."),
    report_format: str = typer.Option("markdown", "--format", "-f", help="Report format: markdown or pdf."),
):
    normalized_format = report_format.strip().lower()
    generators = {"markdown": generate_markdown_report, "md": generate_markdown_report, "pdf": generate_pdf_report}
    generator = generators.get(normalized_format)
    if generator is None:
        console.print("[red]Unsupported report format. Choose 'markdown' or 'pdf'.[/red]")
        raise typer.Exit(code=2)

    settings, store, _, _ = _context()
    assessment = _resolve_assessment(store, assessment_id)
    target_dir = out_dir or settings.reports_dir

    try:
        path = generator(assessment, store, target_dir)
    except RuntimeError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1)
    assessment.report_paths.append(str(path))
    store.save_assessment(assessment)
    console.print(f"[green]Report written:[/green] {path}")


# --------------------------------------------------------------------------
# Internal target for the public `-r <assessment_id>` shortcut.
# --------------------------------------------------------------------------
@app.command("_resume", hidden=True)
def resume_cmd(
    assessment_id: str = typer.Argument(...),
    auto_approve: bool = typer.Option(False, "--auto-approve"),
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
    _assessment_session(agent, assessment, store)


# --------------------------------------------------------------------------
# Compatibility shim for the exact requested flag-style syntax:
#   sentinel -c | -t | -a <target> | -l | -s | -f | -r <assessment_id> | -g <assessment_id>
# Typer/Click model subcommands as words; this rewrites argv before Click
# ever sees it so both styles work: `sentinel -c` and `sentinel chat`.
# --------------------------------------------------------------------------
_FLAG_TO_COMMAND = {
    "-c": "chat",
    "-t": "tools",
    "-a": "assess",
    "-s": "status",
    "-f": "findings",
    "-r": "_resume",
    "-g": "_report",
    "-l": "assessments",
    "-test": "test",
    "-config": "_config",
}


def _rewrite_argv(argv: list[str]) -> list[str]:
    if not argv:
        return argv
    # `-c -a <target>` is the conversational spelling of an interactive
    # assessment, so add the explicit session option.
    if len(argv) >= 2 and argv[0] == "-c" and argv[1] == "-a":
        return ["assess"] + argv[2:] + ["-session"]
    head, rest = argv[0], argv[1:]
    mapped = _FLAG_TO_COMMAND.get(head)
    if mapped is None:
        return argv
    return [mapped] + rest


def _show_startup_art(argv: list[str]) -> bool:
    """Show the terminal identity for conversational Sentinel modes."""
    return bool(argv) and (
        argv[0] in {"chat", "_resume"}
        or (argv[0] == "assess" and "-session" in argv)
    )


def main() -> None:
    import sys

    # Windows may launch console scripts with a legacy CP-1252 stream even
    # when the terminal supports Unicode. The banner uses block characters,
    # so configure the text streams before Rich renders anything.
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(encoding="utf-8")

    raw_args = sys.argv[1:]
    if raw_args == ["--help"]:
        _print_cli_help()
        return

    rewritten = _rewrite_argv(raw_args)
    sys.argv = [sys.argv[0]] + rewritten
    if _show_startup_art(rewritten):
        _print_startup_art()
    app()


if __name__ == "__main__":
    main()
