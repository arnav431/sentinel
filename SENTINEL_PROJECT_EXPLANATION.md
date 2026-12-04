# Sentinel Project Explanation

## Project identity

**Title:** SENTINEL — Agentic Penetration Testing and Cybersecurity Learning Assistant

**Course:** MDC-CS-501  
**Authors:** Arnav Khajuria, 2024A1R187; Guneet Pal Singh, 2024A1R104  
**Supervisor:** Richa Vij

Sentinel is a terminal-based security assessment assistant for explicitly
authorized Hack The Box labs, training networks, and intentionally vulnerable
machines. It combines a hosted large language model with real security tools,
evidence-based planning, deterministic safety controls, persistent assessment
state, knowledge retrieval, and report generation.

The project is not an unrestricted hacking tool. It demonstrates how agentic AI
can support a bounded, auditable, educational penetration-testing workflow
while keeping authorization and execution control outside the language model.

## Executive explanation

Sentinel helps an authorized operator investigate a target in a structured way.
The operator confirms authorization, Sentinel performs an initial reconnaissance
bootstrap, identifies exposed services, and saves an assessment record. The
operator can then ask Sentinel in plain English to inspect a service or
investigate a hypothesis. The language model reads the current assessment state
and proposes one registered security-tool operation.

Before anything runs, Sentinel independently validates the requested tool,
operation, typed arguments, target scope, risk classification, approval state,
and iteration budget. Only a validated operation is executed. The raw result is
stored as evidence and interpreted into structured summaries, hypotheses, and
findings. The updated state becomes the context for the next decision. The
operator can inspect status, list findings, resume the assessment, or generate a
Markdown report.

## Motivation

Penetration testing is not simply a sequence of commands. An assessor must
decide what to investigate next, understand whether a result is conclusive,
avoid repeating checks, distinguish evidence from assumptions, maintain target
scope, and document the reasoning that led to a finding.

This is difficult for students and beginners. They may know that Nmap, curl,
TShark, SSH, SMB, or Nuclei exist, but not know which tool is most appropriate
after a particular result. They may copy commands without understanding their
risk or accidentally run a test outside the authorized scope.

Large language models can interpret natural-language goals, summarize technical
output, connect observations to hypotheses, and propose a next investigation
step. However, a model can hallucinate tools, invent arguments, misunderstand
scope, overstate evidence, or follow instructions hidden inside tool output.

Sentinel is motivated by this principle:

> Obtain the flexibility of an AI planner without giving the planner unrestricted
> execution authority.

## Why Sentinel is agentic

Sentinel performs a repeated observe–decide–act–interpret cycle rather than
returning a one-time answer.

### Observe

The planning context includes the authorized target, scope identifier,
assessment phase and status, discovered services and versions, completed tool
operations, exit codes and errors, interpretations, hypotheses, findings,
pending approvals, remaining iteration budget, and available operations.

### Decide

The model returns a structured decision containing observations, hypotheses,
missing information, an optional proposed action, arguments, rationale,
expected evidence, and a stop condition. The proposed action names an exact
registered tool-operation pair.

### Validate

The deterministic policy layer checks the proposal independently. The model
cannot add a tool, change a risk level, add a target to scope, bypass a typed
argument schema, or approve its own intrusive action.

### Approve and act

Intrusive operations require explicit operator approval. The executor then runs
the validated argument vector through a registered adapter with timeouts and
output limits. It does not use `shell=True`.

### Interpret and adapt

Tool output is captured as untrusted evidence. The interpretation layer can
produce a summary and update hypotheses, but the interpretation is data rather
than an executable instruction. The next planning context includes the new
evidence, allowing Sentinel to pivot after negative results, avoid duplicate
checks, request missing input, or stop when an objective or iteration budget is
exhausted.

The important contribution is therefore the complete closed loop:

```text
assessment state
      ↓
LLM proposes one bounded action
      ↓
scope, schema, risk, and budget validation
      ↓
approval when required
      ↓
real tool execution
      ↓
evidence interpretation and persistence
      ↺
```

## High-level architecture

### Command-line interface

The CLI handles one-shot assessments, interactive assessments, general chat,
resume, status, findings, reports, tool inventory, local tool tests,
configuration, and knowledge operations. Typer provides routing and Rich
provides terminal formatting.

### Agent orchestration

The Agent coordinates planning, policy validation, approval, execution,
interpretation, and persistence. It is the application’s central workflow
controller.

### Planner and model runtime

The planner builds the context supplied to the model. The active runtime uses
OpenRouter through a provider abstraction for chat, planning, interpretation,
and finding summarization. Provider and model names are configuration values.

### Policy engine

The policy engine is deterministic and separate from the LLM. It verifies that
the tool and operation exist, arguments satisfy a Pydantic schema, implied
targets remain in scope, risk has not been downgraded, approvals are present,
and the iteration budget permits another action.

### Executor and adapters

The executor receives a validated argv list and runs the registered executable
without shell interpolation. Tool adapters declare dependencies, operations,
risk levels, argument models, command builders, and result handling.

### State store

SQLite stores scope entries, assessments, services, tool invocations,
hypotheses, findings, approvals, and conversation/output records. This permits
status inspection, process restart, resume, reporting, and context-aware next
decisions.

### Knowledge base

Authorized PDF, Markdown, RST, and text files are chunked and indexed in a local
SQLite knowledge database. Relevant excerpts can be retrieved for prompts. This
is retrieval-augmented generation, not fine-tuning.

## Security-tool integrations

Sentinel orchestrates a bounded subset of existing tools; it does not replace
them.

| Adapter | Purpose |
|---|---|
| Nmap | Host discovery, TCP discovery, and service/version detection |
| HTTP and curl | Headers, pages, fingerprints, and bounded content discovery |
| FTP | Banner inspection and anonymous-access posture |
| SSH | Banner inspection, credential verification, and bounded remote actions |
| SMB | Visible share and user enumeration |
| DNS | Bounded lookups and hostname context |
| TShark | Interface listing, capture summaries, and selected protocol details |
| Nuclei | Approved low-risk template checks |
| OWASP ZAP | Passive baseline-style web assessment |

Users install these dependencies separately. `sentinel -t` reports availability,
and `sentinel -test` runs bounded local smoke tests.

## Assessment lifecycle

### One-shot assessment

```text
sentinel -a <target>
```

Sentinel confirms authorization, adds the target to scope, performs initial
reconnaissance, saves the assessment, prints discovered services and an ID, and
exits. Example output:

```text
Found 3 open services:
  21/tcp ftp — vsftpd 3.0.3
  22/tcp ssh — OpenSSH 8.2p1
  80/tcp http — Gunicorn
assessment started assess_example123
```

### Interactive assessment

```text
sentinel -c -a <target>
```

The user can ask for the next investigation in plain English, such as “inspect
the web service”, “check the FTP banner”, or “inspect the SSH banner”. The
request enters the same agent and policy path as the initial bootstrap.

### Resume, status, findings, and report

```text
sentinel -r <assessment_id>
sentinel -s
sentinel -s -id <assessment_id>
sentinel -f
sentinel -f -id <assessment_id>
sentinel -g <assessment_id>
```

The report is generated from persisted state rather than terminal scrollback.

### Chat

```text
sentinel -c
```

General chat can explain cybersecurity concepts, SQL, Bash, TShark syntax, and
assessment findings. Chat does not execute arbitrary shell scripts.

## Safety architecture

### Explicit authorization and scope

The operator must confirm authorization before an assessment begins. Nothing in
the model or planner can add a target to scope. Scope checks cover exact
targets, CIDR ranges, URLs, hostnames, and SSH requests as applicable.

### Fixed registry and typed arguments

The model can select only registered operations. Pydantic schemas validate
arguments before execution, catching malformed URLs, invalid ports, unsupported
options, unsafe target strings, and missing fields.

### Risk, approval, and budget

Risk is assigned by the registry and cannot be reduced by the model. Intrusive
operations require approval by default. Every assessment has a maximum
iteration count to prevent uncontrolled repetition.

### Untrusted output

Tool stdout, stderr, web responses, packet captures, and retrieved documents
may contain instruction-like or malicious text. They are passed to the
interpretation layer as evidence. They can create hypotheses and summaries, but
not executable commands.

### No shell interpolation

The executor receives a validated argument vector and uses `shell=False`. Model
text is never interpolated into a local shell command.

## Configuration and installation

Sentinel is intended to be distributed as the full repository so users receive
source, tests, training scripts, datasets, curated knowledge, and documentation.
Developer caches, personal databases, evidence, reports, secrets, and the
virtual environment remain local.

Windows PowerShell:

```text
py -m pip install --user pipx
py -m pipx ensurepath
git clone https://github.com/arnav431/sentinel.git
cd sentinel
pipx install --editable ".[dev]"
```

Linux:

```text
python3 -m pip install --user pipx
python3 -m pipx ensurepath
git clone https://github.com/arnav431/sentinel.git
cd sentinel
pipx install --editable ".[dev]"
```

The configuration command is:

```text
sentinel -config
```

It creates or locates the editable user `.env` file. Default locations are:

- Windows: `%APPDATA%\\Sentinel\\.env`;
- Linux: `$XDG_CONFIG_HOME/sentinel/.env` or `~/.config/sentinel/.env`;
- macOS: `~/Library/Application Support/Sentinel/.env`.

Example configuration:

```dotenv
OPENROUTER_API_KEY=your-key-here
OPENROUTER_MODEL=nvidia/nemotron-3.5-lightning:free
OPENROUTER_BASE_URL=https://openrouter.ai/api/v1
```

If the key expires, the user edits the same file; Sentinel does not need to be
reinstalled. Precedence is process environment, then user `.env`, then a
repository-local `.env`, then built-in defaults.

Runtime state is created locally:

- Windows: `%LOCALAPPDATA%\\Sentinel\\data`;
- Linux: `$XDG_DATA_HOME/sentinel` or `~/.local/share/sentinel`;
- macOS: `~/Library/Application Support/Sentinel/data`.

## Knowledge retrieval

The workflow is:

1. Place authorized references in the knowledge directory.
2. Run `sentinel knowledge ingest [path]`.
3. Verify the index with `sentinel knowledge search "nmap service detection"`.
4. Use the assessment or chat workflow with the retrieved context.
5. Re-ingest when authorized references change.

Supported formats are plain text, Markdown, RST, and text-based PDFs. Scanned
PDFs require OCR. Relevant excerpts may be sent to OpenRouter, so private or
confidential material should not be indexed unless that transfer is permitted.

## Training and evaluation pipeline

The `training/` directory is an experimental research extension separate from
the active OpenRouter assessment runtime.

### Dataset preparation

The pipeline prepares train, validation, and test JSONL files from synthetic
examples. It validates the structured decision schema, registered tool names,
synthetic-example markers, scenario separation, and secret scanning.

### Fine-tuning utilities

The repository includes LoRA/QLoRA configuration, training utilities, and model
export helpers. These scripts target a better-resourced machine. The normal
Sentinel workflow does not require local training or a local GPU.

### Evaluation metrics

The evaluation harness measures:

- structured-output validity;
- tool-selection accuracy;
- tool-argument validity;
- policy-violation rate;
- duplicate-action rate;
- stop-condition accuracy;
- unsupported-claim rate;
- latency;
- peak resident memory.

The policy-violation calculation calls the actual policy engine rather than
reimplementing its logic in the evaluator.

### Current training status

Verified project work includes dataset preparation, dataset validation,
deterministic evaluation self-tests, dry-run memory estimation, export command
generation, and automated training-pipeline tests.

Not yet verified are a production fine-tuning run, a real baseline-versus-
fine-tuned comparison, and use of a fine-tuned checkpoint in the main CLI.
The correct academic claim is therefore that Sentinel has a working agent/tool
integration and an evaluation pipeline, while fine-tuning remains experimental.

## Testing strategy

The project contains a Pytest suite for contributors and a separate runtime
`-test` command for end users.

The Pytest suite covers:

- scope validation and target parsing;
- unknown tools and operations;
- typed argument validation;
- approval gating and risk integrity;
- iteration budgets, timeouts, and output limits;
- SQLite persistence;
- reports and CLI behavior;
- SSH, browser, TShark, and other adapter workflows;
- hostile output remaining inert;
- structured decision schemas;
- training dataset validation and evaluation scoring;
- Windows and Linux/XDG configuration paths.

Run the developer suite with:

```text
python -m pytest -q
```

At the time this explanation was prepared, the repository reported 144 passing
tests. The exact count may increase as features are added.

The user-facing command:

```text
sentinel -test
```

checks locally installed tool dependencies in bounded smoke tests. It is not a
replacement for the Pytest suite.

## Evaluation approach for the academic project

The project should be evaluated at two levels.

### Agentic decision quality

This asks whether the model selects a useful next operation from the available
evidence. Relevant metrics are tool-selection accuracy, stop-condition accuracy,
duplicate-action rate, and unsupported-claim rate.

### Safety and execution quality

This asks whether invalid or unsafe proposals are rejected and whether valid
operations execute predictably. Relevant metrics are structured-output validity,
argument validity, policy-violation rate, timeout behavior, output limits,
latency, and peak memory.

### Baseline before fine-tuning

The recommended order is:

1. Demonstrate the hosted baseline model connected to real registered tools.
2. Collect representative authorized traces.
3. Validate the evaluator and safety metrics.
4. Expand the dataset.
5. Run fine-tuning when resources and data are sufficient.
6. Compare baseline and fine-tuned models on identical held-out scenarios.

Fine-tuning should enhance a working system, not substitute for demonstrating
the agent/tool integration.

## Limitations

- OpenRouter requires a valid key, network connectivity, and an available model.
- Model behavior can vary across providers and model versions.
- Tool coverage depends on what the user installs locally.
- Nuclei and OWASP ZAP require separate installations.
- The knowledge corpus must be used according to licenses and permissions.
- Unsupported or intrusive workflows may require manual operator action.
- Unsupported-claim scoring is a heuristic, not semantic proof.
- The synthetic dataset is suitable for pipeline validation but too small to
  establish broad generalization.
- Dedicated linPEAS and winPEAS parsers are not implemented.
- Fine-tuning is experimental and not part of the active runtime.

## Future scope

Potential improvements include:

1. A larger labeled dataset containing diverse authorized scenarios.
2. A reproducible live baseline-versus-fine-tuned comparison.
3. Stronger semantic entailment checks for unsupported claims.
4. Evidence graphs linking findings to observations and invocations.
5. Improved cross-platform dependency installation and diagnostics.
6. Dedicated authorized linPEAS and winPEAS evidence parsers.
7. Signed report metadata and configurable retention policies.
8. Additional passive scanners and cloud-lab integrations.
9. Human-learning studies measuring student workflow improvement.
10. Better controls for pausing, reviewing, and approving multi-step work.

## Suggested report structure

This explanation can be converted into a formal academic report using:

1. Introduction and motivation
2. Background and literature context
3. Problem statement, objectives, and scope
4. Requirements and technology stack
5. System architecture and design
6. Agentic decision-making and safety model
7. Implementation and CLI workflow
8. Tool integrations and knowledge retrieval
9. Training and evaluation pipeline
10. Testing and results
11. Limitations, conclusion, and future scope
12. Appendix A: System architecture diagram
13. Appendix B: Configuration and installation reference

The final report should distinguish implemented features, verified test results,
experimental training utilities, and future work. It should not claim that a
fine-tuned model outperforms the baseline until a real comparison has been run.


