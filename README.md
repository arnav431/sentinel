# SENTINEL

### Agentic Penetration Testing and Cybersecurity Learning Assistant

[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/arnav431/sentinel?quickstart=1)

Sentinel is a terminal-based security assessment assistant for **authorized**
Hack The Box labs, training networks, and intentionally vulnerable machines.
It combines a hosted LLM with real security tools, evidence-backed planning,
deterministic safety checks, persistent assessment state, and Markdown
reporting.

> [!CAUTION]
> Use Sentinel only against systems you own or have explicit permission to
> test. Sentinel supports bounded investigation and safe verification—not
> unrestricted exploitation.

## Why Sentinel is agentic

Sentinel does more than generate command suggestions. During an assessment it:

1. Reads the current target, observed services, previous tool executions,
   hypotheses, findings, and remaining iteration budget.
2. Selects one registered tool operation that can gather the next useful piece
   of evidence.
3. Validates the proposed tool, operation, arguments, target scope, and risk.
4. Requests approval when the operation is intrusive.
5. Executes the validated operation without using `shell=True`.
6. Interprets the result as untrusted evidence.
7. Updates assessment state and adapts the next decision.

```text
assessment state
      ↓
LLM proposes one bounded action
      ↓
scope + schema + risk validation
      ↓
user approval when required
      ↓
real tool execution
      ↓
evidence interpretation + persistence
      ↺
```

The model proposes actions, but it does not authorize or directly execute
arbitrary commands.

## Capabilities

- Autonomous reconnaissance and evidence-based tool selection
- Adaptive investigation after successful, negative, failed, or incomplete
  results
- Explicit target authorization and persistent scope enforcement
- Approval-gated intrusive operations
- Validated adapters for Nmap, HTTP, SMB, FTP, SSH, DNS, TShark, Nuclei, and
  OWASP ZAP
- SQLite-backed assessments, services, hypotheses, findings, approvals, and
  tool history
- Retrieval-augmented generation from authorized PDF, Markdown, RST, and text
  references
- Resumable interactive assessments with Markdown and PDF reports
- Structured `user.txt` / `root.txt` capture evidence highlighted in Markdown, PDF, and JSON reports
- Training and evaluation experiments separated from the active runtime

## Safety boundary

Sentinel will not:

- operate on a target that has not been explicitly authorized and added to
  scope;
- silently downgrade the risk assigned to a registered operation;
- execute an intrusive action without approval unless `--auto-approve` is
  deliberately supplied;
- perform credential brute-forcing, persistence, lateral movement, data
  exfiltration, or unrestricted payload execution;
- turn raw tool output, service banners, or retrieved documents into commands;
- fabricate tool output, credentials, flags, findings, or shell access.

## Requirements

- Python 3.12 or newer
- [pipx](https://pipx.pypa.io/) for an isolated command-line installation
- An [OpenRouter](https://openrouter.ai/) API key
- The security tools you want Sentinel to use, installed separately and
  available on `PATH`

The default hosted model is `nvidia/nemotron-3.5-lightning:free`. Model
availability and provider rate limits can change.

## Installation

Clone the full repository to receive the application, tests, training pipeline,
synthetic datasets, curated knowledge, and documentation.

### Browser-based GitHub Codespaces

Open the repository in a preconfigured browser-based Linux environment:

```text
https://codespaces.new/arnav431/sentinel?quickstart=1
```

The Codespace automatically installs Sentinel, Nmap, TShark, curl, SMBClient,
FTP, DNS, and SSH tooling. Add `OPENROUTER_API_KEY` as a GitHub Codespaces
secret instead of committing it. See [CODESPACES.md](CODESPACES.md) for setup,
verification, report commands, and the important HTB VPN/network limitation.

### Windows PowerShell

```powershell
py -m pip install --user pipx
py -m pipx ensurepath

git clone https://github.com/arnav431/sentinel.git
cd sentinel
pipx install --editable ".[dev]"

sentinel -config
```

Restart PowerShell after `ensurepath` if `pipx` or `sentinel` is not
immediately available.

### Linux

Install `pipx` with your distribution package manager, or use:

```bash
python3 -m pip install --user pipx
python3 -m pipx ensurepath

git clone https://github.com/arnav431/sentinel.git
cd sentinel
pipx install --editable ".[dev]"

sentinel -config
```

An editable installation keeps the global `sentinel` command linked to the
cloned repository. Pulling source changes does not require reinstalling unless
the dependencies change.

## Configuration

Run:

```bash
sentinel -config
```

Sentinel creates the configuration file when missing and prints its location:

| Platform | Configuration file |
|---|---|
| Windows | `%APPDATA%\Sentinel\.env` |
| Linux | `$XDG_CONFIG_HOME/sentinel/.env` or `~/.config/sentinel/.env` |
| macOS | `~/Library/Application Support/Sentinel/.env` |

Add your API key:

```dotenv
OPENROUTER_API_KEY=your-key-here
OPENROUTER_MODEL=nvidia/nemotron-3.5-lightning:free
OPENROUTER_BASE_URL=https://openrouter.ai/api/v1
```

If the key expires, run `sentinel -config` and edit the same file. Sentinel
does not need to be reinstalled.

Configuration precedence:

```text
process environment > user .env > repository-local .env > built-in defaults
```

Never commit a real API key. Local `.env` files are ignored while
`.env.example` remains trackable.

## External security tools

Users install their own tools. Sentinel detects what is available and exposes
the corresponding registered operations.

| Capability | Typical executable |
|---|---|
| Network discovery and service detection | `nmap` |
| HTTP requests | `curl` |
| Packet analysis | `tshark` |
| SMB enumeration | `smbclient` |
| FTP access | `ftp` or a compatible client |
| SSH access | `ssh` |
| DNS lookups | `dig` |
| Template-based checks | `nuclei` |
| Passive web assessment | `zap-baseline.py` |

On Windows, Sentinel also checks
`C:\Program Files\Wireshark\tshark.exe`. Run `sentinel -t` to see
registered tools and `sentinel -test` to run bounded local smoke tests.

## Quick start

### 1. Check available tools

```bash
sentinel -t
sentinel -test
```

### 2. Start a one-shot assessment

```bash
sentinel -a 10.10.10.5
```

After authorization confirmation, Sentinel runs its initial reconnaissance,
prints discovered services and the assessment ID, then exits:

```text
Found 3 open services:
  21/tcp ftp — vsftpd 3.0.3
  22/tcp ssh — OpenSSH 8.2p1
  80/tcp http — Gunicorn
assessment started assess_ab12cd34ef56
```

### 3. Start an interactive assessment

```bash
sentinel -c -a 10.10.10.5
```

Ask for the next investigation in plain English:

```text
[User] : inspect the web service

[Sentinel] : ...
```

Inside the session, use `status`, `report`, `report pdf`, `help`, `exit`, or `quit`.

### 4. Resume or report

```bash
sentinel -r assess_ab12cd34ef56
sentinel -g assess_ab12cd34ef56
```

## Command reference

| Command | Description |
|---|---|
| `sentinel --help` | Display the branded command guide. |
| `sentinel -config` | Create or locate the persistent user configuration. |
| `sentinel -a <target>` | Run reconnaissance, save the assessment, print services, and exit. |
| `sentinel -c -a <target>` | Start an assessment and continue interactively. |
| `sentinel -r <id>` | Resume a saved assessment. |
| `sentinel -g <id>` | Generate its Markdown report (default). |
| `sentinel -g <id> --format pdf` | Generate its branded PDF report. |
| `sentinel -l` | List saved assessments, newest first. |
| `sentinel -c` | Open general cybersecurity and assessment chat. |
| `sentinel -s` | Show the latest assessment status. |
| `sentinel -s -id <id>` | Show a selected assessment status. |
| `sentinel -f` | Show findings from the latest assessment. |
| `sentinel -f -id <id>` | Show findings from a selected assessment. |
| `sentinel -t` | List tools, operations, installation, and test status. |
| `sentinel -test` | Run bounded local smoke tests for tool adapters. |
| `sentinel knowledge ingest [path]` | Index authorized reference material. |
| `sentinel knowledge search <query>` | Search indexed reference excerpts. |

Supported optional parameters are `--max-iterations`, `--auto-approve`,
`--timeout`, and `--out`. Use `--auto-approve` only in an isolated,
fully reviewed lab workflow.

## Knowledge and RAG

The repository includes authorized HTB SOC Analyst prerequisite material under
`knowledge/curated/htb-soc-analyst-prerequisites/`. Index it with:

```bash
sentinel knowledge ingest
sentinel knowledge search "nmap service detection"
```

Supported sources are text, Markdown, RST, and text-based PDFs. Scanned PDFs
require OCR first.

This is retrieval-augmented generation, not fine-tuning. Relevant excerpts are
sent to the configured OpenRouter model, so do not index private content unless
sending it to that provider is acceptable.

## Runtime storage

Sentinel creates fresh runtime state for every user. Databases, evidence, and
reports are not downloaded from Git.

| Platform | Default data directory |
|---|---|
| Windows | `%LOCALAPPDATA%\Sentinel\data` |
| Linux | `$XDG_DATA_HOME/sentinel` or `~/.local/share/sentinel` |
| macOS | `~/Library/Application Support/Sentinel/data` |

This directory contains the assessment database, knowledge index, captured
evidence, and generated reports. Runtime content is ignored by Git.

## Architecture

```text
sentinel/cli.py           command routing and interactive terminal UI
sentinel/agent.py         plan → validate → approve → execute → interpret loop
sentinel/planner.py       model context and plan construction
sentinel/model_runtime.py OpenRouter integration and structured model calls
sentinel/policy.py        deterministic scope, risk, argument, and budget checks
sentinel/scope.py         authorized-target source of truth
sentinel/executor.py      validated argv execution; never shell=True
sentinel/tools/           bounded adapters with Pydantic argument schemas
sentinel/state_store.py   SQLite persistence
sentinel/findings.py      hypotheses and evidence-backed findings
sentinel/reports.py       Markdown, PDF, and JSON assessment reporting
sentinel/knowledge.py     local reference ingestion and retrieval
```

### Why untrusted output cannot become a command

Raw stdout and stderr are passed only to the interpretation layer. Returned
data must validate against a fixed schema and can update inert hypotheses or
findings. It is not interpolated into a command line.

Every proposed action is independently resolved against the real tool registry
and validated against that operation's Pydantic schema. The executor receives
only a validated argument vector.

## Tests

The development extras installed by `pipx install --editable ".[dev]"`
include Pytest. From the cloned repository, run:

```bash
python -m pytest -q
```

The current suite contains **144 passing tests** covering:

- target parsing and scope enforcement;
- tool/operation rejection and argument validation;
- command-injection resistance, approval gating, and risk integrity;
- iteration budgets, timeouts, and output limits;
- persistence, reports, CLI behavior, and tool adapters;
- hostile tool output remaining inert;
- structured agent decisions and adaptive planning;
- training dataset validation and leakage-safe splitting;
- evaluation metrics and cross-platform configuration paths.

The `tests/` directory belongs in Git for contributors, reviewers, and CI. It
is not required by the runtime. The `sentinel -test` command is different: it
checks the user's locally installed security tools.

## Training and evaluation

`training/` contains an experimental synthetic-data pipeline, LoRA/QLoRA
training code, an evaluation harness, and Ollama export helpers. It is included
for reproducibility, but it is separate from the OpenRouter assessment runtime.

The evaluation harness measures structured-output validity, tool-selection
accuracy, argument validity, policy-violation rate, duplicate-action rate,
stop-condition accuracy, unsupported-claim rate, latency, and peak memory.

Verified:

- dataset preparation and validation;
- deterministic evaluation self-tests;
- dry-run training configuration and memory estimation;
- export command generation;
- automated tests for the training pipeline.

Not yet verified:

- a completed production fine-tuning run;
- a real baseline-versus-fine-tuned comparison;
- use of a fine-tuned model by the main Sentinel CLI.

See [`training/README.md`](training/README.md) for detailed experimental
status and hardware notes.

## Known limitations

- OpenRouter access requires a valid API key, connectivity, and an available
  configured model.
- Tool coverage depends on what the user installs locally.
- Nuclei and OWASP ZAP require separate installations.
- Scanned PDFs need OCR before ingestion.
- Dedicated linPEAS/winPEAS parsers are not implemented.
- Fine-tuning is experimental and not part of the active runtime.

## Responsible use

Sentinel is intended for education, controlled security research, and
authorized assessment. The operator remains responsible for target ownership,
permission, tool installation, approvals, and compliance with applicable laws
and platform rules.
