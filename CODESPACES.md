# Running Sentinel in GitHub Codespaces

GitHub Codespaces provides a browser-based Linux terminal tied to this repository. The included development-container configuration installs Python 3.12, Sentinel, Nmap, TShark, curl, SMBClient, an FTP client, DNS utilities, and OpenSSH automatically.

## Launch

[Open Sentinel in GitHub Codespaces](https://codespaces.new/arnav431/sentinel?quickstart=1)

Alternatively, open the repository on GitHub, select **Code**, then **Codespaces**, then **Create codespace on main**.

## Configure the API key safely

Do not place an API key in the repository or commit a `.env` file.

1. Open GitHub **Settings**.
2. Select **Codespaces** under **Secrets and variables**.
3. Create a new secret named `OPENROUTER_API_KEY`.
4. Grant the secret access to the Sentinel repository.
5. Optionally create `OPENROUTER_MODEL`; otherwise the setup defaults to `openrouter/free`.
6. Create or rebuild the Codespace after adding the secret.

The dev-container configuration recommends these secrets, and Codespaces exposes them to the container as environment variables. Sentinel gives process environment variables the highest configuration precedence.

## Verify the environment

When setup finishes, run:

```bash
sentinel -t
sentinel -test
.venv-codespaces/bin/python -m pytest -q
```

The setup creates `.venv-codespaces` inside the repository and links its
`sentinel` executable into `~/.local/bin`. If an older Codespace reports
`sentinel: command not found` or `No module named pip`, run:

```bash
cd /workspaces/sentinel
bash .devcontainer/post-create.sh
source ~/.bashrc
sentinel --help
```

Start an authorized assessment:

```bash
sentinel -c -a 10.10.10.5
```

List or resume assessments:

```bash
sentinel -l
sentinel -r <assessment-id>
```

Generate reports:

```bash
sentinel -g <assessment-id>
sentinel -g <assessment-id> --format pdf
```

Runtime data is written under the repository's `data/` directory inside `/workspaces`, so it survives ordinary Codespace stop/start cycles. Runtime databases, evidence, and reports remain ignored by Git.

## Important networking limitation

Codespaces can reach ordinary public or otherwise routable authorized targets, but an HTB target such as `10.129.x.x` normally requires an HTB VPN tunnel. Codespaces may restrict `/dev/net/tun`, privileged containers, raw packet capture, or custom VPN networking.

Consequences:

- Offline PCAP analysis with TShark works normally.
- Nmap, SSH, curl, SMB, FTP, and DNS work for targets reachable from the Codespace.
- Live TShark capture depends on the capabilities allowed by the Codespaces host.
- Private HTB targets will not work unless the Codespace itself has a permitted route into the HTB VPN.

For a live HTB demonstration, use HTB Pwnbox or a cloud/Linux VM where the HTB VPN is explicitly configured if Codespaces cannot reach the target.

## Rebuild after configuration changes

In the Codespaces editor, open the Command Palette and run:

```text
Codespaces: Rebuild Container
```

The rebuild applies changes to `.devcontainer/devcontainer.json`, the Dockerfile, and the post-create setup script.

## Shareable Appendix C link

Use this launch URL in the report:

```text
https://codespaces.new/arnav431/sentinel?quickstart=1
```

Visitors must sign in to GitHub and must have permission to access the repository. Codespace usage is charged to or deducted from the allowance of the account that creates the Codespace.
