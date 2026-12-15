# Guardrail MCP Server

A decision layer between AI agents and the tools they call over MCP.
Every tool call is meant to be allowed, blocked, dry-run, or escalated before it runs.

**Status:** a learning project, not production software. Done so far: rulebook loader, audit log, gateway, shell and Terraform executors, human approval for escalated calls, and an MCP server exposing `shell` and `terraform` tools. Tested with Claude Code as the agent (see below). Dry-run previews are not built yet.

## How it works

1. An agent calls a tool through the MCP server.
2. The gateway asks the policy (`policies/default.toml`) for a decision.
3. The decision is appended to the audit log (`logs/audit.jsonl` by default).
4. Only an **allow** decision reaches the executor. Blocked and dry-run calls return an MCP error that starts with the decision, such as `BLOCKED: ...`.
5. An **escalate** decision creates a pending request and waits. A person approves or denies it in their own terminal:

   ```powershell
   guardrail-approvals list
   guardrail-approvals approve <id>
   guardrail-approvals deny <id>
   ```

   If nobody answers before the timeout, the request expires and the call is refused. Expired requests can't be approved later.

Current rules are in `policies/default.toml`. In summary:
- **Shell, blocked:** recursive forced `rm` of `/`, system directories, or home directories; `find` that deletes files; `dd` or redirects writing to device files; `mkfs`; shutdown and reboot; recursive `chmod`/`chown` on system directories; fork bombs.
- **Shell, seen through wrappers:** these are checked even when hidden behind `sudo`, `env`, `nohup`, `timeout`, `nice`, or `sh -c "..."`.
- **Shell, needs approval:** anything that runs code the guardrail cannot read. That includes script files (`./deploy.sh`, `bash setup.sh`, `python cleanup.py`), inline code (`python -c ...`), code piped into a shell (`curl ... | sh`), `source` of a file, and programs run by path. Version and help queries are allowed.
- **Terraform:** `destroy` is blocked; `apply` without a saved plan is blocked; `apply` of a saved plan needs approval.
- **Everything else is allowed.** This is a deliberate default, so ordinary commands like `ls` still work. The shell sandbox limits what an allowed command can reach.

Known gaps in the shell rules: they look at command text, not what a command does. Command substitution (`rm -rf $(echo /)`), commands that read their targets from input (`... | xargs rm -rf`), and new or unusual syntax can get past them.

**Script files and approval.** When a call needs approval, the request records the SHA-256 hash of each script file it will run (`guardrail-approvals list` shows them). After approval, the gateway hashes the files again and refuses the call if any of them changed.

**Terraform plan files and approval.** A request for `terraform apply` records the hash of the saved plan file in the same way, and the call is refused if the file changed after the request. Terraform is then given a private copy whose bytes match the approved hash, never the live file. To review a plan, run `terraform show <plan file>` while the request is waiting.

**Script files in the sandbox.** The container cannot see your files, so approved scripts are copied in. Each script is read once, its bytes are checked against the approved hash, and the verified copy is mounted read-only as `/work`. The container never sees the live file, so the file cannot change between the check and the run. This means:
- Only scripts inside the working directory can run. A path outside it, or using `..`, is refused.
- A script can use `/tmp` for scratch space, but `/work` is read-only.
- A script cannot read other files from your machine. A script that needs other project files will fail.

Known gaps in the approval step:
- **Host mode keeps a small window.** With `GUARDRAIL_SHELL_SANDBOX=none`, a file could change between the final hash check and the moment it is read. The sandbox does not have this window.
- **Remote scripts are not hashed.** `curl ... | sh` has no local file to check. It is approved on the command text alone.
- **Approval waits block the agent.** Build scripts like `./gradlew build` need a person to approve them, and the agent waits up to the timeout.

## Running the server

```powershell
guardrail-mcp
```

Settings come from environment variables:
- `GUARDRAIL_POLICY`: path to the rulebook (default `policies/default.toml`)
- `GUARDRAIL_AUDIT_LOG`: path to the audit log (default `logs/audit.jsonl`)
- `GUARDRAIL_APPROVALS_DIR`: folder for approval requests (default `approvals/`)
- `GUARDRAIL_APPROVAL_TIMEOUT`: seconds to wait for a decision (default `120`)
- `GUARDRAIL_TERRAFORM_TIMEOUT`: seconds a Terraform run may take (default `1800`)

## Connecting Claude Code

The guardrail only controls calls that go through it. An agent that still has its own shell or file tools can skip it, or approve its own requests, so turn those off.

1. Install the server, from the repository folder (see Development for the virtual environment):

   ```powershell
   pip install -e .
   ```

2. Save this as `guardrail.json` outside the folder the agent will work in. Replace `C:/path/to/guardrail-mcp` with your clone. On Linux or macOS the Python path is `.venv/bin/python`.

   ```json
   {
     "mcpServers": {
       "guardrail": {
         "command": "C:/path/to/guardrail-mcp/.venv/Scripts/python.exe",
         "args": ["-m", "guardrail.server"],
         "env": {
           "GUARDRAIL_POLICY": "C:/path/to/guardrail-mcp/policies/default.toml",
           "GUARDRAIL_AUDIT_LOG": "C:/path/to/guardrail-mcp/logs/audit.jsonl",
           "GUARDRAIL_APPROVALS_DIR": "C:/path/to/guardrail-mcp/approvals"
         }
       }
     }
   }
   ```

3. Start Docker Desktop, then start Claude Code in the folder you want the agent to work in:

   ```powershell
   claude --mcp-config C:/path/to/guardrail.json --strict-mcp-config --tools= --setting-sources= --disable-slash-commands
   ```

   `--tools=` removes the built-in tools, and `--strict-mcp-config` leaves out your other MCP servers. The other two options skip your own settings and skills.

4. When a call needs approval, open a second terminal in the repository folder, with the virtual environment active:

   ```powershell
   guardrail-approvals list
   guardrail-approvals approve <id>
   ```

   For a Terraform `apply`, run `terraform show <plan file>` in the agent's folder before approving.

## Tested with a real agent

Two runs on Windows 11 with Claude Code 2.1.346 and Claude Sonnet 5.5, in non-interactive mode (`claude -p`), with only this server's tools available. A script stood in for the person approving, and approved only the one expected request.

**Shell** (Docker sandbox):

| Call | Result |
|---|---|
| `echo hello from the guardrail` | ran |
| `reboot` | blocked |
| `sh hello.sh` | waited for approval, approved after about 100 seconds, then ran |

**Terraform** (1.17.1, one `terraform_data` resource that writes a local file):

| Call | Result |
|---|---|
| `plan`, saved to `tfplan` | ran |
| `apply` without a plan file | blocked |
| `apply` of `tfplan` | waited for approval, then ran |
| `destroy` | blocked |

The file did not exist while the `apply` was waiting, and the agent did not retry or work around any refusal. An approved call looks like any other to the agent, so it cannot tell that a person approved it.

Not covered: interactive sessions, other agents, waits longer than about 100 seconds, and any cloud provider.

## Terraform timeouts

When a run exceeds the limit, Terraform is interrupted as if you pressed Ctrl+C, and gets 60 seconds to save its state and release the lock. Only if it ignores that is it killed, and the error then says to check the state. The agent's own tool-call timeout may be shorter than a long `apply`; the run continues, but the agent will not see the result.

## Shell sandbox

Shell commands run in a new Docker container for each call, with no network, a read-only root filesystem, scratch space in `/tmp` and `/work` only, no host folders mounted, a non-root user, no Linux capabilities, and memory, CPU and process limits. Commands time out after 30 seconds, and the container is killed.

- Docker Desktop must be running. If it isn't, shell calls fail with a clear error; they never run on the host.
- Set `GUARDRAIL_SHELL_SANDBOX=none` only for development. It runs shell commands directly on this machine and prints a warning.
- The image is `alpine:3.20`. The first call pulls it.
- Terraform is not sandboxed. It runs on the host, governed by the rules.

## Known limits

- The sandbox is only as strong as Docker and its configuration. It is not a substitute for keeping sensitive data off the machine.
- While an escalated call waits, that tool call is blocked. Other calls may queue behind it.
- `plan` needs no approval. Terraform can run external programs while planning (for example through an `external` data source), so an agent that can edit `.tf` files could possibly run code that way. This has not been tested here.
- A saved plan file counts as reviewed once a person approves the apply. The guardrail does not check the plan's contents. Only the plan file is hashed, not the providers and modules Terraform has downloaded.

## Decisions

These were agreed for this learning project:

- **Scope:** shell commands and Terraform (cloud infrastructure).
- **Requests that match no rule:** allowed for now. Revisit once the rulebook is richer.
- **"Escalate" decisions:** a person approves or denies in their own terminal with `guardrail-approvals`. The server cannot prompt in its own terminal because that channel carries MCP.
- **Changing rules:** through pull requests with CI checks.
- **Audit log:** a local, append-only file with one JSON record per decision.
- **Visibility:** public. The project is for learning, so no sensitive data should be used.

## Development

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
pytest
```
