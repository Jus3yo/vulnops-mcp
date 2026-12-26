# vulnops-mcp

A custom [Model Context Protocol](https://modelcontextprotocol.io) server for vulnerability management in an Azure lab. It lets an MCP client (Claude Desktop or Claude Code) run the **scan → triage → remediate → verify → report** loop across:

- **Azure VMs** (Azure Resource Manager)
- **Tenable Vulnerability Management**
- **Microsoft Defender for Endpoint**
- **Microsoft Sentinel / Log Analytics**

It runs locally over stdio, signs in with your own `az login`, is read-only by default, and asks for your approval before every change.

- Design: [docs/SolutionDesign.md](docs/SolutionDesign.md)
- Plan and current status: [PhasedSolutionPlan.md](PhasedSolutionPlan.md)
- Agent rules: [CLAUDE.md](CLAUDE.md)

**Contents:** [Setup on a Mac](#setup-on-a-mac) · [Settings](#settings-env) · [Approval flow](#how-approval-works) · [Tools](#tools) · [Troubleshooting](#troubleshooting) · [Windows](#windows) · [Development](#development)

## Setup on a Mac

### 1. Install

```bash
brew install python@3.12 uv azure-cli git
git clone https://github.com/Jus3yo/vulnops-mcp.git ~/vulnops-mcp
cd ~/vulnops-mcp
uv sync
```

### 2. Configure

```bash
[ -f .env ] || cp .env.example .env   # never overwrites an existing .env
open -e .env                          # the name must be exactly .env, with the dot
```

Fill in the values described under [Settings](#settings-env). `.env` is git-ignored; never commit it.

### 3. Sign in and check every service

```bash
az login
uv run vulnops-mcp --whoami
```

This prints one result per service and does not start the server. Each should say `ok`; an `error` shows what the service answered plus a hint.

### 4. Add it to Claude Desktop

Claude Desktop starts with a minimal `PATH`, so it needs the full path to `uv` and the folder of `az`:

```bash
which uv    # e.g. /opt/homebrew/bin/uv
which az    # e.g. /opt/homebrew/bin/az
```

Open Claude Desktop → Settings → Developer → Edit Config (`~/Library/Application Support/Claude/claude_desktop_config.json`) and add the `vulnops` entry. Keep any other servers that are already there:

```json
{
  "mcpServers": {
    "vulnops": {
      "command": "/opt/homebrew/bin/uv",
      "args": ["--directory", "/Users/<you>/vulnops-mcp", "run", "vulnops-mcp"],
      "env": { "PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin" }
    }
  }
}
```

Quit Claude Desktop fully (Cmd+Q), reopen it, and ask: *"Run vulnops_whoami"*.

### Claude Code instead

```bash
claude mcp add vulnops -- uv --directory ~/vulnops-mcp run vulnops-mcp
```

## Settings (`.env`)

Restart the client after any change (Cmd+Q, then reopen).

| Setting | Needed for | Meaning |
|---|---|---|
| `AZURE_TENANT_ID` | Optional | Tenant to sign in to, if your login has more than one |
| `AZURE_SUBSCRIPTION_IDS` | Azure, scans, Defender | One or more subscription IDs, comma-separated |
| `VULNOPS_ALLOWED_RESOURCE_GROUPS` | Azure, scans, Defender | The only resource groups the server can see or act on, comma-separated |
| `LOG_ANALYTICS_WORKSPACE_ID` | `sentinel_query_logs` | The workspace's customer ID (a GUID) |
| `SENTINEL_SUBSCRIPTION_ID` | Sentinel incidents | Subscription of the workspace. Empty: the first of `AZURE_SUBSCRIPTION_IDS` |
| `SENTINEL_RESOURCE_GROUP`, `SENTINEL_WORKSPACE_NAME` | Sentinel incidents | Where the Sentinel workspace lives |
| `TENABLE_ACCESS_KEY`, `TENABLE_SECRET_KEY` | Tenable | Your own keys: Tenable console → My Account → API Keys |
| `TENABLE_BASE_URL` | Tenable | Default `https://cloud.tenable.com` |
| `DEFENDER_BASE_URL` | Defender | Default `https://api.securitycenter.microsoft.com` |
| `VULNOPS_ALLOW_WRITES` | Changes | `false` (default) hides every write tool. `true` shows them; each call still needs approval |
| `VULNOPS_HONEYPOT_NAME_PATTERNS` | Safety | VM names never to scan or change. Default `*honeypot*,*hpot*,*decoy*` |
| `VULNOPS_AUDIT_LOG` | Audit | Default `logs/audit.jsonl` |
| `VULNOPS_REMEDIATION_DIR` | Scripts | Empty: the repo's `scripts/remediation` |
| `VULNOPS_REPORT_DIR` | Reports | Default `reports` |
| `VULNOPS_LOG_LEVEL` | Debugging | Default `INFO` |

## How approval works

1. **Preview.** The first call to a write tool changes nothing. It returns exactly what would happen (target, parameters, the whole script if there is one) and a single-use `confirm_token`.
2. **You decide.** Claude shows you the preview and asks. A yes counts for that preview only.
3. **Run.** Claude calls the tool again with the same arguments and the token. The server runs what the preview showed, after checking the target again.

A token works once, for the same tool and arguments, for 5 minutes. After that you get a new preview and are asked again. Changes are never retried automatically.

These limits always apply, whatever you approve:

- Only VMs in `VULNOPS_ALLOWED_RESOURCE_GROUPS` can be scanned or changed.
- Honeypots (by name pattern, or tag `vulnops:skip=true` / `role=honeypot`) are never scanned, changed or isolated.
- Only the reviewed scripts in `scripts/remediation/` can run on a VM. There is no free-form shell.

Every call, including previews and refusals, is written to `logs/audit.jsonl` with secrets redacted.

## Tools

**R** reads only. **W** changes something: it needs `VULNOPS_ALLOW_WRITES=true` and your approval each time. Details are in the [tool catalog](docs/SolutionDesign.md#5-tool-catalog-v1).

### Server

| Tool | | What it does |
|---|---|---|
| `vulnops_server_info` | R | Version, configured services, write mode, allowed resource groups |
| `vulnops_whoami` | R | Tests each service separately and shows who you are signed in as |

### Azure VMs

| Tool | | What it does |
|---|---|---|
| `azure_list_vms` | R | Your lab VMs, with honeypots flagged |
| `azure_get_vm` | R | One VM: OS, size, power state, IPs, extensions |
| `azure_get_update_assessment` | R | Missing updates from the latest stored assessment |
| `azure_get_operation_status` | R | Progress of a long-running Azure change |
| `azure_list_remediation_scripts` | R | The scripts that may run on a VM |
| `azure_run_update_assessment` | W | Check a VM for missing updates now |
| `azure_install_updates` | W | Install updates by classification or KB |
| `azure_snapshot_os_disk` | W | Snapshot the OS disk before a change |
| `azure_run_remediation_script` | W | Run one reviewed script on a VM |
| `azure_start_vm` | W | Start a VM |
| `azure_stop_vm` | W | Power off a VM (still billed) |
| `azure_restart_vm` | W | Restart a VM |
| `azure_deallocate_vm` | W | Stop a VM and its compute billing |

### Tenable

| Tool | | What it does |
|---|---|---|
| `tenable_list_scanners` | R | Scanners you can use |
| `tenable_list_templates` | R | Scan templates |
| `tenable_list_scans` | R | Existing scans and their last status |
| `tenable_get_scan_status` | R | Progress of a scan |
| `tenable_get_scan_results` | R | Findings by severity, host and plugin, plus past runs |
| `tenable_get_host_findings` | R | One host's findings, or one finding in full |
| `tenable_export_vulns` | R | Open vulnerabilities across all scans |
| `tenable_create_scan` | W | Create a scan of your lab VMs (does not start it) |
| `tenable_launch_scan` | W | Start a scan |

### Defender for Endpoint

| Tool | | What it does |
|---|---|---|
| `defender_list_machines` | R | Your lab VMs that are onboarded to Defender |
| `defender_get_machine` | R | One machine: health, risk, exposure |
| `defender_get_machine_vulnerabilities` | R | CVEs Defender sees on a machine |
| `defender_get_software_inventory` | R | Installed software and versions |
| `defender_get_recommendations` | R | Security recommendations |
| `defender_advanced_hunting` | R | Run a KQL hunting query (covers the whole tenant) |
| `defender_get_machine_action` | R | Progress of an AV scan or isolation |
| `defender_run_av_scan` | W | Quick or full antivirus scan |
| `defender_isolate_machine` | W | Cut a machine off the network (also cuts RDP and SSH) |
| `defender_unisolate_machine` | W | Reconnect it |

### Sentinel / Log Analytics

| Tool | | What it does |
|---|---|---|
| `sentinel_query_logs` | R | Run a KQL query over the workspace |
| `sentinel_list_incidents` | R | Incidents by status, severity and age |
| `sentinel_get_incident` | R | One incident with its alerts and entities |
| `sentinel_add_incident_comment` | W | Add a comment, for example remediation evidence |
| `sentinel_update_incident` | W | Change status, severity or owner, or close it |

### Workflow

| Tool | | What it does |
|---|---|---|
| `vulnops_cross_check` | R | What Tenable and Defender each found, by CVE |
| `vulnops_prioritize` | R | One ranked, de-duplicated list with reasons |
| `vulnops_plan_remediation` | R | Ordered plan. Runs nothing |
| `vulnops_verify_remediation` | R | Fixed, still open and new, before vs after |
| `vulnops_generate_report` | R | Writes a Markdown report to `reports/` |

The `vuln_cycle` prompt walks through the whole loop for one VM and stops at every approval.

## Troubleshooting

Start with *"Run vulnops_whoami"* in the chat, or `uv run vulnops-mcp --whoami` in a terminal. Every error ends with a hint. Two logs help:

- `logs/audit.jsonl`: every tool call that reached the server. If a call isn't there, the server never got it.
- `~/Library/Logs/Claude/mcp-server-vulnops.log`: server start-up and errors in Claude Desktop.

| What you see | Why | What to do |
|---|---|---|
| You pulled new code but the old behavior or tool list remains | Claude Desktop is still running the old server; closing the window doesn't stop it | Restart Claude Desktop with Cmd+Q after pulling, then reopen it |
| Write tools are missing | The server is read-only | Set `VULNOPS_ALLOW_WRITES=true` in `.env`, then Cmd+Q and reopen |
| Claude uses another Azure or "Cyber Range" connector instead | Several connectors offer similar tools and Claude picked the other one | Say "use the vulnops tools", or turn the other connector off for that chat |
| The permission check says "no verdict", or a call is blocked with no preview | Claude Desktop's automatic permission check failed. The call never reached the server, so `logs/audit.jsonl` has no line for it | Nothing was changed. Try again later, or approve tool calls yourself instead of automatically |
| `AuthError` naming `az login` | Your Azure session expired | Run `az login`, then retry |
| `Azure CLI not found on path` | Claude Desktop can't find `az` | Add the folder from `which az` to `PATH` in the `vulnops` config entry |
| `AuthError [tenable]` HTTP 401 | The Tenable keys are missing, wrong or were regenerated | Create new keys, update `.env`, then Cmd+Q and reopen |
| `PermissionDeniedError` HTTP 403 | Your account lacks a role. Retrying won't help | See the table below |
| 403 on `azure_snapshot_os_disk` | Virtual Machine Contributor can't create snapshots (`Microsoft.Compute/snapshots/write`) | Ask the subscription admin for Disk Snapshot Contributor, or knowingly go on without a restore point |
| No VMs listed, or `ResourceGroupNotFound` | Wrong resource group or subscription in `.env` | Check `VULNOPS_ALLOWED_RESOURCE_GROUPS` and `AZURE_SUBSCRIPTION_IDS` |
| `confirm_token is unknown, already used or expired` | More than 5 minutes passed, the token was used, or the server restarted | Nothing was changed. Ask for a new preview and approve that one |
| "It may or may not have gone through" | A change got no clear answer | Check the current state before trying again |
| Defender still lists a CVE after patching | Defender can take hours to update its view | Run `vulnops_verify_remediation` again later |

Roles for 403 errors:

| Service | To read | To change |
|---|---|---|
| Azure VMs | Reader | Virtual Machine Contributor (snapshots: Disk Snapshot Contributor) |
| Defender | View data | Active remediation actions |
| Log Analytics | Log Analytics Reader | n/a |
| Sentinel | Microsoft Sentinel Reader | Microsoft Sentinel Responder |
| Tenable | Access to the scan | A user role that can create and launch scans |

## Windows

```powershell
winget install astral-sh.uv
winget install Microsoft.AzureCLI
git clone https://github.com/Jus3yo/vulnops-mcp.git $HOME\vulnops-mcp
cd $HOME\vulnops-mcp
uv sync
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
notepad .env
az login
uv run vulnops-mcp --whoami
```

Then add this to `%APPDATA%\Claude\claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "vulnops": {
      "command": "uv",
      "args": ["--directory", "C:\\Users\\<you>\\vulnops-mcp", "run", "vulnops-mcp"]
    }
  }
}
```

## Development

```bash
uv run ruff check .          # lint
uv run ruff format .         # format
uv run mypy                  # type check
uv run pytest --cov          # tests + coverage (no live API calls)
uv build                     # build wheel/sdist
```
