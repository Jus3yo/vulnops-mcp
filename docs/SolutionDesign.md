# VulnOps MCP: Solution Design Document

| Field | Value |
|---|---|
| Project | `vulnops-mcp`, a custom Model Context Protocol (MCP) server for vulnerability management |
| Owner | Juseyo (`Jus3yo`) |
| Status | v0.3, spec agreed 2026-11-25; CP0 to CP7 passed, Phase 8 (release) in progress |
| Last updated | 2026-12-25 |
| Related | [`PhasedSolutionPlan.md`](../PhasedSolutionPlan.md), [`CLAUDE.md`](../CLAUDE.md), [`docs/BranchingStrategy.md`](BranchingStrategy.md) |

---

## 1. Problem statement

Vulnerability management in the lab is a manual loop across four consoles: Azure (the VMs), Tenable (scanning), Microsoft Defender for Endpoint (endpoint exposure and hunting) and Microsoft Sentinel (logging, incidents, evidence). Each step means switching tools, copying hostnames and IDs between them, and re-checking work by hand.

**Goal:** build an MCP server, written from scratch and owned end to end, that exposes those four services as a small set of safe, well-described tools. An AI client (Claude Desktop, Claude Code) can then drive the full **scan → triage → remediate → verify → report** loop in conversation, with a human approving every change.

### 1.1 Objectives

1. One MCP server, one install, four integrations: Azure Compute, Tenable.io (Vulnerability Management), Defender for Endpoint, Sentinel / Log Analytics.
2. Read-only by default. Any tool that changes a system needs an explicit opt-in and a per-call confirmation.
3. Every call is auditable: who, what, when, arguments and result status, written to a local JSONL log.
4. Tools return compact, structured JSON that a model can reason over, not raw API dumps.
5. Testable without a live tenant: every client is mockable, and CI never touches real services.

### 1.2 Non-goals (for v1)

- Not a replacement for the Tenable, Defender or Azure portals.
- No autonomous remediation. The model proposes, the human approves.
- No multi-tenant hosting. It runs locally on the operator's machine over stdio.
- It does not reuse or wrap any existing third-party or course-provided MCP server. All clients are written in this repo against the vendors' public REST APIs.

---

## 2. Architecture

```
┌────────────────────────┐        stdio (JSON-RPC)        ┌──────────────────────────────────────────┐
│ MCP client             │ ─────────────────────────────▶ │ vulnops-mcp  (Python, MCP SDK MCPServer)│
│ Claude Desktop / Code  │ ◀───────────────────────────── │                                          │
└────────────────────────┘                                │  tools/      tool definitions (thin)     │
                                                          │  workflows/  scan→triage→fix→verify      │
                                                          │  safety.py   write guard + confirmation  │
                                                          │  audit.py    JSONL audit log             │
                                                          │  auth.py     credential providers        │
                                                          │  clients/    one async client per API    │
                                                          └───────┬──────────┬──────────┬──────────┬─┘
                                                                  │          │          │          │
                                                    Azure ARM ◀───┘          │          │          └──▶ Log Analytics / Sentinel
                                              management.azure.com           │          │               api.loganalytics.io + ARM
                                                                   Tenable ◀─┘          └──▶ Defender for Endpoint
                                                              cloud.tenable.com              api.securitycenter.microsoft.com
```

### 2.1 Layers

| Layer | Responsibility | Rules |
|---|---|---|
| `server.py` | Builds the `MCPServer`, registers tool modules, wires lifespan (clients and config). | No business logic. |
| `tools/` | One module per service plus `meta.py`. Each tool validates input, calls a client or workflow, and shapes the output. | Thin. Every tool has a docstring the model will read. Writes go through `safety.require_write()`. |
| `workflows/` | Multi-service logic: correlate Tenable and Defender findings, build a remediation plan, diff before and after scans. | Pure functions where possible, so they are easy to unit test. |
| `clients/` | Async `httpx` clients, one per API. Handle auth headers, paging, retries, throttling (429 / `Retry-After`) and error mapping. | No MCP imports. Return typed models. |
| `auth.py` | Gets tokens: `azure-identity` for Microsoft APIs, API keys for Tenable. | Secrets come only from the environment or `.env`. Never logged. |
| `config.py` | `pydantic-settings` model loaded from env and `.env`. | Fails fast with a clear message when a required setting is missing. |
| `safety.py` / `audit.py` | Write gating, resource-group allow-list, confirmation tokens, audit trail. | Unit tested to 100%. |
| `redaction.py` / `errors.py` | Remove anything credential-shaped from text; error types, each with a hint. | Every error message is redacted when it is created. |

### 2.2 Technology choices

| Choice | Decision | Why |
|---|---|---|
| Language | Python 3.12+ | Best Azure and security tooling ecosystem; official MCP SDK. |
| MCP SDK | `mcp` 2.x (`mcp.server.mcpserver.MCPServer`) | Official SDK. Decorator-based tools with typed signatures produce JSON schemas automatically. |
| HTTP | `httpx` (async) | One client style for all four APIs; easy to mock with `respx`. |
| Azure auth | `azure-identity` | One library covers service principal, Azure CLI login and managed identity. |
| Config | `pydantic-settings` | Typed env config with validation. |
| Package and env manager | `uv` | Fast, lockfile, works on Windows. |
| Quality | `ruff` (lint and format), `mypy` (types), `pytest` with `pytest-asyncio`, `respx`, `pytest-cov` | Standard, fast, CI-friendly. |
| Transport and hosting | Local process over stdio (agreed) | See 2.3. |

### 2.3 Hosting decision: local vs hosted (agreed: local)

| | Local stdio (chosen) | Hosted (HTTP, e.g. Azure Container Apps) |
|---|---|---|
| Auth | Reuses the operator's `az login` directly | Needs a service principal or managed identity plus OAuth in front of the MCP endpoint |
| Attack surface | No open ports; only the operator's client can call it | Public endpoint that must be secured and monitored |
| Approval model | The operator is the one approving every write | Must map approvals to whichever user is calling |
| Cost and setup | None | Container, identity, secrets store, TLS |
| Trade-off | Runs only while the operator's machine is on | Always available, shareable |

Local fits a single operator in a lab, keeps the "every write is approved by me" rule simple, and avoids storing Azure secrets anywhere. Hosting can be revisited after v1.0 (section 11).

---

## 3. Authentication design

All secrets live in a local `.env` (git-ignored) or the OS environment. `.env.example` documents every key with no values.

### 3.1 Microsoft APIs (Azure ARM, Defender, Log Analytics)

**Decision (D1, agreed):** the server authenticates as the operator, using their own `az login` session via `azure-identity`'s `AzureCliCredential`. No service principal and no client secret. Calls run with exactly the operator's own Azure RBAC and Defender permissions, so the server can never do more than the operator could in the portal.

One `AzureCliCredential` is created at startup and reused, with a different scope per API:

| API | Token scope |
|---|---|
| Azure Resource Manager (VMs, Sentinel incidents) | `https://management.azure.com/.default` |
| Defender for Endpoint | `https://api.securitycenter.microsoft.com/.default` |
| Log Analytics (KQL) | `https://api.loganalytics.io/.default` |

Operator setup: `az login` before starting the MCP client. The subscriptions to manage are listed in `AZURE_SUBSCRIPTION_IDS` (comma-separated, more than one is supported), so the server does not depend on the CLI's default subscription. When the CLI session expires, tools return an `AuthError` that says to run `az login` again.

Known risk, verified at CP2 by `vulnops_whoami`: the Azure CLI's first-party app may not be consented for the Defender for Endpoint API (`api.securitycenter.microsoft.com`) in the range tenant, so the token request or the first call can fail (typically `AADSTS65001` consent required, or a 401/403). Fallbacks, in order:

1. Read Defender data from the Advanced Hunting tables (`DeviceTvmSoftwareVulnerabilities`, `DeviceInfo`, ...) in Log Analytics, if Defender is connected to Sentinel. This keeps the az login model.
2. Ask the range admins for an app registration with the Defender permissions (`Machine.Read.All`, `Vulnerability.Read.All`, `AdvancedQuery.Read.All`, plus `Machine.Scan` / `Machine.Isolate` for writes) and add an optional `client_secret` auth mode for the Defender client only.
3. Leave the Defender tools disabled and run the loop with Tenable only; `vulnops_cross_check` then reports that Defender is unavailable.

### 3.2 Tenable Vulnerability Management

Header `X-ApiKeys: accessKey=…;secretKey=…` from `TENABLE_ACCESS_KEY` and `TENABLE_SECRET_KEY`. Base URL `TENABLE_BASE_URL` (default `https://cloud.tenable.com`). **Agreed:** the operator generates their own API keys (Tenable console → My Account → API Keys) and puts them in the local `.env`. Only empty placeholders are in `.env.example`. Keys are tied to the operator's own Tenable user, so scan permissions match what that user can do in the console. If the keys are missing or revoked, `vulnops_whoami` reports Tenable as not configured or shows the 401 verbatim.

### 3.3 Least privilege

- Because the server uses the operator's `az login`, it inherits the operator's permissions. It adds its own, stricter limits on top (section 4); it never widens them.
- Tenable keys belong to the operator's own Tenable user.

---

## 4. Safety model

LLM-driven tools that can run commands on a VM or isolate a machine need guard rails that do not depend on the model behaving well. **Agreed rule: read-only by default, and every write needs the user's explicit approval.**

1. **Read-only by default.** With `VULNOPS_ALLOW_WRITES=false` (the default) write tools are not registered, so the model cannot see them.
2. **Every write needs approval, two steps.** A write tool called without `confirm_token` does nothing and returns a preview: the exact action, target, and parameters, plus a single-use token that expires after 5 minutes. Only a second call with that token (after the user says yes in the client) executes. Tokens are bound to the tool name and a hash of the arguments, so a token cannot be reused for a different action. The server stores the preview with the token, and the confirmed call executes that stored preview (for example the snapshot name or the exact install settings shown), not a freshly recomputed plan. Safety checks (allow-list, honeypot) run again on the confirmed call. The preview's instructions tell the model to ask the user about *this* preview, and say that an approval given for an earlier preview or an expired token never carries over; the expired-token error says the same (added in Phase 7 after the client re-used an earlier "yes" during CP6).
3. **Writes covered by the approval rule:** Tenable scan create and launch; Azure run command, update install, OS disk snapshot, VM start, stop, restart and deallocate; Defender AV scan, isolate and unisolate; Sentinel incident comments and updates.
4. **Resource-group allow-list.** `VULNOPS_ALLOWED_RESOURCE_GROUPS` (comma-separated). VMs outside it are invisible to every tool and every action on them is refused. Defender machines count as in scope only when they map to a VM in these groups. Exception: Advanced Hunting and Log Analytics KQL are tenant / workspace wide (read-only, row-limited).
5. **Honeypot skip.** VMs that are lab honeypots or decoys must never be scanned, changed or isolated by this tool. A VM is treated as a honeypot when its name matches `VULNOPS_HONEYPOT_NAME_PATTERNS` (glob list, default `*honeypot*,*hpot*,*decoy*`) or it has the tag `vulnops:skip=true` / `role=honeypot`. Read tools still list them, flagged `honeypot: true`; scan and write tools refuse them with a `SafetyRefusal`. Tenable scan targets are checked against the honeypots' names and IPs (private and public) too. Beyond that, a scan target must be the name or an IP of a non-honeypot VM in the allowed resource groups; ranges and other hosts are refused, and if Azure can't be read the scan is refused (fail closed). Launch re-checks the scan's stored targets.
6. **Snapshot before change.** Remediation workflows propose an OS disk snapshot (its own approved write) before updates or scripts.
7. **Command allow-list for run command.** Only scripts in `scripts/remediation/` (reviewed, versioned) can run, chosen by name from the folder listing (never a path). Each needs a `description` / `reboot` / `rollback` header. No free-form shell and no script parameters in v1.
8. **Audit log.** Every tool call, including previews and refusals, is appended to `logs/audit.jsonl` with timestamp, run ID, tool, sanitized args, outcome and duration. Outcomes are `ok`, `approval_required`, `refused`, `error` and `cancelled` (the client gave up waiting; a change may already have been sent). Secrets are redacted by key name and by shape (`redaction.py`): bearer tokens and JWTs, Tenable keys, Entra client secrets, SAS and operation-URL signatures, storage keys, passwords and private keys. The same redaction applies to every error message and to logged URLs.
9. **Rate limiting and retries.** Clients respect `429` / `Retry-After` and back off exponentially (max 3 retries). Writes are never retried automatically.
10. **Credentials only go to the service's own host.** Clients send the Azure token only to `management.azure.com` (and the other configured Microsoft endpoints) and Tenable keys only to `TENABLE_BASE_URL`. Links in responses that point anywhere else (next-page links, operation status URLs) are refused.

---

## 5. Tool catalog (v1)

Naming: `<service>_<verb>_<noun>`, snake_case. **R** = read, **W** = write (gated by section 4).

### 5.1 Meta

| Tool | R/W | Purpose |
|---|---|---|
| `vulnops_server_info` | R | Version, enabled services, write mode, allowed resource groups, honeypot rules. |
| `vulnops_whoami` | R | Connectivity check and first checkpoint. Tests each service **separately**: ARM (token + list subscriptions), Log Analytics (token + `print 1` query), Defender (token for `api.securitycenter.microsoft.com` + `GET /api/machines?$top=1`), Tenable (keys + `GET /session`). Reports who you are signed in as and, per service, OK or the upstream error message **verbatim** (status code, error code, message) so consent and permission problems are obvious. |

### 5.2 Azure VMs (`azure_`)

| Tool | R/W | Purpose |
|---|---|---|
| `azure_list_vms` | R | VMs in allowed resource groups: name, OS, size, power state, private IP, `honeypot` flag. |
| `azure_get_vm` | R | Details for one VM, including OS image and extensions. |
| `azure_get_update_assessment` | R | Read the latest stored Azure Update Manager assessment (via Azure Resource Graph): missing patches by classification, most urgent first. |
| `azure_run_update_assessment` | W | Trigger a fresh Update Manager assessment on a VM. Runs on the VM, so it needs approval. Returns an `operation_url`. |
| `azure_install_updates` | W | Install patches by classification (validated per OS; default Critical + Security) or KB (Windows), reboot policy `IfRequired`/`Never`/`Always`, 1 to 4 hours. Long-running; returns an `operation_url`. |
| `azure_list_remediation_scripts` | R | The allow-listed scripts: name, OS, what it changes, reboot, rollback, sha256. |
| `azure_run_remediation_script` | W | Run an allow-listed script from `scripts/remediation/` via Run Command. The preview shows the whole script; refused if the file changed after the preview or the script's OS doesn't match the VM. |
| `azure_snapshot_os_disk` | W | Incremental snapshot of the OS disk in the VM's resource group, named `<vm>-osdisk-<UTC time>` and tagged `created-by=vulnops-mcp`, before a change. |
| `azure_start_vm` / `azure_stop_vm` / `azure_restart_vm` / `azure_deallocate_vm` | W | VM power actions. Stop powers off but keeps the VM billed; deallocate stops compute billing. The preview shows the current power state and the effect. |
| `azure_get_operation_status` | R | Poll a long-running ARM operation. |

### 5.3 Tenable (`tenable_`)

| Tool | R/W | Purpose |
|---|---|---|
| `tenable_list_scanners` | R | Scanners available to the user (cloud or internal). |
| `tenable_list_templates` | R | Scan templates (for example Basic Network Scan, Advanced Network Scan). |
| `tenable_list_scans` | R | Existing scans and last status. |
| `tenable_create_scan` | W | Create a scan (no schedule) for lab VMs given by name or IP, with template and scanner. Targets must be non-honeypot VMs in the allowed resource groups; `use_public_ip` for cloud scanners. Credentials depend on D5. |
| `tenable_launch_scan` | W | Launch a scan after re-checking its targets against the lab VMs. |
| `tenable_get_scan_status` | R | Status and progress of a running scan. |
| `tenable_get_scan_results` | R | Findings summarized by severity, host and plugin, with paging. |
| `tenable_get_host_findings` | R | Findings for one host in a scan; with `plugin_id`, the full finding: description, solution, CVEs, plugin output. |
| `tenable_export_vulns` | R | Export API: open vulnerabilities across scans, optionally for one IP. Two calls: start the export, then fetch it by `export_uuid`. |

### 5.4 Defender for Endpoint (`defender_`)

| Tool | R/W | Purpose |
|---|---|---|
| `defender_list_machines` | R | Onboarded machines that are lab VMs in the allowed resource groups (matched by Azure resource id, or by unique VM name): name, OS, health, risk and exposure level, honeypot flag. |
| `defender_get_machine` | R | One machine by name or ID. |
| `defender_get_machine_vulnerabilities` | R | TVM vulnerabilities (CVE, severity, exploit available) for a machine. |
| `defender_get_software_inventory` | R | Installed software and versions (finds the vulnerable package). |
| `defender_get_recommendations` | R | Security recommendations for a machine. |
| `defender_advanced_hunting` | R | Run a KQL query in Advanced Hunting (row limit enforced, max 1000). Hunting is tenant-wide and is not filtered by the allow-list; the tool tells the model to filter on the lab DeviceName. |
| `defender_get_machine_action` | R | Status of an AV scan / isolate / unisolate request by `action_id`. |
| `defender_run_av_scan` | W | Quick or full AV scan. Honeypots refused. |
| `defender_isolate_machine` / `defender_unisolate_machine` | W | Network isolation for containment (Full default; preview warns that RDP/SSH are cut). Honeypots refused. |

### 5.5 Sentinel / Log Analytics (`sentinel_`)

| Tool | R/W | Purpose |
|---|---|---|
| `sentinel_query_logs` | R | KQL over the Log Analytics workspace, with a time range (max 30 days) and row limit (max 1000). The workspace is shared, so results are not filtered by the allow-list; the tool tells the model to filter on the lab VM. |
| `sentinel_list_incidents` | R | Incidents filtered by status, severity and time. |
| `sentinel_get_incident` | R | One incident with alerts and entities. |
| `sentinel_add_incident_comment` | W | Record remediation evidence on an incident. The preview shows the exact text and the comment id that will be used. |
| `sentinel_update_incident` | W | Change status, severity or owner; close with a classification. Before/after preview; refused if the incident changed (etag) after the preview. |

### 5.6 Workflow tools and prompts (`vulnops_`)

| Tool / prompt | R/W | Purpose |
|---|---|---|
| `vulnops_cross_check` | R | Compare Tenable (one scan run) and Defender for one lab VM by CVE: found by both, Tenable only, Defender only, and Tenable checks without a CVE (which can't be matched). Shows each tool's blind spots. If Defender fails, the Tenable side is still returned with Defender's error. |
| `vulnops_prioritize` | R | Merge Tenable and Defender findings for a VM, de-duplicate by CVE and rank with a transparent score (below). Each item lists its reasons and a recommended fix. |
| `vulnops_plan_remediation` | R | Ordered plan: snapshot, allow-listed scripts for known findings, missing OS updates (from the Azure update assessment), manual items, restart if any step needs one, rescan. Each step names the write tool and its arguments; nothing runs (each step is its own approved write). Honeypots are refused before anything is read. |
| `vulnops_verify_remediation` | R | Before/after diff (fixed, still open, new). Tenable: an earlier run of a scan (`history_id`) vs a later run. Defender keeps no history, so the caller passes the CVEs it showed before. |
| `vulnops_generate_report` | R | Markdown report in `reports/<timestamp>-<vm>.md`: scope, prioritized findings, Tenable vs Defender, approved actions read from the audit log (last N hours), verification, residual risk. |
| Prompt `vuln_cycle` | n/a | Guides the model through the full loop with approval points, and tells it never to reuse an earlier yes. |

**Scan history.** `tenable_get_scan_results` lists a scan's past runs (`history_id`); the Tenable reads and the workflow tools accept `history_id` to read an earlier run, which is how "before" and "after" are compared without creating a second scan.

**Priority score** (`workflows/prioritize.py`): severity points (critical 40, high 30, medium 20, low 10) + CVSS v3 × 2 (max 20) + 15 if an exploit is known + 10 if Tenable saw it over the network on a VM with a public IP + 5 if both Tenable and Defender report it. Ties break on severity, then key.

**Plan rules** (`workflows/plan.py`): findings whose title or solution mention SMBv1 / MS17-010 map to `win-disable-smbv1.ps1`, TLS 1.0 / 1.1 to `win-disable-tls10-tls11.ps1` (only when the script's OS matches the VM). A finding is linked to the OS-update step only when Defender names one of the missing KBs as its fix (`fixingKbId` from `GET /api/vulnerabilities/machinesVulnerabilities`); the plan lists these links in `kb_links`. Nothing is assumed: if no missing update is linked, the install step says it is routine patching, and the CVEs stay manual items with Defender's fixing KB (if any) in the note. (Changed during CP7: the first version assumed the updates would close every Defender CVE.)


---

## 6. End-to-end workflow: scan → triage → remediate → verify

```
 1. Scope        azure_list_vms ─────────────────▶ choose target VM(s) in allowed RGs (honeypots skipped)
 2. Scan         tenable_create_scan → tenable_launch_scan  ◀── approval (each)
                 → tenable_get_scan_status (poll)
 3. Collect      tenable_get_scan_results + defender_get_machine_vulnerabilities
 4. Triage       vulnops_cross_check + vulnops_prioritize ─▶ prioritized, de-duplicated findings
 5. Plan         vulnops_plan_remediation ───────▶ HUMAN REVIEW  ◀── approval point 1
 6. Protect      azure_snapshot_os_disk           ◀── approval
 7. Remediate    azure_install_updates / azure_run_remediation_script  ◀── approval point 2
 8. Restart      azure_restart_vm (if required)   ◀── approval
 9. Verify       tenable_launch_scan (rescan)     ◀── approval
                 → vulnops_verify_remediation
10. Evidence     sentinel_query_logs (update and run-command events) + sentinel_add_incident_comment  ◀── approval
11. Report       vulnops_generate_report ────────▶ reports/<date>-<vm>.md
```

Each run gets a `run_id` stored in the audit log, so every tool call in one cycle can be traced afterwards.

---

## 7. Data shaping and errors

- **Compact output.** Tools return the fields needed to decide the next step, plus IDs for follow-up calls. Large lists are paged (`limit`, `offset`, default 50) and say how many remain.
- **Typed models.** Pydantic models per resource (`Vm`, `Finding`, `Machine`, `Incident`). Tools return `model_dump()` dicts, so the MCP SDK produces structured output.
- **Errors.** Clients raise `VulnOpsError` subclasses (`AuthError`, `PermissionDeniedError`, `NotFoundError`, `RateLimitedError`, `UpstreamError`, `SafetyRefusalError`). Tools convert every failure into one line: type, service, status, the upstream message verbatim (minus secrets) and a hint. The hint depends on the service and status (a Tenable 401 is about API keys, an Azure 401 about `az login`). A change that got no clear answer says it may or may not have gone through. Unexpected exceptions are reported as a probable bug instead of being hidden.

---

## 8. Testing strategy

| Level | What | Tools | Gate |
|---|---|---|---|
| Unit | config, safety, audit, redaction, data shaping, workflows; README and tool catalog match the registered tools | `pytest` | Always in CI |
| Client contract | each client against recorded or handwritten API responses | `respx` mocks, fixtures in `tests/fixtures/` | Always in CI |
| Tool | tools registered, schemas valid, call through `MCPServer.call_tool` with mocked clients | `pytest-asyncio` | Always in CI |
| Live smoke | `vulnops_whoami` and read-only tools against the real lab | `pytest -m live` | Manual only, never in CI |
| End-to-end | full loop on one lab VM | manual, recorded in the report | Final checkpoint |

Coverage: at least 80% overall, 100% for `safety.py` and `audit.py`.

---

## 9. Checkpoints

A checkpoint is a go/no-go gate. Work does not move to the next phase until its checkpoint passes. Each one is also listed in `PhasedSolutionPlan.md` with its exact verification steps.

| # | Checkpoint | Pass criteria |
|---|---|---|
| CP0 | Design approved | This document reviewed; tool catalog and safety model agreed. |
| CP1 | Scaffolding complete | Repo initialized; `uv sync`, `ruff check`, `mypy`, `pytest` all pass locally; CI workflow present; scaffolding committed. |
| CP2 | Connectivity (whoami) and foundations | Server starts in Claude Desktop using the operator's `az login`. `vulnops_whoami` tests ARM, Log Analytics, Defender and Tenable separately and returns OK for each, or a verbatim error that is understood and has a chosen fallback recorded in the plan. Safety and audit at 100% coverage. |
| CP3 | Azure VM tools | Lists lab VMs, reads the update assessment; write tools show a preview and only run with a confirm token; RG allow-list and honeypot skip enforced. |
| CP4 | Tenable tools | Create, launch and poll a scan of one lab VM from the client; results summarized by severity. |
| CP5 | Defender tools | Machine and vulnerability list for the same VM; one Advanced Hunting query returns rows. |
| CP6 | Sentinel tools | KQL query returns update / run-command events; a test incident gets a comment. |
| CP7 | Workflow loop | One full scan → triage → remediate → verify cycle on a lab VM, with at least one finding verified fixed, plus a generated report. |
| CP8 | Release v1.0 | Docs complete, all CI green, tagged `v1.0.0`. |

---

## 10. Risks and mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| Defender API not consented for Azure CLI tokens in the range tenant | Defender tools unusable | `vulnops_whoami` surfaces the exact error at CP2; fall back to Advanced Hunting tables via Log Analytics, or an app registration for Defender only (section 3.1). |
| Tenable API keys missing, expired or regenerated | Tenable tools fail with 401 | Operator generates their own keys; `vulnops_whoami` reports the 401 verbatim; regenerate and update `.env`. |
| Model triggers a destructive action | Lab outage | Read-only default, approval on every write, allow-list, snapshot first. |
| A honeypot VM gets scanned or changed | Breaks the lab exercise or alerts other teams | Honeypot skip by name pattern and tag, checked on VM IDs and on Tenable target IPs. |
| `az login` session expires mid-run | Calls fail with 401 | Clear `AuthError` telling the operator to run `az login`; no silent retry. |
| Tenable scans are slow (minutes to hours) | Long conversations stall | Async pattern: launch returns immediately; a status tool polls. |
| The lab role (Virtual Machine Contributor) cannot create snapshots (`Microsoft.Compute/snapshots/write`) | No restore point before patching | The 403 is shown verbatim; ask the range admins for snapshot rights or skip the snapshot knowingly. |
| API throttling | Failed calls mid-workflow | Retry with backoff, page sizes, row limits on KQL. |
| Secrets leaked to git or logs | Credential compromise | `.env` git-ignored, `.env.example` only, redaction in the audit logger, secret scanning in CI (`gitleaks`). |
| API changes (Defender endpoint migration to `api.security.microsoft.com`) | Broken calls | Base URLs configurable; contract tests pin expected shapes. |

---

## 11. Decisions

| # | Decision | Status |
|---|---|---|
| D1 | Azure auth | **Agreed:** operator's own `az login` via `AzureCliCredential`. No service principal. |
| D2 | Hosting | **Agreed:** local stdio. Revisit hosted after v1.0. |
| D3 | Write policy | **Agreed:** read-only default; every write needs explicit approval through the confirm token. |
| D4 | Language | **Agreed:** Python 3.12+ with the official MCP SDK. |
| D8 | Tenable auth | **Agreed:** operator's own API keys in local `.env`; placeholders only in `.env.example`. |
| D5 | Tenable credentialed scans | **Agreed (2026-12-07):** non-credentialed only. Missing patches come from Azure Update Manager; no VM admin credentials stored in Tenable. |
| D6 | Remediation script set | **Agreed for v1:** Windows Update goes through `azure_install_updates`; scripts: disable SMBv1, disable TLS 1.0/1.1, pending-reboot checks (Windows, Linux). The Phase 7 plan maps findings to these scripts; anything else is a manual step. |
| D7 | GitHub hosting for the repo | **Decided:** public repo on GitHub; CI runs on every pull request. No real tenant names, IDs, VM names or IPs in the repo. |
