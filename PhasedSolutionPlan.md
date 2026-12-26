# PhasedSolutionPlan.md: vulnops-mcp

The single source of truth for what is done, what is in progress and what is next. Design detail lives in [`docs/SolutionDesign.md`](docs/SolutionDesign.md); agent rules in [`CLAUDE.md`](CLAUDE.md).

## How to use this plan

**Start every session with:**

```
Thoroughly review PhasedSolutionPlan.md and check git log for recent commits.
I'm continuing work on this plan. Tell me:
(1) Which phase and task we're currently on
(2) What was completed in the last session
(3) What's next
```

To answer it, an agent reads the **Status** block below, the **Session Log** at the bottom, and `git log --oneline -15`. Commits name the task they finish (`feat(phase-2): 2.3 ...`), so the log and the checkboxes agree.

**Rules for keeping it accurate**

1. Task states: `[ ]` not started, `[~]` in progress, `[x]` done. Only one task is `[~]` at a time.
2. Finishing a task: tick it, update **Status**, add a **Session Log** line, and commit all of it with the code.
3. A phase is finished only when its **Checkpoint** passes. Record the result under the checkpoint and tag `main` (`cp<n>`).
4. Every write the server makes against the real lab needs the user's approval. Live checks in checkpoints are run by, or with, the user.

---

## Status

| | |
|---|---|
| **Current phase** | Phase 8: Hardening and release |
| **Current task** | 8.4 CI green on the release PR |
| **Last completed** | 8.1-8.3 error hints, redaction, docs (CP7 passed before) |
| **Next up** | User: review and merge the `phase-8/release` PR. Then, with CI green on `main`, 8.5 tag `v1.0.0` |
| **Blockers** | None. Known limit: the lab role cannot create snapshots (403), so the plan's snapshot step is refused by Azure |
| **Last updated** | 2026-12-25 |

## Phase overview

| Phase | Name | Checkpoint | State |
|---|---|---|---|
| 0 | Solution design | CP0 Design approved | ✅ Done |
| 1 | Project scaffolding | CP1 Scaffolding complete | ✅ Done |
| 2 | Connectivity (whoami) and foundations | CP2 Every service reachable or failure understood | ✅ Done |
| 3 | Azure VM tools | CP3 VM reads + approved writes on lab VM | ✅ CP3 passed 2026-12-07 |
| 4 | Tenable tools | CP4 Scan created, launched, results read | ✅ CP4 passed 2026-12-07 |
| 5 | Defender for Endpoint tools | CP5 Machine vulns + hunting query | ✅ CP5 passed 2026-12-07 |
| 6 | Sentinel / Log Analytics tools | CP6 KQL evidence + incident comment | ✅ CP6 passed 2026-12-07 |
| 7 | Workflow tools | CP7 Full loop on one VM, report generated | ✅ CP7 passed 2026-12-07 |
| 8 | Hardening and release | CP8 v1.0.0 tagged | ⏳ In progress |

---

## Phase 0: Solution design ✅

- [x] 0.1 Problem statement, objectives, non-goals
- [x] 0.2 Architecture and technology choices (Python 3.12+, MCP SDK 2.x, stdio, uv, httpx)
- [x] 0.3 Auth design: operator's `az login`, Tenable API keys in `.env`
- [x] 0.4 Safety model: read-only default, approval on every write, RG allow-list, honeypot skip, audit log
- [x] 0.5 Tool catalog and end-to-end workflow
- [x] 0.6 Risks (Defender consent for CLI tokens, Tenable keys) with fallbacks; decisions table

**CP0: Design approved** ✅ 2026-11-25. Spec agreed with the user (local stdio, az login, approval on every write).

## Phase 1: Project scaffolding ✅

- [x] 1.1 `git init`, `.gitignore` (secrets, venv, caches, logs, reports), keep existing local `.env` untracked
- [x] 1.2 Branching strategy: trunk-based + short feature branches (`docs/BranchingStrategy.md`)
- [x] 1.3 Project structure (`src/` layout), `pyproject.toml`, dependencies via `uv`, `uv.lock`
- [x] 1.4 `CLAUDE.md` (overview, standards, testing, commands, file layout, constraints)
- [x] 1.5 Minimal server: `config.py`, `errors.py`, `server.py`, `vulnops_server_info` tool, tests
- [x] 1.6 CI stubs: lint (ruff, mypy), test (pytest + coverage, 3.12/3.13), build (uv build), secrets scan (gitleaks)
- [x] 1.7 Supporting docs (`README.md`, `.env.example`, `docs/SolutionDesign.md`, this plan); commit scaffolding

**CP1: Scaffolding complete** ✅ 2026-11-25
- `uv sync`, `ruff check`, `ruff format --check`, `mypy --strict`, `pytest --cov` (98%), `uv build` all pass.
- Initial commit made on `main`.

## Phase 2: Connectivity (whoami) and foundations

Goal: prove every API is reachable with the agreed auth **before** building service tools, and put the safety rails in place.

- [x] 2.1 `auth.py`: one shared `AzureCliCredential`; `get_token(scope)` per API (ARM, Defender, Log Analytics); Tenable `X-ApiKeys` header builder. Map credential failures to `AuthError` with the original message kept verbatim.
- [x] 2.2 `clients/base.py`: async `httpx` base client (auth header hook, timeouts, retry with backoff on 429/5xx for reads only, `Retry-After`, error mapping to `errors.*` keeping status + body message).
- [x] 2.3 `vulnops_whoami` tool (also `uv run vulnops-mcp --whoami` from the command line; supports several subscriptions via `AZURE_SUBSCRIPTION_IDS`; lists Log Analytics workspaces if none is configured): tests each service **separately** and reports per service `ok` / `error` with the verbatim upstream error:
  - ARM: token + `GET /subscriptions` (shows signed-in user and subscription)
  - Log Analytics: token + query `print ok=1`
  - Defender: token for `api.securitycenter.microsoft.com` + `GET /api/machines?$top=1`
  - Tenable: `GET /session` (shows the Tenable user)
- [x] 2.4 `safety.py`: `require_write()` with preview + single-use `confirm_token` (5 min TTL, bound to tool name + args hash); RG allow-list; honeypot matcher (name globs, tags, IPs). Write tools hidden when `VULNOPS_ALLOW_WRITES=false`. 100% coverage.
- [x] 2.5 `audit.py`: JSONL audit log with run ID, tool, redacted args, outcome, duration; wired into every tool call. 100% coverage.
- [x] 2.6 Registered in Claude Desktop on macOS (2026-12-02). README has macOS steps; config added next to an existing server with a script (no hand-editing of the shared config file).

**CP2: Connectivity (whoami) and foundations** ✅ passed 2026-12-02
- [x] Server starts from Claude Desktop with the user's `az login` (macOS, 2026-12-02): `vulnops_whoami` all ok from chat; `azure_list_vms` ran and correctly returned 0 VMs (no VM in the resource group yet).
- [x] `vulnops_whoami` live result (2026-11-25, `overall: ok`): ARM ok (both configured subscriptions visible), Log Analytics ok (test query returned 1 row), Defender ok via az login token (no consent problem, no fallback needed), Tenable ok (own API keys).
- [x] Failures and fallbacks: first run showed Log Analytics `not_configured` with no workspaces discoverable (the account has no Reader on the workspace resource). Fixed by setting `LOG_ANALYTICS_WORKSPACE_ID` directly; queries only need the ID.
- [x] `safety.py` and `audit.py` at 100% coverage (65 tests, 99% overall). CI runs once the repo is on GitHub.

## Phase 3: Azure VM tools

- [x] 3.1 `clients/azure_compute.py`: list/get VMs (paging, only follows management.azure.com links), instance view (power state, OS), NICs (private IPs, public IP present), tags, extensions; name and subscription validation against injection
- [x] 3.2 Read tools: `azure_list_vms` (honeypot flag, paging, per-subscription errors), `azure_get_vm`, `azure_get_operation_status`. Also: tool errors now reach the model with the real message (`as_tool_errors`), instead of the SDK's generic text.
- [x] 3.3 `azure_get_update_assessment`: reads the latest stored Update Manager result via Azure Resource Graph (read-only), patches most urgent first
- [x] 3.4 Write tools (approval): `azure_run_update_assessment` (triggers a fresh assessment on the VM), `azure_snapshot_os_disk`, `azure_install_updates`. The approval gate now stores the preview and the confirmed call executes it; honeypot and allow-list checks run again on the confirmed call.
- [x] 3.5 Write tools (approval): `azure_start_vm`, `azure_stop_vm`, `azure_restart_vm`, `azure_deallocate_vm`. Preview shows the current power state and the effect (billing, IP change).
- [x] 3.6 `azure_run_remediation_script` (approval, allow-listed scripts only) + first scripts in `scripts/remediation/`. Also `azure_list_remediation_scripts` (read). Preview shows the whole script; refused if the file changed after the preview or the OS doesn't match. Scripts: `win-disable-smbv1`, `win-disable-tls10-tls11`, `win-check-pending-reboot`, `linux-check-pending-reboot`.

**CP3: Azure VM tools**
- [x] Lists lab VMs; honeypots flagged and refused for writes (live 2026-12-07: lab VM listed from Claude Desktop; honeypot refusal covered by tests, no honeypot in the student RG)
- [x] Update assessment read for one VM (live 2026-12-07: `azure_run_update_assessment` approved and succeeded on the lab VM (Windows Server 2025), then `azure_get_update_assessment` listed 4 missing updates, Security first)
- [x] An approved write executed; a write without a token only previews (live 2026-12-07: `azure_run_remediation_script` with `win-check-pending-reboot.ps1` ran after approval and returned output. The snapshot preview and approval worked, but Azure returned 403 `AuthorizationFailed` for `Microsoft.Compute/snapshots/write`: the lab role cannot create snapshots)
- [x] VM outside the allow-list refused (live 2026-12-07: `rg-prod` refused)

## Phase 4: Tenable tools

- [x] 4.1 `clients/tenable.py`: scanners, templates, scans, scan details, host details, exports. Azure client now also reads VM public IPs (for target checks).
- [x] 4.2 Read tools: `tenable_list_scanners`, `tenable_list_templates`, `tenable_list_scans`
- [x] 4.3 Write tools (approval): `tenable_create_scan` (honeypot IPs rejected), `tenable_launch_scan`. Targets must be IPs/names of non-honeypot VMs in the allowed RGs (`workflows/scan_targets.py`); launch re-checks the scan's targets; fails closed if Azure can't be read.
- [x] 4.4 `tenable_get_scan_status`, `tenable_get_scan_results` (summary by severity/host/plugin, paged)
- [x] 4.5 `tenable_get_host_findings` (with `plugin_id`: description, solution, CVEs, output), `tenable_export_vulns` (two-step: start, then fetch by `export_uuid`)
- [x] 4.6 Decide D5 (credentialed scans) and implement if allowed. Decided 2026-12-07: non-credentialed only; nothing to implement.

**CP4: Tenable tools**
- [x] Scan of one lab VM created, launched (both approved) and polled to completion (live 2026-12-07: internal scanner, about 14 minutes; first launch attempt exposed the never-run-scan targets bug, fixed in PR #6)
- [x] Results summarized by severity (live 2026-12-07: 0 critical, 0 high, 2 medium (self-signed RDP certificate), 27 info)

## Phase 5: Defender for Endpoint tools

Uses the path chosen at CP2 (direct API, or Advanced Hunting via Log Analytics).

- [x] 5.1 `clients/defender.py` (direct API, since Defender worked with az login at CP2): machines, machine vulnerabilities, software, recommendations, advanced hunting
- [x] 5.2 Read tools: `defender_list_machines`, `defender_get_machine`, `defender_get_machine_vulnerabilities`
- [x] 5.3 `defender_get_software_inventory`, `defender_get_recommendations`, `defender_advanced_hunting` (row limit)
- [x] 5.4 Write tools (approval): `defender_run_av_scan`, `defender_isolate_machine`, `defender_unisolate_machine`. Plus `defender_get_machine_action` (read). Machines are only visible if they are lab VMs in the allowed RGs (`workflows/defender_scope.py`).

**CP5: Defender tools**
- [x] Vulnerabilities listed for the same VM used in CP4 (live 2026-12-07: 4 CVEs, 3 High / 1 Medium, from November Patch Tuesday)
- [x] One Advanced Hunting query returns rows (live 2026-12-07: DeviceInfo for the lab VM, 5 rows)

## Phase 6: Sentinel / Log Analytics tools

- [x] 6.1 `clients/log_analytics.py` (KQL query API) and `clients/sentinel.py` (ARM incidents)
- [x] 6.2 `sentinel_query_logs` (time range up to 30 days, row limit up to 1000)
- [x] 6.3 `sentinel_list_incidents` (status / severity / days filters), `sentinel_get_incident` (alerts and entities)
- [x] 6.4 Write tools (approval): `sentinel_add_incident_comment`, `sentinel_update_incident` (before/after preview, refused if the incident's etag changed; closing needs a classification). New setting `SENTINEL_SUBSCRIPTION_ID`.

**CP6: Sentinel tools**
- [x] KQL returns update / run-command events for the lab VM (live 2026-12-07: AzureActivity for the lab VM, 160 events including the update assessment and Run Command)
- [x] Approved comment added to a test incident (live 2026-12-07). Gap found: the client reused an earlier "yes" after the token expired; Phase 7 tightens the approval and expiry wording.

## Phase 7: Workflow tools

- [x] 7.1 `workflows/findings.py` (one finding shape, keyed by CVE) + `workflows/collect.py` + `workflows/cross_check.py` + `vulnops_cross_check`: Tenable vs Defender per host (both / Tenable only / Defender only)
- [x] 7.2 `workflows/prioritize.py` + `vulnops_prioritize`: de-dupe by CVE; rank by severity, VPR/CVSS, exploitability, exposure
- [x] 7.3 `workflows/plan.py` + `vulnops_plan_remediation`: ordered steps, reboot, snapshot, risk
- [x] 7.4 `workflows/verify.py` + `vulnops_verify_remediation`: before/after diff (fixed / open / new)
- [x] 7.5 `workflows/report.py` + `vulnops_generate_report`: Markdown into `reports/`
- [x] 7.6 MCP prompt `vuln_cycle` that walks the loop with approval points. Also: Tenable reads take a `history_id` (earlier scan runs) for before/after; approval instructions say an earlier or expired approval never carries over.

**CP7: Workflow loop** ✅ passed 2026-12-07
- [x] One full scan → triage → remediate → verify cycle on a lab VM (live 2026-12-07: `azure_install_updates` approved, 4 missing updates installed, all succeeded, no reboot; then an approved rescan)
- [x] At least one finding verified fixed; report generated (live 2026-12-07: `vulnops_verify_remediation` showed 1 of 4 Defender CVEs fixed, a High PowerShell CVE. 3 were still open, possibly because Defender lags; the 2 self-signed certificate findings stayed open as expected. `vulnops_generate_report` wrote the report)
- Note: Claude Desktop's automatic permission check failed for a while during the run ("no verdict"). The audit log showed that those calls never reached the server, so nothing ran. See README, Troubleshooting.

## Phase 8: Hardening and release

- [x] 8.1 Error-message review (every failure has a clear hint). Hints depend on the service and status; a change with no clear answer says it may have gone through; unexpected errors are no longer hidden.
- [x] 8.2 Audit log review; redaction test with real-looking secrets. New `redaction.py`, also applied to error messages and logged URLs; cancelled calls are now recorded.
- [x] 8.3 Docs complete (README, tool catalog, troubleshooting). `tests/test_docs.py` fails if a tool or setting is missing from the docs.
- [ ] 8.4 Push to GitHub (D7) so CI runs; all jobs green
- [ ] 8.5 Tag `v1.0.0`

**CP8: Release v1.0** ⬜

---

## Session Log

Newest first. One line per session: date, what was done, where it stopped.

| Date | Phase / task | Summary |
|---|---|---|
| 2026-12-25 | CP7, 8.1-8.3 | CP7 recorded as passed (run live 2026-12-07). Every error now has a hint for its service and status; new `redaction.py` covers client secrets, SAS and operation-URL signatures, bare Tenable keys, storage keys and more, in the audit log, error messages and logged URLs; cancelled calls are audited. README rewritten (Mac setup, settings, approval flow, every tool, troubleshooting) and checked against the code by tests. 401 tests, 99%. Next: merge the PR, CI green on `main`, tag `v1.0.0`. |
| 2026-12-07 | 7.3 fix | CP7 run showed the plan assumed the missing updates close every Defender CVE. The plan now links a CVE to the install step only when Defender's fixing KB is among the missing updates (`kb_links`); others are manual with the fixing KB noted. The report also takes `defender_before_cves` (its first CP7 run said "0 fixed" from Tenable only, while a Defender CVE had closed). 289 tests, 99%. |
| 2026-12-07 | CP6, 7.1-7.6 | CP6 passed live (160 AzureActivity events for the lab VM; approved incident comment). Built workflow tools: `vulnops_cross_check`, `vulnops_prioritize` (transparent score), `vulnops_plan_remediation`, `vulnops_verify_remediation` (Tenable history runs + Defender before list), `vulnops_generate_report` (Markdown in `reports/`, actions from the audit log) and the `vuln_cycle` prompt. Tightened approval wording after the CP6 re-confirm gap. 285 tests, 99%. Next: CP7 live. |
| 2026-12-07 | CP5, 6.1-6.4 | CP5 passed live. Built Log Analytics query client and Sentinel incidents client; `sentinel_query_logs`, `sentinel_list_incidents`, `sentinel_get_incident`; approved `sentinel_add_incident_comment` and `sentinel_update_incident`. 247 tests, 99%. Next: CP6 live. |
| 2026-12-07 | CP4, 5.1-5.4 | CP4 passed live (scan of the lab VM, results by severity). Built Defender client and tools: lab-scoped machines, vulnerabilities, software, recommendations, Advanced Hunting (row limit), machine action status; AV scan / isolate / unisolate with approval, honeypots refused. 223 tests, 99%. Next: CP5 live. |
| 2026-12-07 | 4.6, CP4 fix | D5: non-credentialed scans only. CP4 live: scan created with approval, but launch failed ("Give at least one target"): Tenable only reports targets in scan details after a run. Launch now reads `text_targets` from `GET /editor/scan/{id}`, refuses if none readable. |
| 2026-12-07 | 4.1-4.5 | Tenable client and tools: list scanners/templates/scans, scan status/results, host findings, vuln export; create and launch scans with approval. Scan targets limited to non-honeypot VMs in allowed RGs (name or private/public IP). 194 tests, 99%. Next: D5 decision, CP4 live check. |
| 2026-12-07 | CP3 | CP3 passed live from Claude Desktop: VM listed, remediation script ran after approval, `rg-prod` refused, update assessment run and read (4 updates). Snapshot blocked by the lab role (403). Lab VM is Windows Server 2025. Next: Phase 4. |
| 2026-12-07 | 3.6 | User chose one bundle per phase. Built `azure_list_remediation_scripts` and `azure_run_remediation_script` (Run Command, scripts looked up by name in `scripts/remediation/` only, whole script in the preview, refused if changed after preview or wrong OS) and four first scripts. 149 tests, 99%. Phase 3 built; next: CP3 live checks, then Phase 4. |
| 2026-12-07 | 3.5 | 3.4 merged (PR #3). Built `azure_start_vm`, `azure_stop_vm` (powerOff, still billed), `azure_restart_vm`, `azure_deallocate_vm` (billing stops): same preview + `confirm_token` gate, honeypot refused, no retries. 131 tests, 99%. Next: user pushes 3.5; agent 3.6 remediation scripts. |
| 2026-12-07 | 3.4, CP3 (partial) | Lab VM created (Windows 11, joins the range VNet). `azure_list_vms` returned it from Claude Desktop (live read ok). Built `azure_run_update_assessment`, `azure_snapshot_os_disk`, `azure_install_updates`: preview + `confirm_token`, preview stored with the token and executed as shown, honeypot re-checked on confirm, no retries. 122 tests, 99%. Next: user pushes, recreates VM as Windows Server 2022, live CP3 writes; agent 3.5. |
| 2026-12-02 | 2.6, CP2, 3.2 fix | Mac set up; whoami ok from Claude Desktop; CP2 passed. `azure_list_vms` returned 0 (no VM yet), which exposed that a missing resource group was silently treated as empty: now reported as `ResourceGroupNotFound` in `errors`. `.gitignore` also blocks `env` / `.env.txt`. Next: 3.4. |
| 2026-12-02 | Phase 2.6 prep, Phase 3, 3.1–3.3 | macOS setup in README. Azure compute client and read tools (`azure_list_vms`, `azure_get_vm`, `azure_get_update_assessment`, `azure_get_operation_status`). Fixed: errors and refusals were hidden behind the SDK's generic message. 95 tests, 99%. Next: user runs 2.6 + live read check on the Mac, then 3.4 write tools. |
| 2026-11-25 | Phase 2, 2.4–2.5 | Live whoami all ok (recorded under CP2). Added `safety.py` (approval tokens, RG allow-list, honeypot skip), `audit.py` (JSONL, redaction) and `tools/registry.py` (`read_tool` / `write_tool` so audit and gating are automatic). 65 tests. Next: 2.6 Claude Desktop. |
| 2026-11-25 | Phase 2, 2.1–2.3 | Auth (`AzureCliTokenProvider`, Tenable headers), shared `ApiClient` (retries on reads only, verbatim error mapping) and `vulnops_whoami` built and tested (39 tests, 99%). Next: run whoami live for CP2, then 2.4 safety. |
| 2026-11-25 | Phase 0 → Phase 1 | Solution design written and agreed (az login, local stdio, approval on every write, honeypot skip, whoami first checkpoint). Scaffolding built and committed; CP0 and CP1 passed. Next: 2.1 auth module. |
