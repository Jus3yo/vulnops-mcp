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

## Quick start (Windows PowerShell)

```powershell
# 1. Prerequisites: Python 3.12+, uv, Azure CLI
winget install astral-sh.uv
winget install Microsoft.AzureCLI

# 2. Install
cd $HOME\vulnops-mcp
uv sync

# 3. Configure
Copy-Item .env.example .env   # skip if you already have a .env
notepad .env                  # subscription IDs, resource groups, Tenable keys

# 4. Sign in
az login --tenant <tenant-id>
az account set --subscription <subscription-id>

# 5. Check connectivity (prints JSON per service, does not start the server)
uv run vulnops-mcp --whoami

# 6. Run (normally your MCP client starts it for you)
uv run vulnops-mcp
```

## Quick start (macOS)

```bash
# 1. Prerequisites: Homebrew, then Python, uv, Azure CLI, git
brew install python@3.12 uv azure-cli git

# 2. Get the code and install
git clone https://github.com/Jus3yo/vulnops-mcp.git ~/vulnops-mcp
cd ~/vulnops-mcp
uv sync

# 3. Configure (.env is never committed; copy your values over from your old machine)
[ -f .env ] || cp .env.example .env   # never overwrites an existing .env
open -e .env                          # file name must be exactly .env (with the dot)

# 4. Sign in and check every service
az login
uv run vulnops-mcp --whoami
```

## Claude Desktop config (macOS)

Find the full paths first, because Claude Desktop starts with a minimal `PATH` and won't find `uv` or `az` on its own:

```bash
which uv    # e.g. /opt/homebrew/bin/uv
which az    # e.g. /opt/homebrew/bin/az
```

Then edit `~/Library/Application Support/Claude/claude_desktop_config.json` (Claude Desktop → Settings → Developer → Edit Config):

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

The `PATH` entry lets the server find `az`, which it needs for your login. Quit Claude Desktop fully (⌘Q), reopen it, and ask: *"Run vulnops_whoami"*. Every service should show `ok`. Server logs are in `~/Library/Logs/Claude/mcp-server-vulnops.log`.

## Claude Desktop config (Windows)

Add to `%APPDATA%\Claude\claude_desktop_config.json`:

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

## Claude Code

```powershell
claude mcp add vulnops -- uv --directory C:\Users\<you>\vulnops-mcp run vulnops-mcp
```

## Development

```powershell
uv run ruff check .          # lint
uv run ruff format .         # format
uv run mypy                  # type check
uv run pytest --cov          # tests + coverage
uv build                     # build wheel/sdist
```
