"""The allow-list of remediation scripts Run Command may execute.

Only files directly inside the remediation folder are scripts, and a script is chosen by
looking its name up in that listing (never by joining a user-supplied path), so nothing
outside the folder can be reached. Each script carries a header the user sees in the
preview::

    # description: Disable the SMBv1 server protocol
    # reboot: no
    # rollback: Set-SmbServerConfiguration -EnableSMB1Protocol $true -Force

The extension sets the OS and Run Command type: ``.ps1`` = Windows, ``.sh`` = Linux.
"""

import hashlib
import re
from pathlib import Path

from pydantic import BaseModel

from vulnops_mcp.errors import SafetyRefusalError

DEFAULT_DIR = Path(__file__).resolve().parents[2] / "scripts" / "remediation"
MAX_SCRIPT_BYTES = 64 * 1024
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}\.(ps1|sh)$")
_HEADER_RE = re.compile(r"^#\s*(description|reboot|rollback)\s*:\s*(.+?)\s*$", re.IGNORECASE)
_KINDS = {".ps1": ("Windows", "RunPowerShellScript"), ".sh": ("Linux", "RunShellScript")}
REQUIRED = ("description", "reboot", "rollback")


class RemediationScript(BaseModel):
    name: str
    os_type: str
    command_id: str
    description: str
    reboot: str
    rollback: str
    sha256: str
    lines: list[str]


def remediation_dir(configured: str) -> Path:
    return Path(configured).expanduser() if configured else DEFAULT_DIR


def parse_script(path: Path) -> RemediationScript:
    """Read and validate one script file. Raises ValueError if it breaks the rules."""
    if not NAME_RE.match(path.name):
        raise ValueError(f"{path.name}: name must be lowercase letters, digits, '-', .ps1/.sh")
    raw = path.read_bytes()
    if len(raw) > MAX_SCRIPT_BYTES:
        raise ValueError(f"{path.name}: larger than {MAX_SCRIPT_BYTES} bytes")
    text = raw.decode("utf-8")
    header: dict[str, str] = {}
    for line in text.splitlines():
        match = _HEADER_RE.match(line)
        if match:
            header.setdefault(match.group(1).lower(), match.group(2))
    missing = [k for k in REQUIRED if k not in header]
    if missing:
        raise ValueError(f"{path.name}: header is missing {', '.join(missing)}")
    os_type, command_id = _KINDS[path.suffix]
    return RemediationScript(
        name=path.name,
        os_type=os_type,
        command_id=command_id,
        description=header["description"],
        reboot=header["reboot"],
        rollback=header["rollback"],
        sha256=hashlib.sha256(raw).hexdigest(),
        lines=text.splitlines(),
    )


def load_catalog(folder: Path) -> tuple[dict[str, RemediationScript], list[str]]:
    """All valid scripts in ``folder`` by name, plus a list of problems with invalid ones."""
    scripts: dict[str, RemediationScript] = {}
    problems: list[str] = []
    if not folder.is_dir():
        return scripts, [f"Remediation folder not found: {folder}"]
    for path in sorted(folder.iterdir()):
        if not path.is_file() or path.suffix not in _KINDS:
            continue  # README.md and anything else is not a script
        try:
            script = parse_script(path)
        except (ValueError, UnicodeDecodeError) as exc:
            problems.append(str(exc))
            continue
        scripts[script.name] = script
    return scripts, problems


def get_script(folder: Path, name: str) -> RemediationScript:
    scripts, _ = load_catalog(folder)
    script = scripts.get(name)
    if script is None:
        raise SafetyRefusalError(
            f"'{name}' is not an allow-listed remediation script. "
            f"Allowed: {', '.join(sorted(scripts)) or 'none'}.",
            service="safety",
            hint=(
                "Pick one from azure_list_remediation_scripts. New scripts are reviewed and "
                "added to scripts/remediation by the user."
            ),
        )
    return script
