from pathlib import Path

import pytest

from vulnops_mcp.errors import SafetyRefusalError
from vulnops_mcp.remediation import (
    DEFAULT_DIR,
    MAX_SCRIPT_BYTES,
    get_script,
    load_catalog,
    parse_script,
    remediation_dir,
)

HEADER = "# description: Do a thing\n# reboot: no\n# rollback: undo the thing\n"


def write(folder: Path, name: str, body: str) -> Path:
    path = folder / name
    path.write_text(body)
    return path


def test_repo_scripts_are_all_valid() -> None:
    scripts, problems = load_catalog(DEFAULT_DIR)
    assert problems == []
    assert {"win-disable-smbv1.ps1", "linux-check-pending-reboot.sh"} <= scripts.keys()
    assert scripts["win-disable-smbv1.ps1"].command_id == "RunPowerShellScript"
    assert scripts["linux-check-pending-reboot.sh"].os_type == "Linux"


def test_parse_reads_header_and_hash(tmp_path: Path) -> None:
    s = parse_script(write(tmp_path, "fix-a.sh", HEADER + "echo hi\n"))
    assert (s.os_type, s.command_id) == ("Linux", "RunShellScript")
    assert (s.description, s.reboot, s.rollback) == ("Do a thing", "no", "undo the thing")
    assert s.lines[-1] == "echo hi"
    assert len(s.sha256) == 64


@pytest.mark.parametrize(
    ("name", "body", "message"),
    [
        ("Bad Name.ps1", HEADER, "name must be"),
        ("fix.ps1", "# description: x\n", "missing reboot, rollback"),
        ("big.ps1", HEADER + "#" * MAX_SCRIPT_BYTES, "larger than"),
    ],
)
def test_parse_rejects(tmp_path: Path, name: str, body: str, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        parse_script(write(tmp_path, name, body))


def test_catalog_skips_non_scripts_and_reports_problems(tmp_path: Path) -> None:
    write(tmp_path, "README.md", "docs")
    write(tmp_path, "ok.ps1", HEADER)
    write(tmp_path, "broken.sh", "echo no header\n")
    (tmp_path / "bin.sh").write_bytes(b"\xff\xfe\x00")
    (tmp_path / "sub.ps1").mkdir()
    scripts, problems = load_catalog(tmp_path)
    assert list(scripts) == ["ok.ps1"]
    assert len(problems) == 2


def test_catalog_missing_folder(tmp_path: Path) -> None:
    scripts, problems = load_catalog(tmp_path / "nope")
    assert scripts == {} and "not found" in problems[0]


def test_get_script_only_by_listed_name(tmp_path: Path) -> None:
    write(tmp_path, "ok.ps1", HEADER)
    assert get_script(tmp_path, "ok.ps1").name == "ok.ps1"
    for bad in ("../ok.ps1", "missing.ps1", "/etc/passwd"):
        with pytest.raises(SafetyRefusalError, match="not an allow-listed"):
            get_script(tmp_path, bad)
    with pytest.raises(SafetyRefusalError, match="Allowed: none"):
        get_script(tmp_path / "empty", "x.ps1")


def test_remediation_dir(tmp_path: Path) -> None:
    assert remediation_dir("") == DEFAULT_DIR
    assert remediation_dir(str(tmp_path)) == tmp_path
