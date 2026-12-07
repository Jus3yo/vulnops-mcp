# Remediation scripts

Only scripts in this folder can be run on a VM by `azure_run_remediation_script`, and only after the user approves the preview (which shows the whole script). `azure_list_remediation_scripts` lists them.

Rules for every script:

- Name: lowercase letters, digits and `-`, ending in `.ps1` (Windows, PowerShell) or `.sh` (Linux). Files with other extensions are ignored.
- Header comments the preview shows to the user (all three are required, or the script is not offered):
  ```
  # description: what it changes and why
  # reboot: no | required ...
  # rollback: how to undo it
  ```
- Idempotent (safe to run twice), at most 64 KB, no secrets.
- Reviewed in a pull request before use. If a script changes between the preview and the approval, the run is refused.

Scripts here:

| Script | OS | What it does | Reboot |
|---|---|---|---|
| `win-disable-smbv1.ps1` | Windows | Turns off the SMBv1 server protocol | no |
| `win-disable-tls10-tls11.ps1` | Windows | Disables TLS 1.0 and 1.1 (SCHANNEL registry) | required |
| `win-check-pending-reboot.ps1` | Windows | Reports a pending reboot (read-only) | no |
| `linux-check-pending-reboot.sh` | Linux | Reports a pending reboot (read-only) | no |
