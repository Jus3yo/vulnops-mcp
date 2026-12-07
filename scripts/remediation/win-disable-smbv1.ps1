# description: Turn off the old SMBv1 file-sharing protocol on the server side (fixes SMBv1 findings such as MS17-010 / EternalBlue exposure).
# reboot: no
# rollback: Set-SmbServerConfiguration -EnableSMB1Protocol $true -Force
$ErrorActionPreference = 'Stop'
$before = (Get-SmbServerConfiguration).EnableSMB1Protocol
if ($before) {
    Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force -Confirm:$false
}
$after = (Get-SmbServerConfiguration).EnableSMB1Protocol
Write-Output "SMBv1 server enabled before: $before, after: $after"
