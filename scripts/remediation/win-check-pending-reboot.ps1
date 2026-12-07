# description: Report whether Windows is waiting for a reboot (read-only, changes nothing).
# reboot: no
# rollback: none needed (read-only)
$cbs = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
$wu = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
$sm = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name 'PendingFileRenameOperations' -ErrorAction SilentlyContinue
$rename = $null -ne $sm
Write-Output "ComponentBasedServicing: $cbs"
Write-Output "WindowsUpdate: $wu"
Write-Output "PendingFileRename: $rename"
Write-Output "RebootPending: $($cbs -or $wu -or $rename)"
