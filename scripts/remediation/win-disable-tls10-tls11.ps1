# description: Disable TLS 1.0 and TLS 1.1 for Windows (server and client side, SCHANNEL registry), fixing weak-protocol findings. TLS 1.2 and 1.3 stay on.
# reboot: required before the change takes effect
# rollback: delete the 'TLS 1.0' and 'TLS 1.1' keys under HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols, then reboot
$ErrorActionPreference = 'Stop'
$base = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols'
foreach ($proto in 'TLS 1.0', 'TLS 1.1') {
    foreach ($side in 'Server', 'Client') {
        $key = Join-Path $base "$proto\$side"
        New-Item -Path $key -Force | Out-Null
        New-ItemProperty -Path $key -Name 'Enabled' -Value 0 -PropertyType DWord -Force | Out-Null
        New-ItemProperty -Path $key -Name 'DisabledByDefault' -Value 1 -PropertyType DWord -Force | Out-Null
        Write-Output "$proto $side disabled"
    }
}
Write-Output 'Reboot the VM for the change to take effect.'
