# Can Windows on GitHub's machines tell an ordinary program from an administrator's?
$ErrorActionPreference = 'Continue'
$policy = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
Get-ItemProperty $policy | Format-List EnableLUA, ConsentPromptBehaviorAdmin, FilterAdministratorToken | Out-String | Write-Host
Set-ItemProperty $policy EnableLUA 1
Set-ItemProperty $policy ConsentPromptBehaviorAdmin 0
Restart-Service Appinfo -Force
$secret = 'Aa1!' + [guid]::NewGuid()
net user probe $secret /add
net localgroup Administrators probe /add
$said = 'C:\Users\Public\probe.txt'
$action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\cmd.exe" -Argument "/d /c whoami /groups >$said 2>&1"
Register-ScheduledTask -TaskName probe -Action $action -User "$env:COMPUTERNAME\probe" -Password $secret -RunLevel Limited | Out-Null
Start-ScheduledTask -TaskName probe
Start-Sleep -Seconds 8
Get-Content $said
