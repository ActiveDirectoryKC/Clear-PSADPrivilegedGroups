<#
    .SYNOPSIS
    Creates or updates the scheduled privileged-group purge task.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory)]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string]$ScriptPath,

    [Parameter()]
    [ValidatePattern("^[A-Za-z][A-Za-z0-9-]{0,18}$")]
    [string]$GmsaName = "PrivGroupPurge",

    [Parameter()]
    [string]$TaskName = "Clear PSAD Privileged Groups",

    [Parameter()]
    [string]$Server,

    [Parameter()]
    [timespan]$ExecutionTimeLimit = [timespan]::FromHours(2),

    [Parameter()]
    [string[]]$RunAt = @("07:00", "19:00")
)

$ErrorActionPreference = "Stop"
Import-Module ActiveDirectory

$DomainObject = if ([string]::IsNullOrWhiteSpace($Server)) {
    Get-ADDomain -Current LocalComputer
} else {
    Get-ADDomain -Server $Server
}

$EscapedScriptPath = $ScriptPath.Replace('"', '\"')
$Action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" `
    -Argument "-NoLogo -NoProfile -NonInteractive -File `"$EscapedScriptPath`" -Execute"
$Triggers = @($RunAt | ForEach-Object { New-ScheduledTaskTrigger -Daily -At $_ })
$Principal = New-ScheduledTaskPrincipal -UserId "$($DomainObject.NetBIOSName)\$GmsaName$" `
    -LogonType Password -RunLevel Highest
$Settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit $ExecutionTimeLimit
$Task = New-ScheduledTask -Action $Action -Principal $Principal -Trigger $Triggers -Settings $Settings

if ($PSCmdlet.ShouldProcess($TaskName, "Register scheduled task")) {
    Register-ScheduledTask -TaskName $TaskName -InputObject $Task -Force
}
