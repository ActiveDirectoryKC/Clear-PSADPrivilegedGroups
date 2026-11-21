<#
    .SYNOPSIS
    Audits or removes unexpected members from configured Active Directory groups.

    .DESCRIPTION
    Members listed in PersistentAdminsConfig.json and the built-in default
    configuration are retained. Without an existing configuration file, the
    script operates in audit-only mode and never removes members.

    .PARAMETER Execute
    Removes unexpected members. Without this switch the script is audit-only.

    .PARAMETER ConfigPath
    Path to the persistent-admin configuration file.

    .PARAMETER Server
    Domain controller used for Active Directory queries and changes.

    .PARAMETER ExportConfig
    Writes the configuration to ConfigPath.

    .PARAMETER ImportFromDomain
    Replaces the configuration with current memberships of the configured
    groups. Requires ExportConfig.

    .PARAMETER RestoreDefaultConfig
    Replaces the configuration with the built-in defaults. Requires ExportConfig.

    .PARAMETER AddPersistAccountToGroup
    Adds one or more principal names to a group in the configuration.
    Requires ExportConfig.

    .EXAMPLE
    .\Clear-PSADPrivilegedGroups.ps1

    Audits the configured groups without changing membership.

    .EXAMPLE
    .\Clear-PSADPrivilegedGroups.ps1 -Execute

    Removes unexpected direct members after a configuration file has been created.

    .EXAMPLE
    .\Clear-PSADPrivilegedGroups.ps1 -ExportConfig -RestoreDefaultConfig

    Creates or replaces the configuration with the built-in defaults.
#>
[CmdletBinding(DefaultParameterSetName = "Run", SupportsShouldProcess = $true)]
param(
    [Parameter(ParameterSetName = "Run")]
    [switch]$Execute,

    [Parameter()]
    [string]$ConfigPath = (Join-Path $PSScriptRoot "PersistentAdminsConfig.json"),

    [Parameter()]
    [string]$Server,

    [Parameter(ParameterSetName = "Run")]
    [switch]$InteractiveMode,

    [Parameter(Mandatory, ParameterSetName = "Config")]
    [switch]$ExportConfig,

    [Parameter(ParameterSetName = "Config")]
    [switch]$ImportFromDomain,

    [Parameter(ParameterSetName = "Config")]
    [switch]$RestoreDefaultConfig,

    [Parameter(ParameterSetName = "Config")]
    [hashtable[]]$AddPersistAccountToGroup
)

$ErrorActionPreference = "Stop"
$ScriptStartTime = Get-Date
$ConfigIsPresent = Test-Path -LiteralPath $ConfigPath -PathType Leaf
$ConfigActionCount = @($ImportFromDomain, $RestoreDefaultConfig, [bool]$AddPersistAccountToGroup).Where({ $_ }).Count

if ($ConfigActionCount -gt 1) {
    throw "Specify only one of ImportFromDomain, RestoreDefaultConfig, or AddPersistAccountToGroup."
}

$DefaultConfig = [ordered]@{
    "Administrators" = @("Domain Admins", "Enterprise Admins", "Administrator")
    "Domain Admins" = @("Administrator")
    "Enterprise Admins" = @("Administrator")
    "Schema Admins" = @()
    "Account Operators" = @()
    "Backup Operators" = @()
    "Print Operators" = @()
    "Replicator" = @()
    "Server Operators" = @()
    "Allowed RODC Password Replication Group" = @()
    "Cryptographic Operators" = @()
    "Certificate Service DCOM Access" = @()
    "DnsAdmins" = @()
    "Guests" = @("Guest", "Domain Guests")
    "Incoming Forest Trust Builders" = @()
}

function Write-Log {
    param([Parameter(Mandatory)][string]$Message)

    Add-Content -LiteralPath $LogFile -Value $Message -Encoding UTF8
}

function ConvertTo-ConfigHashtable {
    param([Parameter(Mandatory)][psobject]$Object)

    $Result = [ordered]@{}
    foreach ($Property in $Object.PSObject.Properties) {
        $Result[$Property.Name] = @($Property.Value)
    }
    return $Result
}

function Merge-DefaultConfig {
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Config)

    $Merged = [ordered]@{}
    foreach ($Group in $Config.Keys) {
        $Merged[$Group] = @($Config[$Group])
    }

    foreach ($Group in $DefaultConfig.Keys) {
        if (-not $Merged.Contains($Group)) {
            $Merged[$Group] = @()
        }
        foreach ($Principal in $DefaultConfig[$Group]) {
            if ($Merged[$Group] -notcontains $Principal) {
                $Merged[$Group] += $Principal
            }
        }
    }
    return $Merged
}

function Save-Config {
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Config)

    $Parent = Split-Path -Parent $ConfigPath
    if (-not [string]::IsNullOrWhiteSpace($Parent) -and -not (Test-Path -LiteralPath $Parent -PathType Container)) {
        New-Item -Path $Parent -ItemType Directory -Force | Out-Null
    }

    $TemporaryPath = "$ConfigPath.tmp"
    $Config | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $TemporaryPath -Encoding UTF8
    Move-Item -LiteralPath $TemporaryPath -Destination $ConfigPath -Force
}

function InvokeEscapeLdapFilterValue {
    param([Parameter(Mandatory)][string]$Value)

    $Builder = [System.Text.StringBuilder]::new()
    foreach ($Character in $Value.ToCharArray()) {
        switch ([int][char]$Character) {
            0 { $null = $Builder.Append("\00") }
            40 { $null = $Builder.Append("\28") }
            41 { $null = $Builder.Append("\29") }
            42 { $null = $Builder.Append("\2a") }
            92 { $null = $Builder.Append("\5c") }
            default { $null = $Builder.Append($Character) }
        }
    }
    return $Builder.ToString()
}

Import-Module ActiveDirectory -ErrorAction Stop

$DomainLookup = if ([string]::IsNullOrWhiteSpace($Server)) {
    Get-ADDomain -Current LocalComputer -ErrorAction Stop
} else {
    Get-ADDomain -Server $Server -ErrorAction Stop
}

if ([string]::IsNullOrWhiteSpace($Server)) {
    $Server = (Get-ADDomainController -Discover -DomainName $DomainLookup.DnsRoot).HostName
}
$LookupServer = (Get-ADDomainController -Discover -Service GlobalCatalog -DomainName $DomainLookup.DnsRoot).HostName

$AdminSid = "$($DomainLookup.DomainSid.Value)-500"
$GuestSid = "$($DomainLookup.DomainSid.Value)-501"
$LogDirectory = Join-Path $PSScriptRoot "logs"
$LogFileBaseName = "ClearPSADPrivilegedGroups"
$LogFile = Join-Path $LogDirectory "$LogFileBaseName`_$($ScriptStartTime.ToString("yyyyMMdd")).log"
New-Item -Path $LogDirectory -ItemType Directory -Force | Out-Null
if (-not (Test-Path -LiteralPath $LogFile -PathType Leaf)) {
    New-Item -Path $LogFile -ItemType File | Out-Null
}
$ExistingLogs = @(Get-ChildItem -LiteralPath $LogDirectory -Filter "$LogFileBaseName*.log" |
    Sort-Object LastWriteTime -Descending)
foreach ($OldLog in @($ExistingLogs | Select-Object -Skip 4)) {
    Remove-Item -LiteralPath $OldLog.FullName -Force
}

Write-Log "########################################"
Write-Log "Script Started: $($ScriptStartTime.ToString("o"))"
Write-Log "Script Started By: $env:USERDOMAIN\$env:USERNAME"
Write-Log "Script Host: $env:COMPUTERNAME"
Write-Log "Target Domain: $($DomainLookup.DnsRoot)"
Write-Log "Parameters: $($PSBoundParameters.GetEnumerator() | ForEach-Object { "-$($_.Key) $($_.Value)" })"

$ScriptConfig = [ordered]@{}
if ($ConfigIsPresent) {
    try {
        $ConfigJson = Get-Content -LiteralPath $ConfigPath -Raw -ErrorAction Stop
        $ParsedConfig = ConvertFrom-Json -InputObject $ConfigJson -ErrorAction Stop
        if ($ParsedConfig -isnot [System.Management.Automation.PSCustomObject]) {
            throw "The top-level JSON value must be an object."
        }
        $ScriptConfig = ConvertTo-ConfigHashtable -Object $ParsedConfig
    }
    catch {
        throw "Unable to read valid JSON configuration from '$ConfigPath': $($_.Exception.Message)"
    }
}
$ScriptConfig = Merge-DefaultConfig -Config $ScriptConfig

if ($RestoreDefaultConfig) {
    if ($PSCmdlet.ShouldProcess($ConfigPath, "Restore default configuration")) {
        Save-Config -Config $DefaultConfig
        Write-Log "[INFO] Restored default configuration to '$ConfigPath'."
    }
    return
}

if ($AddPersistAccountToGroup) {
    foreach ($Entry in $AddPersistAccountToGroup) {
        foreach ($Group in $Entry.Keys) {
            if (-not $ScriptConfig.Contains($Group)) {
                $ScriptConfig[$Group] = @()
            }
            foreach ($Principal in @($Entry[$Group])) {
                if ([string]::IsNullOrWhiteSpace([string]$Principal)) {
                    throw "Persistent principal names cannot be empty for group '$Group'."
                }
                if ($ScriptConfig[$Group] -notcontains $Principal) {
                    $ScriptConfig[$Group] += [string]$Principal
                }
            }
        }
    }

    if ($PSCmdlet.ShouldProcess($ConfigPath, "Add persistent principals to configuration")) {
        Save-Config -Config $ScriptConfig
        Write-Log "[INFO] Exported updated configuration to '$ConfigPath'."
    }
    return
}

$LiveCheckData = [ordered]@{}
$ConfigData = [ordered]@{}
$ConfigResolutionErrors = @()
foreach ($ConfigGroup in $ScriptConfig.Keys) {
    try {
        $TargetGroup = Get-ADGroup -Identity $ConfigGroup -Server $Server -Properties Members -ErrorAction Stop
    }
    catch [Microsoft.ActiveDirectory.Management.ADIdentityNotFoundException] {
        Write-Warning "Configured group '$ConfigGroup' was not found on '$($DomainLookup.DnsRoot)' and was skipped."
        Write-Log "[WARN] Configured group '$ConfigGroup' was not found and was skipped."
        continue
    }

    $LiveMembers = @()
    foreach ($MemberDN in @($TargetGroup.Members)) {
        $LiveMembers += Get-ADObject -Identity $MemberDN -Server $LookupServer -Properties objectClass, objectSid, sAMAccountName, userPrincipalName
    }
    $LiveCheckData[$TargetGroup.DistinguishedName] = $LiveMembers

    $ExpectedMembers = @()
    foreach ($ConfiguredPrincipal in @($ScriptConfig[$ConfigGroup])) {
        $MemberLookup = switch ($ConfiguredPrincipal) {
            "Administrator" { Get-ADUser -Filter "objectSid -eq '$AdminSid'" -Server $Server -ErrorAction SilentlyContinue }
            "Guest" { Get-ADUser -Filter "objectSid -eq '$GuestSid'" -Server $Server -ErrorAction SilentlyContinue }
            default {
                $EscapedPrincipal = InvokeEscapeLdapFilterValue -Value $ConfiguredPrincipal
                Get-ADObject -LDAPFilter "(&(|(objectClass=user)(objectClass=computer)(objectClass=group)(objectClass=msDS-GroupManagedServiceAccount))(|(sAMAccountName=$EscapedPrincipal)(userPrincipalName=$EscapedPrincipal)(name=$EscapedPrincipal)))" -Server $LookupServer -Properties objectClass, objectSid, sAMAccountName, userPrincipalName
            }
        }

        $MemberMatches = @($MemberLookup)
        if ($MemberMatches.Count -eq 0) {
            Write-Warning "Configured principal '$ConfiguredPrincipal' for '$ConfigGroup' was not found."
            Write-Log "[WARN] Configured principal '$ConfiguredPrincipal' for '$ConfigGroup' was not found."
            $ConfigResolutionErrors += "'$ConfiguredPrincipal' for '$ConfigGroup' was not found"
        }
        elseif ($MemberMatches.Count -gt 1) {
            Write-Warning "Configured principal '$ConfiguredPrincipal' for '$ConfigGroup' is ambiguous and was skipped."
            Write-Log "[WARN] Configured principal '$ConfiguredPrincipal' for '$ConfigGroup' is ambiguous and was skipped."
            $ConfigResolutionErrors += "'$ConfiguredPrincipal' for '$ConfigGroup' is ambiguous"
        }
        else {
            $ExpectedMembers += $MemberMatches[0]
        }
    }
    $ConfigData[$TargetGroup.DistinguishedName] = $ExpectedMembers
}

if ($ImportFromDomain) {
    $ImportedConfig = [ordered]@{}
    foreach ($GroupDN in $LiveCheckData.Keys) {
        $Group = Get-ADGroup -Identity $GroupDN -Server $Server -Properties sAMAccountName
        $ImportedConfig[$Group.sAMAccountName] = @()
        foreach ($Member in @($LiveCheckData[$GroupDN])) {
            $PrincipalName = if ($Member.objectSid.Value -eq $AdminSid) {
                "Administrator"
            } elseif ($Member.objectSid.Value -eq $GuestSid) {
                "Guest"
            } elseif ($Member.sAMAccountName) {
                $Member.sAMAccountName
            } else {
                $Member.Name
            }
            $ImportedConfig[$Group.sAMAccountName] += $PrincipalName
        }
    }
    $ImportedConfig = Merge-DefaultConfig -Config $ImportedConfig

    if ($PSCmdlet.ShouldProcess($ConfigPath, "Import current group memberships into configuration")) {
        Save-Config -Config $ImportedConfig
        Write-Log "[WARN] Imported live memberships. Review '$ConfigPath' before using -Execute."
        Write-Warning "Imported live memberships to '$ConfigPath'. Review the file before using -Execute."
    }
    return
}

if ($ExportConfig) {
    if ($PSCmdlet.ShouldProcess($ConfigPath, "Export configuration")) {
        Save-Config -Config $ScriptConfig
        Write-Log "[INFO] Exported configuration to '$ConfigPath'."
    }
    return
}

if ($Execute -and $ConfigResolutionErrors.Count -gt 0) {
    throw "Execution stopped because configured principals did not resolve uniquely: $($ConfigResolutionErrors -join '; ')."
}

$RemovePlan = [ordered]@{}
foreach ($GroupDN in $LiveCheckData.Keys) {
    $ExpectedDNs = @($ConfigData[$GroupDN] | ForEach-Object DistinguishedName)
    $UnexpectedMembers = @($LiveCheckData[$GroupDN] | Where-Object {
            $ExpectedDNs -notcontains $_.DistinguishedName
        })

    if ($UnexpectedMembers.Count -gt 0) {
        $RemovePlan[$GroupDN] = $UnexpectedMembers
    }
}

foreach ($GroupDN in $RemovePlan.Keys) {
    $Group = Get-ADGroup -Identity $GroupDN -Server $Server
    Write-Log "[INFO] $($Group.sAMAccountName) in '$($DomainLookup.DnsRoot)' contains unexpected members:"
    foreach ($Member in $RemovePlan[$GroupDN]) {
        $Message = if ($Execute) { "[REMOVE] $($Member.DistinguishedName)" } else { "[AUDIT] $($Member.DistinguishedName)" }
        if ($InteractiveMode -or $VerbosePreference -ne "SilentlyContinue") {
            Write-Host $Message
        }
        Write-Log $Message
    }
}

if (-not $ConfigIsPresent) {
    Write-Warning "No groups were changed because '$ConfigPath' does not exist. Run -ExportConfig and review the generated file first."
    return
}

foreach ($GroupDN in $RemovePlan.Keys) {
    foreach ($Member in $RemovePlan[$GroupDN]) {
        try {
            if ($Execute -and $PSCmdlet.ShouldProcess($Member.DistinguishedName, "Remove from $GroupDN")) {
                Remove-ADGroupMember -Identity $GroupDN -Members $Member.DistinguishedName -Server $Server -Confirm:$false
                Write-Log "[INFO] Removed '$($Member.DistinguishedName)' from '$GroupDN'."
            }
        }
        catch {
            Write-Log "[ERROR] Failed to remove '$($Member.DistinguishedName)' from '$GroupDN': $($_.Exception.Message)"
            throw
        }
    }
}
