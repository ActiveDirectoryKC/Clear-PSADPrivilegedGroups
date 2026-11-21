<#
    .SYNOPSIS
    Creates the gMSA and groups used to run the privileged-group purge task.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$DomainLocalGroupOU,

    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$GlobalGroupOU,

    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$ServiceAccountOU,

    [Parameter()]
    [ValidatePattern("^[A-Za-z][A-Za-z0-9-]{0,18}$")]
    [string]$GmsaName = "PrivGroupPurge",

    [Parameter()]
    [string]$DomainLocalGroupName,

    [Parameter()]
    [string]$GlobalGroupName,

    [Parameter()]
    [string]$GroupNameSuffix,

    [Parameter()]
    [string]$Server,

    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$TaskComputer = $env:COMPUTERNAME,

    [Parameter()]
    [string]$AdministratorGroupIdentity,

    [Parameter()]
    [ValidateRange(1, 30)]
    [int]$ManagedPasswordIntervalInDays = 7
)

$ErrorActionPreference = "Stop"
Import-Module ActiveDirectory
$KerberosEncryptionType = [Microsoft.ActiveDirectory.Management.ADKerberosEncryptionType](
    [int][Microsoft.ActiveDirectory.Management.ADKerberosEncryptionType]::AES128 -bor
    [int][Microsoft.ActiveDirectory.Management.ADKerberosEncryptionType]::AES256
)

$DomainObject = if ([string]::IsNullOrWhiteSpace($Server)) {
    Get-ADDomain -Current LocalComputer
} else {
    Get-ADDomain -Server $Server
}
if ([string]::IsNullOrWhiteSpace($Server)) {
    $Server = (Get-ADDomainController -Discover -DomainName $DomainObject.DnsRoot).HostName
}

if ([string]::IsNullOrWhiteSpace($GroupNameSuffix)) {
    $GroupNameSuffix = "_" + ($DomainObject.NetBIOSName -replace "[^A-Za-z0-9]", "")
}
if ([string]::IsNullOrWhiteSpace($DomainLocalGroupName)) {
    $DomainLocalGroupName = "dlPrivPwdRead-$GmsaName$GroupNameSuffix"
}
if ([string]::IsNullOrWhiteSpace($GlobalGroupName)) {
    $GlobalGroupName = "gaPrivPwdRead-$GmsaName$GroupNameSuffix"
}

$DomainLocalGroupOUObject = Get-ADOrganizationalUnit -Identity $DomainLocalGroupOU -Server $Server -Properties CanonicalName
$GlobalGroupOUObject = Get-ADOrganizationalUnit -Identity $GlobalGroupOU -Server $Server -Properties CanonicalName
$ServiceAccountOUObject = Get-ADOrganizationalUnit -Identity $ServiceAccountOU -Server $Server -Properties CanonicalName
$TaskComputerObject = Get-ADComputer -Identity $TaskComputer -Server $Server
$DnsHostName = "$GmsaName.$($DomainObject.DnsRoot)"

$Gmsa = Get-ADServiceAccount -Identity $GmsaName -Server $Server `
    -Properties CanonicalName, msDS-ManagedPasswordInterval `
    -ErrorAction SilentlyContinue
if ($Gmsa -and
    $Gmsa.CanonicalName -ne "$($ServiceAccountOUObject.CanonicalName)/$($Gmsa.Name)") {
    throw "Existing gMSA '$($Gmsa.DistinguishedName)' was not in the configured service-account OU."
}
if ($Gmsa -and
    [int]$Gmsa.'msDS-ManagedPasswordInterval' -ne $ManagedPasswordIntervalInDays) {
    throw "Existing gMSA '$($Gmsa.DistinguishedName)' has a $($Gmsa.'msDS-ManagedPasswordInterval')-day managed-password interval. Active Directory only permits this value during creation; recreate or migrate the account before applying a $ManagedPasswordIntervalInDays-day interval."
}

$DomainLocalGroup = Get-ADGroup -Identity $DomainLocalGroupName -Server $Server -Properties CanonicalName, Members `
    -ErrorAction SilentlyContinue
if (-not $DomainLocalGroup -and $PSCmdlet.ShouldProcess($DomainLocalGroupName, "Create domain-local group")) {
    $DomainLocalGroup = New-ADGroup -Name $DomainLocalGroupName -GroupScope DomainLocal `
        -Description "Grants managed-password retrieval for the $GmsaName gMSA." `
        -Path $DomainLocalGroupOU -Server $Server -PassThru
    $DomainLocalGroup = Get-ADGroup -Identity $DomainLocalGroup -Server $Server -Properties CanonicalName, Members
}
if ($DomainLocalGroup -and
    ($DomainLocalGroup.GroupScope -ne "DomainLocal" -or
        $DomainLocalGroup.CanonicalName -ne "$($DomainLocalGroupOUObject.CanonicalName)/$($DomainLocalGroup.Name)")) {
    throw "Existing domain-local group '$($DomainLocalGroup.DistinguishedName)' did not match the required name, scope, and direct parent OU."
}

$GlobalGroup = Get-ADGroup -Identity $GlobalGroupName -Server $Server -Properties CanonicalName, Members `
    -ErrorAction SilentlyContinue
if (-not $GlobalGroup -and $PSCmdlet.ShouldProcess($GlobalGroupName, "Create global group")) {
    $GlobalGroup = New-ADGroup -Name $GlobalGroupName -GroupScope Global `
        -Description "Contains computers allowed to retrieve the $GmsaName gMSA password." `
        -Path $GlobalGroupOU -Server $Server -PassThru
    $GlobalGroup = Get-ADGroup -Identity $GlobalGroup -Server $Server -Properties CanonicalName, Members
}
if ($GlobalGroup -and
    ($GlobalGroup.GroupScope -ne "Global" -or
        $GlobalGroup.CanonicalName -ne "$($GlobalGroupOUObject.CanonicalName)/$($GlobalGroup.Name)")) {
    throw "Existing global group '$($GlobalGroup.DistinguishedName)' did not match the required name, scope, and direct parent OU."
}

if ($DomainLocalGroup -and $GlobalGroup) {
    $UnexpectedDomainLocalMembers = @($DomainLocalGroup.Members |
        Where-Object { $_ -ne $GlobalGroup.DistinguishedName })
    if ($UnexpectedDomainLocalMembers.Count -gt 0) {
        throw "Existing domain-local group '$($DomainLocalGroup.DistinguishedName)' contains unexpected direct members."
    }

    $UnexpectedGlobalMembers = @($GlobalGroup.Members |
        Where-Object { $_ -ne $TaskComputerObject.DistinguishedName })
    if ($UnexpectedGlobalMembers.Count -gt 0) {
        throw "Existing global group '$($GlobalGroup.DistinguishedName)' contains unexpected direct members."
    }
}

if ($DomainLocalGroup -and $GlobalGroup) {
    if ($PSCmdlet.ShouldProcess($DomainLocalGroupName, "Add $GlobalGroupName as a member")) {
        if ($GlobalGroup.DistinguishedName -notin $DomainLocalGroup.Members) {
            Add-ADGroupMember -Identity $DomainLocalGroup -Members $GlobalGroup -Server $Server
        }
    }
    if ($PSCmdlet.ShouldProcess($GlobalGroupName, "Add $($TaskComputerObject.Name) as a member")) {
        if ($TaskComputerObject.DistinguishedName -notin $GlobalGroup.Members) {
            Add-ADGroupMember -Identity $GlobalGroup -Members $TaskComputerObject -Server $Server
        }
    }
}

if (-not $Gmsa -and $DomainLocalGroup -and $PSCmdlet.ShouldProcess($GmsaName, "Create group managed service account")) {
    $Gmsa = New-ADServiceAccount -Name $GmsaName -DnsHostName $DnsHostName -Enabled:$true `
        -Path $ServiceAccountOU -PrincipalsAllowedToRetrieveManagedPassword $DomainLocalGroup `
        -ManagedPasswordIntervalInDays $ManagedPasswordIntervalInDays `
        -KerberosEncryptionType $KerberosEncryptionType `
        -Server $Server -PassThru
    $Gmsa = Get-ADServiceAccount -Identity $Gmsa -Server $Server `
        -Properties CanonicalName, msDS-ManagedPasswordInterval
}
if ($Gmsa -and $DomainLocalGroup) {
    Set-ADServiceAccount -Identity $Gmsa `
        -PrincipalsAllowedToRetrieveManagedPassword $DomainLocalGroup `
        -KerberosEncryptionType $KerberosEncryptionType `
        -Server $Server
}

if ($Gmsa -and -not [string]::IsNullOrWhiteSpace($AdministratorGroupIdentity) -and
    $PSCmdlet.ShouldProcess($AdministratorGroupIdentity, "Add $GmsaName to privileged group")) {
    $AdministratorGroup = Get-ADGroup -Identity $AdministratorGroupIdentity -Server $Server
    $AdministratorGroupMembers = @(Get-ADGroupMember -Identity $AdministratorGroup -Server $Server)
    if ($Gmsa.DistinguishedName -notin $AdministratorGroupMembers.DistinguishedName) {
        Add-ADGroupMember -Identity $AdministratorGroup -Members $Gmsa -Server $Server
    }
}
