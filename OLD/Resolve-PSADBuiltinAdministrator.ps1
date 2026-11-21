function Resolve-PSADBuiltinAdministrator {
    <#
    .SYNOPSIS
    Resolves the built-in Administrator account in an Active Directory domain.
    #>
    [CmdletBinding()]
    param(
        [Parameter()]
        [string]$Domain,

        [Parameter()]
        [string]$Server
    )

    $LookupServer = $Server
    if ([string]::IsNullOrWhiteSpace($LookupServer) -and -not [string]::IsNullOrWhiteSpace($Domain)) {
        $LookupServer = $Domain
    }

    $DomainObject = if ([string]::IsNullOrWhiteSpace($LookupServer)) {
        Get-ADDomain -Current LocalComputer -ErrorAction Stop
    } else {
        Get-ADDomain -Server $LookupServer -ErrorAction Stop
    }

    if ([string]::IsNullOrWhiteSpace($LookupServer)) {
        $LookupServer = (Get-ADDomainController -Discover -DomainName $DomainObject.DnsRoot).HostName
    }

    $AdminSid = "$($DomainObject.DomainSid.Value)-500"
    $AdminAccount = Get-ADUser -Filter "objectSid -eq '$AdminSid'" -Server $LookupServer -ErrorAction Stop
    $AdminAccount.DistinguishedName
}
