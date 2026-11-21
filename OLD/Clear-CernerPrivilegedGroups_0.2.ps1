using namespace System.Management.Automation

<#
    1. Default Import will parse {Administrator} and {Guest} otherwise they are parsed out in the config. 
#>

$DefaultPersistentAdminisTable = @{
    "Administrators" = @(
        "Domain Admins",
        "Enterprise Admins",
        "{Administrator}"
    )
    "Domain Admins" = @(
        "{Administrator}"
    )
    "Enterprise Admins" = @(
        "{Administrator}"
    )
    "Schema Admins" = @()
    "Account Operators" = @()
    "Backup Operators" = @()
    "Print Operators" = @()
    "Replicator" = @()
    "Server Operators" = @()

    # RODC Replication Groups
    "Allowed RODC Password Replication Group" = @()

    # Certificate Groups
    "Cryptographic Operators" = @()
    "Certificate Service DCOM Access" = @()

    # Other
    "Debugger Users" = @()
    "DnsAdmins" = @()
    "Guests" = @( "{Guest}","Domain Guests" )
    "Incoming Forest Trust Builders" = @()
    
}

$DomainObj = Get-ADDomain -Current LocalComputer
$DomainName = $DomainObj.DnsRoot
$DomainDN = $DomainObj.DistinguishedName

function Import-CernerPersistentAdminsConfig 
{
    param(
        [Parameter(Mandatory=$false)]
        [AllowNull()]
        [string]$ConfigPath = "C:\scripts\PersistentAdminsConfig.json"
    )

    if( !$ConfigPath )
    {
        $ConfigPath = "C:\scripts\PersistentAdminsConfig.json"
    }

    try 
    {
        if( !(Test-Path -Path $ConfigPath -ErrorAction Ignore) )
        {
            Write-Information -MessageData "Loading Default Table"
            $script:PersistentAdminsConfig = [pscustomobject]$DefaultPersistentAdminisTable
        }
        else
        {
            Write-Information -MessageData "Loading $ConfigPath"
            $script:PersistentAdminsConfig = Get-Content -Path $ConfigPath -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        }
    }
    catch 
    {
        Write-Error -Message "Failed to import Persistent Admins Configuration -$($PSItem.Exception.Message)"
        throw $PSItem
    }

    # Parse Administrators and Guests
    foreach( $AdminGroup in $script:PersistentAdminsConfig.psobject.Properties.Name )
    {
        if( ($script:PersistentAdminsConfig.$AdminGroup).IndexOf( "{Administrator}" ) -ge 0 )
        {
            $GroupMemberIndex = ($script:PersistentAdminsConfig.$AdminGroup).IndexOf( "{Administrator}" )
            ($script:PersistentAdminsConfig.$AdminGroup)[$GroupMemberIndex] = (Get-ADUser -Identity "$($DomainObj.DomainSID)-500" -ErrorAction Stop).samAccountName
        }
        elseif( ($script:PersistentAdminsConfig.$AdminGroup).IndexOf( "{Guest}" ) -ge 0 )
        {
            $GroupMemberIndex = ($script:PersistentAdminsConfig.$AdminGroup).IndexOf( "{Guest}" )
            ($script:PersistentAdminsConfig.$AdminGroup)[$GroupMemberIndex] = (Get-ADUser -Identity "$($DomainObj.DomainSID)-501" -ErrorAction Stop).samAccountName
        }
    }
}

function Export-CernerPersistentAdminsConfig
{
    param(
        [Parameter(Mandatory=$false)]
        [string]$FilePath = "C:\scripts\PersistentAdminsConfig.json",
        [switch]$NoClobber
    )

    if( !$script:PersistentAdminsConfig )
    {
        throw [System.InvalidOperationException]::new("Cannot export Persistent Admin Configuration if it hasn't been loaded - Please run 'Import-CernerPersistentAdminsConfig' first")
    }
    else
    {
        ## TODO: Need to serialize "Administrator" and "Guest" as {Administrator} and {Guest}

        foreach( $AdminGroup in $script:PersistentAdminsConfig.psobject.Properties.Name )
        {
            foreach( $PersistentGroup in $script:PersistentAdminsConfig.$AdminGroup )
            {
                $GroupIndex = ($script:PersistentAdminsConfig.$AdminGroup).IndexOf( $PersistentGroup )
                Get-ADObject -Identity $
            }
        }

        $SerializedConfig = ConvertTo-Json -InputObject $script:PersistentAdminsConfig -Depth 3 -ErrorAction Stop
        Out-File -InputObject $SerializedConfig -FilePath $FilePath -NoClobber:$NoClobber
        Write-Output -InputObject "Persistent Admin Config exported to $FilePath"
    }
}

function Set-CernerPersistentAdmin
{
    Param(
        [Parameter(Mandatory=$true,ParameterSetName="Add")]
        [HashTable]$Add,

        [Parameter(Mandatory=$true,ParameterSetName="Remove")]
        [HashTable]$Remove,

        [Parameter(Mandatory=$false,ParameterSetName="Remove")]
        [switch]$RemoveAdminGroup,

        [Parameter(Mandatory=$true,ParameterSetName="Replace")]
        [HashTable]$Replace,

        [Parameter(Mandatory=$false)]
        [switch]$SkipSave
    )

    if( !$script:PersistentAdminsConfig )
    {
        throw [System.InvalidOperationException]::new("Cannot export Persistent Admin Configuration if it hasn't been loaded - Please run 'Import-CernerPersistentAdminsConfig' first")
    }

    if( $PSBoundParameters.ContainsKey("Remove") )
    {
        foreach( $RemoveKey in $Remove.Keys )
        {
            if( $script:PersistentAdminsConfig.psobject.Properties.Name -contains $RemoveKey )
            {
                if( $Remove.$RemoveKey.Values )
                {
                    foreach( $RemoveValue in $Remove.$RemoveKey )
                    {
                        Write-Information -MessageData "Removing from '$RemoveKey' in config: $RemoveValue"
                        $script:PersistentAdminsConfig.$RemoveKey = ($script:PersistentAdminsConfig.$RemoveKey).Where({ $PSItem -ne $RemoveValue })
                    }
                }
                else
                {
                    if( $PSBoundParameters.ContainsKey("RemoveAdminGroup") -and $RemoveAdminGroup )
                    {
                        Write-Information -MessageData "Removing '$RemoveKey' from config"
                        $script:PersistentAdminsConfig.psobject.Properties.Remove( $RemoveKey )
                    }
                    else
                    {
                        Write-Information -MessageData "Removing values from '$RemoveKey' in config"
                        $script:PersistentAdminsConfig.$RemoveKey = @()
                    }
                }
            }
            else
            {
                Write-Warning -Message "No group in the config that matches '$RemoveKey'"
            }
        }
    }

    if( $PSBoundParameters.ContainsKey("Add") )
    {
        foreach( $AddKey in $Add.Keys )
        {
            if( !(Get-ADGroup -Filter "Name -eq '$AddKey'" -ErrorAction Stop) )
            {
                throw "Unable to locate a group in the domain named '$AddKey'"
            }

            if( $script:PersistentAdminsConfig.psobject.Properties.Name -contains $AddKey )
            {
                foreach( $AddValue in $Add.$AddKey )
                {
                    if( $script:PersistentAdminsConfig.$AddKey -notcontains $AddValue )
                    {
                        Write-Information -MessageData "Adding persistent users '$AddKey' to config: $AddValue"
                        $script:PersistentAdminsConfig.$AddKey += $AddValue
                    } 
                }
            }
            else
            {
                Write-Information -MessageData "Adding group to persistent list in config '$AddKey'"
                $script:PersistentAdminsConfig.psobject.Properties.Add( [PSNoteProperty]::new($AddKey,$Add.$AddKey) )
            }
        }
    }

    if( $PSBoundParameters.ContainsKey("Replace") )
    {
        foreach( $ReplaceKey in $Replace.Keys )
        {

            if( $script:PersistentAdminsConfig.psobject.Properties.Name -contains $ReplaceKey )
            {
                foreach( $ReplaceValue in $Replace.$ReplaceKey )
                {
                    Write-Information -MessageData "Replacing persistent users '$AddKey' to config: $AddValue"
                    $script:PersistentAdminsConfig.$ReplaceKey += $ReplaceValue
                }
            }
            else
            {
                Write-Warning -Message "No group in the config that matches '$RemoveKey' - Use -Add instead to create the entry"
            }
        }
    }

    if( !$SkipSave )
    {
        Export-CernerPersistentAdminsConfig
    }
}


function Clear-CernerPrivilegedAdmins
{
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory=$false)]
        [string]$ConfigPath = "C:\scripts\PersistentAdminsConfig.json"
    )

    if( !$script:PersistentAdminsConfig )
    {
        Import-CernerPersistentAdminsConfig -ConfigPath $ConfigPath
    }

    foreach( $AdminGroup in $script:PersistentAdminsConfig.psobject.Properties.Name )
    {
        $SidMatchString = "S-1-5-21-\d+-\d+\-\d+\-\d+"
        $PersistentMembers = [string[]]($script:PersistentAdminsConfig.$AdminGroup)
        $CurrentMembers = (Get-ADObject -LDAPFilter "(&(cn=$AdminGroup)(objectCategory=group))" -Properties member).member

        foreach( $CurrentMember in $CurrentMembers )
        {
            [string]$ResolvedMember = ""

            $CurrentMemberObj = (Get-ADObject -Identity $CurrentMember -Properties SamAccountName)

            #region Resolve Foreign Principals to the NTAccount
            if( $CurrentMemberObj.DistinguishedName -like "*CN=ForeignSecurityPrincipals,$DomainDN" )
            {
                # This will be Domain\Account
                $ResolvedMember = ([System.Security.Principal.SecurityIdentifier]::new($CurrentMemberObj.Name)).Translate([System.Security.Principal.NTAccount]).Value
            }
            else
            {
                $ResolvedMember = $CurrentMemberObj.SamAccountName
            }

            if( $PersistentMembers -notcontains $ResolvedMember )
            {
                if ($PSCmdlet.ShouldProcess("'$ResolvedMember' from $AdminGroup in $DomainName", "Removing")) 
                {
                    Write-Warning -Message "Removing '$ResolvedMember' from $AdminGroup in $DomainName"
                } 
            }
            else
            {
                Write-Information -MessageData "Ignoring '$ResolvedMember' in $AdminGroup in $DomainName - User is listed as a persistent user"
            }
        }
    }
}

#Export-ModuleMember -Function Clear-CernerPrivilegedAdmins,Import-CernerPersistentAdminsConfig,Export-CernerPersistentAdminsConfig

Import-CernerPersistentAdminsConfig 
#Clear-CernerPrivilegedAdmins
#Set-CernerPersistentAdmin -Add @{ "DnsAdmins" = @("Administrators","Guests"); "Print Operators" = @("Guests") }
Set-CernerPersistentAdmin -Add @{ "DnsAdmins" = @("Administrators","Guests"); "Print Operators" = @("Guests") }
Set-CernerPersistentAdmin -Add @{ "DnsAdmins" = @("Domain Admins") }
Set-CernerPersistentAdmin -Remove @{ "DnsAdmins" = @("Domain Admins") }
Set-CernerPersistentAdmin -Remove @{ "Print Operators" = @() }
Set-CernerPersistentAdmin -Add @{ "TestGroup" = @( "Domain Admins" ) }
Set-CernerPersistentAdmin -Remove @{ "TestGroup" = @() } -RemoveAdminGroup
#Export-CernerPersistentAdminsConfig
