<#
    Rules.
    1. Default List is always persisted. Period. 
    2. Will not remove users/groups without a dedicated config file present at script run. 
    3. Process against a nonGC for fastest processing.
    ?4. Should we always exclude gMSAs?
    ?5. RemoveFromConfig switch?

    TODO
    .1. Add confirms to RestoreDeafultConfig and ImportFromDomain
    .2. Do remove section
    3. Interactive Mode
    4. Warning about doing ImportFromDomain needing to be cleaned up manually
    5. Logging
#>
[CmdletBinding(DefaultParameterSetName="Run")]
param(
    [Parameter(Mandatory=$false,ParameterSetName="Run",HelpMessage="Specifies to remove accounts from administrative groups")]
    [switch]$Execute,

    [Parameter(Mandatory=$false,ParameterSetName="Run",HelpMessage="Specifies to run the script with console output.")]
    [switch]$InteractiveMode, ## TODO: Implement

    [Parameter(Mandatory=$false,ParameterSetName="Config",HelpMessage="Specifies to export the confguration.")]
    [switch]$ExportConfig,

    [Parameter(Mandatory=$false,ParameterSetName="Config",HelpMessage="Specifies to export the current domain group memberships to config. Will confirm.")]
    [switch]$ImportFromDomain,

    [Parameter(Mandatory=$false,ParameterSetName="Config",HelpMessage="Specifies to export the default config to file. Will confirm.")]
    [switch]$RestoreDefaultConfig,

    [Parameter(Mandatory=$false,ParameterSetName="Config",HelpMessage="Specifies to add a new account to the specified group. Hashtable ( Group = Users ).")]
    [HashTable[]]$AddPersistAccountToGroup
)

# Domain Info
$DomainObj = Get-ADDomain -Current LocalComputer
$DomainSid = $DomainObj.DomainSid.Value
$DomainController = (Get-ADDomainController -Discover -DomainName $DomainObj.DnsRoot).Hostname[0] ## TODO: Get a Non-GC instead?
$AdminSid = [System.Security.Principal.SecurityIdentifier]::new( "$DomainSid-500" ) 
$GuestSid = [System.Security.Principal.SecurityIdentifier]::new( "$DomainSid-501" ) 
# Variables
$ConfigPath = "$PSScriptRoot\PersistentAdminsConfig.json"
$ScriptConfig = $null
$LiveCheckData = @{}
$ConfigData = @{}
$PrivUsersToRemove = @{}

# Semi-Compressed JSON Data
$DefaultConfig = '{
    "Administrators":  ["Domain Admins","Enterprise Admins","Administrator"],
    "Domain Admins":  ["Administrator"],
    "Enterprise Admins":  ["Administrator"],
    "Schema Admins":  [],
    "Account Operators":  [],
    "Backup Operators":  [],
    "Print Operators":  [],
    "Replicator":  [],
    "Server Operators":  [],
    "Allowed RODC Password Replication Group":  [],
    "Cryptographic Operators":  [],
    "Certificate Service DCOM Access":  [],
    "DnsAdmins":  [],
    "Guests":  ["Guest","Domain Guests"],
    "Incoming Forest Trust Builders":  [],
    "gaPrivElevateADAdmins*": []
}'

#region Load the Config
if( Test-Path -Path $ConfigPath )
{ 
    $ScriptConfig = Get-Content -Path $ConfigPath -ErrorAction Ignore | ConvertFrom-Json -ErrorAction Ignore
}

if( !$ScriptConfig )
{
    $ScriptConfig = $DefaultConfig | ConvertFrom-Json -ErrorAction Stop
}
#endregion Load the Config


#region Identify Users to be Removed
# Add the defaults to the ScriptConfig. This prevents cases where the Administrator group is stripped out or a privileged group is not checked. 
foreach( $DefaultConfigGroup in $DefaultConfig.Keys )
{
    if( !$ScriptConfig.ContainsKey($DefaultConfigGroup) )
    {
        $ScriptConfig.Add( $DefaultConfigGroup, $DefaultConfig.$DefaultConfigGroup )
    }
}

# Clone ScriptConfig into WorkingConfig and resolve the group members.
foreach( $ScriptConfigGroup in $ScriptConfig.psobject.Properties.Name )
{
    $GroupLookupLDAPFilter = "(&(objectClass=group)(sAMAccountName=$ScriptConfigGroup))"
    $TargetGroupList = (Get-ADGroup -LDAPFilter $GroupLookupLDAPFilter -Server $DomainController -Properties sAMAccountName,DistinguishedName,members) -as [System.Array]

    # If we encounter multiple groups that match a name, add all of them to our list. 
    # If this breaks something the solution is to write better lookups. 
    foreach( $TargetGroup in $TargetGroupList )
    {
        $TargetGroupMembers = [System.Collections.Generic.List[object]]::new()
        $CheckGroupMembers = [System.Collections.Generic.List[object]]::new()

        # Resolve members based on live domain 
        foreach( $Member in $TargetGroup.members )
        {
            $TargetGroupMembers.AddRange( (Get-ADObject -Filter "DistinguishedName -eq '$Member'" -Properties Name,sAMAccountName,UserPrincipalName) -as [System.Array] )
        }
        $LiveCheckData.Add( $TargetGroup.sAMAccountName,$TargetGroupMembers )

        # Resolve members based on config
        foreach( $CheckMember in $ScriptConfig.$ScriptConfigGroup )
        {
            switch( $CheckMember )
            {
                "Administrator" { $CheckMemberObj = Get-ADUser -Filter "objectSid -eq '$AdminSid'" }
                "Guest" { $CheckMemberObj = Get-ADUser -Filter "objectSid -eq '$GuestSid'" }
                default { 
                    $CheckMemberLdapFilter = "(&(|(objectClass=user)(objectClass=computer)(objectClass=group))(|(sAMAccountName=$CheckMember)(UserPrincipalName=$CheckMember)(Name=$CheckMember)))"
                    $CheckMemberObj = Get-ADObject -LDAPFilter $CheckMemberLdapFilter
                }
            }

            if( !$CheckMemberObj )
            {
                Write-Host -Object "[SKIP] Unable to lookup specified user '$CheckMember' in '$ScriptConfigGroup' - No values returned" -ForegroundColor Magenta
            }
            else
            {
                $CheckGroupMembers.AddRange( $CheckMemberObj -as [System.Array] )
            }
        }
        $ConfigData.Add( $TargetGroup.sAMAccountName,$CheckGroupMembers )
    }
}

foreach( $ConfigDataGroup in $ConfigData.Keys )
{
    $GroupCompare = (Compare-Object -ReferenceObject $ConfigData.$ConfigDataGroup -DifferenceObject $LiveCheckData.$ConfigDataGroup -IncludeEqual) -as [System.Array]

    if( $GroupCompare.SideIndicator -eq "=>" -or $GroupCompare.SideIndicator -eq "==" )
    {
        Write-Host -Object "$ConfigDataGroup in domain $($DomainObj.DnsRoot) contains the following members"
        foreach( $GroupCompareItem in $GroupCompare )
        {
            if( $GroupCompareItem.SideIndicator -eq '=>' )
            {
                Write-Host -Object "`t$($GroupCompareItem.InputObject.DistinguishedName)" -ForegroundColor Yellow

                # Add the group to the table of accounts that need removed. 
                if( !$PrivUsersToRemove.ContainsKey($ConfigDataGroup) )
                {
                    $PrivUsersToRemove.Add( $ConfigDataGroup, @() )
                }

                # Add the users to the group in the table.
                if( $PrivUsersToRemove.$ConfigDataGroup.Values -notcontains $GroupCompareItem.InputObject.DistinguishedName )
                {
                    $PrivUsersToRemove.$ConfigDataGroup += $GroupCompareItem.InputObject.DistinguishedName
                }
            }
            elseif( $GroupCompareItem.SideIndicator -eq "==" )
            {
                Write-Host -Object "`t$($GroupCompareItem.InputObject.DistinguishedName) -- PERSISTENT USER" -ForegroundColor Gray
            }
        }
    }
    else
    {
        ## TODO: Log it.
    }
}
#endregion Identify Users to be Removed

#region ExportConfig Parameter
if( $PSBoundParameters.ContainsKey("ExportConfig") -and $ExportConfig )
{
    # Restore Default Configuration
    if( $RestoreDefaultConfig )
    {
        if( $PSCmdlet.ShouldProcess( "Restore default configuration " ) )
        {
            Write-Output -InputObject "Restored default configuration"
            $ScriptConfig = $DefaultConfig | ConvertFrom-Json -ErrorAction Stop
        }
    }
    elseif( $ImportFromDomain )
    {
        if( $PSCmdlet.ShouldProcess( "Restore default configuration " ) )
        {
            # Loop through the "Live Data" from the domain.
            foreach( $PrivGroup in $LiveCheckData.Keys )
            {
                # If we don't already have a reference to the group (rare) add it. 
                if( !$ConfigData.ContainsKey($PrivGroup) )
                {
                    $ScriptConfig | Add-Member -MemberType NoteProperty -Name $PrivGroup -Value @()
                }

                # Loop through the members of our Priv Groups from the Live Data. 
                foreach( $PrivGroupMember in $LiveCheckData.$PrivGroup )
                {
                    $PrivGroupMemberName = ""
                    # If it is Admin or Guest, we populate with the "default" values for those. This keeps it domain agnostic. 
                    if( $PrivGrouPMember.objectSid.Value -eq $AdminSid )
                    { 
                        $PrivGroupMemberName = "Administrator"
                    }
                    elseif( $PrivGrouPMember.objectSid.Value -eq $GuestSid )
                    {
                        $PrivGroupMemberName = "Guest"
                    }
                    # Otherwise, Add the sAmAccountName to th e list. 
                    else
                    {
                        $PrivGroupMemberName = $PrivGroupMember.sAMAccountName
                    }

                    if( !$ScriptConfig.$PrivGroup.Contains($PrivGroupMemberName) )
                    {
                        $ScriptConfig.$PrivGroup += $PrivGroupMemberName
                    }
                    else
                    {
                        ## TODO: Log it. 
                    }
                }
            }
        }
    }
    elseif( $AddPersistAccountToGroup )
    {
            # Check for empty keys
        if( $AddPersistAccountToGroup.Keys.Count -lt 1 )
        {
            throw "Cannot add new principals to the config without a group name. Please provide a hash table with the group name as the key."
        }
        
        # Check for empty values
        if( $AddPersistAccountToGroup.Values.Count -lt 1 )
        {
            throw "Cannot add new principals to the config without a prinicpal name. Please provide a hash table with the principal name as the value."
        }

        foreach( $NewGroupKey in $AddPersistAccountToGroup.Keys )
        {
            if( !($NewGroupKey -in $ScriptConfig.PSObject.Properties.Name) )
            {
                $ScriptConfig | Add-Member -Name $NewGroupKey -MemberType NoteProperty -Value @() # Add the values to the config as an Array
            }
            else
            {
                foreach( $NewPersistentAccount in $AddPersistAccountToGroup.$NewGroupKey )
                {
                    if( !$ScriptConfig.$NewGroupKey.Contains($NewPersistentAccount) )
                    {
                        $ScriptConfig.$NewGroupKey += $NewPersistentAccount
                    }
                }
            }
        }
    }

    # Export the config no matter what if the ExportConfig switch is provided.
    Write-Output -InputObject "Exported script config to '$ConfigPath'"
    ## TODO: Logging - "Exported script config to '$ConfigPath'" >> $LogFile
    
    $ScriptConfig | ConvertTo-Json -Depth 2 | Out-File -FilePath $ConfigPath
    return $null # Exit the script.
}
#endregion ExportConfig Parameter

#region Remove Users from Groups
foreach( $TargetPrivGroup in $PrivUsersToRemove.Keys )
{
    foreach( $TargetPrivGroupMember in $TargetPrivGroup )
    {
        try
        {
            if( $PSBoundParameters.ContainsKey("Execute") -and $Execute )
            {
                Remove-ADGroupMember -Identity $TargetPrivGroup -Members $TargetPrivGroupMember -Server $DomainController -Verbose:$VerbosePreference -WhatIf:$WhatIfPreference -Confirm:$false
                Write-Information -MessageData "Removed '$TargetPrivGroupMember' from '$TargetPrivGroup'"
                ## TODO: Log it
            }
            else
            {
                Write-Information -MessageData "[WHATIF] Removed '$TargetPrivGroupMember' from '$TargetPrivGroup'"
                ## TODO: Log it
            }
        }
        catch
        {
            Write-Error -Message "Failed to remove '$TargetPrivGroupMember' from group '$TargetPrivGroup'"
            ## TODO: Error Log
            throw $PSItem
        }
    }
}
#endregion Remove Users from Groups