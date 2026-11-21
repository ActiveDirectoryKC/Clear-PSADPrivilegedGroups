<#
    .SYNOPSIS 
    Clears privileged group members while retaining specified persistent members.

    .DESCRIPTION 
    Clears privileged group members while retaining specified persistent members.
    Excludes builtin memberships by default. Can be extended via config. 

    .PARAMETER Execute
    [switch] Specifies the script should disable/delete inactive accounts based on the defined thresholds
    ParameterSet: Run

    .PARAMETER InteractiveMode
    [switch] Specifies the script will provide output about status and information to the console
    ParameterSet: Run

    .PARAMETER ExportConfig
    [switch] Specifies the script should export config items
    ParameterSet: Config

    .PARAMETER ImportFromDomain
    [switch] Specifies to export the current domain group memberships to config. Prompts for confirmation.
    ParameterSet: Config

    .PARAMETER RestoreDefaultConfig
    [switch] Specifies to export the default config to file. Will confirm. Prompts for confirmation.
    ParameterSet: Config

    .EXAMPLE     
    PS> Clear-CernerPrivilegedGroups.ps1
    Runs the command in audit mode. Script will gather a list of users that need removed from groups and store it in the log. 

    .EXAMPLE  
    PS> Clear-CernerPrivilegedGroups.ps1 -Execute
    Runs the command in execute mode. Script will remove accounts from privileged groups if they aren't listed for exclusion. 

    .EXAMPLE  
    PS> Clear-CernerInactiveAccounts.ps1 -ExportConfig
    Exports the current config to file stored in the same directory as the script. 
    NOTE: All ExportConfig commands overwrite the existing config. No configs are preserved. 

    .EXAMPLE  
    PS> Clear-CernerInactiveAccounts.ps1 -ExportConfig -ImportFromDomain
    Enumerates the default privileged groups, or the privileged groups from the current config, and dumps the list to a new config file. 
    WARNING: You should review the exported config as memberships at the current time are captured. 
    NOTE: All ExportConfig commands overwrite the existing config. No configs are preserved. 

    .LINK 

    .NOTES
    Created By: Tyler Jacobs (tj030393)
    Created On: 11/30/2021
    Version: 0.4.1

    Script Behavior Rules
    1. Default List is always persisted. Period. 
    2. Will not remove users/groups without a dedicated config file present at script run. 
    3. Do not remove users/groups without a dedicated config file (ExportConfig must be called). 

    TODO
    1. Documentation
    3. RemoveFromConfig switch?
    4. Target NonGCs?
#>

[CmdletBinding(DefaultParameterSetName="Run")]
param(
    [Parameter(Mandatory=$false,ParameterSetName="Run",HelpMessage="Specifies to remove accounts from administrative groups")]
    [switch]$Execute,

    [Parameter(Mandatory=$false,ParameterSetName="Run",HelpMessage="Specifies to run the script with console output.")]
    [switch]$InteractiveMode,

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
$LogFile = "$PSScriptRoot\logs\ClearCernerPrivilegedGroups_$(Get-Date -Format "yyyyMMdd").log"
$ScriptConfig = $null
$ConfigIsPresent = $false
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

if( $InteractiveMode )
{
    $OldInformationPreference = $InformationPreference
    $InformationPreference = "Continue"
}

#region Initialize Log File
# Verify the $LogFile directory exists. If not, create it. 
if( !(Test-Path -Path (Split-Path -Path $LogFile -Parent) -ErrorAction Ignore ) )
{
    Try
    {
        $null = New-Item -Path (Split-Path -Path $LogFile -Parent) -ItemType Directory -ErrorAction Stop -Verbose:$VerbosePreference
    }
    Catch
    {
        Write-Error -Message "Failed to create log file '$(Split-Path -Path $LogFile -Parent)' - $($PSItem.Exception.Message)"
        "Failed to create log file '$(Split-Path -Path $LogFile -Parent)' - $($PSItem.Exception.Message)"
        throw $PSItem
    }
}

# Check if we have too many log files...
if( (Get-ChildItem -Path (Split-Path -Path $LogFile -Parent) -Filter "ClearCernerPrivilegedGroups*.log").Count -ge 5 )
{
    # Get the count and sort by LastWriteTime
    $LogFiles = Get-ChildItem -Path (Split-Path -Path $LogFile -Parent) -Filter "ClearCernerPrivilegedGroups*.log" | Sort-Object LastWriteTime

    # If there are more than 5, we remove the oldest. 
    if( $LogFiles.Count -ge 5 )
    {
        Try
        {
            $null = Remove-Item -Path $LogFiles[0].FullName -Confirm:$false -ErrorAction Ignore -Verbose:$VerbosePreference
        }
        Catch
        {
            Write-Error -Message "Failed to remove file '$($LogFiles[0].FullName)' - $($PSItem.Exception.Message)"
            throw $PSItem
        }
    }
}
elseif( !(Test-Path -Path $LogFile -ErrorAction Ignore) ) # If we don't have too many log files and the folder exists, create a new log file. We will append on top of the same file name SHOULD it match. 
{
    Try
    {
        $null = New-Item -Path $LogFile -ItemType File -ErrorAction Stop -Verbose:$VerbosePreference
    }
    Catch
    {
        Write-Error -Message "Failed to create log file '$(Split-Path -Path $LogFile -Parent)' - $($PSItem.Exception.Message)"
        throw $PSItem
    }
}

if( Test-Path -Path $LogFile -ErrorAction Ignore )
{
    # >> is Out-File append. 
    "########################################" >> $LogFile
}

"########################################" >> $LogFile
"" >> $LogFile
"Script Started: $ScriptStartTime" >> $LogFile
"Script Started By: $Env:USERDOMAIN\$ENV:USERNAME" >> $LogFile
"Script Host: $(hostname)" >> $LogFile
"Target Domain: $($DomainObj.DnsRoot)" >> $LogFile
"Script Paramters" >> $LogFile
"$(Out-String -InputObject $PSBoundParameters)" >> $LogFile
"" >> $LogFile
#endregion Initialize Log Files

#region Load the Config
if( Test-Path -Path $ConfigPath )
{ 
    $ScriptConfig = Get-Content -Path $ConfigPath -ErrorAction Ignore | ConvertFrom-Json -ErrorAction Ignore
}

if( !$ScriptConfig )
{
    $ScriptConfig = $DefaultConfig | ConvertFrom-Json -ErrorAction Stop
}
else
{
    $ConfigIsPresent = $true
}
#endregion Load the Config

#region Identify Users to be Removed
Write-Information -MessageData "[INFO] Generating list of privileged users and groups"
"[INFO] Generating list of privileged users and groups" >> $LogFile

# Add the defaults to the ScriptConfig. This prevents cases where the Administrator group is stripped out or a privileged group is not checked.
Write-Information -MessageData "[INFO] Adding DefaultConfig to the ScriptConfig"
"[INFO] Adding DefaultConfig to the ScriptConfig" >> $LogFile
foreach( $DefaultConfigGroup in $DefaultConfig.Keys )
{
    if( !$ScriptConfig.ContainsKey($DefaultConfigGroup) )
    {
        $ScriptConfig.Add( $DefaultConfigGroup, $DefaultConfig.$DefaultConfigGroup )
    }
}

# Clone ScriptConfig into WorkingConfig and resolve the group members.
Write-Information -MessageData "[INFO] Cloning ScriptConfig into LiveCheckData and Resolving Accounts"
"[INFO] Cloning ScriptConfig into LiveCheckData and Resolving Accounts" >> $LogFile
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
                if( $InteractiveMode -or $VerbosePreference )
                {
                    Write-Host -Object "[SKIP] Unable to lookup specified user '$CheckMember' in '$ScriptConfigGroup' - No values returned" -ForegroundColor Magenta
                }
                "[SKIP] Unable to lookup specified user '$CheckMember' in '$ScriptConfigGroup' - No values returned" >> $LogFile
            }
            else
            {
                $CheckGroupMembers.AddRange( $CheckMemberObj -as [System.Array] )
            }
        }
        $ConfigData.Add( $TargetGroup.sAMAccountName,$CheckGroupMembers )
    }
}

Write-Information -MessageData "[INFO] Comparing config data against live domain config"
"[INFO] Comparing config data against live domain config" >> $LogFile
foreach( $ConfigDataGroup in $ConfigData.Keys )
{
    $GroupCompare = (Compare-Object -ReferenceObject $ConfigData.$ConfigDataGroup -DifferenceObject $LiveCheckData.$ConfigDataGroup -IncludeEqual) -as [System.Array]

    if( $GroupCompare.SideIndicator -eq "=>" -or $GroupCompare.SideIndicator -eq "==" )
    {
        if( !$Execute -or ($InteractiveMode -or $VerbosePreference) )
        {
            Write-Host -Object "$ConfigDataGroup in domain $($DomainObj.DnsRoot) contains the following members"
        }
        "[INFO] $ConfigDataGroup in domain $($DomainObj.DnsRoot) contains the following members" >> $LogFile
        foreach( $GroupCompareItem in $GroupCompare )
        {
            if( $GroupCompareItem.SideIndicator -eq '=>' )
            {
                # Ignore GMSAs
                if( $GroupCompareItem.InputObject.objectClass -eq 'msDS-GroupManagedServiceAccount' )
                {
                    if( !$Execute -or ($InteractiveMode -or $VerbosePreference) )
                    {
                        Write-Host -Object "`t[GMSA USER] $($GroupCompareItem.InputObject.DistinguishedName) - Allowed to Persist" -ForegroundColor Gray
                    }
                    "`t[GMSA USER] $($GroupCompareItem.InputObject.DistinguishedName) - Allowed to Persist" >> $LogFile
                }
                # Add the users to the group in the table.
                elseif( $PrivUsersToRemove.$ConfigDataGroup.Values -notcontains $GroupCompareItem.InputObject.DistinguishedName )
                {
                    if( !$Execute -or ($InteractiveMode -or $VerbosePreference) )
                    {
                        Write-Host -Object "`t$($GroupCompareItem.InputObject.DistinguishedName)" -ForegroundColor Yellow
                    }
                    "[INFO] `t$($GroupCompareItem.InputObject.DistinguishedName)" >> $LogFile
    
                    # Add the group to the table of accounts that need removed. 
                    if( !$PrivUsersToRemove.ContainsKey($ConfigDataGroup) )
                    {
                        $PrivUsersToRemove.Add( $ConfigDataGroup, @() )
                    }

                    $PrivUsersToRemove.$ConfigDataGroup += $GroupCompareItem.InputObject.DistinguishedName
                }
            }
            elseif( $GroupCompareItem.SideIndicator -eq "==" )
            {
                if( !$Execute -or ($InteractiveMode -or $VerbosePreference) )
                {
                    Write-Host -Object "`t[PERSISTENT USER] $($GroupCompareItem.InputObject.DistinguishedName)" -ForegroundColor Gray
                }
                "`t[PERSISTENT USER] $($GroupCompareItem.InputObject.DistinguishedName)" >> $LogFile
            }
        }
    }
    else
    {
        "[SKIP] Group '$ConfigDataGroup' in the domain '$($DomainObj.DnsRoot)' is empty." >> $LogFile
    }
}
#endregion Identify Users to be Removed

#region ExportConfig Parameter
Write-Information -MessageData "[INFO] Exporting Config Data to File"
"[INFO] Exporting Config Data to File" >> $LogFile
if( $PSBoundParameters.ContainsKey("ExportConfig") -and $ExportConfig )
{
    # Restore Default Configuration
    if( $RestoreDefaultConfig )
    {
        if( $PSCmdlet.ShouldProcess( "Restore default configuration " ) )
        {
            Write-Output -InputObject "Restored default configuration"
            "[INFO] Restored default configuration" >> $LogFile
            $ScriptConfig = $DefaultConfig | ConvertFrom-Json -ErrorAction Stop
        }
    }
    elseif( $ImportFromDomain )
    {
        if( $PSCmdlet.ShouldProcess( "Restore default configuration " ) )
        {
            Write-Warning -Message "ImportFromDomain may require cleanup afterwards. Please review the config file: $ConfigPath"
            "[WARN] ImportFromDomain may require cleanup afterwards. Please review the config file: $ConfigPath" >> $LogFile
            # Loop through the "Live Data" from the domain.
            foreach( $PrivGroup in $LiveCheckData.Keys )
            {
                # If we don't already have a reference to the group (rare) add it. 
                if( !$ConfigData.ContainsKey($PrivGroup) )
                {
                    $ScriptConfig | Add-Member -MemberType NoteProperty -Name $PrivGroup -Value @()
                    "[INFO] Added '$PrivGroup' to the config" >> $LogFile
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
                        "[INFO] Added '$PrivGroupMemberName' to '$PrivGroup' in the config" >> $LogFile
                    }
                    else
                    {
                        "[SKIP] ScriptConfig for '$PrivGroup' already contains the user '$PrivGroupMemberName' - Skipping" >> $LogFile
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
    "Exported script config to '$ConfigPath'" >> $LogFile
    
    $ScriptConfig | ConvertTo-Json -Depth 2 | Out-File -FilePath $ConfigPath
    return $null # Exit the script.
}
#endregion ExportConfig Parameter

#region Remove Users from Groups
Write-Information -MessageData "[INFO] Processing Accounts to Remove"
"[INFO] Processing Accounts to Remove" >> $LogFile
if( $ConfigIsPresent )
{
    foreach( $TargetPrivGroup in $PrivUsersToRemove.Keys )
    {
        foreach( $TargetPrivGroupMember in $PrivUsersToRemove.$TargetPrivGroup )
        {
            try
            {
                if( $PSBoundParameters.ContainsKey("Execute") -and $Execute )
                {
                    Remove-ADGroupMember -Identity $TargetPrivGroup -Members $TargetPrivGroupMember -Server $DomainController -Verbose:$VerbosePreference -WhatIf:$WhatIfPreference -Confirm:$false
                    if( $InteractiveMode -or $VerbosePreference )
                    {
                        Write-Information -MessageData "Removed '$TargetPrivGroupMember' from '$TargetPrivGroup'"
                    }
                    "[INFO] Removed '$TargetPrivGroupMember' from '$TargetPrivGroup'" >> $LogFile
                }
                else
                {
                    Write-Information -MessageData "[WHATIF] Removed '$TargetPrivGroupMember' from '$TargetPrivGroup'"
                    "[WHATIF] Removed '$TargetPrivGroupMember' from '$TargetPrivGroup'" >> $LogFile
                }
            }
            catch
            {
                Write-Error -Message "Failed to remove '$TargetPrivGroupMember' from group '$TargetPrivGroup'"
                "[ERROR] Failed to remove '$TargetPrivGroupMember' from group '$TargetPrivGroup'" >> $LogFile
                "===== ERROR INFORMATION =====" >> $LogFile
                ($PSItem | Out-String) >> $LogFile
                throw $PSItem
            }
        }
    }
}
else
{
    Write-Warning -Object "No groups removed - Config file not present"
    Write-Host -Object "Run the '.\Clear-CernerPrivilegedGroups -ExportConfig' command to generate a default config file - You should customize this file before continuing!" -ForegroundColor Cyan
}
#endregion Remove Users from Groups

# Reset the Information Preference
if( $InteractiveMode )
{
    $InformationPreference = $OldInformationPreference
}