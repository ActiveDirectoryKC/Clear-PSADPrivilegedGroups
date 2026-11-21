# Deployment

Run the setup scripts on an approved privileged management server with
ActiveDirectory and ScheduledTasks modules available.

## 1. Create identity and groups

Provide the OU distinguished names used by the target organization:

```powershell
.\Setup\1_Clear-PSADPrivilegedGroups_CreateGroupsAndGmsa.ps1 `
    -DomainLocalGroupOU "OU=Domain Local Groups,DC=example,DC=com" `
    -GlobalGroupOU "OU=Global Groups,DC=example,DC=com" `
    -ServiceAccountOU "OU=Managed Service Accounts,DC=example,DC=com"
```

Optional parameters allow the organization to set `-GmsaName`,
`-DomainLocalGroupName`, `-GlobalGroupName`, `-GroupNameSuffix`,
`-Server`, `-TaskComputer`, `-AdministratorGroupIdentity`, and
`-ManagedPasswordIntervalInDays`.

The script creates a gMSA, nests the computer-access global group in a
domain-local password-retrieval group. It does not grant privileged group
management by default. If explicitly required by the organization, pass the
approved delegated group (preferably not a highly privileged built-in group)
with `-AdministratorGroupIdentity`. Confirm the delegation grants only the
permissions needed to modify member attributes on the configured groups.

The gMSA is created or updated with AES128 and AES256 as its Kerberos
encryption types. New gMSAs use a managed-password interval of seven days by
default, configurable from 1 through 30 days. Active Directory treats the
managed-password interval as read-only after creation. If an existing gMSA has
a different interval, setup stops and that account must be recreated or
migrated through a controlled change. The target domain must already contain an
active KDS root key, and the scheduled task must be tested after applying these
settings.

## 2. Install and configure

Place `Clear-PSADPrivilegedGroups.ps1` in a protected path and generate the
configuration:

```powershell
.\Clear-PSADPrivilegedGroups.ps1 -ExportConfig
```

Review the JSON file. Run an audit and inspect the logs before scheduling
`-Execute`. If the setup gMSA was added to `-AdministratorGroupIdentity` and
that group is present in the purge configuration, add the exact gMSA name as
an approved member of that group. Verify the resulting audit contains no
removal plan for the gMSA before enabling scheduled `-Execute` runs. Execution
now stops before removals when any configured principal is missing or
ambiguous; correct and re-audit the configuration before retrying.

## 3. Create the task

```powershell
.\Setup\2_Clear-PSADPrivilegedGroups_CreateScheduledTask.ps1 `
    -ScriptPath "C:\Scripts\Clear-PSADPrivilegedGroups\Clear-PSADPrivilegedGroups.ps1"
```

Use `-WhatIf` on the setup scripts to preview supported changes. Validate the
task's action, triggers, gMSA account, execution permissions, and log
destination in Task Scheduler.

## Rollback

Disable or remove the scheduled task. Remove the gMSA from the exact group
passed as `-AdministratorGroupIdentity`; if the built-in Administrators group
was used, remove it from that group. Restore unintended memberships with
`Add-ADGroupMember`. Use the script's logs to identify each removal. Revoke
unneeded password-retrieval access and remove task-specific trust groups only
after confirming that no remaining deployment depends on them.
