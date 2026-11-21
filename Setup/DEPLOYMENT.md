# Deployment

Run the setup scripts on an approved privileged management server with
ActiveDirectory and ScheduledTasks modules available.

## Prerequisites

- Use an approved Tier 0 management server and a domain controller reachable by
  the Active Directory module.
- Confirm an active KDS root key exists before creating the gMSA.
- Create protected OUs for the gMSA and password-retrieval groups. Their ACLs
  must prevent lower-tier administrators from modifying the trust path.
- Prepare a reviewed list of every monitored Tier 0 or privileged group and its
  approved direct members. Identify separately which groups are protected by
  AdminSDHolder and which require direct per-group delegation.
- Delegate a dedicated group containing the scheduled gMSA **Read Members** and
  **Write Members** on `CN=AdminSDHolder,CN=System,<domain DN>`. Keep this
  delegation group separate from the gMSA password-retrieval groups. SDProp
  copies that descriptor to AdminSDHolder-protected Tier 0 groups; direct
  delegation on a protected group is replaced by SDProp and is not durable.
- Do not grant Full Control, Write Owner, Write DACL, or GenericAll. Verify the
  effective rights on each target group after SDProp processing. The
  AdminSDHolder descriptor affects every SDProp-protected object, not only the
  groups in this project's configuration; review that broader blast radius
  before enabling the task.
- Grant separate, narrowly scoped Read Members/Write Members delegation on
  each configured group that is not protected by AdminSDHolder.
- Grant the task identity read/execute access to the script and read access to
  the JSON configuration, plus write/modify access only to the log directory.

`-AdministratorGroupIdentity` only adds the gMSA to a group. The setup scripts
do not create or audit the AdminSDHolder ACL.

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
permissions needed to modify member attributes on the configured groups. The
privileged membership permission for AdminSDHolder-protected groups must be
created through the AdminSDHolder ACL and verified after SDProp; membership in
`-AdministratorGroupIdentity` alone is not equivalent to that delegation.

The gMSA is created or updated with AES128 and AES256 as its Kerberos
encryption types. New gMSAs use a managed-password interval of seven days by
default, configurable from 1 through 30 days. Active Directory treats the
managed-password interval as read-only after creation. If an existing gMSA has
a different interval, setup stops and that account must be recreated or
migrated through a controlled change. The target domain must already contain an
active KDS root key, and the scheduled task must be tested after applying these
settings.

## 2. Install and configure

Apply the AdminSDHolder delegation described in the prerequisites and wait for
or initiate the approved SDProp refresh. Place
`Clear-PSADPrivilegedGroups.ps1` in a protected path and generate the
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

Recheck the AdminSDHolder ACL and the effective ACL on every managed Tier 0
group after deployment and during routine access reviews. A protected group
that lacks the delegated Write Members right will cause removal operations to
fail and will be logged by the task. Also verify the task identity's script,
configuration, and log-directory filesystem access.

## Rollback

Disable or remove the scheduled task. Remove the gMSA from the exact group
passed as `-AdministratorGroupIdentity`; if the built-in Administrators group
was used, remove it from that group. Restore unintended memberships with
`Add-ADGroupMember`. Use the script's logs to identify each removal. Revoke
unneeded password-retrieval access and remove task-specific trust groups only
after confirming that no remaining deployment depends on them.
