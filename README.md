# Clear-PSADPrivilegedGroups

Audits or removes direct members from configured privileged Active Directory
groups while retaining explicitly approved persistent principals. It is intended
for Tier 0 and AdminSDHolder-protected groups, not ordinary application or
server-local groups.

The built-in configuration targets Tier 0 groups, AdminSDHolder-protected
groups, and additional privileged groups listed in `$DefaultConfig`, including
Domain Admins, Enterprise Admins, Schema Admins, Administrators, Account
Operators, Backup Operators, Server Operators, Certificate Service DCOM
Access, and DnsAdmins. Not every configured privileged group is protected by
AdminSDHolder. Additional Tier 0 groups can be added to the reviewed
`PersistentAdminsConfig.json` file.

The script never removes members unless:

1. `-Execute` is supplied.
2. `PersistentAdminsConfig.json` exists and has been reviewed.
3. The principal is not approved by the effective configuration.

Group managed service accounts are evaluated like every other principal and are
retained only when explicitly approved by the effective configuration.

## Requirements

- Windows PowerShell 5.1 or later
- The Active Directory PowerShell module
- The ScheduledTasks module on the scheduled-task host
- An approved Tier 0 management server with access to a readable/writable
  domain controller
- A healthy Active Directory KDS root key for gMSA password generation
- A protected service-account OU and separate protected OUs for the
  password-retrieval groups
- A reviewed `PersistentAdminsConfig.json` containing the approved direct
  members for every monitored Tier 0 group
- Permission to read the target groups and their members for audit mode
- Permission to add and remove members from every configured group for
  execution mode; use AdminSDHolder delegation for protected groups and a
  separate narrowly scoped delegation for each managed unprotected group
- A scheduled-task computer authorized through the password-retrieval group
  path to retrieve the gMSA managed password
- Local Administrator rights on the task host when registering the scheduled
  task
- Read/execute access for the task identity to the installed script and read
  access to `PersistentAdminsConfig.json`
- Write/modify permission for the task identity only on the script's `logs`
  directory

### AdminSDHolder delegation

AdminSDHolder-protected group objects receive a security descriptor copied
from `CN=AdminSDHolder,CN=System,<domain DN>` by SDProp. Delegating directly on a
protected group is temporary because that ACL is replaced during SDProp
processing.

Delegate the scheduled gMSA or, preferably, a dedicated delegation group
containing that gMSA the least-privilege `Read Members` and `Write Members`
rights over the protected Tier 0 groups through the **AdminSDHolder
container**. This delegation group is separate from the password-retrieval
group created for the gMSA. Do not grant Full Control, Write Owner, Write
DACL, GenericAll, or broad Group permissions.

After editing AdminSDHolder, wait for SDProp to apply the descriptor (or run the
approved administrative SDProp refresh procedure), then verify the resulting
effective rights on every target group before enabling `-Execute`. The setup
script can add the gMSA to `-AdministratorGroupIdentity`, but that only
establishes membership; it does **not** grant or validate the AdminSDHolder
delegation.

The AdminSDHolder descriptor applies to every SDProp-protected object, not only
the groups in `$DefaultConfig` or the current JSON configuration. Review the
delegation group membership and its effective access across the protected
object population before enabling execution. For configured groups not
protected by AdminSDHolder, grant a separate, least-privilege direct
delegation on only that group.

## Configuration

Create the initial file:

```powershell
.\Clear-PSADPrivilegedGroups.ps1 -ExportConfig
```

Review `PersistentAdminsConfig.json` before execution. The file is merged with
built-in defaults at runtime, so standard privileged groups and baseline
members cannot be omitted by editing the JSON file.

Add a persistent principal:

```powershell
.\Clear-PSADPrivilegedGroups.ps1 -ExportConfig `
    -AddPersistAccountToGroup @{ "DnsAdmins" = @("svc-dns-admin") }
```

Replace the file with memberships currently present in the configured groups:

```powershell
.\Clear-PSADPrivilegedGroups.ps1 -ExportConfig -ImportFromDomain
```

`-ImportFromDomain` captures the current state. Review the resulting file before
using `-Execute`.

See [CONFIG_HOWTO.md](CONFIG_HOWTO.md) for the complete configuration reference.

## Audit and execution

Audit without changing Active Directory:

```powershell
.\Clear-PSADPrivilegedGroups.ps1
```

Perform the reviewed removals:

```powershell
.\Clear-PSADPrivilegedGroups.ps1 -Execute
```

Execution stops before planning removals when any configured persistent
principal is missing or ambiguous. Correct the configuration and audit it
again before retrying.

Use `-Server` to select a specific domain controller and `-ConfigPath` to use a
configuration stored outside the script directory.

## Automated deployment

The setup scripts require organization-specific OU distinguished names and
derive group names from the supplied gMSA name and domain NetBIOS name. Review
the resulting names and permissions before running them. Existing trust groups
are accepted only in the configured direct-parent OU, with the expected scope
and no unexpected direct members. Existing gMSAs must be in the configured
service-account OU. Setup applies AES128/AES256 Kerberos encryption and a
seven-day managed-password interval for new gMSAs by default; the interval can
be changed with `-ManagedPasswordIntervalInDays` from 1 through 30 days.
Existing gMSAs must already have the requested interval because Active
Directory makes the interval read-only after creation; setup stops otherwise.

1. Run `Setup\1_Clear-PSADPrivilegedGroups_CreateGroupsAndGmsa.ps1`.
2. Copy the main script to the intended scheduled-task host.
3. Apply and verify the least-privilege AdminSDHolder delegation described
   above for every protected Tier 0 group that will be managed.
4. Generate and review the configuration on that host.
5. If the setup gMSA was added to `-AdministratorGroupIdentity` and that group
   is monitored by the purge, add the exact gMSA name as an approved member of
   that group before scheduling `-Execute`.
6. Run `Setup\2_Clear-PSADPrivilegedGroups_CreateScheduledTask.ps1` with the
   installed script path.

See [Setup/DEPLOYMENT.md](Setup/DEPLOYMENT.md) for parameters and operational
guidance.

## Operational notes

- Logs are written to `logs\ClearPSADPrivilegedGroups_yyyyMMdd.log`.
- Only the four newest daily log files are retained.
- Group names are resolved by Active Directory identity, not by domain name or
  organization-specific hard coding.
- Removal operations target direct members by distinguished name to avoid
  ambiguous display-name lookups.

## AI Disclosure
- The original version of the script was 100% human written.
- Updates to bring it up today have involved working with Claude and GitHub Copilot.
- Any "full" releases will have been tested and manually reviewed before release is finalized. 
