# Clear-PSADPrivilegedGroups

Audits or removes direct members from configured privileged Active Directory
groups while retaining explicitly approved persistent principals.

The script never removes members unless:

1. `-Execute` is supplied.
2. `PersistentAdminsConfig.json` exists and has been reviewed.
3. The principal is not approved by the effective configuration.

Group managed service accounts are evaluated like every other principal and are
retained only when explicitly approved by the effective configuration.

## Requirements

- Windows PowerShell 5.1 or later
- The Active Directory PowerShell module
- An account with permission to read the target groups
- Permission to remove group members when using `-Execute`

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
3. Generate and review the configuration on that host.
4. If the setup gMSA was added to `-AdministratorGroupIdentity` and that group
   is monitored by the purge, add the exact gMSA name as an approved member of
   that group before scheduling `-Execute`.
5. Run `Setup\2_Clear-PSADPrivilegedGroups_CreateScheduledTask.ps1` with the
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
