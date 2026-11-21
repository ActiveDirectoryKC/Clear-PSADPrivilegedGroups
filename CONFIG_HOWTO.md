# Persistent administrator configuration

`Clear-PSADPrivilegedGroups.ps1` reads `PersistentAdminsConfig.json` from the
script directory unless `-ConfigPath` is supplied.

Each JSON property names an Active Directory group by an identity accepted by
`Get-ADGroup`. Its value is an array of approved sAMAccountName, UPN, display
name, or the special names `Administrator` and `Guest`.

```json
{
  "Administrators": [
    "Domain Admins",
    "Enterprise Admins",
    "Administrator"
  ],
  "DnsAdmins": [
    "svc-dns-admin"
  ]
}
```

`Administrator` and `Guest` resolve by the domain-relative RID instead of by
an organization-specific account rename. Principal display names must uniquely
resolve; ambiguous names are warned about and skipped.

## Effective configuration

The built-in defaults are merged into every run. A JSON file cannot remove a
default group or default persistent principal. Add organization-specific
groups and approved members to the JSON file rather than editing the script.

Direct members implemented as group managed service accounts are evaluated
like every other principal. Add each approved gMSA to the applicable group in
the configuration; unapproved gMSAs are audited or removed according to
`-Execute`.

## Generate a configuration

Create the current effective configuration:

```powershell
.\Clear-PSADPrivilegedGroups.ps1 -ExportConfig
```

Restore only the built-in defaults:

```powershell
.\Clear-PSADPrivilegedGroups.ps1 -ExportConfig -RestoreDefaultConfig
```

Add approved members:

```powershell
.\Clear-PSADPrivilegedGroups.ps1 -ExportConfig `
    -AddPersistAccountToGroup @{
        "DnsAdmins" = @("svc-dns-admin")
        "Custom Privileged Group" = @("svc-custom")
    }
```

If an existing configuration file is present, `-AddPersistAccountToGroup`
preserves its other entries.

## Import the live state

```powershell
.\Clear-PSADPrivilegedGroups.ps1 -ExportConfig -ImportFromDomain
```

This replaces the file with the current direct memberships of all currently
configured groups. Treat the output as a draft: remove any unintended
principals, then audit before enabling scheduled execution.

## Manual editing

Add or modify a property and keep the value as a JSON array. The final property
must not have a trailing comma. Validate the result with:

```powershell
Get-Content .\PersistentAdminsConfig.json -Raw | ConvertFrom-Json
```

Do not place secrets or passwords in the configuration.
