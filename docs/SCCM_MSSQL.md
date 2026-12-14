# SCCM and SQL Server

Configuration Manager (SCCM / MECM) and SQL Server are two of the most common
ways into Tier Zero that AD data alone does not show: a helpdesk group that is
Full Administrator over All Systems, a site server whose NTLM can be relayed to
the SMS Provider, a SQL service account with a guessable password on the
instance that holds the site database.

CopperHound does not collect SCCM or SQL Server itself. It reads what the
OpenGraph collectors for them produce, and understands it: the relationships are
built-in edge kinds with help text, attack-path costs and their own categories,
and there are findings for the usual problems.

## Loading the data

1. Run an SCCM collector (for example ConfigManBearPig, which also covers the
   site database) and/or a SQL Server collector (for example MSSQLHound).
2. Upload **everything they write**, together with your SharpHound or LDAP
   data: the `sccm_*`, `mssql_*` and `ad_*` files and the `schema_*.json` files.
   AD objects merge with the collected ones by SID, so an SCCM admin group or
   a SQL host is the same node as in the AD data.

The schema files are optional (see [Schema files](#schema-files)). Without them
CopperHound uses its own defaults below.

## What you get

**Attack paths.** The relationships join the AD graph, so path finding, exposure
and the remediation plan see routes such as

```
BOB → MemberOf → HELPDESK → SCCM_IsMappedTo → HELPDESK@PS1
    → SCCM_FullAdministrator → DC1@PS1 → SCCM_SameHostAs → DC1
```

or a SQL service account that forges a ticket to an instance linked as sysadmin
to one on a domain controller.

**Findings** (category SCCM or MSSQL; they appear only with this data):

| Finding | Severity |
|---|---|
| SCCM administrators can run code on Tier Zero hosts | Critical |
| Any user can take over SCCM by NTLM relay | Critical |
| Tier Zero hosts managed by SCCM | High |
| SCCM network access accounts | High |
| Privileged accounts stored in SCCM | High |
| SQL Server instances on Tier Zero hosts | Critical |
| SQL Server logins reachable by NTLM relay | High |
| Linked servers that log in as sysadmin | High |
| TRUSTWORTHY databases owned by privileged logins | High |
| SQL Server service accounts with passwords | Medium |

**Queries.** The kinds are CHQL labels and relationship types:

```cypher
// Who administers which SCCM clients, and with which role
MATCH (a:SCCM_AdminUser)-[r]->(d:SCCM_ClientDevice)-[:SCCM_SameHostAs]->(c:Computer)
RETURN a.name, type(r), c.name

// Paths from an SQL login to Tier Zero
MATCH p = shortestPath((l:MSSQL_Login)-[*1..]->(t {tier0: true})) RETURN p
```

The [edge reference](EDGES.md#sccm) explains every kind: what it means, how it
is abused and how to fix it.

## Which relationships are attack paths

CopperHound follows the collectors' own schemas, with these differences, each
decided by what the right actually allows:

| Kind | Collector schema | CopperHound | Why |
|---|---|---|---|
| `SCCM_ApplicationAuthor` | attack path | **not** | authors cannot deploy what they write |
| `MSSQL_ServiceAccountFor` | attack path | **not** | the usable route is `MSSQL_GetAdminTGS` |
| `MSSQL_ChangeOwner` | not listed | attack path | taking ownership of a role or database gives control of it |

The stored-credential edges (`MSSQL_HasMappedCred`, `MSSQL_HasDBScopedCred`,
`MSSQL_HasProxyCred`) are attack paths with a high cost: the stored password
may be out of date, so paths prefer other routes. `SCCM_HasPrimaryUser` and
`SCCM_HasADLastLogonUser` cost more than a current logon for the same reason.

CopperHound does not keep edge properties, so it cannot tell a collector's
*assumed* relay edges from confirmed ones. Collect with the collector's strict
option (`--disable-possible-edges`) if you only want confirmed ones.

## Schema files

Collectors publish a schema file (`schema_SCCM.json`, `schema_MSSQL.json`, or
one for GitHub, Okta and so on) listing their kinds, which relationships are
attack paths, and colours. CopperHound installs it when you

- upload it with the data (it is recognised and kept, not ingested as data);
- install it under **Admin → Settings → Extensions & network**; or
- send it to `PUT /api/v1/extensions`, or to BloodHound's
  `PUT /api/v2/extensions`, so a collector's own upload instructions work
  unchanged:

  ```sh
  curl -X PUT "$CH/api/v2/extensions" -H "Authorization: Bearer $TOKEN" \
       -H "Content-Type: application/json" --data-binary @schema_SCCM.json
  ```

An installed schema decides which of its relationships are attack paths (its
word beats the defaults above), colours its node kinds unless you already chose
a colour, and its descriptions show as help for custom kinds. It cannot change
AD or Entra relationships: those keep CopperHound's setting and are listed as
ignored. Removing a schema restores the defaults.
