// Short, plain explanations of the terms the UI uses, for tooltips.

export const GLOSSARY = {
  tier0:
    "Tier Zero: the objects that control the whole environment (domain controllers, Domain Admins, Global Administrators…). Whoever controls one controls everything.",
  principals:
    "Principals: enabled users, computers, Entra users, service principals and devices outside Tier Zero. Disabled accounts and objects such as groups or OUs are not counted.",
  chokePoint:
    "Choke point: a single relationship that many attack paths go through. Removing it cuts all of those paths at once.",
  traversable:
    "Traversable: a relationship an attacker can actually use to move from one object to the next. Non-traversable ones are informational.",
  attackEdge: "Attack edge: a relationship an attacker can use to take over the next object.",
  pathEdge: "Path edge: a step of the path you searched for or the result you loaded.",
  nonTraversable: "Non-traversable: informational (e.g. CrossForestTrust, SyncedToADGroup), never part of an attack path.",
  owned: "Owned: marked as already compromised, as a starting point for paths.",
  exposureImpact:
    "Principals that would lose every path to Tier Zero if this finding were fixed. 0 means other paths remain: fix several findings together. “Can use it”: principals with at least one path through it.",
} as const;

/** ATT&CK technique names for the ids CopperHound's findings and detections use. */
export const MITRE_NAMES: Record<string, string> = {
  T1003: "OS Credential Dumping",
  "T1003.001": "OS Credential Dumping: LSASS Memory",
  "T1003.003": "OS Credential Dumping: NTDS",
  "T1003.004": "OS Credential Dumping: LSA Secrets",
  "T1003.006": "OS Credential Dumping: DCSync",
  T1021: "Remote Services",
  "T1021.001": "Remote Services: Remote Desktop Protocol",
  "T1021.002": "Remote Services: SMB/Windows Admin Shares",
  "T1021.003": "Remote Services: Distributed Component Object Model",
  "T1021.006": "Remote Services: Windows Remote Management",
  T1047: "Windows Management Instrumentation",
  "T1053.005": "Scheduled Task/Job: Scheduled Task",
  T1072: "Software Deployment Tools",
  T1078: "Valid Accounts",
  "T1078.002": "Valid Accounts: Domain Accounts",
  "T1078.003": "Valid Accounts: Local Accounts",
  "T1078.004": "Valid Accounts: Cloud Accounts",
  T1098: "Account Manipulation",
  "T1098.001": "Account Manipulation: Additional Cloud Credentials",
  "T1098.003": "Account Manipulation: Additional Cloud Roles",
  "T1098.007": "Account Manipulation: Additional Local or Domain Groups",
  "T1110.002": "Brute Force: Password Cracking",
  "T1110.003": "Brute Force: Password Spraying",
  "T1114.002": "Email Collection: Remote Email Collection",
  T1134: "Access Token Manipulation",
  "T1134.001": "Access Token Manipulation: Token Impersonation/Theft",
  "T1134.005": "Access Token Manipulation: SID-History Injection",
  T1187: "Forced Authentication",
  T1210: "Exploitation of Remote Services",
  "T1222.001": "File and Directory Permissions Modification: Windows",
  T1484: "Domain or Tenant Policy Modification",
  "T1484.001": "Domain or Tenant Policy Modification: Group Policy Modification",
  "T1505.001": "Server Software Component: SQL Stored Procedures",
  T1528: "Steal Application Access Token",
  T1552: "Unsecured Credentials",
  "T1552.004": "Unsecured Credentials: Private Keys",
  "T1552.006": "Unsecured Credentials: Group Policy Preferences",
  T1555: "Credentials from Password Stores",
  "T1555.006": "Credentials from Password Stores: Cloud Secrets Management Stores",
  T1556: "Modify Authentication Process",
  "T1556.006": "Modify Authentication Process: Multi-Factor Authentication",
  "T1557.001": "Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB Relay",
  T1558: "Steal or Forge Kerberos Tickets",
  "T1558.001": "Steal or Forge Kerberos Tickets: Golden Ticket",
  "T1558.002": "Steal or Forge Kerberos Tickets: Silver Ticket",
  "T1558.003": "Steal or Forge Kerberos Tickets: Kerberoasting",
  "T1558.004": "Steal or Forge Kerberos Tickets: AS-REP Roasting",
  "T1569.002": "System Services: Service Execution",
  "T1550.002": "Use Alternate Authentication Material: Pass the Hash",
  "T1606.002": "Forge Web Credentials: SAML Tokens",
  T1649: "Steal or Forge Authentication Certificates",
  T1651: "Cloud Administration Command",
};

/** "T1003.006 · OS Credential Dumping: DCSync (MITRE ATT&CK)" */
export function mitreTitle(id: string): string {
  const name = MITRE_NAMES[id] ?? MITRE_NAMES[id.split(".")[0]!];
  return name ? `${id}: ${name} (MITRE ATT&CK)` : `MITRE ATT&CK technique ${id}`;
}

export const mitreHref = (id: string) => `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`;
