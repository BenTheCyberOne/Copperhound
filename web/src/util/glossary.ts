// Short, plain explanations of the terms the UI uses: the glossary popovers
// (Term), title tooltips and Help → Glossary. Each entry reads
// "Name: explanation"; the name is what the glossary lists.

export const GLOSSARY = {
  tier0:
    "Tier Zero: the objects that control the whole environment (domain controllers, Domain Admins, Global Administrators…). Whoever controls one controls everything.",
  principals:
    "Principals: enabled users, computers, Entra users, service principals and devices outside Tier Zero. Disabled accounts and objects such as groups or OUs are not counted.",
  chokePoint:
    "Choke point: a single relationship that many shortest attack paths go through. Removing it cuts the paths through it, but principals with another route keep a path: 'Cuts' shows how many lose every path.",
  traversable:
    "Traversable: a relationship an attacker can actually use to move from one object to the next. Non-traversable ones are informational.",
  attackEdge: "Attack edge: a relationship an attacker can use to take over the next object.",
  pathEdge: "Path edge: a step of the path you searched for or the result you loaded.",
  nonTraversable: "Non-traversable: informational (e.g. CrossForestTrust, SyncedToADGroup), never part of an attack path.",
  owned: "Owned: marked as already compromised, as a starting point for paths.",
  exposureImpact:
    "Exposure impact: principals that would lose every path to Tier Zero if this finding were fixed. 0 means other paths remain: fix several findings together. “Can use it”: principals with at least one path through it.",
  exposure:
    "Exposure: how many principals have at least one attack path to Tier Zero (or to a zone). The headline percentage is those principals out of all principals outside Tier Zero. Lower is better.",
  hygiene:
    "Hygiene score: 0 to 100, higher is better. The share of checked findings with nothing open, weighted by severity. Accepted risks count as closed.",
  grade:
    "Posture grade: A to F, the report's headline. F: half or more of the principals can reach Tier Zero, or three or more critical findings are open. A: no principal outside Tier Zero has a path to it. No grade: the data has no Tier Zero objects.",
  finding:
    "Finding: a misconfiguration CopperHound checks for, with the objects or relationships it affects, why it matters and how to fix it.",
  edgeFinding:
    "Edge finding: a finding that lists relationships (one object's right over another). A node finding lists objects with a risky setting instead, such as accounts you can Kerberoast.",
  edge: "Relationship (edge): one object's right over, or link to, another, such as MemberOf, AdminTo or GenericAll. Attack paths are chains of them.",
  attackPath: "Attack path: a chain of relationships an attacker can follow, one step at a time, from an object they control to the one they want.",
  derived:
    "Derived: worked out by CopperHound from other collected data rather than read directly, such as DCSync from the two replication rights, or Tier Zero through membership of a Tier Zero group.",
  zone: "Zone: a set of objects you protect, defined by a query. Tier Zero is the built-in zone; others (say, finance servers) get their own exposure and choke points.",
  flow: "Paths through it: how many principals' shortest paths into the zone use this relationship, split across equally short paths. It is not how many lose access when it is removed: see Cuts.",
  cuts: "Cuts: how many principals lose every path if only this one relationship is removed. Often 0: most have another route.",
  lever:
    "Lever: a practice that removes a whole kind of relationship at once, such as keeping privileged accounts off computers that others administer. Its effect is measured by simulating the removal.",
  fixList:
    "Fix list: the relationships, kinds and objects you plan to remove. Run simulation shows how much exposure would go; Fix commands & tickets turns the list into PowerShell or tickets.",
  acceptedRisk:
    "Accepted risk: a finding, or one item of it, that you decided to keep, with a reason and an expiry date. It no longer counts as open but is still shown.",
  snapshot: "Snapshot: the state of the data after one ingest (graph, findings and scores). Posture compares snapshots over time.",
  ingest: "Ingest (rebuild the graph): read every uploaded file and build the graph, findings and scores from them.",
  session:
    "Session (HasSession): an account was signed in on a computer, so its credentials may be in memory there. Whoever controls the computer can take them.",
  tiers:
    "Tier 1 and Tier 2: servers and the accounts that administer them (Tier 1); workstations and their users (Tier 2). A sign-in from a higher tier onto a lower one leaves credentials where they are easier to steal.",
  kerberoast:
    "Kerberoasting: any domain user can request a service ticket for an account with a service principal name (SPN) and try to crack its password offline. Short passwords fall quickly.",
  asrep:
    "AS-REP roasting: an account set to not require Kerberos pre-authentication lets anyone on the network request data encrypted with its password, and crack it offline.",
  dcsync:
    "DCSync: the directory replication rights on a domain. They let an account ask a domain controller for every password hash, krbtgt's included, which means control of the domain.",
  delegation:
    "Unconstrained delegation: a computer that receives the full Kerberos ticket of anyone who signs in to it. Make a domain controller connect to it and you have the DC's ticket.",
  adcs: "ESC1, ESC8, …: known ways to abuse Active Directory Certificate Services (certificate templates or CA settings) to get a certificate that signs in as someone else.",
  laps: "LAPS: gives each computer its own rotated local administrator password, stored in AD. Whoever can read it can sign in to that computer as administrator.",
  gmsa: "gMSA: a group managed service account. Windows sets a long random password and rotates it, so it cannot be cracked.",
  chql: "CHQL: CopperHound's query language, a read-only dialect of Cypher, the language BloodHound uses. Most BloodHound queries run unchanged.",
} as const;

export type GlossaryKey = keyof typeof GLOSSARY;

/** The glossary's name for a term ("Tier Zero") and its explanation. */
export function glossaryEntry(k: GlossaryKey): { name: string; text: string } {
  const s: string = GLOSSARY[k];
  const i = s.indexOf(": ");
  return i > 0 ? { name: s.slice(0, i), text: s.slice(i + 2) } : { name: k, text: s };
}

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
