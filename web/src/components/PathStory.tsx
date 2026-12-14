// "Read this path": one plain sentence per hop, from the edge kind. Meanings
// follow the edge help texts (GET /edge-kinds); kinds without a phrase here use
// the first sentence of their help.

import type { Hop, Node, NodeId } from "../api/types";
import { useCatalog } from "../state/CatalogContext";

/** {s} = source name, {d} = target name. */
const PHRASES: Record<string, string> = {
  MemberOf: "{s} is a member of {d}",
  AdminTo: "{s} is a local administrator of {d}",
  HasSession: "{d} has a session on {s}: whoever controls {s} can take the credentials of {d}",
  CanRDP: "{s} can log on to {d} by Remote Desktop",
  CanPSRemote: "{s} can run commands on {d} over PowerShell Remoting",
  ExecuteDCOM: "{s} can run code on {d} through DCOM",
  AllowedToDelegate: "{s} can act as other users towards services on {d} (constrained delegation)",
  AllowedToAct: "{s} can act as other users towards {d} (resource-based delegation)",
  HasSIDHistory: "{s} carries the SID of {d} in its SID history, so it has the access of {d}",
  Contains: "{s} contains {d}",
  GPLink: "GPO {s} is linked to {d}, so its settings apply there",
  DCSync: "{s} can replicate every password hash from {d} (DCSync)",
  GetChangesAll: "{s} can replicate secret attributes of {d}",
  GenericAll: "{s} has full control of {d}",
  GenericWrite: "{s} can write the attributes of {d}",
  WriteOwner: "{s} can change the owner of {d}",
  WriteDacl: "{s} can change the permissions of {d}",
  Owns: "{s} owns {d}",
  OwnsLimitedRights: "{s} owns {d} (limited owner rights that can still be abused)",
  WriteOwnerLimitedRights: "{s} can change the owner of {d} (the new owner still gets abusable rights)",
  AddMember: "{s} can add members to {d}",
  AddSelf: "{s} can add itself to {d}",
  ForceChangePassword: "{s} can reset the password of {d}",
  AllExtendedRights: "{s} holds all extended rights on {d}",
  AddKeyCredentialLink: "{s} can add a key credential to {d} and sign in as it",
  AddAllowedToAct: "{s} can let other accounts act as users towards {d} (resource-based delegation)",
  WriteAccountRestrictions: "{s} can let other accounts act as users towards {d} (resource-based delegation)",
  ReadLAPSPassword: "{s} can read the local administrator password of {d}",
  SyncLAPSPassword: "{s} can replicate the local administrator password of {d}",
  ReadGMSAPassword: "{s} can read the password of {d}",
  WriteSPN: "{s} can set a service name on {d} and try to crack its Kerberos ticket",
  WriteGPLink: "{s} can link GPOs to {d}",
  DCFor: "{s} is a domain controller of {d}",
  GoldenCert: "{s} hosts a certificate authority that {d} trusts for logon: its key can forge certificates for any user",
  SharedPassword: "{s} has the same password as {d}",
  SyncedToEntraUser: "{s} is synchronised to the Entra ID user {d}",
  SyncedToADUser: "{s} is the synchronised copy of {d}",
  SyncedToEntraGroup: "{s} is synchronised to the Entra ID group {d}",
  AZMemberOf: "{s} is a member of {d}",
  AZOwns: "{s} owns {d}",
  AZHasRole: "{s} holds the {d} role",
  AZGlobalAdmin: "{s} is a Global Administrator of {d}",
  AZPrivilegedRoleAdmin: "{s} is a Privileged Role Administrator of {d}",
  AZResetPassword: "{s} can reset the password of {d}",
  AZAddMembers: "{s} can add members to {d}",
  AZMGAddMember: "{s} can add members to {d}",
  AZAddSecret: "{s} can add credentials to {d} and sign in as it",
  AZMGAddSecret: "{s} can add credentials to {d} and sign in as it",
  AZAddOwner: "{s} can add owners to {d}",
  AZMGAddOwner: "{s} can add owners to {d}",
  AZRunsAs: "{s} runs as {d}",
  AZManagedIdentity: "{s} runs with {d} as its managed identity",
  AZContains: "{s} contains {d}",
  AZOwner: "{s} holds the Owner role on {d}",
  AZContributor: "{s} holds the Contributor role on {d}",
  AZUserAccessAdministrator: "{s} can manage role assignments on {d}",
  AZExecuteCommand: "{s} can run commands on {d} through Intune",
  CanProgram: "{s} can change the logic or firmware of {d}",
};

/** Kinds that give a logon but not administrator rights on the computer. */
const LOGON_ONLY = new Set(["CanRDP", "CanPSRemote", "ExecuteDCOM"]);

function firstSentence(text: string): string {
  const m = /^(.+?[a-z)])\.(\s|$)/.exec(text);
  return (m ? m[1]! : text).trim();
}

export interface StoryLine {
  text: string;
  /** A step the path needs but does not show. */
  note?: string;
}

/** One sentence per hop; `help` gives the help description of a kind. */
export function pathStory(hops: Hop[], name: (id: NodeId) => string, help: (kind: string) => string | undefined): StoryLine[] {
  return hops.map((h, i) => {
    const s = name(h.src);
    const d = name(h.dst);
    const phrase = PHRASES[h.kind];
    let text: string;
    if (phrase) text = phrase.replace(/\{s\}/g, s).replace(/\{d\}/g, d);
    else if (h.kind.startsWith("ADCSESC")) text = `${s} can escalate to ${d} by abusing certificate services (${h.kind})`;
    else {
      const desc = help(h.kind);
      text = desc ? `${s} → ${d} (${h.kind}): ${firstSentence(desc).replace(/^The source/, "the source")}` : `${s} has ${h.kind} on ${d}`;
    }
    // A logon right followed by taking a session's credentials from that computer
    // needs administrator rights there, which the path does not show.
    const prev = hops[i - 1];
    const note =
      h.kind === "HasSession" && prev && LOGON_ONLY.has(prev.kind) && prev.dst === h.src
        ? `needs local admin on ${s} (privilege escalation not shown)`
        : undefined;
    return { text, note };
  });
}

/** "Read this path" box above a hop list. */
export function PathStory({ hops, nodes }: { hops: Hop[]; nodes: Node[] }) {
  const { edgeKinds } = useCatalog();
  if (hops.length === 0) return null;
  const byId = new Map<NodeId, Node>(nodes.map((n) => [n.id, n]));
  const lines = pathStory(
    hops,
    (id) => byId.get(id)?.name ?? `#${id}`,
    (kind) => edgeKinds.find((k) => k.name === kind)?.help?.description,
  );
  return (
    <details className="path-story" open>
      <summary>Read this path</summary>
      <ol>
        {lines.map((l, i) => (
          <li key={i}>
            {l.text}.{l.note && <span className="path-story-note"> Note: {l.note}.</span>}
          </li>
        ))}
      </ol>
    </details>
  );
}
