import { useState, type FormEvent } from "react";
import { ApiError, api, errorMessage } from "../../api/client";
import type { Zone } from "../../api/types";
import { Modal } from "../../components/Modal";
import { NumberField } from "../../components/NumberField";
import { ErrorExcerpt } from "../../tabs/queries/QueryEditor";

/** Starting points for common zones, by category. The OT ones use the
 *  `purdue_level` and `ot_role` properties of docs/OT.md, set by an OpenGraph
 *  asset inventory. */
const TEMPLATE_GROUPS: { group: string; templates: { name: string; description: string; selector: string }[] }[] = [
  {
    group: "Infrastructure",
    templates: [
      {
        name: "Domain controllers",
        description: "Members of Domain Controllers (RID 516)",
        selector: "MATCH (c:Computer)-[:MemberOf]->(g:Group) WHERE g.objectid ENDS WITH '-516' RETURN c",
      },
      {
        name: "PKI (AD CS)",
        description: "Certificate authorities, the NTAuth store and certificate templates",
        selector: "MATCH (n:EnterpriseCA|RootCA|AIACA|NTAuthStore|CertTemplate) RETURN n",
      },
      {
        name: "Tier 1 (servers)",
        description: "Computers running a server operating system",
        selector: "MATCH (c:Computer) WHERE c.operatingsystem CONTAINS 'Server' RETURN c",
      },
      {
        name: "Backup infrastructure",
        description: "Backup servers by name or description (edit the keyword)",
        selector: "MATCH (c:Computer) WHERE c.name CONTAINS 'backup' OR c.description CONTAINS 'backup' RETURN c",
      },
    ],
  },
  {
    group: "Risky accounts and hosts",
    templates: [
      {
        name: "Unconstrained delegation hosts",
        description: "Computers trusted for unconstrained delegation (domain controllers included)",
        selector: "MATCH (c:Computer {unconstraineddelegation:true}) RETURN c",
      },
      {
        name: "Service accounts",
        description: "User accounts with a service principal name",
        selector: "MATCH (u:User {hasspn:true}) RETURN u",
      },
      {
        name: "Operators",
        description: "Members of Account, Server and Backup Operators",
        selector:
          "MATCH (n)-[:MemberOf*1..]->(g:Group) WHERE g.objectid ENDS WITH 'S-1-5-32-548' OR g.objectid ENDS WITH 'S-1-5-32-549' OR g.objectid ENDS WITH 'S-1-5-32-551' RETURN n",
      },
      {
        name: "Protected admin objects",
        description: "Objects with adminCount set (may include former admins)",
        selector: "MATCH (n {admincount:true}) RETURN n",
      },
    ],
  },
  {
    group: "Cloud (Entra ID / Azure)",
    templates: [
      {
        name: "Azure control plane",
        description: "Entra roles, tenants, subscriptions and management groups",
        selector: "MATCH (n:AZRole|AZTenant|AZSubscription|AZManagementGroup) RETURN n",
      },
      {
        name: "Key vaults",
        description: "Azure key vaults",
        selector: "MATCH (n:AZKeyVault) RETURN n",
      },
    ],
  },
  {
    group: "OT / ICS",
    templates: [
      {
        name: "OT assets (Purdue 0-3)",
        description: "Control systems below the OT DMZ",
        selector: "MATCH (n) WHERE n.purdue_level <= 3 RETURN n",
      },
      {
        name: "Controllers (Purdue 0-1)",
        description: "PLCs, safety systems, RTUs and field devices",
        selector: "MATCH (n) WHERE n.purdue_level <= 1 RETURN n",
      },
      {
        name: "Engineering workstations",
        description: "Hosts that can program controllers",
        selector: "MATCH (n) WHERE n.ot_role = 'EWS' RETURN n",
      },
      {
        name: "OT DMZ (Purdue 3.5)",
        description: "Jump hosts, historian replicas and patch servers between IT and OT",
        selector: "MATCH (n) WHERE n.purdue_level = 3.5 RETURN n",
      },
      {
        name: "OT organizational unit",
        description: "Everything under the OT OU (edit the distinguished name)",
        selector: "MATCH (n) WHERE n.distinguishedname ENDS WITH ',OU=PLANT,DC=CORP,DC=LOCAL' RETURN n",
      },
      {
        name: "OT domain",
        description: "Every object of a separate OT domain (edit the domain name)",
        selector: "MATCH (n) WHERE n.domain = 'OT.CORP.LOCAL' RETURN n",
      },
    ],
  },
];
const TEMPLATES = TEMPLATE_GROUPS.flatMap((g) => g.templates);
const NAME_MAX = 100;
const SELECTOR_EXAMPLE = "MATCH (n:Computer) WHERE n.name STARTS WITH 'SRV' RETURN n";

interface Props {
  editing: Zone | null;
  onClose: () => void;
  onSaved: (z: Zone) => void;
}

/** Create / edit a custom zone; the server parses and runs the selector on save. */
export function ZoneDialog({ editing, onClose, onSaved }: Props) {
  const [name, setName] = useState(editing?.name ?? "");
  const [description, setDescription] = useState(editing?.description ?? "");
  const [color, setColor] = useState(editing?.color ?? "#a78bfa");
  // A new zone starts empty: the example is only a placeholder, so nothing is saved by accident.
  const [selector, setSelector] = useState(editing?.selector ?? "");
  const [weight, setWeight] = useState(editing?.weight ?? 1);
  const byHand = editing?.objects.length ?? 0;
  const [error, setError] = useState<{ message: string; position: number | null } | null>(null);
  const [saving, setSaving] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setError(null);
    const body = { name: name.trim(), description: description.trim(), selector, color, weight };
    try {
      onSaved(editing ? await api.updateZone(editing.id, body) : await api.createZone(body));
    } catch (err) {
      setError({ message: errorMessage(err), position: err instanceof ApiError ? err.position : null });
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal title={editing ? `Edit zone “${editing.name}”` : "New zone"} onClose={onClose}>
      <form className="form-stack" onSubmit={(e) => void submit(e)}>
        {!editing && (
          <label>
            Start from a template
            <select
              value=""
              onChange={(e) => {
                const t = TEMPLATES[Number(e.target.value)];
                if (!t) return;
                setName(t.name);
                setDescription(t.description);
                setSelector(t.selector);
                setError(null);
              }}
            >
              <option value="">Choose…</option>
              {TEMPLATE_GROUPS.map((g) => (
                <optgroup key={g.group} label={g.group}>
                  {g.templates.map((t) => (
                    <option key={t.name} value={TEMPLATES.indexOf(t)} title={t.description}>
                      {t.name}
                    </option>
                  ))}
                </optgroup>
              ))}
            </select>
          </label>
        )}
        <label>
          Name
          <input value={name} onChange={(e) => setName(e.target.value)} required data-autofocus maxLength={NAME_MAX} aria-describedby="zone-name-count" />
          <span id="zone-name-count" className={`muted small-text field-count ${name.length >= NAME_MAX ? "warn-text" : ""}`}>
            {name.length} / {NAME_MAX}
          </span>
        </label>
        <label>
          Description
          <input value={description} onChange={(e) => setDescription(e.target.value)} />
        </label>
        <label className="color-field">
          Colour on the canvas
          <span className="row gap">
            <input type="color" value={color} onChange={(e) => setColor(e.target.value)} aria-label="Zone colour" />
            <code>{color}</code>
          </span>
        </label>
        <label>
          Weight in cross-zone plans (0-100; 0 leaves the zone out)
          <NumberField value={weight} min={0} max={100} onCommit={(v) => setWeight(Math.round(v))} />
        </label>
        <label>
          Selector (CHQL; the nodes it returns are the members{byHand > 0 ? `, plus ${byHand} added by hand; may be empty` : ""})
          <textarea
            className="chql-editor"
            rows={4}
            value={selector}
            onChange={(e) => setSelector(e.target.value)}
            spellCheck={false}
            required={byHand === 0}
            placeholder={`e.g. ${SELECTOR_EXAMPLE}`}
          />
        </label>
        {error && <ErrorExcerpt query={selector} message={error.message} position={error.position} />}
        <div className="row gap">
          <span className="spacer" />
          <button type="button" onClick={onClose}>
            Cancel
          </button>
          <button
            type="submit"
            className="primary"
            disabled={saving || !name.trim() || (!selector.trim() && byHand === 0)}
            title={!name.trim() ? "Give the zone a name" : !selector.trim() && byHand === 0 ? "Type a selector or choose a template" : undefined}
          >
            {saving ? "Validating…" : "Save zone"}
          </button>
        </div>
      </form>
    </Modal>
  );
}
