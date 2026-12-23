// Admin → Collectors: registered collection clients with check-in status and
// generated collection / upload commands.

import { useCallback, useEffect, useState, type FormEvent } from "react";
import { api, errorMessage } from "../../api/client";
import type { AgentSettings, AgentStats, CollectorInfo, CollectorKind, NewCollectorResponse, SettingsResponse } from "../../api/types";
import { NumberField } from "../../components/NumberField";
import { CodeBlock } from "../../components/CodeBlock";
import { Modal } from "../../components/Modal";
import { EmptyState } from "../../components/StatusView";
import { useApp } from "../../state/AppContext";
import { EntraTargets } from "./EntraTargets";
import { LdapTargets } from "./LdapTargets";
import { useConfirm } from "../../components/ConfirmDialog";

const KINDS: { id: CollectorKind; label: string }[] = [
  { id: "sharphound", label: "SharpHound (Windows)" },
  { id: "azurehound", label: "AzureHound" },
  { id: "bloodhound-python", label: "bloodhound-python (Linux)" },
  { id: "ldap", label: "ldapsearch (LDIF)" },
  { id: "agent", label: "CopperHound agent (sessions, local groups)" },
];

const DEFAULT_AGENT: AgentSettings = { retention_days: 30, stale_days: 90 };

function statsText(s: AgentStats): string {
  const n = (x: number) => x.toLocaleString();
  const failed = s.failed_calls > 0 ? ` · ${n(s.failed_calls)} failed calls` : "";
  return `${n(s.reachable)} of ${n(s.targets)} reachable · ${n(s.sessions)} sessions${failed}`;
}

const STATUS: Record<CollectorInfo["status"], { cls: string; text: string }> = {
  ok: { cls: "ok", text: "reporting" },
  stale: { cls: "warn", text: "stale" },
  never: { cls: "off", text: "never uploaded" },
};

function Created({ r, onClose }: { r: NewCollectorResponse; onClose: () => void }) {
  return (
    <Modal title={`Collector ${r.collector.name} registered`} onClose={onClose} wide>
      <div className="form-stack">
        <p className="notice warn">
          <span>
            Upload token (shown once, also in the setup below): <code className="break">{r.token}</code>
          </span>
        </p>
        <p className="muted small-text">
          It belongs to the upload-only account <code>{r.collector.username}</code>: it can upload files and start an ingest, nothing
          else. {r.commands.setup ? "Run the one-time setup, then save" : "Save"} the script below as <code>{r.commands.script_name}</code> next to
          the collector and schedule it.
        </p>
        {r.bloodhound_key && r.token_id && (
          <p className="muted small-text">
            BloodHound-compatible tools: token ID <code>{r.token_id}</code>, key <code className="break">{r.bloodhound_key}</code>.
          </p>
        )}
        {r.collector.kind === "agent" && (
          <p className="muted small-text">
            Put <code>copperhound-agent.exe</code> (from the release page) in <code>C:\CopperHound</code> first. The task account needs
            local admin on the computers it polls.
          </p>
        )}
        {r.commands.setup && <CodeBlock title="One-time setup" text={r.commands.setup} />}
        <CodeBlock title={r.commands.script_name} text={r.commands.script} />
        <CodeBlock title="Schedule" text={r.commands.schedule} />
        <div className="row gap">
          <button type="button" className="primary" onClick={onClose}>
            Done
          </button>
        </div>
      </div>
    </Modal>
  );
}

export function CollectorsView() {
  const [confirm, confirmDialog] = useConfirm();
  const { notify, track } = useApp();
  const [list, setList] = useState<CollectorInfo[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [kind, setKind] = useState<CollectorKind>("sharphound");
  const [hours, setHours] = useState(24);
  const [created, setCreated] = useState<NewCollectorResponse | null>(null);

  const load = useCallback(() => {
    api.collectors().then(setList, (e: unknown) => setError(errorMessage(e)));
  }, []);
  useEffect(() => {
    load();
    const t = window.setInterval(load, 30_000);
    return () => window.clearInterval(t);
  }, [load]);

  const create = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      const r = await track(api.createCollector(name.trim(), kind, hours));
      setCreated(r);
      setName("");
      load();
    } catch (err) {
      setError(errorMessage(err));
    }
  };

  const remove = async (c: CollectorInfo) => {
    if (!(await confirm({ title: `Remove collector ${c.name}?`, body: `Its account ${c.username} and its token are deleted, so its uploads are refused from now on.`, confirmLabel: "Remove", danger: true }))) return;
    try {
      await track(api.deleteCollector(c.id));
      notify(`Collector ${c.name} removed.`);
      load();
    } catch (err) {
      notify(errorMessage(err), "error");
    }
  };

  return (
    <div className="view-page">
      <header className="view-head">
        <div>
          <h1>Collectors</h1>
          <p className="muted">
            Scheduled collection jobs that upload to CopperHound. Each gets its own upload-only account and token; a collector is
            stale when it has not uploaded within twice its interval.
          </p>
        </div>
      </header>
      <form className="card row gap wrap" onSubmit={(e) => void create(e)}>
        <input aria-label="Collector name" placeholder="Name, e.g. corp.local DC01" value={name} maxLength={64} onChange={(e) => setName(e.target.value)} required />
        <select
          aria-label="Collector type"
          value={kind}
          onChange={(e) => {
            const k = e.target.value as CollectorKind;
            setKind(k);
            // Sessions change by the hour; directory data by the day.
            setHours((h) => (k === "agent" && h === 24 ? 1 : k !== "agent" && h === 1 ? 24 : h));
          }}
        >
          {KINDS.map((k) => (
            <option key={k.id} value={k.id}>
              {k.label}
            </option>
          ))}
        </select>
        <label className="row gap">
          every
          <input type="number" min={1} max={744} value={hours} onChange={(e) => setHours(Number(e.target.value) || 24)} style={{ width: 80 }} />
          hours
        </label>
        <button type="submit" className="primary" disabled={!name.trim()}>
          Register collector
        </button>
      </form>
      {error && <p className="error">{error}</p>}
      {list === null ? (
        <p className="muted">Loading…</p>
      ) : list.length === 0 ? (
        <EmptyState title="No collectors yet">Register one to get a token and ready-to-schedule commands.</EmptyState>
      ) : (
        <div className="table-card">
          <table className="data-table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Type</th>
                <th>Status</th>
                <th>Last upload</th>
                <th className="num">Uploads</th>
                <th>Account</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {list.map((c) => (
                <tr key={c.id}>
                  <td>{c.name}</td>
                  <td>{KINDS.find((k) => k.id === c.kind)?.label ?? c.kind}</td>
                  <td>
                    <span className={`tag ${STATUS[c.status].cls}`}>{STATUS[c.status].text}</span>
                    <span className="muted small-text"> every {c.interval_hours} h</span>
                  </td>
                  <td>
                    {c.last_upload_at ?? <span className="muted">—</span>}
                    {c.last_stats ? (
                      <div className="muted small-text">{statsText(c.last_stats)}</div>
                    ) : (
                      c.last_files.length > 0 && <div className="muted small-text">{c.last_files.join(", ")}</div>
                    )}
                  </td>
                  <td className="num">{c.uploads}</td>
                  <td>
                    <code>{c.username}</code>
                  </td>
                  <td>
                    <button type="button" className="link-btn" onClick={() => void remove(c)}>
                      remove
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {list?.some((c) => c.kind === "agent") && <AgentPanel />}
      <LdapTargets />
      <EntraTargets />
      {created && <Created r={created} onClose={() => setCreated(null)} />}
      {confirmDialog}
    </div>
  );
}

/** How long agent results are kept and which computers agents poll. */
function AgentPanel() {
  const { notify, track } = useApp();
  const [data, setData] = useState<SettingsResponse | null>(null);
  const [form, setForm] = useState<AgentSettings>(DEFAULT_AGENT);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api.serverSettings().then(
      (r) => {
        setData(r);
        setForm(r.settings.agent ?? DEFAULT_AGENT);
      },
      (e: unknown) => setError(errorMessage(e)),
    );
  }, []);

  if (!data) return error ? <p className="error">{error}</p> : null;
  const saved = data.settings.agent ?? DEFAULT_AGENT;
  const dirty = form.retention_days !== saved.retention_days || form.stale_days !== saved.stale_days;

  const save = async () => {
    try {
      // PUT /settings replaces every section: send back what the server has now
      // (another administrator may have changed it since this page was opened).
      const { settings } = await track(api.serverSettings());
      const r = await track(api.saveServerSettings({ ...settings, agent: form }));
      setData(r);
      setError(null);
      notify("Agent settings saved.");
    } catch (e) {
      setError(errorMessage(e));
    }
  };

  return (
    <section className="card form-stack">
      <h2>Agents</h2>
      <div className="form-grid">
        <label htmlFor="agent-retention">Keep results (days)</label>
        <NumberField id="agent-retention" min={1} max={3650} value={form.retention_days} onCommit={(v) => setForm((f) => ({ ...f, retention_days: Math.round(v) }))} />
        <label htmlFor="agent-stale">Skip computers idle for (days)</label>
        <NumberField id="agent-stale" min={0} max={3650} value={form.stale_days} onCommit={(v) => setForm((f) => ({ ...f, stale_days: Math.round(v) }))} />
      </div>
      <span className="muted small-text">
        Sessions older than the kept results drop out of the graph. Computers that haven&apos;t logged on to the domain in the
        idle window aren&apos;t polled; 0 polls every enabled computer.
      </span>
      {error && <p className="error">{error}</p>}
      <div className="row gap">
        <button type="button" className="primary" disabled={!dirty} onClick={() => void save()}>
          Save agent settings
        </button>
      </div>
    </section>
  );
}
