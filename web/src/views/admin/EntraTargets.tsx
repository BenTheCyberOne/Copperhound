// Admin → Collectors → Entra supplement: Conditional Access policies and
// OAuth2 grants read from Microsoft Graph (GET/PUT /collect/entra).

import { useCallback, useEffect, useState, type FormEvent } from "react";
import { api, errorMessage } from "../../api/client";
import type { EntraTarget, EntraTargetInput } from "../../api/types";
import { Modal } from "../../components/Modal";
import { useApp } from "../../state/AppContext";
import { useConfirm } from "../../components/ConfirmDialog";
import { when } from "../../util/format";

const EMPTY: EntraTargetInput = {
  name: "",
  enabled: true,
  tenant_id: "",
  client_id: "",
  client_secret: "",
  authority: "",
  graph: "",
  interval_hours: 24,
};

const GUID = "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}";

function Editor({ initial, onClose, onSaved }: { initial: EntraTargetInput; onClose: () => void; onSaved: () => void }) {
  const { track } = useApp();
  const [f, setF] = useState<EntraTargetInput>(initial);
  const [error, setError] = useState<string | null>(null);
  const set = <K extends keyof EntraTargetInput>(k: K, v: EntraTargetInput[K]) => setF((x) => ({ ...x, [k]: v }));
  const save = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      await track(api.saveEntraTarget({ ...f, client_secret: f.client_secret || null }));
      onSaved();
    } catch (err) {
      setError(errorMessage(err));
    }
  };
  return (
    <Modal title={initial.id ? `Edit ${initial.name}` : "Add Entra tenant"} onClose={onClose}>
      <form className="form-stack" onSubmit={(e) => void save(e)}>
        <p className="muted small-text">
          Register an app in the tenant, give it the <b>Policy.Read.All</b> and <b>Directory.Read.All</b> application permissions, grant admin
          consent, and add a client secret.
        </p>
        <label className="form-field">
          <span className="field-title">Name</span>
          <input value={f.name} onChange={(e) => set("name", e.target.value)} placeholder="Contoso" required maxLength={64} />
        </label>
        <label className="form-field">
          <span className="field-title">Tenant ID</span>
          <input value={f.tenant_id} onChange={(e) => set("tenant_id", e.target.value)} pattern={GUID} required spellCheck={false} />
        </label>
        <label className="form-field">
          <span className="field-title">Application (client) ID</span>
          <input value={f.client_id} onChange={(e) => set("client_id", e.target.value)} pattern={GUID} required spellCheck={false} />
        </label>
        <label className="form-field">
          <span className="field-title">Client secret</span>
          <input
            type="password"
            value={f.client_secret ?? ""}
            onChange={(e) => set("client_secret", e.target.value)}
            placeholder={initial.id ? "unchanged" : ""}
            required={!initial.id}
            autoComplete="new-password"
          />
        </label>
        <details className="advanced">
          <summary>Sovereign cloud</summary>
          <div className="form-stack">
            <label className="form-field">
              <span className="field-title">Sign-in endpoint</span>
              <input value={f.authority} onChange={(e) => set("authority", e.target.value)} placeholder="https://login.microsoftonline.com" spellCheck={false} />
            </label>
            <label className="form-field">
              <span className="field-title">Graph endpoint</span>
              <input value={f.graph} onChange={(e) => set("graph", e.target.value)} placeholder="https://graph.microsoft.com" spellCheck={false} />
            </label>
          </div>
        </details>
        <label className="form-field">
          <span className="field-title">Collect every (hours, 0 = manual only)</span>
          <input type="number" min={0} max={744} value={f.interval_hours} onChange={(e) => set("interval_hours", Number(e.target.value) || 0)} />
        </label>
        <label className="toggle">
          <input type="checkbox" checked={f.enabled} onChange={(e) => set("enabled", e.target.checked)} />
          Enabled
        </label>
        {error && <p className="error">{error}</p>}
        <div className="row gap">
          <button type="submit" className="primary">
            Save
          </button>
          <button type="button" onClick={onClose}>
            Cancel
          </button>
        </div>
      </form>
    </Modal>
  );
}

export function EntraTargets() {
  const [confirm, confirmDialog] = useConfirm();
  const { notify, track } = useApp();
  const [list, setList] = useState<EntraTarget[] | null>(null);
  const [edit, setEdit] = useState<EntraTargetInput | null>(null);
  const load = useCallback(() => {
    api.entraTargets().then(setList, () => setList([]));
  }, []);
  useEffect(() => {
    load();
    const t = window.setInterval(load, 15_000);
    return () => window.clearInterval(t);
  }, [load]);

  const act = async (f: () => Promise<unknown>, ok: string) => {
    try {
      await track(f());
      notify(ok);
      load();
    } catch (e) {
      notify(errorMessage(e), "error");
    }
  };

  return (
    <section className="card form-stack">
      <div className="row gap wrap">
        <h2>Entra: Conditional Access and consent</h2>
        <span className="spacer" />
        <button type="button" onClick={() => setEdit(EMPTY)}>
          Add tenant
        </button>
      </div>
      <p className="muted small-text">
        Adds what AzureHound leaves out: which users MFA is really enforced for, and which apps hold risky delegated permissions. Keep running
        AzureHound for everything else.
      </p>
      {list && list.length > 0 && (
        <table className="data-table compact">
          <thead>
            <tr>
              <th>Name</th>
              <th>Tenant</th>
              <th>Schedule</th>
              <th>Last run</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {list.map((t) => (
              <tr key={t.id}>
                <td>
                  {t.name} {!t.enabled && <span className="tag off">off</span>}
                </td>
                <td>
                  <code>{t.tenant_id}</code>
                </td>
                <td>{t.interval_hours > 0 ? `every ${t.interval_hours} h` : "manual"}</td>
                <td>
                  {t.running ? (
                    <span className="tag">running…</span>
                  ) : t.last_error ? (
                    <span className="error small-text" title={t.last_error}>
                      failed: {t.last_error.slice(0, 80)}
                    </span>
                  ) : t.last_ok ? (
                    <span className="small-text">
                      {when(t.last_ok)} · {t.last_policies} policies · {t.last_grants.toLocaleString()} grants
                    </span>
                  ) : (
                    <span className="muted">never</span>
                  )}
                </td>
                <td className="row-actions">
                  <button
                    type="button"
                    className="small"
                    onClick={() =>
                      void (async () => {
                        try {
                          const r = await track(api.testEntraTarget(t.id));
                          const failed = Object.values(r.checks ?? {}).find((c) => !c.ok)?.error ?? r.error;
                          notify(r.ok ? "Signed in; both permissions work." : `Test failed: ${failed}`, r.ok ? "info" : "error");
                        } catch (e) {
                          notify(errorMessage(e), "error");
                        }
                      })()
                    }
                  >
                    Test
                  </button>
                  <button type="button" className="small" disabled={t.running} onClick={() => void act(() => api.runEntraTarget(t.id), `Collecting ${t.name}…`)}>
                    Collect now
                  </button>
                  <button type="button" className="small" onClick={() => setEdit({ ...t, client_secret: "" })}>
                    Edit
                  </button>
                  <button
                    type="button"
                    className="small danger"
                    onClick={() => void confirm({ title: `Remove ${t.name}?`, body: "The server stops collecting from this tenant.", confirmLabel: "Remove", danger: true }).then((ok) => {
                        if (ok) void act(() => api.deleteEntraTarget(t.id), `${t.name} removed.`);
                      })}
                  >
                    Remove
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {edit && (
        <Editor
          initial={edit}
          onClose={() => setEdit(null)}
          onSaved={() => {
            setEdit(null);
            notify("Tenant saved.");
            load();
          }}
        />
      )}
      {confirmDialog}
    </section>
  );
}
