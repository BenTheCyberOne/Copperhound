import { useState } from "react";
import { api, errorMessage } from "../../api/client";
import type { AcceptedEntry } from "../../api/types";
import { useAnalysis } from "../../hooks/useAnalysis";
import { routeHref } from "../../hooks/useRoute";
import { useApp } from "../../state/AppContext";
import { useSession } from "../../state/SessionContext";

const DAY = 86_400_000;

function expiry(a: AcceptedEntry): { text: string; cls: string } {
  const e = a.acceptance.expires_at;
  if (!e) return { text: "never", cls: "muted" };
  const days = Math.ceil((new Date(e).getTime() - Date.now()) / DAY);
  const date = new Date(e).toLocaleDateString();
  if (!a.active || days <= 0) return { text: `${date} (expired)`, cls: "error" };
  if (days <= 30) return { text: `${date} (in ${days} d)`, cls: "warn-text" };
  return { text: date, cls: "" };
}

/** Every risk acceptance, whole findings and single items: who, when, why, until when. */
export function AcceptedRegister({ refresh, onChange }: { refresh: string; onChange: () => void }) {
  const { notify, track } = useApp();
  const { lock } = useSession();
  const state = useAnalysis(api.acceptedRisks, `accepted|${refresh}`);
  const [soon, setSoon] = useState(false);
  const all = state.data ?? [];
  const rows = soon
    ? all.filter((a) => {
        const e = a.acceptance.expires_at;
        return !!e && new Date(e).getTime() - Date.now() <= 30 * DAY;
      })
    : all;

  const revoke = async (a: AcceptedEntry) => {
    try {
      await track(api.revokeAcceptance(a.id, a.item));
      notify(a.item ? "Item is open again." : "Finding is open again.");
      state.reload();
      onChange();
    } catch (e) {
      notify(errorMessage(e), "error");
    }
  };

  if (state.loading && !state.data) return <p className="muted">Loading accepted risks…</p>;
  if (state.error) return <p className="error">{state.error}</p>;
  return (
    <section className="card accepted-register" aria-labelledby="accepted-title">
      <div className="checklist-head">
        <h2 id="accepted-title">
          Accepted risks <span className="muted small-text">{all.length}</span>
        </h2>
        <label className="toggle">
          <input type="checkbox" checked={soon} onChange={(e) => setSoon(e.target.checked)} />
          Expired or expiring within 30 days
        </label>
      </div>
      {rows.length === 0 ? (
        <p className="muted small-text">{all.length === 0 ? "Nothing is accepted. Accept a finding, or single items of it, on its page." : "None expire within 30 days."}</p>
      ) : (
        <div className="table-scroll">
          <table className="data-table compact">
            <thead>
              <tr>
                <th>Finding</th>
                <th>Item</th>
                <th>Accepted by</th>
                <th>On</th>
                <th>Expires</th>
                <th>Reason</th>
                <th>
                  <span className="sr-only">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {rows.map((a) => {
                const x = expiry(a);
                return (
                  <tr key={`${a.id}|${a.item ?? ""}`}>
                    <td>
                      <a href={routeHref("findings", a.id)}>{a.title ?? a.id}</a>
                    </td>
                    <td>{a.item ? (a.label ?? <span className="muted" title={a.item}>no longer present</span>) : <span className="muted">whole finding</span>}</td>
                    <td>{a.acceptance.accepted_by}</td>
                    <td className="nowrap">{new Date(a.acceptance.accepted_at).toLocaleDateString()}</td>
                    <td className={`nowrap ${x.cls}`}>{x.text}</td>
                    <td>{a.acceptance.reason}</td>
                    <td>
                      <button type="button" className="small" {...lock("analyst", "Open it again")} onClick={() => void revoke(a)}>
                        Revoke
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
