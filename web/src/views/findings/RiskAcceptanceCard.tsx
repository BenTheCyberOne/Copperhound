// Accept a finding (or some of its items) as a risk (reason, optional expiry) or revoke the acceptance.

import { useState } from "react";
import { api, errorMessage } from "../../api/client";
import type { RiskAcceptance } from "../../api/types";
import { Modal } from "../../components/Modal";
import { useApp } from "../../state/AppContext";
import { useSession } from "../../state/SessionContext";

/** Reason and expiry fields with the accept button; `items` accepts only those item keys. */
function AcceptForm({ id, items, compact, onDone }: { id: string; items?: string[]; compact?: boolean; onDone: () => void }) {
  const { notify, track } = useApp();
  const gate = useSession().gate("analyst");
  const [reason, setReason] = useState("");
  const [days, setDays] = useState("90");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const accept = async () => {
    setError(null);
    setBusy(true);
    try {
      const d = Number(days);
      await track(api.acceptFinding(id, reason.trim(), Number.isFinite(d) && d > 0 ? Math.round(d) : undefined, items));
      notify(items ? `${items.length} item${items.length === 1 ? "" : "s"} accepted as a risk.` : "Finding accepted as a risk.");
      setReason("");
      onDone();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="form-stack">
      <label className="form-field">
        <span className="field-title">Reason</span>
        <textarea
          rows={2}
          maxLength={2000}
          value={reason}
          onChange={(e) => setReason(e.target.value)}
          placeholder="Why is this risk accepted? (e.g. a compensating control)"
        />
      </label>
      <label className="form-field">
        <span className="field-title">Expires after (days, empty = never)</span>
        <input type="number" min={1} max={3650} value={days} onChange={(e) => setDays(e.target.value)} />
      </label>
      <div className="row gap">
        <button type="button" className={compact ? "primary" : ""} onClick={() => void accept()} disabled={gate.disabled || busy || !reason.trim()} title={gate.title}>
          {busy ? "Accepting…" : items ? `Accept ${items.length} item${items.length === 1 ? "" : "s"}` : "Accept risk"}
        </button>
      </div>
      {error && <p className="error">{error}</p>}
    </div>
  );
}

/** Compact dialog accepting single items of a finding. */
export function AcceptItemsDialog({ id, items, labels, onClose, onDone }: { id: string; items: string[]; labels: string[]; onClose: () => void; onDone: () => void }) {
  return (
    <Modal title={items.length === 1 ? "Accept this item as a risk" : `Accept ${items.length} items as a risk`} onClose={onClose}>
      <ul className="plain-list small-text accept-items">
        {labels.slice(0, 5).map((l) => (
          <li key={l} className="break">
            {l}
          </li>
        ))}
        {labels.length > 5 && <li className="muted">… {labels.length - 5} more</li>}
      </ul>
      <p className="muted small-text">Accepted items stay listed but no longer count as open. When every item is accepted, the finding is too.</p>
      <AcceptForm
        id={id}
        items={items}
        compact
        onDone={() => {
          onDone();
          onClose();
        }}
      />
    </Modal>
  );
}

export function RiskAcceptanceCard({ id, accepted, onChange }: { id: string; accepted: RiskAcceptance | null | undefined; onChange: () => void }) {
  const { notify, track } = useApp();
  const gate = useSession().gate("analyst");
  const [error, setError] = useState<string | null>(null);

  const revoke = async () => {
    setError(null);
    try {
      await track(api.revokeAcceptance(id));
      notify("Risk acceptance revoked; the finding is open again.");
      onChange();
    } catch (e) {
      setError(errorMessage(e));
    }
  };

  return (
    // Collapsed: most readers want to fix the finding, not accept it.
    <details className="card form-stack risk-card disclosure">
      <summary>
        <h2>{accepted ? "Risk accepted" : "Accept this risk…"}</h2>
      </summary>
      {accepted ? (
        <>
          <p>
            <span className="tag off">accepted risk</span> by <strong>{accepted.accepted_by}</strong> on {accepted.accepted_at.slice(0, 10)}
            {accepted.expires_at ? `, until ${accepted.expires_at.slice(0, 10)}` : ", no expiry"}.
          </p>
          <blockquote className="risk-reason">{accepted.reason}</blockquote>
          <p className="muted small-text">Accepted findings are left out of severity counts, new-finding alerts and the report's open findings.</p>
          <div className="row gap">
            <button type="button" onClick={() => void revoke()} {...gate}>
              Revoke acceptance
            </button>
          </div>
        </>
      ) : (
        <>
          <p className="muted small-text">
            Accept this finding when it is a known, tolerated risk (e.g. a compensating control). It stays visible but no longer
            counts as open. To accept only some items, use “Accept…” on them in the list above.
          </p>
          <AcceptForm id={id} onDone={onChange} />
        </>
      )}
      {error && <p className="error">{error}</p>}
    </details>
  );
}
