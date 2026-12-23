// Confirmation before removing a Tier Zero mark: it changes findings and
// exposure for every user, so it asks first and records the reason (the
// server requires one). Built-in Tier Zero (Domain Admins, domain
// controllers, ...) needs an explicit extra confirmation.

import { useEffect, useState } from "react";
import { api } from "../api/client";
import { useApp } from "../state/AppContext";
import { KindBadge } from "./KindBadge";
import { Modal } from "./Modal";

export function Tier0UnmarkDialog() {
  const { tier0Unmark: node, requestTier0Unmark, setMarks } = useApp();
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [builtin, setBuiltin] = useState(false);
  const [understood, setUnderstood] = useState(false);
  useEffect(() => {
    setBuiltin(false);
    setUnderstood(false);
    if (!node) return;
    let live = true;
    api
      .node(node.id)
      .then((d) => live && setBuiltin(d.tier0_builtin === true))
      .catch(() => {});
    return () => {
      live = false;
    };
  }, [node]);
  if (!node) return null;
  const close = () => {
    setReason("");
    requestTier0Unmark(null);
  };
  const r = reason.trim();
  const ready = r.length > 0 && (!builtin || understood);
  const confirm = async () => {
    setBusy(true);
    const done = await setMarks(node.id, { tier0: false, reason: r, ...(builtin ? { confirm_builtin: true } : {}) });
    setBusy(false);
    // On an error (shown by setMarks) the dialog and the typed reason stay.
    if (done) close();
  };
  const group = node.kind === "Group" || node.kind === "AZGroup";
  return (
    <Modal
      title="Unmark Tier Zero?"
      onClose={close}
      footer={
        <>
          <span className="spacer" />
          <button type="button" onClick={close}>
            Cancel
          </button>
          <button type="button" className="danger" onClick={() => void confirm()} disabled={busy || !ready}>
            {busy ? "Unmarking…" : "Unmark Tier Zero"}
          </button>
        </>
      }
    >
      <div className="form-stack">
        <p className="row gap">
          <KindBadge kind={node.kind} /> <strong className="break">{node.name}</strong>
        </p>
        {builtin && (
          <p className="warn-text">
            This is built-in Tier Zero. Whoever controls it controls the domain, whatever the mark says. Unmarking it
            hides real paths, and its own default rights (such as owning domain objects) show up as findings.
          </p>
        )}
        <p>
          Findings and exposure are recomputed for everyone.{" "}
          {group ? "Members of this group may stop counting as Tier Zero, and paths to it no longer count as paths to Tier Zero." : "Paths to this object no longer count as paths to Tier Zero."}
        </p>
        <label className="form-field">
          <span className="field-title">Reason (required, kept in the audit log)</span>
          <textarea rows={2} maxLength={500} value={reason} onChange={(e) => setReason(e.target.value)} placeholder="e.g. decommissioned, not a control-plane asset" />
        </label>
        {builtin && (
          <label className="row gap">
            <input type="checkbox" checked={understood} onChange={(e) => setUnderstood(e.target.checked)} />
            <span>I understand this is built-in Tier Zero and want to unmark it anyway</span>
          </label>
        )}
      </div>
    </Modal>
  );
}
