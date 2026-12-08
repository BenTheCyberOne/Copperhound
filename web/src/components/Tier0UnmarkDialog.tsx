// Confirmation before removing a Tier Zero mark: it changes findings and
// exposure for every user, so it asks first and records an optional reason.

import { useState } from "react";
import { useApp } from "../state/AppContext";
import { KindBadge } from "./KindBadge";
import { Modal } from "./Modal";

export function Tier0UnmarkDialog() {
  const { tier0Unmark: node, requestTier0Unmark, setMarks } = useApp();
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  if (!node) return null;
  const close = () => {
    setReason("");
    requestTier0Unmark(null);
  };
  const confirm = async () => {
    setBusy(true);
    const r = reason.trim();
    await setMarks(node.id, { tier0: false, ...(r ? { reason: r } : {}) });
    setBusy(false);
    close();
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
          <button type="button" className="danger" onClick={() => void confirm()} disabled={busy}>
            {busy ? "Unmarking…" : "Unmark Tier Zero"}
          </button>
        </>
      }
    >
      <div className="form-stack">
        <p className="row gap">
          <KindBadge kind={node.kind} /> <strong className="break">{node.name}</strong>
        </p>
        <p>
          Findings and exposure are recomputed for everyone.{" "}
          {group ? "Members of this group may stop counting as Tier Zero, and paths to it no longer count as paths to Tier Zero." : "Paths to this object no longer count as paths to Tier Zero."}
        </p>
        <label className="form-field">
          <span className="field-title">Reason (optional, kept in the audit log)</span>
          <textarea rows={2} maxLength={500} value={reason} onChange={(e) => setReason(e.target.value)} placeholder="e.g. decommissioned, not a control-plane asset" />
        </label>
      </div>
    </Modal>
  );
}
