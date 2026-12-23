// Admin → SSO → SCIM provisioning: let the identity provider create, disable
// and remove single sign-on accounts (GET/PUT /scim, POST /scim/token).

import { useEffect, useState } from "react";
import { api, errorMessage } from "../../api/client";
import type { ScimConfig } from "../../api/types";
import { useApp } from "../../state/AppContext";
import { useConfirm } from "../../components/ConfirmDialog";
import { day } from "../../util/format";

export function ScimSettings() {
  const [confirm, confirmDialog] = useConfirm();
  const { notify, track } = useApp();
  const [c, setC] = useState<ScimConfig | null>(null);
  const [token, setToken] = useState<string | null>(null);
  useEffect(() => {
    api.scim().then(setC, () => setC(null));
  }, []);
  if (!c) return null;

  const save = async (patch: Partial<ScimConfig>) => {
    try {
      setC(await track(api.saveScim({ enabled: c.enabled, default_role: c.default_role, allow_admin: c.allow_admin, ...patch })));
    } catch (e) {
      notify(errorMessage(e), "error");
    }
  };
  const newToken = async () => {
    if (c.token_set && !(await confirm({ title: "Make a new SCIM token?", body: "The current token stops working at once; update your identity provider with the new one.", confirmLabel: "Make new token", danger: true }))) return;
    try {
      const r = await track(api.newScimToken());
      setToken(r.token);
      setC(r);
    } catch (e) {
      notify(errorMessage(e), "error");
    }
  };
  const url = `${window.location.origin}${c.endpoint}`;

  return (
    <section className="card form-stack">
      <h2>SCIM provisioning</h2>
      <p className="muted small-text">
        Let Entra ID or Okta create, disable and remove sign-on accounts. Point its SCIM app at <code>{url}</code> with the token below.
        Roles still come from the group mapping when people sign in.
      </p>
      <label className="toggle">
        <input type="checkbox" checked={c.enabled} onChange={(e) => void save({ enabled: e.target.checked })} />
        On
      </label>
      <div className="form-grid">
        <label htmlFor="scim-role">New accounts start as</label>
        <select id="scim-role" value={c.default_role} onChange={(e) => void save({ default_role: e.target.value as ScimConfig["default_role"] })}>
          <option value="viewer">Viewer</option>
          <option value="analyst">Analyst</option>
        </select>
      </div>
      <label className="toggle">
        <input type="checkbox" checked={c.allow_admin} onChange={(e) => void save({ allow_admin: e.target.checked })} />
        Allow the identity provider to grant admin
      </label>
      <div className="row gap wrap">
        <button type="button" onClick={() => void newToken()}>
          {c.token_set ? "New token" : "Make token"}
        </button>
        <span className="muted small-text">
          {c.users} account{c.users === 1 ? "" : "s"} provisioned{c.token_created ? ` · token made ${day(c.token_created)}` : ""}
        </span>
      </div>
      {token && (
        <p className="notice">
          <span>
            Copy it now, it won&apos;t be shown again: <code className="selectable">{token}</code>
          </span>
        </p>
      )}
      {confirmDialog}
    </section>
  );
}
