// Admin → Settings → System: the optional check for newer releases.

import { useEffect, useState } from "react";
import { api, errorMessage } from "../../api/client";
import type { SettingsResponse, UpdateSettings, UpdateStatus } from "../../api/types";
import { UPDATES_EVENT } from "../../components/UpdateBadge";
import { useApp } from "../../state/AppContext";
import { useSettingsPage, useUnsaved } from "./settingsGuard";

const DEFAULTS: UpdateSettings = { enabled: false, repo: "BenTheCyberOne/Copperhound", api_url: "https://api.github.com", prereleases: false };

function when(iso: string): string {
  return new Date(iso).toLocaleString();
}

export function UpdatesPanel({ data }: { data: SettingsResponse }) {
  const { notify, track } = useApp();
  const page = useSettingsPage();
  const saved = { ...DEFAULTS, ...data.settings.updates };
  const [form, setForm] = useState<UpdateSettings>(saved);
  const [status, setStatus] = useState<UpdateStatus | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [checking, setChecking] = useState(false);
  const dirty = JSON.stringify(form) !== JSON.stringify(saved);
  const custom = form.repo !== DEFAULTS.repo || form.api_url !== DEFAULTS.api_url;
  const [showSource, setShowSource] = useState(custom);

  useEffect(() => {
    api.updates().then(setStatus, () => undefined);
  }, [data]);

  const changed = (s: UpdateStatus) => {
    setStatus(s);
    window.dispatchEvent(new CustomEvent(UPDATES_EVENT));
  };

  const save = async (): Promise<boolean> => {
    setError(null);
    try {
      page.saved(await track(api.saveServerSettings({ ...page.latest().settings, updates: form })));
      notify(form.enabled ? "Update check on. The first check runs now." : "Update check off. No requests are made.");
      api.updates().then(changed, () => undefined);
      return true;
    } catch (err) {
      setError(errorMessage(err));
      return false;
    }
  };
  useUnsaved("updates", "Update check", dirty, save, () => setForm(saved));

  const checkNow = async () => {
    setChecking(true);
    try {
      changed(await track(api.checkUpdates()));
    } catch (err) {
      notify(errorMessage(err), "error");
    } finally {
      setChecking(false);
    }
  };

  const on = saved.enabled;
  return (
    <form
      className="card form-stack"
      onSubmit={(e) => {
        e.preventDefault();
        void save();
      }}
    >
      <h2>Updates</h2>
      <label className="toggle">
        <input type="checkbox" checked={form.enabled} onChange={(e) => setForm((f) => ({ ...f, enabled: e.target.checked }))} />
        Check for new releases once a day
      </label>
      <p className="muted small-text">
        Off by default, so nothing leaves this server. When on, the server asks the releases page of the repository below and the top bar shows
        when a newer version is out. Only a fixed User-Agent is sent; set <code>HTTPS_PROXY</code> if you go through a proxy.
      </p>
      <label className="toggle">
        <input type="checkbox" checked={form.prereleases} onChange={(e) => setForm((f) => ({ ...f, prereleases: e.target.checked }))} />
        Include pre-releases
      </label>
      {showSource ? (
        <>
          <div className="form-grid">
            <label htmlFor="upd-repo">Repository</label>
            <input id="upd-repo" value={form.repo} placeholder="owner/name" spellCheck={false} onChange={(e) => setForm((f) => ({ ...f, repo: e.target.value.trim() }))} />
            <label htmlFor="upd-api">Releases API</label>
            <input id="upd-api" value={form.api_url} spellCheck={false} onChange={(e) => setForm((f) => ({ ...f, api_url: e.target.value.trim() }))} />
          </div>
          <p className="muted small-text">
            For a fork: its <code>owner/name</code>. On Gitea or Forgejo, the API is <code>https://&lt;host&gt;/api/v1</code>.{" "}
            {custom && (
              <button type="button" className="link-btn" onClick={() => setForm((f) => ({ ...f, repo: DEFAULTS.repo, api_url: DEFAULTS.api_url }))}>
                Back to the official releases
              </button>
            )}
          </p>
        </>
      ) : (
        <p className="muted small-text">
          Checks <code>{form.repo}</code> on GitHub.{" "}
          <button type="button" className="link-btn" onClick={() => setShowSource(true)}>
            Use a fork or another server
          </button>
        </p>
      )}
      {on && status?.enabled && (
        <p className="small-text" aria-live="polite">
          {status.error ? (
            <span className="error">Last check failed: {status.error}</span>
          ) : status.newer && status.latest ? (
            <>
              <strong>{status.latest}</strong> is available (you run v{status.current}).{" "}
              {status.url && (
                <a href={status.url} target="_blank" rel="noreferrer noopener">
                  Release notes
                </a>
              )}{" "}
              See Upgrading in Help before you update.
            </>
          ) : status.checked_at ? (
            <>You run the newest release (v{status.current}).</>
          ) : (
            <span className="muted">Not checked yet.</span>
          )}
          {status.checked_at && <span className="muted"> Checked {when(status.checked_at)}.</span>}
        </p>
      )}
      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}
      <div className="row gap">
        <button type="submit" className="primary" disabled={!dirty}>
          Save
        </button>
        {dirty && (
          <button type="button" onClick={() => setForm(saved)}>
            Discard changes
          </button>
        )}
        {on && (
          <button type="button" disabled={dirty || checking} title={dirty ? "Save or discard your changes first" : undefined} onClick={() => void checkNow()}>
            {checking ? "Checking…" : "Check now"}
          </button>
        )}
      </div>
    </form>
  );
}
