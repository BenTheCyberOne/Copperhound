import { useCallback, useEffect, useState, type FormEvent } from "react";
import { api, errorMessage } from "../../../api/client";
import type { SiemConfig, SiemDest, SiemDestIn, SiemKind, SiemSeverity, SiemType } from "../../../api/types";
import { Modal } from "../../../components/Modal";
import { KEEP_SECRET, SecretField, secretPayload, type SecretEdit } from "../../../components/SecretField";
import { EmptyState } from "../../../components/StatusView";
import { useApp } from "../../../state/AppContext";
import { useConfirm } from "../../../components/ConfirmDialog";

const TYPE_LABEL: Record<SiemType, string> = { syslog: "Syslog", splunk: "Splunk HEC", sentinel: "Microsoft Sentinel", http: "HTTP (JSON lines)" };
const KIND_LABEL: Record<SiemKind, string> = { audit: "Audit log", alert: "Change alerts", posture: "Posture snapshots", finding: "Finding status" };
const SEVERITIES: SiemSeverity[] = ["info", "low", "medium", "high", "critical"];

/** What GET returned, as a PUT item (no token: the server keeps it). */
function toInput(d: SiemDest): SiemDestIn {
  const { id, name, type, enabled, kinds, min_severity, host, port, transport, format, framing, facility, url, header, index, sourcetype, tenant_id, client_id, dcr_id, stream, authority, ca_pem } = d;
  return { id, name, type, enabled, kinds, min_severity, host, port, transport, format, framing, facility, url, header, index, sourcetype, tenant_id, client_id, dcr_id, stream, authority, ca_pem };
}

function where(d: SiemDest): string {
  if (d.type === "syslog") return `${d.host}:${d.port} · ${d.transport.toUpperCase()} · ${d.format.toUpperCase()}`;
  if (d.type === "sentinel") return `${d.url} · ${d.stream}`;
  return d.url;
}

function sends(d: SiemDest): string {
  const kinds = d.kinds.length === 0 ? "everything" : d.kinds.map((k) => KIND_LABEL[k].toLowerCase()).join(", ");
  return d.min_severity === "info" ? kinds : `${kinds} · ${d.min_severity}+`;
}

function StatusCell({ d }: { d: SiemDest }) {
  const s = d.status;
  const skipped = s.skipped > 0 && (
    <span
      className="muted small-text"
      title="Events this destination did not get: removed from the queue before their turn, dropped with “Skip backlog”, or refused by it"
    >
      {" "}
      · {s.skipped.toLocaleString()} skipped
    </span>
  );
  if (!d.enabled) return <span className="muted small-text">off{skipped}</span>;
  if (s.last_error) {
    // "<time>: <reason>"
    const reason = s.last_error.replace(/^\S+?Z: /, "");
    return (
      <>
        <span className="delivery failed" title={s.last_error}>
          <span aria-hidden="true">✕</span> {s.pending.toLocaleString()} waiting · retrying
        </span>
        {skipped}
        <div className="muted small-text ellipsis" title={s.last_error}>
          {reason}
        </div>
      </>
    );
  }
  return (
    <span className="small-text" title={s.last_ok ? `Last delivery ${new Date(s.last_ok).toLocaleString()}` : undefined}>
      {s.delivered.toLocaleString()} sent{s.pending > 0 && ` · ${s.pending} waiting`}
      {skipped}
    </span>
  );
}

function DestDialog({ dest, onClose, onSave }: { dest: SiemDest | null; onClose: () => void; onSave: (d: SiemDestIn) => Promise<void> }) {
  const [type, setType] = useState<SiemType>(dest?.type ?? "syslog");
  const [name, setName] = useState(dest?.name ?? "");
  const [enabled, setEnabled] = useState(dest?.enabled ?? true);
  const [kinds, setKinds] = useState<SiemKind[]>(dest?.kinds ?? []);
  const [minSev, setMinSev] = useState<SiemSeverity>(dest?.min_severity ?? "info");
  const [host, setHost] = useState(dest?.host ?? "");
  const [port, setPort] = useState(dest?.port ? String(dest.port) : "");
  const [transport, setTransport] = useState(dest?.transport ?? "tls");
  const [format, setFormat] = useState(dest?.format ?? "cef");
  const [framing, setFraming] = useState(dest?.framing ?? "octet");
  const [facility, setFacility] = useState(String(dest?.facility ?? 16));
  const [url, setUrl] = useState(dest?.url ?? "");
  const [token, setToken] = useState<SecretEdit>(dest?.token_set ? KEEP_SECRET : { mode: "set", text: "" });
  const [header, setHeader] = useState(dest?.header ?? "");
  const [index, setIndex] = useState(dest?.index ?? "");
  const [sourcetype, setSourcetype] = useState(dest?.sourcetype ?? "");
  const [tenant, setTenant] = useState(dest?.tenant_id ?? "");
  const [client, setClient] = useState(dest?.client_id ?? "");
  const [dcr, setDcr] = useState(dest?.dcr_id ?? "");
  const [stream, setStream] = useState(dest?.stream ?? "");
  const [authority, setAuthority] = useState(dest?.authority ?? "");
  const [ca, setCa] = useState(dest?.ca_pem ?? "");
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setError(null);
    try {
      await onSave({
        id: dest?.id,
        name: name.trim(),
        type,
        enabled,
        kinds,
        min_severity: minSev,
        host: host.trim(),
        port: port.trim() ? Number(port) : 0,
        transport,
        format,
        framing,
        facility: Number(facility),
        url: url.trim(),
        token: secretPayload(token),
        header: header.trim(),
        index: index.trim(),
        sourcetype: sourcetype.trim(),
        tenant_id: tenant.trim(),
        client_id: client.trim(),
        dcr_id: dcr.trim(),
        stream: stream.trim(),
        authority: authority.trim(),
        ca_pem: ca.trim(),
      });
    } catch (err) {
      setError(errorMessage(err));
      setSaving(false);
    }
  };

  const tls = type !== "syslog" || transport === "tls";
  return (
    <Modal title={dest ? `Edit “${dest.name}”` : "New SIEM destination"} onClose={onClose}>
      <form className="form-stack" onSubmit={(e) => void submit(e)}>
        <label>
          Type
          <select value={type} onChange={(e) => setType(e.target.value as SiemType)} disabled={!!dest}>
            {(Object.keys(TYPE_LABEL) as SiemType[]).map((t) => (
              <option key={t} value={t}>
                {TYPE_LABEL[t]}
              </option>
            ))}
          </select>
        </label>
        <label>
          Name
          <input value={name} onChange={(e) => setName(e.target.value)} required autoFocus placeholder={type === "syslog" ? "QRadar" : TYPE_LABEL[type]} />
        </label>

        {type === "syslog" && (
          <>
            <div className="row gap">
              <label className="grow">
                Host
                <input value={host} onChange={(e) => setHost(e.target.value)} required placeholder="siem.corp.example" />
              </label>
              <label>
                Port
                <input inputMode="numeric" value={port} onChange={(e) => setPort(e.target.value.replace(/\D/g, ""))} placeholder={transport === "tls" ? "6514" : "514"} size={6} />
              </label>
            </div>
            <div className="row gap">
              <label>
                Transport
                <select value={transport} onChange={(e) => setTransport(e.target.value as typeof transport)}>
                  <option value="tls">TLS</option>
                  <option value="tcp">TCP</option>
                  <option value="udp">UDP</option>
                </select>
              </label>
              <label>
                Message
                <select value={format} onChange={(e) => setFormat(e.target.value as typeof format)}>
                  <option value="cef">CEF</option>
                  <option value="json">JSON</option>
                </select>
              </label>
              {transport !== "udp" && (
                <label>
                  Framing
                  <select value={framing} onChange={(e) => setFraming(e.target.value as typeof framing)}>
                    <option value="octet">Length prefix</option>
                    <option value="newline">Newline</option>
                  </select>
                </label>
              )}
              <label>
                Facility
                <select value={facility} onChange={(e) => setFacility(e.target.value)}>
                  {Array.from({ length: 24 }, (_, i) => (
                    <option key={i} value={i}>
                      {i >= 16 ? `local${i - 16}` : i}
                    </option>
                  ))}
                </select>
              </label>
            </div>
            {transport === "udp" && <p className="muted small-text">UDP can drop messages silently and caps them at 8 KB. Prefer TLS.</p>}
          </>
        )}

        {type !== "syslog" && (
          <label>
            {type === "splunk" ? "HEC URL" : type === "sentinel" ? "Data collection endpoint" : "URL"}
            <input
              type="url"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              required
              placeholder={
                type === "splunk" ? "https://splunk.corp.example:8088" : type === "sentinel" ? "https://my-dce-abcd.westeurope-1.ingest.monitor.azure.com" : "https://logs.corp.example/ingest"
              }
            />
          </label>
        )}

        {type === "splunk" && (
          <>
            <SecretField label="HEC token" isSet={!!dest?.token_set} edit={token} onChange={setToken} required />
            <div className="row gap">
              <label className="grow">
                Index <span className="muted">(optional)</span>
                <input value={index} onChange={(e) => setIndex(e.target.value)} placeholder="token default" />
              </label>
              <label className="grow">
                Sourcetype
                <input value={sourcetype} onChange={(e) => setSourcetype(e.target.value)} placeholder="copperhound" />
              </label>
            </div>
          </>
        )}

        {type === "sentinel" && (
          <>
            <div className="row gap">
              <label className="grow">
                Tenant ID
                <input value={tenant} onChange={(e) => setTenant(e.target.value)} required />
              </label>
              <label className="grow">
                App (client) ID
                <input value={client} onChange={(e) => setClient(e.target.value)} required />
              </label>
            </div>
            <SecretField label="Client secret" isSet={!!dest?.token_set} edit={token} onChange={setToken} required />
            <div className="row gap">
              <label className="grow">
                DCR immutable ID
                <input value={dcr} onChange={(e) => setDcr(e.target.value)} required placeholder="dcr-…" />
              </label>
              <label className="grow">
                Stream
                <input value={stream} onChange={(e) => setStream(e.target.value)} placeholder="Custom-CopperHound_CL" />
              </label>
            </div>
            <p className="muted small-text">The app needs the Monitoring Metrics Publisher role on the data collection rule. Table setup is in the deployment guide.</p>
          </>
        )}

        {type === "http" && (
          <>
            <SecretField label="Credential (optional)" isSet={!!dest?.token_set} edit={token} onChange={setToken} />
            <label>
              Header name <span className="muted">(empty: Authorization: Bearer)</span>
              <input value={header} onChange={(e) => setHeader(e.target.value)} placeholder="X-Api-Key" />
            </label>
          </>
        )}

        <fieldset className="channel-checklist">
          <legend>Send</legend>
          {(Object.keys(KIND_LABEL) as SiemKind[]).map((k) => (
            <label key={k} className="check">
              <input
                type="checkbox"
                checked={kinds.length === 0 || kinds.includes(k)}
                onChange={(e) => {
                  const cur = kinds.length === 0 ? (Object.keys(KIND_LABEL) as SiemKind[]) : kinds;
                  const next = e.target.checked ? [...cur, k] : cur.filter((x) => x !== k);
                  setKinds(next.length === 4 ? [] : next);
                }}
              />
              {KIND_LABEL[k]}
            </label>
          ))}
          <label>
            Lowest severity
            <select value={minSev} onChange={(e) => setMinSev(e.target.value as SiemSeverity)}>
              {SEVERITIES.map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>
          </label>
        </fieldset>

        {tls && (
          <details open={!!ca}>
            <summary className="small-text">Private CA</summary>
            <label>
              CA certificates (PEM), trusted in addition to the system ones
              <textarea rows={4} className="chql-editor" spellCheck={false} value={ca} onChange={(e) => setCa(e.target.value)} placeholder="-----BEGIN CERTIFICATE-----" />
            </label>
            {type === "sentinel" && (
              <label>
                Sign-in authority
                <input value={authority} onChange={(e) => setAuthority(e.target.value)} placeholder="https://login.microsoftonline.com" />
              </label>
            )}
          </details>
        )}

        <label className="toggle">
          <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
          Enabled
        </label>
        {error && <p className="error">{error}</p>}
        <div className="row gap">
          <span className="spacer" />
          <button type="button" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="primary" disabled={saving || !name.trim() || (type === "syslog" ? !host.trim() : !url.trim())}>
            {saving ? "Saving…" : "Save"}
          </button>
        </div>
      </form>
    </Modal>
  );
}

/** Notifications → SIEM: continuous export of audit, alert, posture and finding events. */
export function SiemTab() {
  const [confirm, confirmDialog] = useConfirm();
  const { notify, track } = useApp();
  const [cfg, setCfg] = useState<SiemConfig | null>(null);
  const [dialog, setDialog] = useState<{ dest: SiemDest | null } | null>(null);
  const [error, setError] = useState<string | null>(null);

  const reload = useCallback(() => {
    api.siem().then(setCfg, (e: unknown) => setError(errorMessage(e)));
  }, []);
  useEffect(reload, [reload]);
  // Delivery counters move on their own.
  useEffect(() => {
    const t = window.setInterval(reload, 15_000);
    return () => window.clearInterval(t);
  }, [reload]);

  const save = async (enabled: boolean, list: SiemDestIn[]) => setCfg(await track(api.saveSiem(enabled, list)));

  const toggle = async (on: boolean) => {
    if (!cfg) return;
    try {
      await save(on, cfg.destinations.map(toInput));
    } catch (e) {
      notify(errorMessage(e), "error");
    }
  };

  const test = async (d: SiemDest) => {
    try {
      const r = await track(api.testSiemDest(d.id));
      notify(r.ok ? `${d.name}: test event sent` : `${d.name}: ${r.error ?? "failed"}`, r.ok ? "info" : "error");
    } catch (e) {
      notify(errorMessage(e), "error");
    }
  };

  const skip = async (d: SiemDest) => {
    if (!(await confirm({ title: `Drop ${d.status.pending} waiting events for “${d.name}”?`, body: "They are not sent to this destination. They stay available from the pull API while they are stored.", confirmLabel: "Drop events", danger: true }))) return;
    try {
      setCfg(await track(api.skipSiemBacklog(d.id)));
    } catch (e) {
      notify(errorMessage(e), "error");
    }
  };

  const remove = async (d: SiemDest) => {
    if (!cfg || !(await confirm({ title: `Delete SIEM destination “${d.name}”?`, body: "Events stop going to it.", confirmLabel: "Delete", danger: true }))) return;
    try {
      await save(cfg.enabled, cfg.destinations.filter((x) => x.id !== d.id).map(toInput));
    } catch (e) {
      notify(errorMessage(e), "error");
    }
  };

  return (
    <section className="card">
      <div className="section-head">
        <div>
          <h2>SIEM</h2>
          <p className="muted small-text">
            Streams the audit log, change alerts, posture snapshots and finding status to your SIEM. Events queue on disk, so nothing is lost while a
            destination is down.
          </p>
        </div>
        <button type="button" className="primary" onClick={() => setDialog({ dest: null })} disabled={!cfg}>
          Add destination
        </button>
      </div>
      {error && <p className="error">{error}</p>}
      {cfg && (
        <>
          <label className="toggle">
            <input type="checkbox" checked={cfg.enabled} onChange={(e) => void toggle(e.target.checked)} />
            Export events
          </label>
          {!cfg.enabled && cfg.destinations.length > 0 && <p className="muted small-text">Off: nothing is recorded or sent.</p>}
          {cfg.destinations.length === 0 && <EmptyState title="No destinations">Add syslog, Splunk, Sentinel or an HTTP endpoint, or pull events from the API.</EmptyState>}
          {cfg.destinations.length > 0 && (
            <table className="data-table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Where</th>
                  <th>Sends</th>
                  <th>Status</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {cfg.destinations.map((d) => (
                  <tr key={d.id} className={d.enabled ? "" : "row-disabled"}>
                    <td>
                      {d.name} <span className="muted small-text">{TYPE_LABEL[d.type]}</span>
                    </td>
                    <td className="small-text ellipsis">{where(d)}</td>
                    <td className="small-text">{sends(d)}</td>
                    <td>
                      <StatusCell d={d} />
                    </td>
                    <td className="row-actions">
                      <button type="button" className="small" onClick={() => void test(d)}>
                        Test
                      </button>
                      {d.status.pending > 0 && d.status.last_error && (
                        <button type="button" className="small" onClick={() => void skip(d)}>
                          Skip backlog
                        </button>
                      )}
                      <button type="button" className="small" onClick={() => setDialog({ dest: d })}>
                        Edit
                      </button>
                      <button type="button" className="small danger" onClick={() => void remove(d)}>
                        Delete
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          <p className="muted small-text">
            Prefer to pull? <code>GET /api/v1/siem/events?after=0</code> with an admin API token, then pass the returned <code>next</code> each time.
            {cfg.oldest_seq !== null && ` ${(cfg.latest_seq - cfg.oldest_seq + 1).toLocaleString()} events stored.`}
          </p>
        </>
      )}
      {dialog && cfg && (
        <DestDialog
          dest={dialog.dest}
          onClose={() => setDialog(null)}
          onSave={async (d) => {
            const list = dialog.dest ? cfg.destinations.map((x) => (x.id === d.id ? d : toInput(x))) : [...cfg.destinations.map(toInput), d];
            await save(cfg.enabled || !dialog.dest, list);
            setDialog(null);
          }}
        />
      )}
      {confirmDialog}
    </section>
  );
}
