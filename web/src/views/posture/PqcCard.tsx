import { api } from "../../api/client";
import type { PqStatus, PqcReport } from "../../api/types";
import { useAnalysis } from "../../hooks/useAnalysis";
import { useCatalog } from "../../state/CatalogContext";

const TAG: Record<PqStatus, string> = {
  too_weak: "state-failed",
  past_disallowed: "state-failed",
  past_deprecated: "warn",
  expires: "",
  post_quantum: "ok",
  unknown: "",
};

function keyText(c: PqcReport["cas"][number]): string {
  if (c.parameters && c.algorithm !== "RSA") return `${c.algorithm} ${c.parameters}`;
  return c.key_size ? `${c.algorithm} ${c.key_size}` : c.algorithm;
}

/** CA keys against the NIST IR 8547 deadlines. Hidden when there are no CAs or the user cannot see forest data. */
export function PqcCard() {
  const { generation } = useCatalog();
  const state = useAnalysis<PqcReport>(api.pqc, `pqc|${generation}`);
  const r = state.data;
  if (!r || (r.key_data && r.cas.length === 0)) return null;
  const late = r.cas.filter((c) => c.status === "past_disallowed" || c.status === "past_deprecated").length;
  const weak = r.cas.filter((c) => c.status === "too_weak").length;

  return (
    <section className="card">
      <div className="section-head">
        <h2>Post-quantum readiness</h2>
        <span className="muted small-text">CA keys against the NIST IR 8547 deadlines</span>
      </div>
      {!r.key_data ? (
        <p className="muted">
          No CA key data yet. It comes from LDAP data (the built-in collector, LDIF or AD Explorer), not SharpHound. Graph built by an older version? Rebuild
          the graph once.
        </p>
      ) : (
        <>
          <p>
            {late > 0
              ? `${late} of ${r.cas.length} CA certificates outlive their deadline and need a replacement hierarchy before then.`
              : `None of the ${r.cas.length} CA certificates outlives its deadline.`}
            {weak > 0 && ` ${weak} ${weak === 1 ? "is" : "are"} already too weak.`}
          </p>
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>CA</th>
                  <th>Key</th>
                  <th>Signed with</th>
                  <th>Expires</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {r.cas.map((c) => (
                  <tr key={c.objectid}>
                    <td>
                      {c.name} <span className="muted small-text">{c.roles.join(", ")}</span>
                    </td>
                    <td className="nowrap">{keyText(c)}</td>
                    <td className="nowrap">{c.signature_hash}</td>
                    <td className="nowrap">{c.expires ?? "—"}</td>
                    <td>
                      <span className={`tag ${TAG[c.status]}`}>{c.status_label}</span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="muted small-text">
            RSA-2048 and other 112-bit keys are deprecated after {r.deprecated_after.slice(0, 4)}; every RSA and ECC key is disallowed after{" "}
            {r.disallowed_after.slice(0, 4)}. AD CS can&apos;t switch a CA to ML-DSA in place, so plan the new hierarchy early.
          </p>
        </>
      )}
    </section>
  );
}
