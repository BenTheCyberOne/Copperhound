// Mock of GET /pqc: CA keys of the demo forest against the NIST IR 8547 dates.

import type { PqcReport } from "../api/types";

const day = (iso: string) => Math.floor(Date.parse(`${iso}T00:00:00Z`) / 1000);

export function pqcReport(): PqcReport {
  const ca = (
    name: string,
    roles: string[],
    algorithm: string,
    key_size: number,
    parameters: string | null,
    signature_hash: string,
    expires: string,
    status: PqcReport["cas"][number]["status"],
    status_label: string,
  ) => ({
    objectid: `mock-${name}`,
    name,
    roles,
    thumbprint: "",
    algorithm,
    key_size,
    parameters,
    signature_hash,
    not_after: day(expires),
    expires,
    security_bits: algorithm === "RSA" ? (key_size >= 3072 ? 128 : 112) : key_size / 2,
    status,
    status_label,
  });
  return {
    key_data: true,
    deprecated_after: "2030-12-31",
    disallowed_after: "2035-12-31",
    cas: [
      ca("CORP-ROOT-CA@CORP.LOCAL", ["RootCA", "AIACA"], "RSA", 2048, null, "SHA-256", "2041-03-14", "past_disallowed", "Valid after 2035"),
      ca("CORP-ISSUING-CA@CORP.LOCAL", ["EnterpriseCA", "AIACA"], "RSA", 2048, null, "SHA-256", "2032-06-30", "past_deprecated", "Valid after 2030"),
      ca("CORP-ECC-CA@CORP.LOCAL", ["EnterpriseCA"], "ECDSA", 384, "P-384", "SHA-384", "2029-09-01", "expires", "Expires in time"),
    ],
  };
}
