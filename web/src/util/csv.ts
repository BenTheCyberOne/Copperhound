/** Formats a value for display / CSV: objects as JSON, null/undefined as empty. */
export function cellText(v: unknown): string {
  if (v === null || v === undefined) return "";
  if (typeof v === "object") return JSON.stringify(v);
  return String(v);
}

function csvEscape(s: string): string {
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

/**
 * Text for one CSV cell. Spreadsheets run a text cell that starts with
 * `=`, `+`, `-` or `@` as a formula, and names in the data are not ours
 * (object names, the user names of failed sign-ins): such text gets a
 * leading apostrophe, which spreadsheets show as plain text. Numbers stay
 * numbers.
 */
export function csvCell(v: unknown): string {
  const s = cellText(v);
  return typeof v !== "number" && /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
}

/** Downloads rows as an RFC 4180 CSV file. */
export function downloadCsv(name: string, header: string[], rows: unknown[][]): void {
  const lines = [header, ...rows].map((r) => r.map((v) => csvEscape(csvCell(v))).join(","));
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([`${lines.join("\r\n")}\r\n`], { type: "text/csv;charset=utf-8" }));
  a.download = name;
  a.click();
  window.setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
