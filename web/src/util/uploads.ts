/** File types the server takes, for when it does not say (`limits.upload_extensions`). */
export const DEFAULT_EXTENSIONS = [".json", ".zip", ".ldif", ".ldf", ".ldif.gz", ".dat", ".csv", ".txt"];

/** `accept` for a file input; pickers only match the last part of ".ldif.gz". */
export function acceptAttr(extensions: string[]): string {
  const last = extensions.map((e) => `.${e.split(".").pop()}`);
  return [...new Set([...extensions, ...last])].join(",");
}
