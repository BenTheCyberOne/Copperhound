/**
 * An object name that, when too long, is shortened in the middle so the end
 * stays visible: "DOMAIN ADMINS@CORP.LOCAL" → "DOMAIN AD…@CORP.LOCAL". The
 * domain is what tells same-named objects of different domains apart.
 */
export function MiddleName({ name, className }: { name: string; className?: string }) {
  const at = name.lastIndexOf("@");
  const dot = name.indexOf(".");
  const cut = at > 0 ? at : dot > 0 ? dot : -1;
  if (cut < 0) {
    return (
      <span className={`mid-name ${className ?? ""}`} title={name}>
        <span className="mid-head">{name}</span>
      </span>
    );
  }
  return (
    <span className={`mid-name ${className ?? ""}`} title={name}>
      <span className="mid-head">{name.slice(0, cut)}</span>
      <span className="mid-tail">{name.slice(cut)}</span>
    </span>
  );
}
