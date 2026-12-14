import { useApp } from "../state/AppContext";

/** A titled, copyable block of commands or script text. */
export function CodeBlock({ title, text }: { title: string; text: string }) {
  const { notify } = useApp();
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      notify(`Copied ${title}`);
    } catch {
      notify("Clipboard not available: select the text and copy it", "warn");
    }
  };
  return (
    <div className="code-block-wrap">
      <div className="code-block-head">
        <span className="field-title">{title}</span>
        <button type="button" className="small" onClick={() => void copy()}>
          Copy
        </button>
      </div>
      <pre className="code-block">{text}</pre>
    </div>
  );
}
