import { useEffect, useRef, type ReactNode } from "react";

interface Props {
  title: string;
  onClose: () => void;
  children: ReactNode;
  footer?: ReactNode;
  wide?: boolean;
  /** Extra class on the <dialog>, e.g. "confirm". */
  className?: string;
  /** role="alertdialog" for confirmations. */
  role?: "dialog" | "alertdialog";
}

/**
 * Native <dialog> modal: focus trapping, Escape and backdrop handled by the browser.
 * On close, focus goes back to whatever opened it (the browser would leave it on <body>).
 */
export function Modal({ title, onClose, children, footer, wide, className, role }: Props) {
  const ref = useRef<HTMLDialogElement>(null);

  useEffect(() => {
    const d = ref.current;
    const active = document.activeElement instanceof HTMLElement && document.activeElement !== document.body ? document.activeElement : null;
    // The element that opened the dialog (not an autoFocus field inside it).
    const opener = active && !d?.contains(active) ? active : null;
    if (d && !d.open) {
      d.showModal();
      // showModal focuses the first focusable element, the close button. Start on the element
      // marked data-autofocus instead (React's autoFocus fires while the dialog is still
      // closed), else on the first field of the body.
      const start = d.querySelector<HTMLElement>("[data-autofocus]") ?? d.querySelector<HTMLElement>(".modal-body :is(input, select, textarea):not([type=hidden]):not(:disabled)");
      start?.focus();
    }
    return () => {
      d?.close();
      // After React has removed the dialog; skip it when the opener went away or focus moved on.
      window.setTimeout(() => {
        const active = document.activeElement;
        if (opener?.isConnected && (!active || active === document.body)) opener.focus();
      }, 0);
    };
  }, []);

  return (
    <dialog
      ref={ref}
      className={`modal ${wide ? "wide" : ""} ${className ?? ""}`}
      role={role}
      aria-label={title}
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      onMouseDown={(e) => {
        if (e.target === ref.current) onClose();
      }}
    >
      <div className="modal-head">
        <h2>{title}</h2>
        <button type="button" className="icon-btn" aria-label="Close" onClick={onClose}>
          ×
        </button>
      </div>
      <div className="modal-body">{children}</div>
      {footer && <div className="modal-foot">{footer}</div>}
    </dialog>
  );
}
