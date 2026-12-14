import { useCallback, useRef, useState, type ReactNode } from "react";
import { Modal } from "./Modal";

export interface ConfirmOptions {
  /** Names the object, e.g. "Delete user alice?". */
  title: string;
  /** What happens, in a sentence or two. */
  body?: ReactNode;
  /** The verb on the button, e.g. "Delete". */
  confirmLabel: string;
  cancelLabel?: string;
  /** Red button: the action destroys or removes something. */
  danger?: boolean;
}

/**
 * One confirmation dialog for the whole app, instead of window.confirm: the object in the
 * title, the consequence in the body, the verb on the button. Esc or Cancel says no, and
 * focus goes back to the button that asked (Modal does that).
 */
export function ConfirmDialog({ title, body, confirmLabel, cancelLabel = "Cancel", danger, onConfirm, onCancel }: ConfirmOptions & { onConfirm: () => void; onCancel: () => void }) {
  return (
    <Modal
      title={title}
      onClose={onCancel}
      className="confirm"
      role="alertdialog"
      footer={
        <>
          <span className="spacer" />
          <button type="button" onClick={onCancel} data-autofocus={danger ? "" : undefined}>
            {cancelLabel}
          </button>
          <button type="button" className={danger ? "danger-solid" : "primary"} onClick={onConfirm} data-autofocus={danger ? undefined : ""}>
            {confirmLabel}
          </button>
        </>
      }
    >
      {body ? <div className="confirm-body">{body}</div> : null}
    </Modal>
  );
}

/**
 * `const [confirm, confirmDialog] = useConfirm();` then `if (!(await confirm({...}))) return;`
 * and render `{confirmDialog}` somewhere in the component.
 */
export function useConfirm(): [(opts: ConfirmOptions) => Promise<boolean>, ReactNode] {
  const [opts, setOpts] = useState<ConfirmOptions | null>(null);
  const resolver = useRef<((ok: boolean) => void) | null>(null);
  const confirm = useCallback((o: ConfirmOptions) => {
    resolver.current?.(false);
    setOpts(o);
    return new Promise<boolean>((resolve) => {
      resolver.current = resolve;
    });
  }, []);
  const finish = (ok: boolean) => {
    resolver.current?.(ok);
    resolver.current = null;
    setOpts(null);
  };
  const dialog = opts ? <ConfirmDialog {...opts} onConfirm={() => finish(true)} onCancel={() => finish(false)} /> : null;
  return [confirm, dialog];
}
