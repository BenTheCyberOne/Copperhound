import { Component, type ErrorInfo, type ReactNode } from "react";

/**
 * Last line of defence: a rendering error anywhere below would otherwise
 * leave a blank page. Shows what happened and a way back.
 */
export class ErrorBoundary extends Component<{ children: ReactNode }, { error: Error | null }> {
  override state: { error: Error | null } = { error: null };

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  override componentDidCatch(error: Error, info: ErrorInfo) {
    console.error(error, info.componentStack);
  }

  override render() {
    const { error } = this.state;
    if (!error) return this.props.children;
    return (
      <div className="app-error" role="alert">
        <h1>Something went wrong</h1>
        <p>The page hit an error it could not recover from. Your data is not affected.</p>
        <pre>{error.message}</pre>
        <div className="row">
          <button type="button" className="primary" onClick={() => window.location.reload()}>
            Reload
          </button>
          <button
            type="button"
            onClick={() => {
              window.location.hash = "";
              window.location.reload();
            }}
          >
            Go to the start page
          </button>
        </div>
      </div>
    );
  }
}
