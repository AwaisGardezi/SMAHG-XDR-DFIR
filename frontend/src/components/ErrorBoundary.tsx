import { Component, type ErrorInfo, type ReactNode } from "react";
import { btnGhost, btnPrimary } from "../components";

/**
 * Route-level error boundary.
 *
 * Without one, a single render error inside any page unmounts the whole tree
 * and the analyst gets a white screen with no way back. Here the shell stays
 * up and the failing panel explains itself — an operator can keep working in
 * another section while the broken view is reported.
 */
export default class ErrorBoundary extends Component<
  { children: ReactNode; onReset?: () => void },
  { error: Error | null; info: ErrorInfo | null }
> {
  state: { error: Error | null; info: ErrorInfo | null } = { error: null, info: null };

  static getDerivedStateFromError(error: Error) {
    return { error, info: null };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    this.setState({ error, info });
    // Keep the detail in the console so an analyst can paste it into a report.
    console.error("SMAHG view crashed:", error, info.componentStack);
  }

  private reset = () => {
    this.setState({ error: null, info: null });
    this.props.onReset?.();
  };

  render() {
    const { error, info } = this.state;
    if (!error) return this.props.children;

    return (
      <div className="mx-auto max-w-2xl p-6 sm:p-10">
        <div
          role="alert"
          className="rounded-xl border border-red-500/30 bg-red-muted p-6"
        >
          <div className="flex items-center gap-2.5">
            <span aria-hidden className="text-lg">
              ⚠
            </span>
            <h1 className="text-[15px] font-bold text-red">This view failed to render</h1>
          </div>
          <p className="mt-2 text-xs leading-relaxed text-ink-1">
            The platform itself is still running — other sections remain usable. The
            error is recorded below so nothing is lost.
          </p>

          <pre className="hash-mono mt-4 max-h-40 overflow-auto rounded-lg border border-edge-1 bg-surface-0/70 p-3 text-[11px] text-ink-2">
            {error.message}
            {info?.componentStack ? `\n${info.componentStack.trim()}` : ""}
          </pre>

          <div className="mt-5 flex flex-wrap gap-2.5">
            <button onClick={this.reset} className={btnPrimary}>
              Try again
            </button>
            <button onClick={() => window.location.reload()} className={btnGhost}>
              Reload the console
            </button>
            <button onClick={() => window.location.assign("/")} className={btnGhost}>
              Back to dashboard
            </button>
          </div>
        </div>
      </div>
    );
  }
}
