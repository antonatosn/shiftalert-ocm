import { Component, type ReactNode } from 'react';
import { redactString } from '../../shared/redact.js';

export interface ErrorBoundaryProps {
  readonly surfaceName: string;
  readonly children: ReactNode;
}

interface ErrorBoundaryState {
  readonly hasError: boolean;
  readonly error: unknown;
}

function formatSafeErrorMessage(error: unknown): string {
  let raw = '';
  if (error instanceof Error && typeof error.message === 'string') {
    raw = error.message;
  } else if (typeof error === 'string') {
    raw = error;
  } else if (
    typeof error === 'object' &&
    error !== null &&
    'message' in error &&
    typeof (error as { readonly message?: unknown }).message === 'string'
  ) {
    raw = (error as { readonly message: string }).message;
  }
  const trimmed = redactString(raw).trim();
  return trimmed.length > 0 ? trimmed.slice(0, 400) : 'Unexpected UI error';
}

/**
 * Shared utilitarian React error boundary for extension UI surfaces.
 * Catches uncaught render errors and exposes bounded recovery actions.
 */
export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  public override state: ErrorBoundaryState = { hasError: false, error: null };

  public static getDerivedStateFromError(error: unknown): ErrorBoundaryState {
    return { hasError: true, error };
  }

  private readonly handleReload = (): void => {
    if (typeof window !== 'undefined') {
      window.location.reload();
    }
  };

  private readonly handleTryAgain = (): void => {
    this.setState({ hasError: false, error: null });
  };

  public override render(): ReactNode {
    const { hasError, error } = this.state;
    const { surfaceName, children } = this.props;
    if (!hasError) {
      return children;
    }

    const message = formatSafeErrorMessage(error);

    return (
      <div
        role="alert"
        data-testid="app-error-boundary"
        className="p-4 border text-xs space-y-3 rounded-[4px]"
        style={{
          backgroundColor: 'var(--ext-surface)',
          borderColor: 'var(--ext-hairline-strong)',
          color: 'var(--ext-fg)',
        }}
      >
        <div className="space-y-1">
          <div className="font-semibold" style={{ color: 'var(--ext-urgent)' }}>
            {surfaceName} encountered a render error
          </div>
          <p
            className="font-mono-ops text-[11px] break-words border p-2 rounded-[4px] m-0"
            style={{
              backgroundColor: 'var(--ext-surface-2)',
              borderColor: 'var(--ext-hairline)',
              color: 'var(--ext-fg-2)',
            }}
          >
            {message}
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={this.handleReload}
            className="px-2.5 py-1 rounded-[4px] text-xs font-medium cursor-pointer"
            style={{
              backgroundColor: 'var(--ext-action-bg)',
              color: 'var(--ext-action-fg)',
            }}
          >
            Reload View
          </button>
          <button
            type="button"
            onClick={this.handleTryAgain}
            className="px-2.5 py-1 rounded-[4px] border text-xs font-medium cursor-pointer bg-transparent"
            style={{
              borderColor: 'var(--ext-hairline-strong)',
              color: 'var(--ext-fg-2)',
            }}
          >
            Try Again
          </button>
        </div>
      </div>
    );
  }
}
