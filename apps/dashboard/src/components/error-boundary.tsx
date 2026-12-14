"use client";

import { Component, type ReactNode } from "react";
import { AlertTriangle, RefreshCw } from "lucide-react";

type Props = { children: ReactNode; fallbackLabel?: string };
type State = { hasError: boolean; error: Error | null };

export class ErrorBoundary extends Component<Props, State> {
  state: State = { hasError: false, error: null };

  static getDerivedStateFromError(error: Error): State {
    return { hasError: true, error };
  }

  componentDidCatch(error: Error, info: React.ErrorInfo) {
    console.error("[ErrorBoundary]", error, info.componentStack);
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="panel settings-panel" style={{ margin: 20, textAlign: "center", padding: 40 }}>
          <AlertTriangle size={32} style={{ color: "var(--coral)", marginBottom: 12 }} />
          <h3 style={{ margin: "0 0 8px" }}>{this.props.fallbackLabel ?? "Algo deu errado nesta seção"}</h3>
          <p className="muted" style={{ margin: "0 0 16px", fontSize: 13 }}>
            {this.state.error?.message ?? "Erro desconhecido"}
          </p>
          <button className="primary-button" type="button" onClick={() => this.setState({ hasError: false, error: null })}>
            <RefreshCw size={14} /> Tentar novamente
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}
