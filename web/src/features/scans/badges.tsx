import { useEffect } from "react";
import type { Outcome, ScanStatus, Severity } from "../../api/client";

const SEVERITY: Record<Severity, { icon: string; cls: string }> = {
  critical: { icon: "▲▲", cls: "border-danger bg-danger text-white" },
  high: { icon: "▲", cls: "border-danger/40 bg-danger/10 text-danger" },
  medium: { icon: "◆", cls: "border-warning/40 bg-accent-soft text-warning" },
  low: { icon: "▼", cls: "border-info/40 bg-info/10 text-info" },
  info: { icon: "•", cls: "border-border bg-surface-muted text-muted" },
};

/** Severity always carries its name in text; colour and icon only reinforce it. */
export function SeverityBadge({ severity }: { severity: Severity }) {
  const s = SEVERITY[severity];
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-sm border px-2 py-0.5 text-xs font-semibold uppercase ${s.cls}`}
    >
      <span aria-hidden="true">{s.icon}</span>
      {severity}
    </span>
  );
}

const OUTCOME: Record<Outcome, string> = {
  finding: "Finding",
  passed: "Passed",
  inconclusive: "Inconclusive",
  skipped: "Skipped",
  error: "Error",
};

export function OutcomeLabel({ outcome }: { outcome: Outcome }) {
  const cls =
    outcome === "finding"
      ? "text-danger font-semibold"
      : outcome === "passed"
        ? "text-success"
        : "text-muted";
  return <span className={`text-xs ${cls}`}>{OUTCOME[outcome]}</span>;
}

const STATUS: Record<ScanStatus, string> = {
  queued: "Queued",
  running: "Running",
  completed: "Completed",
  failed: "Failed",
  cancelled: "Cancelled",
};

export function StatusLabel({ status }: { status: ScanStatus }) {
  const cls =
    status === "failed"
      ? "text-danger"
      : status === "completed"
        ? "text-ink"
        : status === "cancelled"
          ? "text-muted"
          : "text-info";
  return <span className={`text-sm font-medium ${cls}`}>{STATUS[status]}</span>;
}

export const STOP_REASONS: Record<string, string> = {
  budget_exhausted: "Request budget used up before all tests ran.",
  run_timeout: "Run time limit reached before all tests ran.",
  cancelled: "Cancelled by a user.",
  "target_blocked:address_blocked": "Target resolved to a blocked address; all traffic stopped.",
  "target_blocked:host_not_allowlisted": "Target is no longer allowlisted; all traffic stopped.",
};

/** Re-run `reload` every `ms` while `active`. */
export function usePolling(reload: () => void, active: boolean, ms = 2000) {
  useEffect(() => {
    if (!active) return;
    const timer = setInterval(reload, ms);
    return () => clearInterval(timer);
  }, [reload, active, ms]);
}
