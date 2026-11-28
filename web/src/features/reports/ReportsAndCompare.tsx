import { useId, useState } from "react";
import { Link } from "react-router";
import {
  api,
  ApiError,
  FINISHED,
  formatTimestamp,
  type ComparisonItem,
  type ScanComparison,
  type ScanRun,
  type ScanRunWithProject,
} from "../../api/client";
import { useResource } from "../../api/useResource";
import { Alert } from "../../components/Alert";
import { Button } from "../../components/Button";
import { EmptyState, ErrorState, LoadingRows } from "../../components/States";
import { SeverityBadge, StatusLabel } from "../scans/badges";

const reportUrl = (projectId: string, runId: string, ext: "md" | "json") =>
  `/api/projects/${encodeURIComponent(projectId)}/scans/${encodeURIComponent(runId)}/report.${ext}`;

export function ReportDownloads({ projectId, runId }: { projectId: string; runId: string }) {
  return (
    <div className="flex flex-wrap gap-2" role="group" aria-label="Download report">
      <a
        href={reportUrl(projectId, runId, "md")}
        download
        className="inline-flex items-center rounded-sm border border-border bg-surface px-3 py-2 text-sm font-medium hover:bg-surface-muted"
      >
        Download report (Markdown)
      </a>
      <a
        href={reportUrl(projectId, runId, "json")}
        download
        className="inline-flex items-center rounded-sm border border-border bg-surface px-3 py-2 text-sm font-medium hover:bg-surface-muted"
      >
        Download report (JSON)
      </a>
    </div>
  );
}

const GROUPS: {
  key: keyof Pick<ScanComparison, "new" | "persisting" | "resolved" | "not_retested">;
  title: string;
  help: string;
}[] = [
  { key: "new", title: "New", help: "Found in this run but not in the earlier run." },
  { key: "persisting", title: "Still present", help: "Found in both runs." },
  {
    key: "resolved",
    title: "Resolved",
    help: "Found earlier; this run re-tested the same check and operation and it passed.",
  },
  {
    key: "not_retested",
    title: "Not re-tested",
    help: "Found earlier, but this run did not test it (skipped, inconclusive or not in the profile). Not evidence of a fix.",
  },
];

export function CompareRuns({ projectId, run }: { projectId: string; run: ScanRun }) {
  const [runs] = useResource<ScanRun[]>(`/api/projects/${encodeURIComponent(projectId)}/scans`);
  const selectId = useId();
  const [baseline, setBaseline] = useState("");
  const [result, setResult] = useState<ScanComparison | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  if (runs.kind !== "ok") return null;
  const candidates = runs.data.filter((r) => r.id !== run.id && FINISHED.includes(r.status));
  if (candidates.length === 0) {
    return (
      <p className="mt-2 text-sm text-muted">
        No other finished runs in this project to compare with.
      </p>
    );
  }

  async function compare() {
    setBusy(true);
    setError(null);
    try {
      setResult(
        await api.get<ScanComparison>(
          `/api/projects/${encodeURIComponent(projectId)}/scans/${run.id}/compare?baseline=${encodeURIComponent(baseline)}`,
        ),
      );
    } catch (err) {
      setResult(null);
      setError(err instanceof ApiError ? err.detail : "The comparison could not be loaded.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="mt-2">
      <div className="flex flex-wrap items-end gap-3">
        <div>
          <label htmlFor={selectId} className="block text-sm font-medium">
            Compare with an earlier run
          </label>
          <select
            id={selectId}
            value={baseline}
            onChange={(e) => {
              setBaseline(e.target.value);
              setResult(null);
            }}
            className="mt-1 rounded-sm border border-border bg-surface px-2 py-2 text-sm"
          >
            <option value="">Choose a run…</option>
            {candidates.map((r) => (
              <option key={r.id} value={r.id}>
                {formatTimestamp(r.created_at)} · {r.target_base_url} · {r.profile}
              </option>
            ))}
          </select>
        </div>
        <Button onClick={() => void compare()} disabled={!baseline || busy}>
          {busy ? "Comparing…" : "Compare"}
        </Button>
      </div>
      {error && (
        <Alert tone="danger" className="mt-3">
          {error}
        </Alert>
      )}
      {result && (
        <div className="mt-4 space-y-4" aria-live="polite">
          {result.warnings.map((w) => (
            <Alert key={w} tone="warning">
              {w}
            </Alert>
          ))}
          {GROUPS.map((g) => (
            <section key={g.key} aria-labelledby={`cmp-${g.key}`}>
              <h3 id={`cmp-${g.key}`} className="text-sm font-semibold">
                {g.title} ({result.counts[g.key]})
              </h3>
              <p className="text-xs text-muted">{g.help}</p>
              {result[g.key].length > 0 && (
                <ul className="mt-1 space-y-1">
                  {result[g.key].map((item) => (
                    <ComparisonRow key={item.fingerprint} projectId={projectId} item={item} />
                  ))}
                </ul>
              )}
            </section>
          ))}
        </div>
      )}
    </div>
  );
}

function ComparisonRow({ projectId, item }: { projectId: string; item: ComparisonItem }) {
  const findingId = item.current_finding_id ?? item.baseline_finding_id;
  return (
    <li className="flex flex-wrap items-center gap-2 rounded-sm border border-border bg-surface px-3 py-1.5 text-sm">
      <SeverityBadge severity={item.severity} />
      {findingId ? (
        <Link
          to={`/projects/${projectId}/findings/${findingId}`}
          className="underline-offset-2 hover:underline"
        >
          {item.title}
        </Link>
      ) : (
        item.title
      )}
      {item.current_outcome && (
        <span className="text-xs text-muted">
          this run: {item.current_outcome}
          {item.current_reason ? ` (${item.current_reason})` : ""}
        </span>
      )}
    </li>
  );
}

export function ReportsPage() {
  const [runs] = useResource<ScanRunWithProject[]>("/api/scans");
  const finished = runs.kind === "ok" ? runs.data.filter((r) => FINISHED.includes(r.status)) : [];
  return (
    <>
      <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">Reports</h1>
      <p className="mt-1 text-sm text-muted">
        Reports are generated from stored run records when you download them. Each states its scope,
        coverage, skipped tests and limitations.
      </p>
      <div className="mt-6">
        {runs.kind === "loading" && <LoadingRows label="Loading runs" />}
        {runs.kind === "error" && <ErrorState error={runs.error} />}
        {runs.kind === "ok" && finished.length === 0 && (
          <EmptyState title="No finished scans yet">
            Reports become available when a scan finishes.
          </EmptyState>
        )}
        {finished.length > 0 && (
          <ul className="space-y-3">
            {finished.map((r) => (
              <li key={r.id} className="rounded-md border border-border bg-surface p-4">
                <div className="flex flex-wrap items-center gap-3">
                  <StatusLabel status={r.status} />
                  <Link
                    to={`/projects/${r.project_id}/scans/${r.id}`}
                    className="font-medium underline-offset-2 hover:underline"
                  >
                    {r.project_name}
                  </Link>
                  <code className="font-mono text-xs">{r.target_base_url}</code>
                  <span className="text-xs text-muted">
                    {r.profile} · {formatTimestamp(r.created_at)}
                  </span>
                </div>
                <div className="mt-3">
                  <ReportDownloads projectId={r.project_id} runId={r.id} />
                </div>
              </li>
            ))}
          </ul>
        )}
      </div>
    </>
  );
}
