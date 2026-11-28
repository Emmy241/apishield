import { useId, useMemo, useState } from "react";
import { Link, useParams } from "react-router";
import {
  api,
  ApiError,
  formatTimestamp,
  type FindingSummary,
  type Outcome,
  type Project,
  type ScanResult,
  type ScanRun,
} from "../../api/client";
import { useResource } from "../../api/useResource";
import { Alert } from "../../components/Alert";
import { Button } from "../../components/Button";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { EmptyState, ErrorState, LoadingRows } from "../../components/States";
import { CompareRuns, ReportDownloads } from "../reports/ReportsAndCompare";
import { OutcomeLabel, SeverityBadge, StatusLabel, STOP_REASONS, usePolling } from "./badges";

const OUTCOMES: Outcome[] = ["finding", "passed", "inconclusive", "skipped", "error"];

export function ScanRunPage() {
  const { projectId = "", runId = "" } = useParams();
  const base =
    `/api/projects/${encodeURIComponent(projectId)}/scans/${encodeURIComponent(runId)}` as const;
  const [project] = useResource<Project>(`/api/projects/${encodeURIComponent(projectId)}`);
  const [run, reloadRun] = useResource<ScanRun>(base);
  const active =
    run.kind === "ok" && (run.data.status === "queued" || run.data.status === "running");
  usePolling(reloadRun, active);

  if (run.kind === "loading") return <LoadingRows label="Loading scan run" />;
  if (run.kind === "error") return <ErrorState error={run.error} />;
  const r = run.data;
  const canCancel = active && project.kind === "ok" && project.data.my_role !== "viewer";

  return (
    <>
      <p className="text-sm">
        <Link
          to={`/projects/${projectId}`}
          className="text-muted underline-offset-2 hover:underline"
        >
          ← Back to project
        </Link>
      </p>
      <div className="mt-2 flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">Scan run</h1>
        {canCancel && (
          <CancelScan path={`${base}/cancel`} onDone={reloadRun} pending={r.cancel_requested} />
        )}
      </div>
      <dl className="mt-3 grid grid-cols-2 gap-x-6 gap-y-2 text-sm sm:grid-cols-4">
        <div>
          <dt className="text-xs text-muted">Status</dt>
          <dd aria-live="polite">
            <StatusLabel status={r.status} />
            {r.cancel_requested && active && (
              <span className="ml-2 text-xs text-muted">(cancelling)</span>
            )}
          </dd>
        </div>
        <div className="col-span-2 sm:col-span-1">
          <dt className="text-xs text-muted">Target</dt>
          <dd>
            <code className="break-all font-mono text-xs">{r.target_base_url}</code>
          </dd>
        </div>
        <div>
          <dt className="text-xs text-muted">Profile</dt>
          <dd className="capitalize">{r.profile}</dd>
        </div>
        <div>
          <dt className="text-xs text-muted">Requests used</dt>
          <dd>
            {r.requests_used} of {r.request_budget}
          </dd>
        </div>
        <div>
          <dt className="text-xs text-muted">Started</dt>
          <dd className="text-xs">{r.started_at ? formatTimestamp(r.started_at) : "Not yet"}</dd>
        </div>
      </dl>
      {r.failure_reason && (
        <Alert tone="danger" className="mt-4">
          {`The run failed: ${r.failure_reason}.`}
        </Alert>
      )}
      {r.coverage.stopped_reason && (
        <Alert tone="warning" className="mt-4">
          {`Stopped early. ${STOP_REASONS[r.coverage.stopped_reason] ?? r.coverage.stopped_reason} Tests that did not run are listed as skipped; they were not tested.`}
        </Alert>
      )}
      {active && (
        <p className="mt-4 text-sm text-muted" role="status">
          This page refreshes automatically while the scan runs.
        </p>
      )}
      {!active && r.status !== "failed" && <Outcomes base={base} run={r} projectId={projectId} />}
    </>
  );
}

function CancelScan({
  path,
  onDone,
  pending,
}: {
  path: `/api/${string}`;
  onDone: () => void;
  pending: boolean;
}) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  async function cancel() {
    setBusy(true);
    try {
      await api.post(path);
      onDone();
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Could not cancel the scan.");
    } finally {
      setBusy(false);
      setOpen(false);
    }
  }
  return (
    <>
      <Button variant="secondary" disabled={pending} onClick={() => setOpen(true)}>
        {pending ? "Cancelling…" : "Cancel scan"}
      </Button>
      {error && <Alert tone="danger">{error}</Alert>}
      <ConfirmDialog
        open={open}
        title="Cancel this scan?"
        confirmLabel="Cancel scan"
        busy={busy}
        onCancel={() => setOpen(false)}
        onConfirm={() => void cancel()}
      >
        No further requests will be sent. Tests that have not run will be recorded as skipped.
      </ConfirmDialog>
    </>
  );
}

function Outcomes({
  base,
  run,
  projectId,
}: {
  base: `/api/${string}`;
  run: ScanRun;
  projectId: string;
}) {
  const [results] = useResource<ScanResult[]>(`${base}/results`);
  const [findings] = useResource<FindingSummary[]>(
    `/api/projects/${encodeURIComponent(projectId)}/findings?run_id=${run.id}`,
  );
  const filterId = useId();
  const [filter, setFilter] = useState<"" | Outcome>("");
  const visible = useMemo(
    () =>
      results.kind === "ok" ? results.data.filter((x) => !filter || x.outcome === filter) : [],
    [results, filter],
  );
  const checks = run.coverage.checks ?? [];

  return (
    <>
      <section aria-labelledby="report-heading" className="mt-6">
        <h2 id="report-heading" className="text-lg font-semibold">
          Report and comparison
        </h2>
        <div className="mt-2">
          <ReportDownloads projectId={projectId} runId={run.id} />
        </div>
        <CompareRuns projectId={projectId} run={run} />
      </section>

      <section aria-labelledby="findings-heading" className="mt-6">
        <h2 id="findings-heading" className="text-lg font-semibold">
          Findings
        </h2>
        <div className="mt-2">
          {findings.kind === "loading" && <LoadingRows label="Loading findings" rows={1} />}
          {findings.kind === "error" && <ErrorState error={findings.error} />}
          {findings.kind === "ok" && findings.data.length === 0 && (
            <EmptyState title="No findings in this run">
              This means the tests that ran did not observe a weakness. Check coverage below for
              what was not tested.
            </EmptyState>
          )}
          {findings.kind === "ok" && findings.data.length > 0 && (
            <ul className="space-y-2">
              {findings.data.map((f) => (
                <li
                  key={f.id}
                  className="flex flex-wrap items-center gap-3 rounded-sm border border-border bg-surface px-3 py-2"
                >
                  <SeverityBadge severity={f.severity} />
                  <Link
                    to={`/projects/${projectId}/findings/${f.id}`}
                    className="font-medium underline-offset-2 hover:underline"
                  >
                    {f.title}
                  </Link>
                  <span className="text-xs text-muted">
                    {f.check_id} · confidence {f.confidence}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </div>
      </section>

      <section aria-labelledby="coverage-heading" className="mt-6">
        <h2 id="coverage-heading" className="text-lg font-semibold">
          Coverage
        </h2>
        <div className="mt-2 overflow-x-auto rounded-md border border-border bg-surface">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-border bg-surface-muted text-xs text-muted">
              <tr>
                <th scope="col" className="px-3 py-2 font-medium">
                  Check
                </th>
                <th scope="col" className="px-3 py-2 font-medium">
                  Planned
                </th>
                {OUTCOMES.map((o) => (
                  <th key={o} scope="col" className="px-3 py-2 font-medium capitalize">
                    {o}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {checks.map((c) => (
                <tr key={c.check_id} className="border-b border-border last:border-0">
                  <td className="px-3 py-2">
                    <div className="font-medium">{c.name}</div>
                    <div className="text-xs text-muted">
                      {c.check_id} v{c.version}
                    </div>
                  </td>
                  <td className="px-3 py-2">{c.planned}</td>
                  {OUTCOMES.map((o) => (
                    <td key={o} className="px-3 py-2">
                      {c[o]}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {run.coverage.checks_not_in_profile && run.coverage.checks_not_in_profile.length > 0 && (
          <p className="mt-2 text-xs text-muted">
            Not run (not in the {run.profile} profile):{" "}
            {run.coverage.checks_not_in_profile.map((c) => `${c.name} (${c.check_id})`).join(", ")}.
          </p>
        )}
        {run.coverage.limitations && (
          <ul className="mt-2 list-disc pl-5 text-xs text-muted">
            {run.coverage.limitations.map((l) => (
              <li key={l}>{l}</li>
            ))}
          </ul>
        )}
      </section>

      <section aria-labelledby="results-heading" className="mt-6">
        <div className="flex flex-wrap items-end justify-between gap-3">
          <h2 id="results-heading" className="text-lg font-semibold">
            All test results
          </h2>
          <div>
            <label htmlFor={filterId} className="block text-xs font-medium">
              Outcome
            </label>
            <select
              id={filterId}
              value={filter}
              onChange={(e) => setFilter(e.target.value as "" | Outcome)}
              className="mt-1 rounded-sm border border-border bg-surface px-2 py-1.5 text-sm"
            >
              <option value="">Any</option>
              {OUTCOMES.map((o) => (
                <option key={o} value={o}>
                  {o}
                </option>
              ))}
            </select>
          </div>
        </div>
        <div className="mt-2">
          {results.kind === "loading" && <LoadingRows label="Loading results" />}
          {results.kind === "error" && <ErrorState error={results.error} />}
          {results.kind === "ok" && visible.length === 0 && (
            <EmptyState title="No results match this filter" />
          )}
          {results.kind === "ok" && visible.length > 0 && (
            <div className="overflow-x-auto rounded-md border border-border bg-surface">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-border bg-surface-muted text-xs text-muted">
                  <tr>
                    <th scope="col" className="px-3 py-2 font-medium">
                      Check
                    </th>
                    <th scope="col" className="px-3 py-2 font-medium">
                      Operation
                    </th>
                    <th scope="col" className="px-3 py-2 font-medium">
                      Outcome
                    </th>
                    <th scope="col" className="px-3 py-2 font-medium">
                      Detail
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {visible.map((x) => (
                    <tr key={x.id} className="border-b border-border align-top last:border-0">
                      <td className="px-3 py-2 text-xs">{x.check_id}</td>
                      <td className="px-3 py-2">
                        <code className="font-mono text-xs">
                          {x.method} {x.path}
                        </code>
                      </td>
                      <td className="px-3 py-2">
                        <OutcomeLabel outcome={x.outcome} />
                      </td>
                      <td className="px-3 py-2 text-xs text-muted">
                        {x.finding_id ? (
                          <Link
                            to={`/projects/${projectId}/findings/${x.finding_id}`}
                            className="underline"
                          >
                            View finding
                          </Link>
                        ) : (
                          (STOP_REASONS[x.reason ?? ""] ?? x.reason) || "—"
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </section>
    </>
  );
}
