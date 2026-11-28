import { useMemo, useState } from "react";
import { Link, useParams } from "react-router";
import {
  formatTimestamp,
  type Finding,
  type FindingWithProject,
  type Severity,
} from "../../api/client";
import { useResource } from "../../api/useResource";
import { EmptyState, ErrorState, LoadingRows } from "../../components/States";
import { RunTable } from "./ScansSection";
import { SeverityBadge } from "./badges";
import type { ScanRunWithProject } from "../../api/client";

function Block({
  title,
  label,
  children,
}: {
  title: string;
  label?: string;
  children: React.ReactNode;
}) {
  const id = `finding-${title.toLowerCase().replace(/\s+/g, "-")}`;
  return (
    <section aria-labelledby={id} className="mt-6">
      <h2 id={id} className="text-base font-semibold">
        {title}
        {label && (
          <span className="ml-2 rounded-sm bg-surface-muted px-1.5 py-0.5 text-xs font-normal text-muted">
            {label}
          </span>
        )}
      </h2>
      <div className="mt-1 text-sm">{children}</div>
    </section>
  );
}

export function FindingPage() {
  const { projectId = "", findingId = "" } = useParams();
  const [finding] = useResource<Finding>(
    `/api/projects/${encodeURIComponent(projectId)}/findings/${encodeURIComponent(findingId)}`,
  );
  if (finding.kind === "loading") return <LoadingRows label="Loading finding" />;
  if (finding.kind === "error") return <ErrorState error={finding.error} />;
  const f = finding.data;

  return (
    <article>
      <p className="text-sm">
        <Link
          to={`/projects/${projectId}/scans/${f.run_id}`}
          className="text-muted underline-offset-2 hover:underline"
        >
          ← Back to scan run
        </Link>
      </p>
      <div className="mt-2 flex flex-wrap items-center gap-3">
        <SeverityBadge severity={f.severity} />
        <span className="text-xs text-muted">Confidence: {f.confidence}</span>
        <span className="text-xs text-muted">
          {f.check_id} v{f.check_version}
        </span>
      </div>
      <h1 className="mt-2 text-2xl font-semibold tracking-tight">{f.title}</h1>
      <p className="mt-1 text-xs text-muted">
        <code className="font-mono">
          {f.method} {f.path}
        </code>{" "}
        · found {formatTimestamp(f.created_at)}
      </p>

      <Block title="Summary">{f.summary}</Block>
      <Block title="What was observed" label="Observed fact">
        {f.observed}
      </Block>
      <Block title="What it means" label="Inference">
        {f.inference}
      </Block>
      <Block title="Evidence" label="Redacted">
        <ol className="space-y-3">
          {f.evidence.map((e, i) => (
            <li key={i} className="rounded-sm border border-border bg-surface p-3">
              <div className="text-xs font-semibold">
                {i + 1}. {e.label}
              </div>
              <pre className="mt-1 overflow-x-auto whitespace-pre-wrap font-mono text-xs">
                {`${e.request.method} ${e.request.url}\nAuthorization: ${e.request.authorization}`}
              </pre>
              {e.response ? (
                <pre className="mt-2 max-h-64 overflow-auto whitespace-pre-wrap border-t border-border pt-2 font-mono text-xs">
                  {`HTTP ${e.response.status ?? "?"}${e.response.content_type ? `  (${e.response.content_type})` : ""}\n\n${e.response.body_excerpt}${e.response.truncated ? "\n… (truncated)" : ""}`}
                </pre>
              ) : (
                <p className="mt-2 text-xs text-danger">No response: {e.error}</p>
              )}
            </li>
          ))}
        </ol>
      </Block>
      <Block title="How to reproduce">
        <ol className="list-decimal space-y-1 pl-5">
          {f.reproduction.map((step) => (
            <li key={step}>{step}</li>
          ))}
        </ol>
      </Block>
      <Block title="Impact">{f.impact}</Block>
      <Block title="Remediation">{f.remediation}</Block>
      <Block title="Verification">{f.verification}</Block>
    </article>
  );
}

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export function FindingsPage() {
  const [findings] = useResource<FindingWithProject[]>("/api/findings");
  const [severity, setSeverity] = useState<"" | Severity>("");
  const visible = useMemo(
    () =>
      findings.kind === "ok"
        ? findings.data.filter((f) => !severity || f.severity === severity)
        : [],
    [findings, severity],
  );
  return (
    <>
      <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">Findings</h1>
      <p className="mt-1 text-sm text-muted">
        Findings from scans in your projects. Each links to its evidence.
      </p>
      <div className="mt-4">
        <label htmlFor="severity-filter" className="block text-xs font-medium">
          Severity
        </label>
        <select
          id="severity-filter"
          value={severity}
          onChange={(e) => setSeverity(e.target.value as "" | Severity)}
          className="mt-1 rounded-sm border border-border bg-surface px-2 py-1.5 text-sm"
        >
          <option value="">Any</option>
          {SEVERITIES.map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>
      </div>
      <div className="mt-4">
        {findings.kind === "loading" && <LoadingRows label="Loading findings" />}
        {findings.kind === "error" && <ErrorState error={findings.error} />}
        {findings.kind === "ok" && findings.data.length === 0 && (
          <EmptyState title="No findings yet">Run a scan from a project page.</EmptyState>
        )}
        {findings.kind === "ok" && findings.data.length > 0 && visible.length === 0 && (
          <EmptyState title="No findings match this filter" />
        )}
        {visible.length > 0 && (
          <ul className="space-y-2">
            {visible.map((f) => (
              <li
                key={f.id}
                className="flex flex-wrap items-center gap-3 rounded-sm border border-border bg-surface px-3 py-2"
              >
                <SeverityBadge severity={f.severity} />
                <Link
                  to={`/projects/${f.project_id}/findings/${f.id}`}
                  className="font-medium underline-offset-2 hover:underline"
                >
                  {f.title}
                </Link>
                <span className="text-xs text-muted">
                  {f.project_name} · {formatTimestamp(f.created_at)}
                </span>
              </li>
            ))}
          </ul>
        )}
      </div>
    </>
  );
}

export function ScansPage() {
  const [runs] = useResource<ScanRunWithProject[]>("/api/scans");
  return (
    <>
      <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">Scan Runs</h1>
      <p className="mt-1 text-sm text-muted">
        Scans across your projects. Start new scans from a project page.
      </p>
      <div className="mt-6">
        {runs.kind === "loading" && <LoadingRows label="Loading scan runs" />}
        {runs.kind === "error" && <ErrorState error={runs.error} />}
        {runs.kind === "ok" && runs.data.length === 0 && <EmptyState title="No scans yet" />}
        {runs.kind === "ok" && runs.data.length > 0 && (
          <RunTable
            rows={runs.data.map((r) => ({ ...r, href: `/projects/${r.project_id}/scans/${r.id}` }))}
          />
        )}
      </div>
    </>
  );
}
