import { useId, useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router";
import {
  api,
  ApiError,
  formatTimestamp,
  type Definition,
  type EgressSettings,
  type Environment,
  type Project,
  type ScanProfile,
  type ScanRun,
} from "../../api/client";
import { useResource } from "../../api/useResource";
import { Alert } from "../../components/Alert";
import { Button } from "../../components/Button";
import { EmptyState, ErrorState, LoadingRows } from "../../components/States";
import { StatusLabel, usePolling } from "./badges";

export function ScansSection({ project }: { project: Project }) {
  const [runs, reload] = useResource<ScanRun[]>(`/api/projects/${project.id}/scans`);
  const [open, setOpen] = useState(false);
  const canScan = project.my_role !== "viewer";
  const active =
    runs.kind === "ok" && runs.data.some((r) => r.status === "queued" || r.status === "running");
  usePolling(reload, active);

  return (
    <section aria-labelledby="scans-heading" className="mt-8">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 id="scans-heading" className="text-lg font-semibold">
          Scan runs
        </h2>
        {canScan && (
          <Button
            variant={open ? "secondary" : "primary"}
            aria-expanded={open}
            onClick={() => setOpen((o) => !o)}
          >
            {open ? "Close" : "New scan"}
          </Button>
        )}
      </div>
      {open && <NewScan project={project} />}
      <div className="mt-3">
        {runs.kind === "loading" && <LoadingRows label="Loading scan runs" />}
        {runs.kind === "error" && <ErrorState error={runs.error} />}
        {runs.kind === "ok" && runs.data.length === 0 && (
          <EmptyState title="No scans yet">
            {canScan
              ? "Start a scan against a registered environment."
              : "An analyst or owner can start a scan."}
          </EmptyState>
        )}
        {runs.kind === "ok" && runs.data.length > 0 && (
          <RunTable
            rows={runs.data.map((r) => ({ ...r, href: `/projects/${project.id}/scans/${r.id}` }))}
          />
        )}
      </div>
    </section>
  );
}

export function RunTable({
  rows,
}: {
  rows: (ScanRun & { href: string; project_name?: string })[];
}) {
  return (
    <div className="overflow-x-auto rounded-md border border-border bg-surface">
      <table className="w-full text-left text-sm">
        <thead className="border-b border-border bg-surface-muted text-xs text-muted">
          <tr>
            <th scope="col" className="px-4 py-2 font-medium">
              Run
            </th>
            <th scope="col" className="px-4 py-2 font-medium">
              Status
            </th>
            <th scope="col" className="px-4 py-2 font-medium">
              Requests
            </th>
            <th scope="col" className="px-4 py-2 font-medium">
              Started
            </th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.id} className="border-b border-border last:border-0">
              <td className="px-4 py-3">
                <Link to={r.href} className="font-medium underline-offset-2 hover:underline">
                  <code className="font-mono text-xs">{r.target_base_url}</code>
                </Link>
                {r.project_name && <div className="text-xs text-muted">{r.project_name}</div>}
              </td>
              <td className="px-4 py-3">
                <StatusLabel status={r.status} />
              </td>
              <td className="px-4 py-3 text-xs">
                {r.requests_used} / {r.request_budget}
              </td>
              <td className="px-4 py-3 text-xs text-muted">{formatTimestamp(r.created_at)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function NewScan({ project }: { project: Project }) {
  const navigate = useNavigate();
  const [envs] = useResource<Environment[]>(`/api/projects/${project.id}/environments`);
  const [defs] = useResource<Definition[]>(`/api/projects/${project.id}/definitions`);
  const [limits] = useResource<EgressSettings>("/api/settings/egress");
  const ids = { env: useId(), def: useId(), budget: useId(), host: useId() };
  const [envId, setEnvId] = useState("");
  const [defId, setDefId] = useState("");
  const [budget, setBudget] = useState<number | null>(null);
  const [typedHost, setTypedHost] = useState("");
  const [profile, setProfile] = useState<ScanProfile>("baseline");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  if (envs.kind !== "ok" || defs.kind !== "ok" || limits.kind !== "ok") {
    return <LoadingRows label="Loading scan options" rows={2} />;
  }
  if (envs.data.length === 0 || defs.data.length === 0) {
    return (
      <Alert tone="info" className="mt-3">
        A scan needs at least one registered environment and one imported API definition.
      </Alert>
    );
  }
  const env = envs.data.find((e) => e.id === envId) ?? envs.data[0];
  const def = defs.data.find((d) => d.id === defId) ?? defs.data[0];
  const max = limits.data.scan_max_request_budget;
  const requests = budget ?? limits.data.scan_default_request_budget;
  const hostOk = env !== undefined && typedHost.trim().toLowerCase() === env.host;

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!env || !def) return;
    setBusy(true);
    setError(null);
    try {
      const run = await api.post<ScanRun>(`/api/projects/${project.id}/scans`, {
        environment_id: env.id,
        definition_id: def.id,
        request_budget: requests,
        confirm_host: typedHost.trim(),
        profile,
      });
      void navigate(`/projects/${project.id}/scans/${run.id}`);
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "The scan could not be started.");
      setBusy(false);
    }
  }

  return (
    <form
      onSubmit={submit}
      aria-label="New scan"
      className="mt-3 grid gap-3 rounded-md border border-border bg-surface p-4 sm:grid-cols-2"
    >
      {error && (
        <Alert tone="danger" className="sm:col-span-2">
          {error}
        </Alert>
      )}
      <div>
        <label htmlFor={ids.env} className="block text-sm font-medium">
          Environment
        </label>
        <select
          id={ids.env}
          value={env?.id}
          onChange={(e) => setEnvId(e.target.value)}
          className="mt-1 block w-full rounded-sm border border-border bg-surface px-2 py-2 text-sm"
        >
          {envs.data.map((e) => (
            <option key={e.id} value={e.id}>
              {e.label} ({e.base_url})
            </option>
          ))}
        </select>
      </div>
      <div>
        <label htmlFor={ids.def} className="block text-sm font-medium">
          API definition
        </label>
        <select
          id={ids.def}
          value={def?.id}
          onChange={(e) => setDefId(e.target.value)}
          className="mt-1 block w-full rounded-sm border border-border bg-surface px-2 py-2 text-sm"
        >
          {defs.data.map((d) => (
            <option key={d.id} value={d.id}>
              {d.title} v{d.version} ({d.endpoint_count} endpoints)
            </option>
          ))}
        </select>
      </div>
      <div>
        <label htmlFor={ids.budget} className="block text-sm font-medium">
          Request budget
        </label>
        <input
          id={ids.budget}
          type="number"
          min={1}
          max={max}
          value={requests}
          onChange={(e) => setBudget(Number(e.target.value))}
          aria-describedby={`${ids.budget}-hint`}
          className="mt-1 block w-full rounded-sm border border-border bg-surface px-3 py-2 text-sm"
        />
        <p id={`${ids.budget}-hint`} className="mt-1 text-xs text-muted">
          Hard limit on requests to the target, including logins (max {max}). Runs stop after{" "}
          {limits.data.scan_run_timeout_seconds}s.
        </p>
      </div>
      <div>
        <label htmlFor={ids.host} className="block text-sm font-medium">
          Type <code className="font-mono">{env?.host}</code> to confirm the target
        </label>
        <input
          id={ids.host}
          value={typedHost}
          onChange={(e) => setTypedHost(e.target.value)}
          autoComplete="off"
          className="mt-1 block w-full rounded-sm border border-border bg-surface px-3 py-2 font-mono text-sm"
        />
      </div>
      <fieldset className="sm:col-span-2">
        <legend className="text-sm font-medium">Profile</legend>
        <div className="mt-1 space-y-2">
          <label className="flex items-start gap-2 text-sm">
            <input
              type="radio"
              name="profile"
              value="baseline"
              checked={profile === "baseline"}
              onChange={() => setProfile("baseline")}
              className="mt-1"
            />
            <span>
              <strong>Baseline</strong> (read-only): unauthenticated access, BOLA, role boundary and
              sensitive data checks. Sends GET requests only.
            </span>
          </label>
          <label className="flex items-start gap-2 text-sm">
            <input
              type="radio"
              name="profile"
              value="extended"
              checked={profile === "extended"}
              onChange={() => setProfile("extended")}
              className="mt-1"
            />
            <span>
              <strong>Extended</strong>: baseline plus mass assignment and login rate limiting.{" "}
              <span className="text-warning">
                Changes a test identity&apos;s own role on the target and then restores it, and
                sends up to 20 failed logins for a non-existent username.
              </span>
            </span>
          </label>
        </div>
      </fieldset>
      <div className="sm:col-span-2">
        <Button type="submit" disabled={busy || !hostOk || requests < 1 || requests > max}>
          {busy ? "Starting…" : "Start scan"}
        </Button>
      </div>
    </form>
  );
}
