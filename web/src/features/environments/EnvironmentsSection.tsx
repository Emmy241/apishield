import { useId, useState, type FormEvent } from "react";
import {
  api,
  ApiError,
  formatTimestamp,
  hostOf,
  type EgressSettings,
  type Environment,
  type EnvironmentCheck,
  type Project,
  type TestIdentity,
} from "../../api/client";
import { useResource } from "../../api/useResource";
import { Alert } from "../../components/Alert";
import { Button } from "../../components/Button";
import { ConfirmDialog } from "../../components/ConfirmDialog";
import { DemoBadge } from "../../components/RoleBadge";
import { EmptyState, ErrorState, LoadingRows } from "../../components/States";
import { TextField } from "../../components/TextField";

const REASONS: Record<string, string> = {
  dns_failed: "host name could not be resolved",
  connect_failed: "connection refused or unreachable",
  timeout: "no response within the time limit",
  address_blocked: "host resolves to a blocked address (loopback, link-local or metadata)",
  host_not_allowlisted: "host is no longer on the operator's allowlist",
  protocol_error: "target sent an invalid HTTP response",
  network_error: "network error",
};

export function CheckStatus({
  env,
}: {
  env: Pick<
    Environment,
    | "last_check_result"
    | "last_check_reason"
    | "last_check_http_status"
    | "last_check_latency_ms"
    | "last_check_at"
  >;
}) {
  if (!env.last_check_result || !env.last_check_at) {
    return <span className="text-xs text-muted">Not checked yet</span>;
  }
  const label =
    env.last_check_result === "reachable"
      ? `Reachable · HTTP ${env.last_check_http_status ?? "?"} · ${env.last_check_latency_ms ?? "?"} ms`
      : `${env.last_check_result === "blocked" ? "Blocked" : "Unreachable"}: ${REASONS[env.last_check_reason ?? ""] ?? env.last_check_reason ?? "unknown"}`;
  const tone = env.last_check_result === "reachable" ? "text-success" : "text-danger";
  return (
    <span className={`text-xs ${tone}`}>
      {label} <span className="text-muted">({formatTimestamp(env.last_check_at)})</span>
    </span>
  );
}

export function EnvironmentsSection({ project }: { project: Project }) {
  const [envs, reload] = useResource<Environment[]>(`/api/projects/${project.id}/environments`);
  const [showRegister, setShowRegister] = useState(false);
  const isOwner = project.my_role === "owner";

  return (
    <section aria-labelledby="environments-heading" className="mt-8">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 id="environments-heading" className="text-lg font-semibold">
          Environments
        </h2>
        {isOwner && (
          <Button
            variant={showRegister ? "secondary" : "primary"}
            aria-expanded={showRegister}
            onClick={() => setShowRegister((s) => !s)}
          >
            {showRegister ? "Close" : "Register environment"}
          </Button>
        )}
      </div>
      <p className="mt-1 text-xs text-muted">
        Only registered environments on the operator&apos;s allowlist can receive test traffic.
        Server URLs inside imported API documents are never used.
      </p>
      {showRegister && (
        <RegisterEnvironment
          projectId={project.id}
          onRegistered={() => {
            setShowRegister(false);
            reload();
          }}
        />
      )}
      <div className="mt-3 space-y-3">
        {envs.kind === "loading" && <LoadingRows label="Loading environments" />}
        {envs.kind === "error" && <ErrorState error={envs.error} />}
        {envs.kind === "ok" && envs.data.length === 0 && (
          <EmptyState title="No environments registered">
            {isOwner
              ? "Register the bundled target lab or another allowlisted host."
              : "A project owner can register a test environment."}
          </EmptyState>
        )}
        {envs.kind === "ok" &&
          envs.data.map((env) => (
            <EnvironmentCard key={env.id} env={env} project={project} onChanged={reload} />
          ))}
      </div>
    </section>
  );
}

function EnvironmentCard({
  env,
  project,
  onChanged,
}: {
  env: Environment;
  project: Project;
  onChanged: () => void;
}) {
  const [checking, setChecking] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const canCheck = project.my_role !== "viewer";

  async function check() {
    setChecking(true);
    setError(null);
    try {
      await api.post<EnvironmentCheck>(`/api/projects/${project.id}/environments/${env.id}/check`);
      onChanged();
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "The check could not be run.");
    } finally {
      setChecking(false);
    }
  }

  return (
    <article
      aria-labelledby={`env-${env.id}`}
      className="rounded-md border border-border bg-surface p-4"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h3 id={`env-${env.id}`} className="font-medium">
            {env.label} {env.is_demo && <DemoBadge />}
          </h3>
          <code className="mt-0.5 block break-all font-mono text-xs">{env.base_url}</code>
          <p className="mt-1 text-xs text-muted">{env.authorisation_statement}</p>
          <div className="mt-1">
            <CheckStatus env={env} />
          </div>
        </div>
        {canCheck && (
          <Button variant="secondary" onClick={() => void check()} disabled={checking}>
            {checking ? "Checking…" : "Check connection"}
          </Button>
        )}
      </div>
      {error && (
        <Alert tone="danger" className="mt-3">
          {error}
        </Alert>
      )}
      <Identities env={env} project={project} />
    </article>
  );
}

function RegisterEnvironment({
  projectId,
  onRegistered,
}: {
  projectId: string;
  onRegistered: () => void;
}) {
  const [egress] = useResource<EgressSettings>("/api/settings/egress");
  const confirmId = useId();
  const [label, setLabel] = useState("");
  const [baseUrl, setBaseUrl] = useState("http://target-lab:8000/vuln");
  const [loginPath, setLoginPath] = useState("/auth/login");
  const [confirmed, setConfirmed] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const allowlist = egress.kind === "ok" ? egress.data.target_host_allowlist : [];
  const host = hostOf(baseUrl);
  const allowlisted = host !== null && allowlist.includes(host);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.post(`/api/projects/${projectId}/environments`, {
        label: label.trim(),
        base_url: baseUrl.trim(),
        ...(loginPath.trim() ? { login_path: loginPath.trim() } : {}),
        confirm_authorised: confirmed,
      });
      onRegistered();
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "The environment could not be registered.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <form
      onSubmit={submit}
      aria-label="Register environment"
      className="mt-3 space-y-3 rounded-md border border-border bg-surface p-4"
    >
      {error && <Alert tone="danger">{error}</Alert>}
      <TextField label="Label" required maxLength={120} value={label} onChange={setLabel} />
      <TextField
        label="Base URL"
        required
        value={baseUrl}
        onChange={setBaseUrl}
        hint={`Allowlisted hosts: ${allowlist.length ? allowlist.join(", ") : "loading…"}. The allowlist is set by the operator and cannot be changed here.`}
      />
      <TextField
        label="Login path (optional)"
        value={loginPath}
        onChange={setLoginPath}
        maxLength={200}
        hint='Relative to the base URL. Scans POST {"username", "password"} here to get a bearer token for test identities. Leave empty if the target has none.'
      />
      {host && egress.kind === "ok" && !allowlisted && (
        <Alert tone="warning">
          {`"${host}" is not on the allowlist, so it cannot be registered.`}
        </Alert>
      )}
      <div className="flex items-start gap-2">
        <input
          id={confirmId}
          type="checkbox"
          checked={confirmed}
          onChange={(e) => setConfirmed(e.target.checked)}
          className="mt-1"
        />
        <label htmlFor={confirmId} className="text-sm">
          I confirm I am authorised to send security test traffic to{" "}
          <strong>{host ?? "this host"}</strong>. This confirmation is recorded with my name and the
          time.
        </label>
      </div>
      <Button type="submit" disabled={busy || !label.trim() || !confirmed || !allowlisted}>
        {busy ? "Registering…" : "Register environment"}
      </Button>
    </form>
  );
}

function Identities({ env, project }: { env: Environment; project: Project }) {
  const base = `/api/projects/${project.id}/environments/${env.id}/identities` as const;
  const [identities, reload] = useResource<TestIdentity[]>(base);
  const [pending, setPending] = useState<TestIdentity | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [showAdd, setShowAdd] = useState(false);
  const isOwner = project.my_role === "owner";

  async function remove() {
    if (!pending) return;
    setBusy(true);
    try {
      await api.delete(`${base}/${pending.id}`);
      reload();
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Could not delete the identity.");
    } finally {
      setPending(null);
      setBusy(false);
    }
  }

  return (
    <div className="mt-4 border-t border-border pt-3">
      <div className="flex items-center justify-between gap-3">
        <h4 className="text-sm font-semibold">Test identities</h4>
        {isOwner && (
          <Button variant="secondary" onClick={() => setShowAdd((s) => !s)} aria-expanded={showAdd}>
            {showAdd ? "Close" : "Add identity"}
          </Button>
        )}
      </div>
      <p className="mt-0.5 text-xs text-muted">
        Synthetic accounts on the target. Secrets are encrypted at rest and never shown again.
      </p>
      {error && (
        <Alert tone="danger" className="mt-2">
          {error}
        </Alert>
      )}
      {showAdd && (
        <AddIdentity
          path={base}
          onAdded={() => {
            setShowAdd(false);
            reload();
          }}
        />
      )}
      <div className="mt-2">
        {identities.kind === "loading" && <LoadingRows label="Loading identities" rows={1} />}
        {identities.kind === "error" && <ErrorState error={identities.error} />}
        {identities.kind === "ok" && identities.data.length === 0 && (
          <p className="text-xs text-muted">No identities yet.</p>
        )}
        {identities.kind === "ok" && identities.data.length > 0 && (
          <ul className="divide-y divide-border text-sm">
            {identities.data.map((i) => (
              <li key={i.id} className="flex flex-wrap items-center justify-between gap-2 py-2">
                <span>
                  <span className="font-medium">{i.label}</span>{" "}
                  <span className="text-xs text-muted">
                    role {i.role_label} · user <code className="font-mono">{i.username}</code> ·
                    secret stored (encrypted)
                  </span>
                </span>
                {isOwner && (
                  <Button
                    variant="secondary"
                    aria-label={`Delete identity ${i.label}`}
                    onClick={() => setPending(i)}
                  >
                    Delete
                  </Button>
                )}
              </li>
            ))}
          </ul>
        )}
      </div>
      <ConfirmDialog
        open={pending !== null}
        title="Delete test identity?"
        confirmLabel="Delete identity"
        busy={busy}
        onCancel={() => setPending(null)}
        onConfirm={() => void remove()}
      >
        {pending &&
          `The encrypted secret for "${pending.label}" will be permanently deleted. Scans can no longer use this identity.`}
      </ConfirmDialog>
    </div>
  );
}

function AddIdentity({ path, onAdded }: { path: `/api/${string}`; onAdded: () => void }) {
  const [label, setLabel] = useState("");
  const [role, setRole] = useState("user");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.post(path, {
        label: label.trim(),
        role_label: role.trim(),
        username: username.trim(),
        password,
      });
      onAdded();
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Could not add the identity.");
    } finally {
      setPassword("");
      setBusy(false);
    }
  }

  return (
    <form
      onSubmit={submit}
      aria-label="Add test identity"
      className="mt-2 grid gap-3 sm:grid-cols-2"
    >
      {error && (
        <Alert tone="danger" className="sm:col-span-2">
          {error}
        </Alert>
      )}
      <TextField label="Label" required maxLength={100} value={label} onChange={setLabel} />
      <TextField
        label="Role label"
        required
        maxLength={50}
        value={role}
        onChange={setRole}
        hint="e.g. user, admin. Used to test role boundaries."
      />
      <TextField label="Username on the target" required value={username} onChange={setUsername} />
      <TextField
        label="Password on the target"
        type="password"
        required
        autoComplete="new-password"
        value={password}
        onChange={setPassword}
        hint="Synthetic test credentials only. Stored encrypted."
      />
      <div className="sm:col-span-2">
        <Button
          type="submit"
          disabled={busy || !label.trim() || !role.trim() || !username.trim() || !password}
        >
          {busy ? "Saving…" : "Save identity"}
        </Button>
      </div>
    </form>
  );
}
