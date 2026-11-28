import { Link } from "react-router";
import { formatBytes, type EgressSettings, type EnvironmentWithProject } from "../../api/client";
import { useResource } from "../../api/useResource";
import { DemoBadge } from "../../components/RoleBadge";
import { EmptyState, ErrorState, LoadingRows } from "../../components/States";
import { CheckStatus } from "./EnvironmentsSection";

export function EnvironmentsPage() {
  const [envs] = useResource<EnvironmentWithProject[]>("/api/environments");
  return (
    <>
      <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">Environments</h1>
      <p className="mt-1 text-sm text-muted">
        Registered test targets across your projects. Register or manage them from a project page.
      </p>
      <div className="mt-6">
        {envs.kind === "loading" && <LoadingRows label="Loading environments" />}
        {envs.kind === "error" && <ErrorState error={envs.error} />}
        {envs.kind === "ok" && envs.data.length === 0 && (
          <EmptyState title="No environments registered yet">
            Open a project and register the bundled target lab.
          </EmptyState>
        )}
        {envs.kind === "ok" && envs.data.length > 0 && (
          <div className="overflow-x-auto rounded-md border border-border bg-surface">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-border bg-surface-muted text-xs text-muted">
                <tr>
                  <th scope="col" className="px-4 py-2 font-medium">
                    Environment
                  </th>
                  <th scope="col" className="px-4 py-2 font-medium">
                    Project
                  </th>
                  <th scope="col" className="px-4 py-2 font-medium">
                    Last check
                  </th>
                </tr>
              </thead>
              <tbody>
                {envs.data.map((e) => (
                  <tr key={e.id} className="border-b border-border align-top last:border-0">
                    <td className="px-4 py-3">
                      <span className="font-medium">{e.label}</span> {e.is_demo && <DemoBadge />}
                      <code className="block break-all font-mono text-xs">{e.base_url}</code>
                    </td>
                    <td className="px-4 py-3">
                      <Link
                        to={`/projects/${e.project_id}`}
                        className="underline-offset-2 hover:underline"
                      >
                        {e.project_name}
                      </Link>
                    </td>
                    <td className="px-4 py-3">
                      <CheckStatus env={e} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </>
  );
}

export function SettingsPage() {
  const [settings] = useResource<EgressSettings>("/api/settings/egress");
  return (
    <>
      <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">Settings</h1>
      <p className="mt-1 text-sm text-muted">
        Safety limits set by the operator through environment variables. They are read-only here so
        that no user can widen what APIShield is allowed to contact.
      </p>
      <section
        aria-labelledby="egress-heading"
        className="mt-6 rounded-md border border-border bg-surface p-5"
      >
        <h2 id="egress-heading" className="text-base font-semibold">
          Scan targets and limits
        </h2>
        {settings.kind === "loading" && <LoadingRows label="Loading settings" rows={2} />}
        {settings.kind === "error" && <ErrorState error={settings.error} />}
        {settings.kind === "ok" && (
          <dl className="mt-3 grid gap-x-6 gap-y-3 text-sm sm:grid-cols-2">
            <div>
              <dt className="text-xs text-muted">Allowlisted target hosts</dt>
              <dd>
                {settings.data.target_host_allowlist.map((h) => (
                  <code key={h} className="mr-2 font-mono">
                    {h}
                  </code>
                ))}
              </dd>
            </div>
            <div>
              <dt className="text-xs text-muted">Max OpenAPI document size</dt>
              <dd>{formatBytes(settings.data.max_spec_bytes)}</dd>
            </div>
            <div>
              <dt className="text-xs text-muted">Request timeouts</dt>
              <dd>
                connect {settings.data.egress_connect_timeout_seconds}s · read{" "}
                {settings.data.egress_read_timeout_seconds}s
              </dd>
            </div>
            <div>
              <dt className="text-xs text-muted">Max response captured</dt>
              <dd>{formatBytes(settings.data.egress_max_response_bytes)}</dd>
            </div>
            <div className="sm:col-span-2">
              <dt className="text-xs text-muted">Always blocked</dt>
              <dd className="text-xs">
                Loopback, link-local (including cloud metadata such as 169.254.169.254), multicast
                and reserved addresses, redirects, proxies from the environment, and server URLs
                found inside imported documents.
              </dd>
            </div>
          </dl>
        )}
      </section>
    </>
  );
}
