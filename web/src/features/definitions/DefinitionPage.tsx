import { useId, useMemo, useState } from "react";
import { Link, useParams } from "react-router";
import {
  formatBytes,
  formatTimestamp,
  type AuthRequirement,
  type DefinitionDetail,
  type Endpoint,
} from "../../api/client";
import { useResource } from "../../api/useResource";
import { Alert } from "../../components/Alert";
import { EmptyState, ErrorState, LoadingRows } from "../../components/States";
import { AuthBadge, MethodBadge } from "./badges";

export function DefinitionPage() {
  const { projectId = "", definitionId = "" } = useParams();
  const base =
    `/api/projects/${encodeURIComponent(projectId)}/definitions/${encodeURIComponent(definitionId)}` as const;
  const [definition] = useResource<DefinitionDetail>(base);
  const [endpoints] = useResource<Endpoint[]>(`${base}/endpoints`);

  if (definition.kind === "loading") return <LoadingRows label="Loading API definition" />;
  if (definition.kind === "error") return <ErrorState error={definition.error} />;
  const d = definition.data;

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
      <h1 className="mt-2 text-2xl font-semibold tracking-tight sm:text-3xl">{d.title}</h1>
      <dl className="mt-3 grid grid-cols-2 gap-x-6 gap-y-2 text-sm sm:grid-cols-4">
        <Meta label="Version" value={d.version} />
        <Meta label="OpenAPI" value={`${d.openapi_version} (${d.source_format.toUpperCase()})`} />
        <Meta label="Size" value={formatBytes(d.size_bytes)} />
        <Meta label="Imported" value={formatTimestamp(d.created_at)} />
        <div className="col-span-2 sm:col-span-4">
          <dt className="text-xs text-muted">SHA-256</dt>
          <dd className="break-all font-mono text-xs">{d.sha256}</dd>
        </div>
      </dl>

      {d.warnings.length > 0 && (
        <div className="mt-5 space-y-2">
          {d.warnings.map((w) => (
            <Alert key={w} tone="warning">
              {w}
            </Alert>
          ))}
        </div>
      )}

      <div className="mt-6 grid gap-4 md:grid-cols-2">
        <section
          aria-labelledby="servers-heading"
          className="rounded-md border border-border bg-surface p-4"
        >
          <h2 id="servers-heading" className="text-sm font-semibold">
            Declared servers
          </h2>
          <p className="mt-1 text-xs text-muted">
            Recorded from the document for reference only. APIShield never sends requests to these
            URLs; scans only target environments registered in the project.
          </p>
          {d.declared_servers.length === 0 ? (
            <p className="mt-2 text-sm text-muted">None declared.</p>
          ) : (
            <ul className="mt-2 space-y-1">
              {d.declared_servers.map((s) => (
                <li key={s} className="break-all font-mono text-xs">
                  {s}
                </li>
              ))}
            </ul>
          )}
        </section>
        <section
          aria-labelledby="schemes-heading"
          className="rounded-md border border-border bg-surface p-4"
        >
          <h2 id="schemes-heading" className="text-sm font-semibold">
            Security schemes
          </h2>
          {Object.keys(d.security_schemes).length === 0 ? (
            <p className="mt-2 text-sm text-muted">None declared.</p>
          ) : (
            <ul className="mt-2 space-y-1 text-sm">
              {Object.entries(d.security_schemes).map(([name, type]) => (
                <li key={name}>
                  <code className="font-mono text-xs">{name}</code>{" "}
                  <span className="text-xs text-muted">({type})</span>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>

      <section aria-labelledby="inventory-heading" className="mt-8">
        <h2 id="inventory-heading" className="text-lg font-semibold">
          Endpoint inventory
        </h2>
        <p className="mt-1 text-xs text-muted">
          What the document declares. Authentication shown here is the declared requirement, not a
          tested result.
        </p>
        <div className="mt-3">
          {endpoints.kind === "loading" && <LoadingRows label="Loading endpoints" />}
          {endpoints.kind === "error" && <ErrorState error={endpoints.error} />}
          {endpoints.kind === "ok" && <EndpointInventory endpoints={endpoints.data} />}
        </div>
      </section>
    </>
  );
}

function Meta({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <dt className="text-xs text-muted">{label}</dt>
      <dd>{value}</dd>
    </div>
  );
}

const AUTH_FILTERS: { value: "" | AuthRequirement; label: string }[] = [
  { value: "", label: "Any" },
  { value: "required", label: "Required" },
  { value: "optional", label: "Optional" },
  { value: "none", label: "None declared" },
];

function EndpointInventory({ endpoints }: { endpoints: Endpoint[] }) {
  const searchId = useId();
  const methodId = useId();
  const authId = useId();
  const [query, setQuery] = useState("");
  const [method, setMethod] = useState("");
  const [auth, setAuth] = useState<"" | AuthRequirement>("");

  const methods = useMemo(() => [...new Set(endpoints.map((e) => e.method))].sort(), [endpoints]);
  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    return endpoints.filter(
      (e) =>
        (!method || e.method === method) &&
        (!auth || e.auth === auth) &&
        (!q ||
          e.path.toLowerCase().includes(q) ||
          (e.summary ?? "").toLowerCase().includes(q) ||
          (e.operation_id ?? "").toLowerCase().includes(q)),
    );
  }, [endpoints, query, method, auth]);

  if (endpoints.length === 0) {
    return <EmptyState title="The document declares no operations" />;
  }

  return (
    <>
      <div className="flex flex-wrap items-end gap-3">
        <div className="min-w-56 flex-1">
          <label htmlFor={searchId} className="block text-xs font-medium">
            Search path, summary or operation ID
          </label>
          <input
            id={searchId}
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            className="mt-1 block w-full rounded-sm border border-border bg-surface px-3 py-1.5 text-sm"
          />
        </div>
        <div>
          <label htmlFor={methodId} className="block text-xs font-medium">
            Method
          </label>
          <select
            id={methodId}
            value={method}
            onChange={(e) => setMethod(e.target.value)}
            className="mt-1 rounded-sm border border-border bg-surface px-2 py-1.5 text-sm"
          >
            <option value="">Any</option>
            {methods.map((m) => (
              <option key={m} value={m}>
                {m}
              </option>
            ))}
          </select>
        </div>
        <div>
          <label htmlFor={authId} className="block text-xs font-medium">
            Declared auth
          </label>
          <select
            id={authId}
            value={auth}
            onChange={(e) => setAuth(e.target.value as "" | AuthRequirement)}
            className="mt-1 rounded-sm border border-border bg-surface px-2 py-1.5 text-sm"
          >
            {AUTH_FILTERS.map((f) => (
              <option key={f.value} value={f.value}>
                {f.label}
              </option>
            ))}
          </select>
        </div>
      </div>
      <p className="mt-2 text-xs text-muted" aria-live="polite">
        Showing {visible.length} of {endpoints.length} operations
      </p>
      {visible.length === 0 ? (
        <div className="mt-2">
          <EmptyState title="No operations match these filters" />
        </div>
      ) : (
        <div className="mt-2 overflow-x-auto rounded-md border border-border bg-surface">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-border bg-surface-muted text-xs text-muted">
              <tr>
                <th scope="col" className="px-3 py-2 font-medium">
                  Method
                </th>
                <th scope="col" className="px-3 py-2 font-medium">
                  Path
                </th>
                <th scope="col" className="px-3 py-2 font-medium">
                  Declared auth
                </th>
                <th scope="col" className="px-3 py-2 font-medium">
                  Parameters
                </th>
              </tr>
            </thead>
            <tbody>
              {visible.map((e) => (
                <tr key={e.id} className="border-b border-border align-top last:border-0">
                  <td className="px-3 py-2">
                    <MethodBadge method={e.method} />
                  </td>
                  <td className="px-3 py-2">
                    <code className="break-all font-mono text-xs">{e.path}</code>
                    {e.deprecated && <span className="ml-2 text-xs text-warning">Deprecated</span>}
                    {e.summary && <div className="mt-0.5 text-xs text-muted">{e.summary}</div>}
                  </td>
                  <td className="px-3 py-2">
                    <AuthBadge auth={e.auth} />
                    {e.security.length > 0 && (
                      <div className="mt-0.5 text-xs text-muted">
                        {e.security
                          .map((s) => (s.length ? s.join(" + ") : "anonymous"))
                          .join(" or ")}
                      </div>
                    )}
                  </td>
                  <td className="px-3 py-2 text-xs">
                    {e.parameters.length === 0
                      ? "—"
                      : e.parameters.map((p) => (
                          <div key={`${p.location}:${p.name}`}>
                            <code className="font-mono">{p.name}</code>{" "}
                            <span className="text-muted">
                              ({p.location}
                              {p.required ? ", required" : ""})
                            </span>
                          </div>
                        ))}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
