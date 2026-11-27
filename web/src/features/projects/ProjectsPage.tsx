import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Link } from "react-router";
import { api, ApiError, formatTimestamp, type Project } from "../../api/client";
import { Alert } from "../../components/Alert";
import { Button } from "../../components/Button";
import { DemoBadge, RoleBadge } from "../../components/RoleBadge";
import { EmptyState, ErrorState, LoadingRows } from "../../components/States";
import { TextField } from "../../components/TextField";

type Load =
  { kind: "loading" } | { kind: "error"; error: unknown } | { kind: "ok"; items: Project[] };

export function ProjectsPage() {
  const [load, setLoad] = useState<Load>({ kind: "loading" });
  const [showCreate, setShowCreate] = useState(false);

  const refresh = useCallback((signal?: AbortSignal) => {
    api
      .get<Project[]>("/api/projects", signal)
      .then((items) => setLoad({ kind: "ok", items }))
      .catch((error: unknown) => {
        if (!signal?.aborted) setLoad({ kind: "error", error });
      });
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    refresh(controller.signal);
    return () => controller.abort();
  }, [refresh]);

  return (
    <>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">Projects</h1>
          <p className="mt-1 text-sm text-muted">
            Projects you are a member of. Data in one project is never visible from another.
          </p>
        </div>
        {!showCreate && <Button onClick={() => setShowCreate(true)}>New project</Button>}
      </div>

      {showCreate && (
        <CreateProjectForm
          onCancel={() => setShowCreate(false)}
          onCreated={() => {
            setShowCreate(false);
            refresh();
          }}
        />
      )}

      <section className="mt-6" aria-label="Project list">
        {load.kind === "loading" && <LoadingRows label="Loading projects" />}
        {load.kind === "error" && <ErrorState error={load.error} />}
        {load.kind === "ok" && load.items.length === 0 && (
          <EmptyState title="No projects yet">
            Create a project, or ask a project owner to add you.
          </EmptyState>
        )}
        {load.kind === "ok" && load.items.length > 0 && (
          <div className="overflow-x-auto rounded-md border border-border bg-surface">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-border bg-surface-muted text-xs text-muted">
                <tr>
                  <th scope="col" className="px-4 py-2 font-medium">
                    Name
                  </th>
                  <th scope="col" className="px-4 py-2 font-medium">
                    Your role
                  </th>
                  <th scope="col" className="px-4 py-2 font-medium">
                    Created
                  </th>
                </tr>
              </thead>
              <tbody>
                {load.items.map((p) => (
                  <tr key={p.id} className="border-b border-border last:border-0">
                    <td className="px-4 py-3">
                      <Link
                        to={`/projects/${p.id}`}
                        className="font-medium underline-offset-2 hover:underline"
                      >
                        {p.name}
                      </Link>
                      {p.is_demo && (
                        <span className="ml-2">
                          <DemoBadge />
                        </span>
                      )}
                      {p.description && (
                        <div className="mt-0.5 line-clamp-1 text-xs text-muted">
                          {p.description}
                        </div>
                      )}
                    </td>
                    <td className="px-4 py-3">
                      <RoleBadge role={p.my_role} />
                    </td>
                    <td className="px-4 py-3 text-xs text-muted">
                      {formatTimestamp(p.created_at)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}

function CreateProjectForm({
  onCreated,
  onCancel,
}: {
  onCreated: () => void;
  onCancel: () => void;
}) {
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.post<Project>("/api/projects", {
        name: name.trim(),
        description: description.trim(),
      });
      onCreated();
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Could not create the project.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <form
      onSubmit={submit}
      aria-label="Create project"
      className="mt-4 space-y-3 rounded-md border border-border bg-surface p-4"
    >
      {error && <Alert tone="danger">{error}</Alert>}
      <TextField label="Project name" required maxLength={120} value={name} onChange={setName} />
      <TextField
        label="Description"
        maxLength={1000}
        value={description}
        onChange={setDescription}
        hint="Optional. Do not include credentials or confidential data."
      />
      <div className="flex gap-2">
        <Button type="submit" disabled={busy || !name.trim()}>
          {busy ? "Creating…" : "Create project"}
        </Button>
        <Button variant="secondary" onClick={onCancel} disabled={busy}>
          Cancel
        </Button>
      </div>
    </form>
  );
}
