import { useState } from "react";
import { Link, useNavigate } from "react-router";
import { formatTimestamp, type Definition, type Project } from "../../api/client";
import { useResource } from "../../api/useResource";
import { EmptyState, ErrorState, LoadingRows } from "../../components/States";
import { ImportButtonRow, ImportDefinition } from "./ImportDefinition";

export function DefinitionsSection({ project }: { project: Project }) {
  const [defs] = useResource<Definition[]>(`/api/projects/${project.id}/definitions`);
  const [importOpen, setImportOpen] = useState(false);
  const navigate = useNavigate();
  const canImport = project.my_role !== "viewer";

  return (
    <section aria-labelledby="definitions-heading" className="mt-8">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 id="definitions-heading" className="text-lg font-semibold">
          API definitions
        </h2>
        <ImportButtonRow
          canImport={canImport}
          open={importOpen}
          onToggle={() => setImportOpen((o) => !o)}
        />
      </div>
      {importOpen && (
        <div className="mt-3">
          <ImportDefinition
            projectId={project.id}
            onImported={(d) => void navigate(`/projects/${project.id}/definitions/${d.id}`)}
          />
        </div>
      )}
      <div className="mt-3">
        {defs.kind === "loading" && <LoadingRows label="Loading API definitions" />}
        {defs.kind === "error" && <ErrorState error={defs.error} />}
        {defs.kind === "ok" && defs.data.length === 0 && (
          <EmptyState title="No API definitions imported">
            {canImport
              ? "Import an OpenAPI document to build the endpoint inventory."
              : "An analyst or owner can import an OpenAPI document."}
          </EmptyState>
        )}
        {defs.kind === "ok" && defs.data.length > 0 && (
          <DefinitionTable
            rows={defs.data.map((d) => ({
              ...d,
              href: `/projects/${project.id}/definitions/${d.id}`,
            }))}
          />
        )}
      </div>
    </section>
  );
}

export function DefinitionTable({
  rows,
  showProject = false,
}: {
  rows: (Definition & { href: string; project_name?: string })[];
  showProject?: boolean;
}) {
  return (
    <div className="overflow-x-auto rounded-md border border-border bg-surface">
      <table className="w-full text-left text-sm">
        <thead className="border-b border-border bg-surface-muted text-xs text-muted">
          <tr>
            <th scope="col" className="px-4 py-2 font-medium">
              Definition
            </th>
            {showProject && (
              <th scope="col" className="px-4 py-2 font-medium">
                Project
              </th>
            )}
            <th scope="col" className="px-4 py-2 font-medium">
              OpenAPI
            </th>
            <th scope="col" className="px-4 py-2 font-medium">
              Endpoints
            </th>
            <th scope="col" className="px-4 py-2 font-medium">
              Imported
            </th>
          </tr>
        </thead>
        <tbody>
          {rows.map((d) => (
            <tr key={d.id} className="border-b border-border last:border-0">
              <td className="px-4 py-3">
                <Link to={d.href} className="font-medium underline-offset-2 hover:underline">
                  {d.title}
                </Link>
                <div className="text-xs text-muted">Version {d.version}</div>
              </td>
              {showProject && <td className="px-4 py-3">{d.project_name}</td>}
              <td className="px-4 py-3 text-xs">
                {d.openapi_version} · {d.source_format.toUpperCase()}
              </td>
              <td className="px-4 py-3">{d.endpoint_count}</td>
              <td className="px-4 py-3 text-xs text-muted">{formatTimestamp(d.created_at)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
