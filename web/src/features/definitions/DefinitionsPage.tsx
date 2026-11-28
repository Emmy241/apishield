import type { DefinitionWithProject } from "../../api/client";
import { useResource } from "../../api/useResource";
import { EmptyState, ErrorState, LoadingRows } from "../../components/States";
import { DefinitionTable } from "./DefinitionsSection";

export function DefinitionsPage() {
  const [defs] = useResource<DefinitionWithProject[]>("/api/definitions");
  return (
    <>
      <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">API Definitions</h1>
      <p className="mt-1 text-sm text-muted">
        OpenAPI documents imported into projects you belong to. Import new documents from a project
        page.
      </p>
      <div className="mt-6">
        {defs.kind === "loading" && <LoadingRows label="Loading API definitions" />}
        {defs.kind === "error" && <ErrorState error={defs.error} />}
        {defs.kind === "ok" && defs.data.length === 0 && (
          <EmptyState title="No API definitions yet">
            Open a project and import an OpenAPI document.
          </EmptyState>
        )}
        {defs.kind === "ok" && defs.data.length > 0 && (
          <DefinitionTable
            showProject
            rows={defs.data.map((d) => ({
              ...d,
              href: `/projects/${d.project_id}/definitions/${d.id}`,
            }))}
          />
        )}
      </div>
    </>
  );
}
