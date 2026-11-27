import type { ProjectRole } from "../api/client";

const describe: Record<ProjectRole, string> = {
  owner: "Owner",
  analyst: "Analyst",
  viewer: "Viewer",
};

export function RoleBadge({ role }: { role: ProjectRole }) {
  return (
    <span className="inline-flex rounded-sm border border-border bg-surface-muted px-2 py-0.5 text-xs font-medium">
      {describe[role]}
    </span>
  );
}

export function DemoBadge() {
  return (
    <span className="inline-flex rounded-sm border border-accent/40 bg-accent-soft px-2 py-0.5 text-xs font-medium text-warning">
      Demo data
    </span>
  );
}
