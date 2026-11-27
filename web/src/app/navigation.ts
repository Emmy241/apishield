/** Navigation from SPEC.md. `milestone` marks sections not built yet; they render disabled. */
export interface NavItem {
  id: string;
  label: string;
  milestone?: string;
}

export const NAV_ITEMS: readonly NavItem[] = [
  { id: "overview", label: "Overview" },
  { id: "projects", label: "Projects", milestone: "M1" },
  { id: "definitions", label: "API Definitions", milestone: "M2" },
  { id: "environments", label: "Environments", milestone: "M3" },
  { id: "scans", label: "Scan Runs", milestone: "M4" },
  { id: "findings", label: "Findings", milestone: "M4" },
  { id: "reports", label: "Reports", milestone: "M6" },
  { id: "settings", label: "Settings", milestone: "M1" },
];
