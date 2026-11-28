/** Navigation from SPEC.md. Items with `milestone` are not built yet and render disabled. */
export interface NavItem {
  label: string;
  to?: string;
  milestone?: string;
}

export const NAV_ITEMS: readonly NavItem[] = [
  { label: "Overview", to: "/" },
  { label: "Projects", to: "/projects" },
  { label: "API Definitions", to: "/definitions" },
  { label: "Environments", to: "/environments" },
  { label: "Scan Runs", to: "/scans" },
  { label: "Findings", to: "/findings" },
  { label: "Reports", to: "/reports" },
  { label: "Settings", to: "/settings" },
];
