import { useState } from "react";
import { NavLink, Route, Routes, useLocation } from "react-router";
import { Button } from "../components/Button";
import { EmptyState } from "../components/States";
import { AuthProvider, useAuth } from "../features/auth/AuthProvider";
import { LoginPage } from "../features/auth/LoginPage";
import { Overview } from "../features/overview/Overview";
import { DefinitionPage } from "../features/definitions/DefinitionPage";
import { DefinitionsPage } from "../features/definitions/DefinitionsPage";
import { EnvironmentsPage, SettingsPage } from "../features/environments/EnvironmentsPage";
import { FindingPage, FindingsPage, ScansPage } from "../features/scans/FindingPage";
import { ReportsPage } from "../features/reports/ReportsAndCompare";
import { ScanRunPage } from "../features/scans/ScanRunPage";
import { ProjectDetailPage } from "../features/projects/ProjectDetailPage";
import { ProjectsPage } from "../features/projects/ProjectsPage";
import { NAV_ITEMS } from "./navigation";

export function App() {
  return (
    <AuthProvider>
      <AuthGate />
    </AuthProvider>
  );
}

function AuthGate() {
  const { state } = useAuth();
  if (state.status === "loading") {
    return (
      <div role="status" className="p-6 text-sm text-muted">
        Checking your session…
      </div>
    );
  }
  if (state.status === "anonymous") return <LoginPage reason={state.reason} />;
  return <Shell />;
}

function crumbFor(pathname: string): string {
  if (/^\/projects\/[^/]+\/definitions\//.test(pathname)) return "Projects / API definition";
  if (/^\/projects\/[^/]+\/scans\//.test(pathname)) return "Projects / Scan run";
  if (/^\/projects\/[^/]+\/findings\//.test(pathname)) return "Projects / Finding";
  if (pathname.startsWith("/scans")) return "Scan Runs";
  if (pathname.startsWith("/findings")) return "Findings";
  if (pathname.startsWith("/reports")) return "Reports";
  if (pathname.startsWith("/definitions")) return "API Definitions";
  if (pathname.startsWith("/environments")) return "Environments";
  if (pathname.startsWith("/settings")) return "Settings";
  if (pathname.startsWith("/projects/")) return "Projects / Project";
  if (pathname.startsWith("/projects")) return "Projects";
  if (pathname === "/") return "Overview";
  return "Not found";
}

function Shell() {
  const { state, logout } = useAuth();
  const location = useLocation();
  const [navOpen, setNavOpen] = useState(false);
  const user = state.status === "authenticated" ? state.user : null;

  return (
    <div className="min-h-screen lg:grid lg:grid-cols-[240px_1fr]">
      <a
        href="#main"
        className="sr-only focus:not-sr-only focus:absolute focus:left-2 focus:top-2 focus:z-50 focus:rounded-sm focus:bg-surface focus:px-3 focus:py-2"
      >
        Skip to content
      </a>

      <aside
        id="primary-nav"
        className={`${navOpen ? "block" : "hidden"} bg-nav text-white lg:block`}
        aria-label="Primary"
      >
        <div className="px-5 py-5 text-lg font-semibold tracking-tight">APIShield</div>
        <nav>
          <ul className="space-y-0.5 px-2 pb-4">
            {NAV_ITEMS.map((item) => (
              <li key={item.label}>
                {item.to ? (
                  <NavLink
                    to={item.to}
                    end={item.to === "/"}
                    onClick={() => setNavOpen(false)}
                    className={({ isActive }) =>
                      `block rounded-sm px-3 py-2 text-sm ${isActive ? "bg-nav-hover font-medium text-white" : "text-white/80 hover:bg-nav-hover hover:text-white"}`
                    }
                  >
                    {item.label}
                  </NavLink>
                ) : (
                  <span
                    aria-disabled="true"
                    className="flex items-center justify-between rounded-sm px-3 py-2 text-sm text-white/45"
                  >
                    {item.label}
                    <span className="text-xs">Planned · {item.milestone}</span>
                  </span>
                )}
              </li>
            ))}
          </ul>
        </nav>
      </aside>

      <div className="flex min-w-0 flex-col">
        <header className="flex flex-wrap items-center justify-between gap-3 border-b border-border bg-surface px-4 py-3 sm:px-6">
          <div className="flex items-center gap-3">
            <button
              type="button"
              className="rounded-sm border border-border px-2 py-1 text-sm lg:hidden"
              aria-expanded={navOpen}
              aria-controls="primary-nav"
              onClick={() => setNavOpen((open) => !open)}
            >
              Menu
            </button>
            <nav aria-label="Breadcrumb" className="text-sm text-muted">
              APIShield / <span className="text-ink">{crumbFor(location.pathname)}</span>
            </nav>
          </div>
          <div className="flex items-center gap-3">
            <span className="rounded-sm border border-accent/40 bg-accent-soft px-2 py-0.5 text-xs font-medium text-warning">
              Local environment
            </span>
            {user && (
              <span className="hidden text-sm sm:inline" title={user.email}>
                {user.display_name}
              </span>
            )}
            <Button variant="secondary" onClick={() => void logout()}>
              Sign out
            </Button>
          </div>
        </header>

        <main id="main" className="mx-auto w-full max-w-5xl px-4 py-6 sm:px-6">
          <Routes>
            <Route path="/" element={<Overview />} />
            <Route path="/projects" element={<ProjectsPage />} />
            <Route path="/projects/:projectId" element={<ProjectDetailPage />} />
            <Route
              path="/projects/:projectId/definitions/:definitionId"
              element={<DefinitionPage />}
            />
            <Route path="/definitions" element={<DefinitionsPage />} />
            <Route path="/environments" element={<EnvironmentsPage />} />
            <Route path="/settings" element={<SettingsPage />} />
            <Route path="/scans" element={<ScansPage />} />
            <Route path="/findings" element={<FindingsPage />} />
            <Route path="/reports" element={<ReportsPage />} />
            <Route path="/projects/:projectId/scans/:runId" element={<ScanRunPage />} />
            <Route path="/projects/:projectId/findings/:findingId" element={<FindingPage />} />
            <Route path="*" element={<EmptyState title="Page not found" />} />
          </Routes>
        </main>
      </div>
    </div>
  );
}
