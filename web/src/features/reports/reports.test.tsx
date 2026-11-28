import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "../../app/App";

type Reply = { status: number; body?: unknown };

const SESSION = {
  user: { id: "u1", email: "viewer@demo.apishield.local", display_name: "Demo Viewer" },
  csrf_token: "csrf",
  expires_at: "2026-11-28T18:00:00Z",
};
const PROJECT = {
  id: "p1",
  name: "Payments",
  description: "",
  is_demo: false,
  created_at: "2026-11-28T10:00:00Z",
  my_role: "viewer",
};
const RUN = (id: string, extra: Record<string, unknown> = {}) => ({
  id,
  project_id: "p1",
  environment_id: "e1",
  definition_id: "d1",
  profile: "extended",
  status: "completed",
  target_base_url: "http://target-lab:8000/fixed",
  confirmed_host: "target-lab",
  request_budget: 100,
  requests_used: 30,
  concurrency: 4,
  cancel_requested: false,
  failure_reason: null,
  created_by: "u1",
  created_at: "2026-11-28T12:00:00Z",
  started_at: "2026-11-28T12:00:01Z",
  finished_at: "2026-11-28T12:00:05Z",
  coverage: { checks: [], limitations: [] },
  ...extra,
});
const ITEM = (check: string, extra: Record<string, unknown> = {}) => ({
  fingerprint: `fp-${check}`,
  check_id: check,
  title: `${check} title`,
  severity: "high",
  method: "GET",
  path: "/x",
  baseline_finding_id: `f-${check}`,
  ...extra,
});
const COMPARISON = {
  current_run_id: "r2",
  baseline_run_id: "r1",
  warnings: [
    "Runs target different environments: differences describe the two targets, not a change over time.",
  ],
  counts: { new: 0, persisting: 0, resolved: 1, not_retested: 1 },
  new: [],
  persisting: [],
  resolved: [ITEM("APS-BOLA-001", { current_reason: "cross-user request denied with HTTP 404" })],
  not_retested: [
    ITEM("APS-RATE-001", { current_outcome: "skipped", current_reason: "budget_exhausted" }),
  ],
};

let routes: Record<string, (init: RequestInit) => Reply>;
const calls: string[] = [];

beforeEach(() => {
  calls.length = 0;
  routes = {
    "GET /api/auth/session": () => ({ status: 200, body: SESSION }),
    "GET /api/projects/p1": () => ({ status: 200, body: PROJECT }),
    "GET /api/projects/p1/scans/r2": () => ({ status: 200, body: RUN("r2") }),
    "GET /api/projects/p1/scans/r2/results": () => ({ status: 200, body: [] }),
    "GET /api/projects/p1/findings?run_id=r2": () => ({ status: 200, body: [] }),
    "GET /api/projects/p1/scans": () => ({
      status: 200,
      body: [
        RUN("r2"),
        RUN("r1", { target_base_url: "http://target-lab:8000/vuln" }),
        RUN("r0", { status: "running" }),
      ],
    }),
    "GET /api/projects/p1/scans/r2/compare?baseline=r1": () => ({ status: 200, body: COMPARISON }),
  };
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init: RequestInit = {}) => {
      const key = `${init.method ?? "GET"} ${url}`;
      calls.push(key);
      const r = routes[key]?.(init) ?? { status: 404, body: { detail: "Not found" } };
      return new Response(JSON.stringify(r.body ?? null), {
        status: r.status,
        headers: { "content-type": "application/json", "x-request-id": "req-1" },
      });
    }),
  );
});

afterEach(() => vi.unstubAllGlobals());

const renderAt = (path: string) =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <App />
    </MemoryRouter>,
  );

describe("report downloads", () => {
  it("offers Markdown and JSON downloads for a finished run", async () => {
    renderAt("/projects/p1/scans/r2");
    const md = await screen.findByRole("link", { name: "Download report (Markdown)" });
    expect(md).toHaveAttribute("href", "/api/projects/p1/scans/r2/report.md");
    expect(md).toHaveAttribute("download");
    expect(screen.getByRole("link", { name: "Download report (JSON)" })).toHaveAttribute(
      "href",
      "/api/projects/p1/scans/r2/report.json",
    );
  });

  it("does not offer reports while a run is in progress", async () => {
    routes["GET /api/projects/p1/scans/r2"] = () => ({
      status: 200,
      body: RUN("r2", { status: "running" }),
    });
    renderAt("/projects/p1/scans/r2");
    await screen.findByText("This page refreshes automatically while the scan runs.");
    expect(screen.queryByRole("link", { name: /Download report/ })).toBeNull();
  });
});

describe("run comparison", () => {
  it("only offers other finished runs as a baseline", async () => {
    renderAt("/projects/p1/scans/r2");
    const select = await screen.findByLabelText("Compare with an earlier run");
    const options = within(select)
      .getAllByRole("option")
      .map((o) => o.getAttribute("value"));
    expect(options).toEqual(["", "r1"]);
  });

  it("shows warnings and never presents not-retested findings as resolved", async () => {
    renderAt("/projects/p1/scans/r2");
    const user = userEvent.setup();
    await user.selectOptions(await screen.findByLabelText("Compare with an earlier run"), "r1");
    await user.click(screen.getByRole("button", { name: "Compare" }));
    expect(await screen.findByText(/differences describe the two targets/)).toBeInTheDocument();

    const resolved = screen.getByRole("region", { name: "Resolved (1)" });
    expect(within(resolved).getByRole("link", { name: "APS-BOLA-001 title" })).toBeInTheDocument();
    const notRetested = screen.getByRole("region", { name: "Not re-tested (1)" });
    expect(within(notRetested).getByText("APS-RATE-001 title")).toBeInTheDocument();
    expect(within(notRetested).getByText(/Not evidence of a fix/)).toBeInTheDocument();
    expect(
      within(notRetested).getByText(/this run: skipped \(budget_exhausted\)/),
    ).toBeInTheDocument();
    expect(within(resolved).queryByText("APS-RATE-001 title")).toBeNull();
    expect(calls).toContain("GET /api/projects/p1/scans/r2/compare?baseline=r1");
  });

  it("explains when there is nothing to compare with", async () => {
    routes["GET /api/projects/p1/scans"] = () => ({ status: 200, body: [RUN("r2")] });
    renderAt("/projects/p1/scans/r2");
    expect(
      await screen.findByText("No other finished runs in this project to compare with."),
    ).toBeInTheDocument();
  });
});

describe("reports page", () => {
  it("lists finished runs across projects with downloads, excluding running scans", async () => {
    routes["GET /api/scans"] = () => ({
      status: 200,
      body: [
        { ...RUN("r2"), project_name: "Payments" },
        { ...RUN("r0", { status: "running" }), project_name: "Payments" },
      ],
    });
    renderAt("/reports");
    await waitFor(() =>
      expect(screen.getAllByRole("link", { name: "Download report (Markdown)" })).toHaveLength(1),
    );
    expect(screen.getByRole("link", { name: "Reports" })).toHaveAttribute("aria-current", "page");
  });

  it("explains reports appear after a scan finishes", async () => {
    routes["GET /api/scans"] = () => ({ status: 200, body: [] });
    renderAt("/reports");
    expect(await screen.findByText("No finished scans yet")).toBeInTheDocument();
  });
});
