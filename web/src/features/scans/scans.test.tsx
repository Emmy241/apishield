import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "../../app/App";

type Reply = { status: number; body?: unknown };

const CSRF = "csrf-test-token";
const SESSION = {
  user: { id: "u1", email: "analyst@demo.apishield.local", display_name: "Demo Analyst" },
  csrf_token: CSRF,
  expires_at: "2026-11-28T18:00:00Z",
};
const PROJECT = {
  id: "p1",
  name: "Payments",
  description: "",
  is_demo: false,
  created_at: "2026-11-28T10:00:00Z",
  my_role: "analyst",
};
const ENV = {
  id: "e1",
  project_id: "p1",
  label: "Lab (vuln)",
  base_url: "http://target-lab:8000/vuln",
  host: "target-lab",
  is_demo: false,
  authorised_by: "u0",
  authorised_at: "2026-11-28T10:00:00Z",
  authorisation_statement: "x confirmed",
  login_path: "/auth/login",
  token_field: "access_token",
  last_check_at: null,
  last_check_result: null,
  last_check_reason: null,
  last_check_http_status: null,
  last_check_latency_ms: null,
  created_at: "2026-11-28T10:00:00Z",
};
const DEF = {
  id: "d1",
  project_id: "p1",
  title: "Target Lab",
  version: "1.0.0",
  openapi_version: "3.0.3",
  source_format: "yaml",
  sha256: "a".repeat(64),
  size_bytes: 100,
  endpoint_count: 8,
  uploaded_by: "u0",
  created_at: "2026-11-28T10:00:00Z",
};
const LIMITS = {
  target_host_allowlist: ["target-lab"],
  max_spec_bytes: 2_000_000,
  egress_connect_timeout_seconds: 3,
  egress_read_timeout_seconds: 5,
  egress_max_response_bytes: 1_000_000,
  scan_default_request_budget: 100,
  scan_max_request_budget: 500,
  scan_max_concurrency: 4,
  scan_run_timeout_seconds: 300,
};
const RUN = {
  id: "r1",
  project_id: "p1",
  environment_id: "e1",
  definition_id: "d1",
  profile: "baseline",
  status: "completed",
  target_base_url: "http://target-lab:8000/vuln",
  confirmed_host: "target-lab",
  request_budget: 100,
  requests_used: 12,
  concurrency: 4,
  cancel_requested: false,
  failure_reason: null,
  created_by: "u1",
  created_at: "2026-11-28T11:00:00Z",
  started_at: "2026-11-28T11:00:01Z",
  finished_at: "2026-11-28T11:00:03Z",
  coverage: {
    endpoints_in_definition: 8,
    stopped_reason: null,
    identities: [],
    checks: [
      {
        check_id: "APS-AUTH-001",
        name: "Unauthenticated access",
        version: "1.0",
        planned: 6,
        finding: 0,
        passed: 3,
        inconclusive: 0,
        skipped: 3,
        error: 0,
      },
      {
        check_id: "APS-BOLA-001",
        name: "Object-level authorization",
        version: "1.0",
        planned: 1,
        finding: 1,
        passed: 0,
        inconclusive: 0,
        skipped: 0,
        error: 0,
      },
    ],
    limitations: ["Baseline profile: only GET/HEAD requests."],
  },
};
const RESULTS = [
  {
    id: "x1",
    check_id: "APS-BOLA-001",
    method: "GET",
    path: "/orders/{order_id}",
    outcome: "finding",
    reason: "cross-user request returned HTTP 200",
    finding_id: "f1",
  },
  {
    id: "x2",
    check_id: "APS-AUTH-001",
    method: "GET",
    path: "/users/me",
    outcome: "passed",
    reason: "rejected with HTTP 401",
    finding_id: null,
  },
  {
    id: "x3",
    check_id: "APS-AUTH-001",
    method: "POST",
    path: "/orders",
    outcome: "skipped",
    reason: "state-changing method not exercised by the baseline profile",
    finding_id: null,
  },
];
const FINDING_SUMMARY = {
  id: "f1",
  project_id: "p1",
  run_id: "r1",
  check_id: "APS-BOLA-001",
  severity: "high",
  confidence: "high",
  title: "Object-level authorization bypass (BOLA) on GET /orders/{order_id}",
  method: "GET",
  path: "/orders/{order_id}",
  created_at: "2026-11-28T11:00:03Z",
};
const FINDING = {
  ...FINDING_SUMMARY,
  check_version: "1.0",
  fingerprint: "f".repeat(64),
  summary: "Identity 'Bob' could read an object that belongs to identity 'Alice'.",
  observed: "'Bob' requested the same URL and received HTTP 200.",
  inference: "The endpoint does not check ownership.",
  impact: "Cross-user data exposure.",
  remediation: "Enforce ownership checks.",
  verification: "Re-run APS-BOLA-001.",
  reproduction: [
    "Obtain tokens.",
    "As 'Alice': GET /orders.",
    "As 'Bob': GET /orders/o-alice-1 - observed HTTP 200.",
  ],
  evidence: [
    {
      label: "Bob reads Alice's object",
      request: {
        method: "GET",
        url: "http://target-lab:8000/vuln/orders/o-alice-1",
        authorization: "Bearer [REDACTED] (Bob)",
      },
      response: {
        status: 200,
        content_type: "application/json",
        body_excerpt: '{"id": "o-alice-1", "note": "<script>alert(1)</script>"}',
        truncated: false,
      },
    },
    {
      label: "timed out",
      request: { method: "GET", url: "http://target-lab:8000/vuln/x", authorization: "(none)" },
      error: "timeout",
    },
  ],
};

let routes: Record<string, (init: RequestInit) => Reply>;
const calls: { key: string; init: RequestInit }[] = [];

beforeEach(() => {
  calls.length = 0;
  routes = {
    "GET /api/auth/session": () => ({ status: 200, body: SESSION }),
    "GET /api/projects/p1": () => ({ status: 200, body: PROJECT }),
    "GET /api/projects/p1/members": () => ({ status: 200, body: [] }),
    "GET /api/projects/p1/definitions": () => ({ status: 200, body: [DEF] }),
    "GET /api/projects/p1/environments": () => ({ status: 200, body: [ENV] }),
    "GET /api/projects/p1/environments/e1/identities": () => ({ status: 200, body: [] }),
    "GET /api/projects/p1/scans": () => ({ status: 200, body: [] }),
    "GET /api/settings/egress": () => ({ status: 200, body: LIMITS }),
    "GET /api/projects/p1/scans/r1": () => ({ status: 200, body: RUN }),
    "GET /api/projects/p1/scans/r1/results": () => ({ status: 200, body: RESULTS }),
    "GET /api/projects/p1/findings?run_id=r1": () => ({ status: 200, body: [FINDING_SUMMARY] }),
    "GET /api/projects/p1/findings/f1": () => ({ status: 200, body: FINDING }),
  };
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init: RequestInit = {}) => {
      const key = `${init.method ?? "GET"} ${url}`;
      calls.push({ key, init });
      const r = routes[key]?.(init) ?? { status: 404, body: { detail: "Not found" } };
      return new Response(r.status === 204 ? null : JSON.stringify(r.body ?? null), {
        status: r.status,
        headers: { "content-type": "application/json", "x-request-id": "req-1" },
      });
    }),
  );
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

const renderAt = (path: string) =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <App />
    </MemoryRouter>,
  );

describe("starting a scan", () => {
  it("requires typing the target host before it can start", async () => {
    routes["POST /api/projects/p1/scans"] = () => ({
      status: 202,
      body: { ...RUN, status: "queued" },
    });
    renderAt("/projects/p1");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "New scan" }));
    const form = await screen.findByRole("form", { name: "New scan" });
    const start = within(form).getByRole("button", { name: "Start scan" });
    expect(start).toBeDisabled();
    const confirm = within(form).getByLabelText(/to confirm the target/);
    await user.type(confirm, "target-lab.evil");
    expect(start).toBeDisabled();
    await user.clear(confirm);
    await user.type(confirm, "target-lab");
    expect(start).toBeEnabled();
    await user.click(start);
    await waitFor(() =>
      expect(calls.some((c) => c.key === "POST /api/projects/p1/scans")).toBe(true),
    );
    const post = calls.find((c) => c.key === "POST /api/projects/p1/scans");
    expect(JSON.parse(post?.init.body as string)).toEqual({
      environment_id: "e1",
      definition_id: "d1",
      request_budget: 100,
      confirm_host: "target-lab",
      profile: "baseline",
    });
    expect((post?.init.headers as Record<string, string>)["X-CSRF-Token"]).toBe(CSRF);
    expect(await screen.findByRole("heading", { name: "Scan run" })).toBeInTheDocument();
  });

  it("rejects a budget above the operator limit before sending", async () => {
    renderAt("/projects/p1");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "New scan" }));
    const form = await screen.findByRole("form", { name: "New scan" });
    const budget = within(form).getByLabelText("Request budget");
    await user.clear(budget);
    await user.type(budget, "501");
    await user.type(within(form).getByLabelText(/to confirm the target/), "target-lab");
    expect(within(form).getByRole("button", { name: "Start scan" })).toBeDisabled();
  });

  it("explains what is missing when there is nothing to scan", async () => {
    routes["GET /api/projects/p1/definitions"] = () => ({ status: 200, body: [] });
    renderAt("/projects/p1");
    await userEvent.setup().click(await screen.findByRole("button", { name: "New scan" }));
    expect(
      await screen.findByText(
        /needs at least one registered environment and one imported API definition/,
      ),
    ).toBeInTheDocument();
  });

  it("is not offered to viewers", async () => {
    routes["GET /api/projects/p1"] = () => ({
      status: 200,
      body: { ...PROJECT, my_role: "viewer" },
    });
    renderAt("/projects/p1");
    expect(await screen.findByText("An analyst or owner can start a scan.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "New scan" })).toBeNull();
  });
});

describe("scan profiles", () => {
  it("defaults to the read-only baseline and spells out extended side effects", async () => {
    renderAt("/projects/p1");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "New scan" }));
    const form = await screen.findByRole("form", { name: "New scan" });
    expect(within(form).getByRole("radio", { name: /Baseline/ })).toBeChecked();
    expect(
      within(form).getByText(
        /Changes a test identity's own role on the target and then restores it/,
      ),
    ).toBeInTheDocument();
    expect(within(form).getByText(/up to 20 failed logins/)).toBeInTheDocument();
  });

  it("sends the extended profile when chosen", async () => {
    routes["POST /api/projects/p1/scans"] = () => ({
      status: 202,
      body: { ...RUN, status: "queued", profile: "extended" },
    });
    renderAt("/projects/p1");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "New scan" }));
    const form = await screen.findByRole("form", { name: "New scan" });
    await user.click(within(form).getByRole("radio", { name: /Extended/ }));
    await user.type(within(form).getByLabelText(/to confirm the target/), "target-lab");
    await user.click(within(form).getByRole("button", { name: "Start scan" }));
    await waitFor(() =>
      expect(calls.some((c) => c.key === "POST /api/projects/p1/scans")).toBe(true),
    );
    const post = calls.find((c) => c.key === "POST /api/projects/p1/scans");
    expect(JSON.parse(post?.init.body as string).profile).toBe("extended");
  });

  it("lists checks that were not run because of the profile", async () => {
    routes["GET /api/projects/p1/scans/r1"] = () => ({
      status: 200,
      body: {
        ...RUN,
        coverage: {
          ...RUN.coverage,
          profile: "baseline",
          checks_not_in_profile: [
            {
              check_id: "APS-MASS-001",
              name: "Mass assignment of privileged attributes",
              reason: "not part of the baseline profile",
            },
            {
              check_id: "APS-RATE-001",
              name: "Login rate limiting (observation)",
              reason: "not part of the baseline profile",
            },
          ],
        },
      },
    });
    renderAt("/projects/p1/scans/r1");
    expect(
      await screen.findByText(
        /Not run \(not in the baseline profile\): Mass assignment of privileged attributes \(APS-MASS-001\), Login rate limiting/,
      ),
    ).toBeInTheDocument();
  });
});

describe("scan run page", () => {
  it("shows findings, coverage and every result, linking to evidence", async () => {
    renderAt("/projects/p1/scans/r1");
    expect(await screen.findByRole("link", { name: /BOLA\) on GET \/orders/ })).toHaveAttribute(
      "href",
      "/projects/p1/findings/f1",
    );
    expect(screen.getByText("12 of 100")).toBeInTheDocument();
    const coverage = screen.getByRole("region", { name: "Coverage" });
    expect(within(coverage).getByText("Unauthenticated access")).toBeInTheDocument();
    expect(
      screen.getByText("state-changing method not exercised by the baseline profile"),
    ).toBeInTheDocument();
    expect(screen.getByText("Baseline profile: only GET/HEAD requests.")).toBeInTheDocument();
  });

  it("says plainly that skipped tests were not tested when a run stops early", async () => {
    routes["GET /api/projects/p1/scans/r1"] = () => ({
      status: 200,
      body: { ...RUN, coverage: { ...RUN.coverage, stopped_reason: "budget_exhausted" } },
    });
    renderAt("/projects/p1/scans/r1");
    expect(
      await screen.findByText(
        /Request budget used up before all tests ran\..*they were not tested/,
      ),
    ).toBeInTheDocument();
  });

  it("explains that no findings is not the same as secure", async () => {
    routes["GET /api/projects/p1/findings?run_id=r1"] = () => ({ status: 200, body: [] });
    renderAt("/projects/p1/scans/r1");
    expect(
      await screen.findByText(/Check coverage below for what was not tested/),
    ).toBeInTheDocument();
  });

  it("filters results by outcome", async () => {
    renderAt("/projects/p1/scans/r1");
    await screen.findByText("rejected with HTTP 401");
    await userEvent.setup().selectOptions(screen.getByLabelText("Outcome"), "skipped");
    expect(screen.queryByText("rejected with HTTP 401")).toBeNull();
    expect(
      screen.getByText("state-changing method not exercised by the baseline profile"),
    ).toBeInTheDocument();
  });

  it("polls while running and allows a confirmed cancel", async () => {
    let fetches = 0;
    routes["GET /api/projects/p1/scans/r1"] = () => {
      fetches += 1;
      return { status: 200, body: { ...RUN, status: "running", coverage: {} } };
    };
    routes["POST /api/projects/p1/scans/r1/cancel"] = () => ({
      status: 200,
      body: { ...RUN, status: "running", cancel_requested: true },
    });
    renderAt("/projects/p1/scans/r1");
    expect(
      await screen.findByText("This page refreshes automatically while the scan runs."),
    ).toBeInTheDocument();
    await act(async () => {
      await new Promise((r) => setTimeout(r, 2200));
    });
    expect(fetches).toBeGreaterThan(1);

    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Cancel scan" }));
    const dialog = screen.getByRole("dialog", { name: "Cancel this scan?" });
    expect(dialog).toHaveTextContent("No further requests will be sent");
    await user.click(within(dialog).getByRole("button", { name: "Cancel scan" }));
    await waitFor(() =>
      expect(calls.some((c) => c.key === "POST /api/projects/p1/scans/r1/cancel")).toBe(true),
    );
  });

  it("shows a no-access state for runs outside the user's projects", async () => {
    renderAt("/projects/p1/scans/nope");
    expect(await screen.findByText(/Not found, or you do not have access/)).toBeInTheDocument();
  });
});

describe("finding page", () => {
  it("separates observed fact from inference and lists all sections", async () => {
    renderAt("/projects/p1/findings/f1");
    expect(await screen.findByRole("heading", { level: 1, name: /BOLA/ })).toBeInTheDocument();
    expect(screen.getByText((_, el) => el?.textContent === "▲high")).toBeInTheDocument();
    expect(screen.getByText("Confidence: high")).toBeInTheDocument();
    for (const name of [
      "Summary",
      "What was observed",
      "What it means",
      "Evidence",
      "How to reproduce",
      "Impact",
      "Remediation",
      "Verification",
    ]) {
      expect(screen.getByRole("heading", { name: new RegExp(name) })).toBeInTheDocument();
    }
    expect(screen.getByText("Observed fact")).toBeInTheDocument();
    expect(screen.getByText("Inference")).toBeInTheDocument();
  });

  it("renders evidence as text with credentials redacted", async () => {
    const { container } = renderAt("/projects/p1/findings/f1");
    await screen.findByText(/Bob reads Alice's object/);
    expect(screen.getByText(/Authorization: Bearer \[REDACTED\] \(Bob\)/)).toBeInTheDocument();
    expect(screen.getByText(/<script>alert\(1\)<\/script>/)).toBeInTheDocument();
    expect(container.querySelector("script")).toBeNull();
    expect(screen.getByText("No response: timeout")).toBeInTheDocument();
  });
});

describe("cross-project pages", () => {
  it("lists findings with a severity filter", async () => {
    routes["GET /api/findings"] = () => ({
      status: 200,
      body: [{ ...FINDING_SUMMARY, project_name: "Payments" }],
    });
    renderAt("/findings");
    expect(await screen.findByRole("link", { name: /BOLA/ })).toHaveAttribute(
      "href",
      "/projects/p1/findings/f1",
    );
    await userEvent.setup().selectOptions(screen.getByLabelText("Severity"), "low");
    expect(screen.getByText("No findings match this filter")).toBeInTheDocument();
  });

  it("lists scan runs and enables the navigation entries", async () => {
    routes["GET /api/scans"] = () => ({
      status: 200,
      body: [{ ...RUN, project_name: "Payments" }],
    });
    renderAt("/scans");
    expect(await screen.findByText("12 / 100")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Scan Runs" })).toHaveAttribute("aria-current", "page");
    expect(screen.getByRole("link", { name: "Findings" })).toBeInTheDocument();
  });
});
