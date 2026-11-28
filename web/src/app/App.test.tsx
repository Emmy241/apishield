import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";

type Handler = (init: RequestInit) => {
  status: number;
  body?: unknown;
  headers?: Record<string, string>;
};

const CSRF = "csrf-test-token";
const OWNER = { id: "u-owner", email: "owner@demo.apishield.local", display_name: "Demo Owner" };
const SESSION = { user: OWNER, csrf_token: CSRF, expires_at: "2026-11-28T08:00:00Z" };
const PROJECT = {
  id: "p1",
  name: "Payments API",
  description: "Synthetic",
  is_demo: true,
  created_at: "2026-11-27T10:00:00Z",
  my_role: "owner",
};
const MEMBERS = [
  {
    user_id: "u-owner",
    email: OWNER.email,
    display_name: "Demo Owner",
    role: "owner",
    added_at: "2026-11-27T10:00:00Z",
  },
  {
    user_id: "u-viewer",
    email: "viewer@demo.apishield.local",
    display_name: "Demo Viewer",
    role: "viewer",
    added_at: "2026-11-27T10:00:00Z",
  },
];

let routes: Record<string, Handler>;
const calls: { key: string; init: RequestInit }[] = [];

function key(method: string, url: string) {
  return `${method} ${url}`;
}

beforeEach(() => {
  calls.length = 0;
  routes = {
    [key("GET", "/api/auth/session")]: () => ({ status: 200, body: SESSION }),
    [key("GET", "/api/readyz")]: () => ({
      status: 200,
      body: { status: "ready", checks: { database: "ok" } },
    }),
    [key("GET", "/api/projects")]: () => ({ status: 200, body: [PROJECT] }),
    [key("GET", "/api/projects/p1")]: () => ({ status: 200, body: PROJECT }),
    [key("GET", "/api/projects/p1/members")]: () => ({ status: 200, body: MEMBERS }),
    [key("GET", "/api/projects/p1/audit")]: () => ({ status: 200, body: [] }),
  };
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init: RequestInit = {}) => {
      const k = key(init.method ?? "GET", url);
      calls.push({ key: k, init });
      const handler = routes[k];
      const result = handler ? handler(init) : { status: 404, body: { detail: "Not found" } };
      return new Response(result.status === 204 ? null : JSON.stringify(result.body ?? null), {
        status: result.status,
        headers: {
          "content-type": "application/json",
          "x-request-id": "req-test-0001",
          ...result.headers,
        },
      });
    }),
  );
});

afterEach(() => vi.unstubAllGlobals());

function renderAt(path: string) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <App />
    </MemoryRouter>,
  );
}

function must<T>(value: T | null | undefined): T {
  if (value === null || value === undefined) throw new Error("expected a value");
  return value;
}

function headerOf(init: RequestInit, name: string): string | undefined {
  return (init.headers as Record<string, string> | undefined)?.[name];
}

describe("authentication", () => {
  beforeEach(() => {
    routes[key("GET", "/api/auth/session")] = () => ({
      status: 401,
      body: { detail: "Not authenticated" },
    });
  });

  it("shows the sign-in page when there is no session", async () => {
    renderAt("/");
    expect(
      await screen.findByRole("heading", { name: "Sign in to APIShield" }),
    ).toBeInTheDocument();
  });

  it("shows one generic message for bad credentials and clears the password", async () => {
    routes[key("POST", "/api/auth/login")] = () => ({
      status: 401,
      body: { detail: "Invalid email or password" },
    });
    renderAt("/");
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText(/Email/), "owner@demo.apishield.local");
    await user.type(screen.getByLabelText(/Password/), "wrong-password");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Email or password is incorrect.");
    expect(screen.getByLabelText(/Password/)).toHaveValue("");
  });

  it("explains rate limiting with the server's retry time", async () => {
    routes[key("POST", "/api/auth/login")] = () => ({
      status: 429,
      body: { detail: "Too many" },
      headers: { "retry-after": "42" },
    });
    renderAt("/");
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText(/Email/), "owner@demo.apishield.local");
    await user.type(screen.getByLabelText(/Password/), "x");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Try again in 42 seconds");
  });

  it("enters the app after a successful sign-in", async () => {
    routes[key("POST", "/api/auth/login")] = () => ({ status: 200, body: SESSION });
    renderAt("/");
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText(/Email/), OWNER.email);
    await user.type(screen.getByLabelText(/Password/), "correct-password");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByText("Demo Owner")).toBeInTheDocument();
    const login = calls.find((c) => c.key === "POST /api/auth/login");
    expect(login?.init.credentials).toBe("same-origin");
  });
});

describe("session handling", () => {
  it("returns to sign-in with an explanation when the session expires mid-use", async () => {
    routes[key("GET", "/api/projects")] = () => ({
      status: 401,
      body: { detail: "Not authenticated" },
    });
    renderAt("/projects");
    expect(await screen.findByText(/Your session ended/)).toBeInTheDocument();
  });

  it("signs out through the API with the CSRF token", async () => {
    routes[key("POST", "/api/auth/logout")] = () => ({ status: 204 });
    renderAt("/");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Sign out" }));
    expect(await screen.findByText(/You have signed out/)).toBeInTheDocument();
    const logout = calls.find((c) => c.key === "POST /api/auth/logout");
    expect(logout && headerOf(logout.init, "X-CSRF-Token")).toBe(CSRF);
  });

  it("never writes to browser storage", async () => {
    const setItem = vi.spyOn(Storage.prototype, "setItem");
    renderAt("/projects");
    await screen.findByRole("link", { name: "Payments API" });
    expect(setItem).not.toHaveBeenCalled();
  });
});

describe("overview", () => {
  it("shows readiness with text, not colour alone", async () => {
    routes[key("GET", "/api/readyz")] = () => ({
      status: 503,
      body: { status: "unavailable", checks: { database: "fail" } },
    });
    renderAt("/");
    expect(await screen.findByText("Unavailable")).toBeInTheDocument();
  });

  it("links every navigation section once all are built", async () => {
    const { container } = renderAt("/");
    await screen.findByText("Demo Owner");
    expect(container.querySelector("[aria-disabled]")).toBeNull();
    for (const name of [
      "Overview",
      "Projects",
      "API Definitions",
      "Environments",
      "Scan Runs",
      "Findings",
      "Reports",
      "Settings",
    ]) {
      expect(screen.getByRole("link", { name })).toBeInTheDocument();
    }
  });
});

describe("projects", () => {
  it("shows an empty state", async () => {
    routes[key("GET", "/api/projects")] = () => ({ status: 200, body: [] });
    renderAt("/projects");
    expect(await screen.findByText("No projects yet")).toBeInTheDocument();
  });

  it("labels demo data and the caller's role", async () => {
    renderAt("/projects");
    const row = must((await screen.findByRole("link", { name: "Payments API" })).closest("tr"));
    expect(within(row).getByText("Demo data")).toBeInTheDocument();
    expect(within(row).getByText("Owner")).toBeInTheDocument();
  });

  it("renders untrusted names as text (stored-XSS regression)", async () => {
    const payload = '<img src=x onerror="window.__xss=1">';
    routes[key("GET", "/api/projects")] = () => ({
      status: 200,
      body: [{ ...PROJECT, name: payload }],
    });
    const { container } = renderAt("/projects");
    expect(await screen.findByText(payload)).toBeInTheDocument();
    expect(container.querySelector("img")).toBeNull();
  });

  it("creates a project with JSON body and CSRF header", async () => {
    routes[key("POST", "/api/projects")] = () => ({
      status: 201,
      body: { ...PROJECT, id: "p2", name: "New" },
    });
    renderAt("/projects");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "New project" }));
    await user.type(screen.getByLabelText(/Project name/), "  New  ");
    await user.click(screen.getByRole("button", { name: "Create project" }));
    await waitFor(() => expect(calls.some((c) => c.key === "POST /api/projects")).toBe(true));
    const create = must(calls.find((c) => c.key === "POST /api/projects"));
    expect(headerOf(create.init, "X-CSRF-Token")).toBe(CSRF);
    expect(JSON.parse(create.init.body as string)).toEqual({ name: "New", description: "" });
  });

  it("shows a no-access state for projects the user cannot see", async () => {
    renderAt("/projects/someone-elses");
    expect(await screen.findByText(/Not found, or you do not have access/)).toBeInTheDocument();
  });
});

describe("project members", () => {
  it("requires confirmation before removing a member", async () => {
    routes[key("DELETE", "/api/projects/p1/members/u-viewer")] = () => ({ status: 204 });
    renderAt("/projects/p1");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Remove Demo Viewer" }));
    const dialog = screen.getByRole("dialog", { name: "Remove member?" });
    expect(dialog).toHaveTextContent("will immediately lose access");

    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(calls.some((c) => c.key.startsWith("DELETE"))).toBe(false);

    await user.click(screen.getByRole("button", { name: "Remove Demo Viewer" }));
    await user.click(
      within(screen.getByRole("dialog")).getByRole("button", { name: "Remove member" }),
    );
    await waitFor(() => expect(calls.some((c) => c.key.startsWith("DELETE"))).toBe(true));
    const del = must(calls.find((c) => c.key.startsWith("DELETE")));
    expect(headerOf(del.init, "X-CSRF-Token")).toBe(CSRF);
  });

  it("surfaces the last-owner rule from the server", async () => {
    routes[key("PATCH", "/api/projects/p1/members/u-owner")] = () => ({
      status: 409,
      body: { detail: "A project must keep at least one owner" },
    });
    renderAt("/projects/p1");
    const user = userEvent.setup();
    await user.selectOptions(await screen.findByLabelText("Role for Demo Owner"), "viewer");
    expect(await screen.findByRole("alert")).toHaveTextContent("at least one owner");
  });

  it("hides management controls and the audit trail from viewers", async () => {
    routes[key("GET", "/api/projects/p1")] = () => ({
      status: 200,
      body: { ...PROJECT, my_role: "viewer" },
    });
    renderAt("/projects/p1");
    expect(await screen.findByText("Demo Viewer")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Remove/ })).toBeNull();
    expect(screen.queryByRole("form", { name: "Add member" })).toBeNull();
    expect(screen.queryByRole("heading", { name: "Audit trail" })).toBeNull();
    expect(calls.some((c) => c.key.endsWith("/audit"))).toBe(false);
  });
});
