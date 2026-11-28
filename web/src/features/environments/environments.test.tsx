import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "../../app/App";

type Reply = { status: number; body?: unknown };

const CSRF = "csrf-test-token";
const SECRET = "Typed-Lab-Secret-123"; // gitleaks:allow (fake)
const SESSION = {
  user: { id: "u1", email: "owner@demo.apishield.local", display_name: "Demo Owner" },
  csrf_token: CSRF,
  expires_at: "2026-11-28T18:00:00Z",
};
const PROJECT = {
  id: "p1",
  name: "Payments",
  description: "",
  is_demo: true,
  created_at: "2026-11-28T10:00:00Z",
  my_role: "owner",
};
const ENV = {
  id: "e1",
  project_id: "p1",
  label: "Target lab (vulnerable)",
  base_url: "http://target-lab:8000/vuln",
  host: "target-lab",
  is_demo: true,
  authorised_by: "u1",
  authorised_at: "2026-11-28T10:00:00Z",
  authorisation_statement:
    "owner@demo.apishield.local confirmed on 2026-11-28 10:00 UTC that they are authorised to send security test traffic to target-lab.",
  last_check_at: null,
  last_check_result: null,
  last_check_reason: null,
  last_check_http_status: null,
  last_check_latency_ms: null,
  created_at: "2026-11-28T10:00:00Z",
};
const IDENTITY = {
  id: "i1",
  environment_id: "e1",
  label: "Alice",
  role_label: "user",
  username: "alice",
  created_at: "2026-11-28T10:00:00Z",
  has_secret: true,
};
const EGRESS = {
  target_host_allowlist: ["target-lab"],
  max_spec_bytes: 2_000_000,
  egress_connect_timeout_seconds: 3,
  egress_read_timeout_seconds: 5,
  egress_max_response_bytes: 1_000_000,
};

let routes: Record<string, (init: RequestInit) => Reply>;
const calls: { key: string; init: RequestInit }[] = [];

beforeEach(() => {
  calls.length = 0;
  routes = {
    "GET /api/auth/session": () => ({ status: 200, body: SESSION }),
    "GET /api/projects/p1": () => ({ status: 200, body: PROJECT }),
    "GET /api/projects/p1/members": () => ({ status: 200, body: [] }),
    "GET /api/projects/p1/audit": () => ({ status: 200, body: [] }),
    "GET /api/projects/p1/definitions": () => ({ status: 200, body: [] }),
    "GET /api/projects/p1/environments": () => ({ status: 200, body: [ENV] }),
    "GET /api/projects/p1/environments/e1/identities": () => ({ status: 200, body: [IDENTITY] }),
    "GET /api/settings/egress": () => ({ status: 200, body: EGRESS }),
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

afterEach(() => vi.unstubAllGlobals());

const renderAt = (path: string) =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <App />
    </MemoryRouter>,
  );

const bodyOf = (key: string) => {
  const call = calls.find((c) => c.key === key);
  return call ? (JSON.parse(call.init.body as string) as Record<string, unknown>) : undefined;
};

describe("environment registration", () => {
  async function openForm() {
    const user = userEvent.setup();
    renderAt("/projects/p1");
    await user.click(await screen.findByRole("button", { name: "Register environment" }));
    const form = screen.getByRole("form", { name: "Register environment" });
    await waitFor(() =>
      expect(within(form).getByText(/Allowlisted hosts: target-lab/)).toBeInTheDocument(),
    );
    return { user, form };
  }

  it("cannot be submitted until authorisation is explicitly confirmed", async () => {
    routes["POST /api/projects/p1/environments"] = () => ({ status: 201, body: ENV });
    const { user, form } = await openForm();
    await user.type(within(form).getByLabelText(/Label/), "Lab");
    const submit = within(form).getByRole("button", { name: "Register environment" });
    expect(submit).toBeDisabled();
    await user.click(within(form).getByLabelText(/I confirm I am authorised/));
    expect(submit).toBeEnabled();
    await user.click(submit);
    await waitFor(() => expect(bodyOf("POST /api/projects/p1/environments")).toBeDefined());
    expect(bodyOf("POST /api/projects/p1/environments")).toEqual({
      label: "Lab",
      base_url: "http://target-lab:8000/vuln",
      login_path: "/auth/login",
      confirm_authorised: true,
    });
  });

  it("omits the login path when cleared", async () => {
    routes["POST /api/projects/p1/environments"] = () => ({ status: 201, body: ENV });
    const { user, form } = await openForm();
    await user.type(within(form).getByLabelText(/^Label/), "Lab");
    await user.clear(within(form).getByLabelText(/Login path/));
    await user.click(within(form).getByLabelText(/I confirm I am authorised/));
    await user.click(within(form).getByRole("button", { name: "Register environment" }));
    await waitFor(() => expect(bodyOf("POST /api/projects/p1/environments")).toBeDefined());
    expect(bodyOf("POST /api/projects/p1/environments")).not.toHaveProperty("login_path");
  });

  it("blocks non-allowlisted hosts before submitting", async () => {
    const { user, form } = await openForm();
    const url = within(form).getByLabelText(/Base URL/);
    await user.clear(url);
    await user.type(url, "http://169.254.169.254/latest");
    await user.type(within(form).getByLabelText(/Label/), "Metadata");
    await user.click(within(form).getByLabelText(/I confirm I am authorised/));
    expect(within(form).getByText(/"169.254.169.254" is not on the allowlist/)).toBeInTheDocument();
    expect(within(form).getByRole("button", { name: "Register environment" })).toBeDisabled();
    expect(calls.some((c) => c.key.startsWith("POST"))).toBe(false);
  });

  it("names the host being authorised in the confirmation", async () => {
    const { form } = await openForm();
    expect(within(form).getByText("target-lab", { selector: "strong" })).toBeInTheDocument();
  });

  it("is not offered to analysts or viewers", async () => {
    routes["GET /api/projects/p1"] = () => ({
      status: 200,
      body: { ...PROJECT, my_role: "analyst" },
    });
    renderAt("/projects/p1");
    expect(await screen.findByText("Target lab (vulnerable)")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Register environment" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Add identity" })).toBeNull();
    expect(screen.getByRole("button", { name: "Check connection" })).toBeInTheDocument();
  });
});

describe("environment card", () => {
  it("shows the recorded authorisation and demo label", async () => {
    renderAt("/projects/p1");
    const card = await screen.findByRole("article", { name: /Target lab \(vulnerable\)/ });
    expect(within(card).getByText(/confirmed on 2026-11-28/)).toBeInTheDocument();
    expect(within(card).getByText("Demo data")).toBeInTheDocument();
    expect(within(card).getByText("Not checked yet")).toBeInTheDocument();
  });

  it("runs a connection check and explains a blocked result in words", async () => {
    let checked = false;
    routes["POST /api/projects/p1/environments/e1/check"] = () => {
      checked = true;
      return {
        status: 200,
        body: {
          result: "blocked",
          reason: "address_blocked",
          http_status: null,
          latency_ms: null,
          checked_at: "2026-11-28T11:00:00Z",
        },
      };
    };
    routes["GET /api/projects/p1/environments"] = () => ({
      status: 200,
      body: [
        checked
          ? {
              ...ENV,
              last_check_at: "2026-11-28T11:00:00Z",
              last_check_result: "blocked",
              last_check_reason: "address_blocked",
            }
          : ENV,
      ],
    });
    renderAt("/projects/p1");
    await userEvent.setup().click(await screen.findByRole("button", { name: "Check connection" }));
    expect(
      await screen.findByText(/Blocked: host resolves to a blocked address/),
    ).toBeInTheDocument();
    const post = calls.find((c) => c.key === "POST /api/projects/p1/environments/e1/check");
    expect((post?.init.headers as Record<string, string>)["X-CSRF-Token"]).toBe(CSRF);
  });
});

describe("test identities", () => {
  it("never displays a secret, only that one is stored", async () => {
    renderAt("/projects/p1");
    expect(await screen.findByText(/secret stored \(encrypted\)/)).toBeInTheDocument();
  });

  it("sends the password once and clears it from the form", async () => {
    routes["POST /api/projects/p1/environments/e1/identities"] = () => ({
      status: 409,
      body: { detail: "An identity with this label already exists" },
    });
    renderAt("/projects/p1");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Add identity" }));
    const form = screen.getByRole("form", { name: "Add test identity" });
    await user.type(within(form).getByLabelText(/^Label/), "Alice");
    await user.type(within(form).getByLabelText(/Username on the target/), "alice");
    await user.type(within(form).getByLabelText(/Password on the target/), SECRET);
    await user.click(within(form).getByRole("button", { name: "Save identity" }));
    expect(await within(form).findByRole("alert")).toHaveTextContent("already exists");
    expect(within(form).getByLabelText(/Password on the target/)).toHaveValue("");
    expect(bodyOf("POST /api/projects/p1/environments/e1/identities")).toMatchObject({
      label: "Alice",
      role_label: "user",
      username: "alice",
      password: SECRET,
    });
    expect(within(form).getByLabelText(/Password on the target/)).toHaveAttribute(
      "type",
      "password",
    );
  });

  it("requires confirmation before deleting an identity", async () => {
    routes["DELETE /api/projects/p1/environments/e1/identities/i1"] = () => ({ status: 204 });
    renderAt("/projects/p1");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Delete identity Alice" }));
    const dialog = screen.getByRole("dialog", { name: "Delete test identity?" });
    expect(dialog).toHaveTextContent("permanently deleted");
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(calls.some((c) => c.key.startsWith("DELETE"))).toBe(false);
    await user.click(screen.getByRole("button", { name: "Delete identity Alice" }));
    await user.click(
      within(screen.getByRole("dialog")).getByRole("button", { name: "Delete identity" }),
    );
    await waitFor(() => expect(calls.some((c) => c.key.startsWith("DELETE"))).toBe(true));
  });
});

describe("pages", () => {
  it("lists environments across projects with their last check", async () => {
    routes["GET /api/environments"] = () => ({
      status: 200,
      body: [
        {
          ...ENV,
          project_name: "Payments",
          last_check_at: "2026-11-28T11:00:00Z",
          last_check_result: "reachable",
          last_check_http_status: 404,
          last_check_latency_ms: 12,
        },
      ],
    });
    renderAt("/environments");
    expect(
      await screen.findByText("Reachable · HTTP 404 · 12 ms", { exact: false }),
    ).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Payments" })).toHaveAttribute("href", "/projects/p1");
  });

  it("shows operator limits read-only on the Settings page", async () => {
    renderAt("/settings");
    expect(await screen.findByText("target-lab")).toBeInTheDocument();
    expect(screen.getByText(/169.254.169.254/)).toBeInTheDocument();
    expect(screen.queryByRole("textbox")).toBeNull();
    expect(screen.getByRole("link", { name: "Settings" })).toHaveAttribute("aria-current", "page");
  });
});
