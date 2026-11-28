import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "../../app/App";

type Reply = { status: number; body?: unknown };
type Handler = (init: RequestInit) => Reply;

const CSRF = "csrf-test-token";
const SESSION = {
  user: { id: "u1", email: "owner@demo.apishield.local", display_name: "Demo Owner" },
  csrf_token: CSRF,
  expires_at: "2026-11-28T18:00:00Z",
};
const PROJECT = {
  id: "p1",
  name: "Payments",
  description: "",
  is_demo: false,
  created_at: "2026-11-28T10:00:00Z",
  my_role: "owner",
};
const DEF = {
  id: "d1",
  project_id: "p1",
  title: "APIShield Target Lab",
  version: "1.0.0",
  openapi_version: "3.0.3",
  source_format: "yaml",
  sha256: "a".repeat(64),
  size_bytes: 3210,
  endpoint_count: 3,
  uploaded_by: "u1",
  created_at: "2026-11-28T10:05:00Z",
  declared_servers: ["http://169.254.169.254/latest/", "javascript:alert(1)"],
  security_schemes: { bearerAuth: "http" },
  warnings: ["2 server URL(s) declared in the document were recorded but will never be contacted."],
};
const ENDPOINTS = [
  {
    id: "e1",
    method: "GET",
    path: "/orders/{order_id}",
    operation_id: "getOrder",
    summary: "Get one order",
    tags: [],
    request_content_types: [],
    deprecated: false,
    parameters: [{ name: "order_id", location: "path", required: true, schema_type: "string" }],
    security: [["bearerAuth"]],
    auth: "required",
  },
  {
    id: "e2",
    method: "POST",
    path: "/auth/login",
    operation_id: "login",
    summary: "Log in",
    tags: [],
    request_content_types: ["application/json"],
    deprecated: false,
    parameters: [],
    security: [],
    auth: "none",
  },
  {
    id: "e3",
    method: "GET",
    path: "/optional",
    operation_id: null,
    summary: '<img src=x onerror="window.__xss=1">',
    tags: [],
    request_content_types: [],
    deprecated: true,
    parameters: [],
    security: [[], ["apiKey"]],
    auth: "optional",
  },
];

let routes: Record<string, Handler>;
const calls: { key: string; init: RequestInit }[] = [];

beforeEach(() => {
  calls.length = 0;
  routes = {
    "GET /api/auth/session": () => ({ status: 200, body: SESSION }),
    "GET /api/projects/p1": () => ({ status: 200, body: PROJECT }),
    "GET /api/projects/p1/members": () => ({ status: 200, body: [] }),
    "GET /api/projects/p1/audit": () => ({ status: 200, body: [] }),
    "GET /api/projects/p1/definitions": () => ({ status: 200, body: [] }),
    "GET /api/projects/p1/definitions/d1": () => ({ status: 200, body: DEF }),
    "GET /api/projects/p1/definitions/d1/endpoints": () => ({ status: 200, body: ENDPOINTS }),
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

const header = (init: RequestInit, name: string) =>
  (init.headers as Record<string, string> | undefined)?.[name];

async function chooseFile(file: File) {
  const user = userEvent.setup({ applyAccept: false });
  await user.click(await screen.findByRole("button", { name: "Import definition" }));
  await user.upload(screen.getByLabelText("Import an OpenAPI 3.x document"), file);
}

describe("importing a definition", () => {
  it("uploads the raw file with its media type and CSRF token, then opens it", async () => {
    routes["POST /api/projects/p1/definitions"] = () => ({ status: 201, body: DEF });
    renderAt("/projects/p1");
    await chooseFile(new File(["openapi: 3.0.3\n"], "lab.yaml"));

    expect(
      await screen.findByRole("heading", { name: "APIShield Target Lab" }),
    ).toBeInTheDocument();
    const post = calls.find((c) => c.key === "POST /api/projects/p1/definitions");
    expect(post && header(post.init, "Content-Type")).toBe("application/yaml");
    expect(post && header(post.init, "X-CSRF-Token")).toBe(CSRF);
    expect(new TextDecoder().decode(post?.init.body as ArrayBuffer)).toBe("openapi: 3.0.3\n");
  });

  it("lists the server's reasons when a document is rejected", async () => {
    routes["POST /api/projects/p1/definitions"] = () => ({
      status: 422,
      body: {
        detail: "Only local references ('#/...') are allowed; external or remote $ref found.",
        problems: ["Non-local $ref at #/paths/~1p/get/parameters/0"],
      },
    });
    renderAt("/projects/p1");
    await chooseFile(new File(["{}"], "bad.json"));
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("The document was rejected: Only local references");
    expect(within(alert).getByRole("listitem")).toHaveTextContent("Non-local $ref at #/paths");
  });

  it("links to the existing import on a duplicate", async () => {
    routes["POST /api/projects/p1/definitions"] = () => ({
      status: 409,
      body: { detail: "duplicate", existing_id: "d1" },
    });
    renderAt("/projects/p1");
    await chooseFile(new File(["{}"], "same.json"));
    const link = await screen.findByRole("link", { name: "Open the existing import" });
    expect(link).toHaveAttribute("href", "/projects/p1/definitions/d1");
  });

  it("rejects oversized and wrongly-typed files before uploading", async () => {
    renderAt("/projects/p1");
    await chooseFile(new File(["x".repeat(2_000_001)], "huge.json"));
    expect(await screen.findByRole("alert")).toHaveTextContent("larger than");
    await userEvent
      .setup({ applyAccept: false })
      .upload(
        screen.getByLabelText("Import an OpenAPI 3.x document"),
        new File(["x"], "notes.txt"),
      );
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Upload a .json, .yaml or .yml file.",
    );
    expect(calls.some((c) => c.key.startsWith("POST"))).toBe(false);
  });

  it("does not offer import to viewers", async () => {
    routes["GET /api/projects/p1"] = () => ({
      status: 200,
      body: { ...PROJECT, my_role: "viewer" },
    });
    renderAt("/projects/p1");
    expect(
      await screen.findByText("An analyst or owner can import an OpenAPI document."),
    ).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Import definition" })).toBeNull();
  });
});

describe("definition page", () => {
  it("states that declared servers are never contacted and does not link them", async () => {
    renderAt("/projects/p1/definitions/d1");
    const servers = await screen.findByRole("region", { name: "Declared servers" });
    expect(servers).toHaveTextContent("never sends requests to these URLs");
    expect(within(servers).getByText("javascript:alert(1)")).toBeInTheDocument();
    expect(within(servers).queryByRole("link")).toBeNull();
    expect(screen.getByText(/will never be contacted/)).toBeInTheDocument();
  });

  it("shows the inventory with declared auth as text and untrusted strings as text", async () => {
    const { container } = renderAt("/projects/p1/definitions/d1");
    await screen.findByText("/orders/{order_id}");
    expect(screen.getByText("Showing 3 of 3 operations")).toBeInTheDocument();
    const table = screen.getByRole("table");
    expect(within(table).getByText("None declared")).toBeInTheDocument();
    expect(within(table).getByText("anonymous or apiKey")).toBeInTheDocument();
    expect(screen.getByText('<img src=x onerror="window.__xss=1">')).toBeInTheDocument();
    expect(container.querySelector("img")).toBeNull();
  });

  it("filters by method, declared auth and search text", async () => {
    renderAt("/projects/p1/definitions/d1");
    await screen.findByText("/orders/{order_id}");
    const user = userEvent.setup();

    await user.selectOptions(screen.getByLabelText("Method"), "POST");
    expect(screen.getByText("Showing 1 of 3 operations")).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("Method"), "");

    await user.selectOptions(screen.getByLabelText("Declared auth"), "none");
    expect(screen.getByText("/auth/login")).toBeInTheDocument();
    expect(screen.queryByText("/orders/{order_id}")).toBeNull();
    await user.selectOptions(screen.getByLabelText("Declared auth"), "");

    await user.type(screen.getByLabelText(/Search path/), "getorder");
    expect(screen.getByText("Showing 1 of 3 operations")).toBeInTheDocument();
    await user.type(screen.getByLabelText(/Search path/), "zzz");
    expect(screen.getByText("No operations match these filters")).toBeInTheDocument();
  });

  it("shows a no-access state for definitions outside the user's projects", async () => {
    renderAt("/projects/p1/definitions/other");
    expect(await screen.findByText(/Not found, or you do not have access/)).toBeInTheDocument();
  });
});

describe("API Definitions page", () => {
  it("lists definitions across the user's projects", async () => {
    routes["GET /api/definitions"] = () => ({
      status: 200,
      body: [{ ...DEF, project_name: "Payments" }],
    });
    renderAt("/definitions");
    const link = await screen.findByRole("link", { name: "APIShield Target Lab" });
    expect(link).toHaveAttribute("href", "/projects/p1/definitions/d1");
    expect(within(link.closest("tr") as HTMLElement).getByText("Payments")).toBeInTheDocument();
  });

  it("explains where to import from when empty", async () => {
    routes["GET /api/definitions"] = () => ({ status: 200, body: [] });
    renderAt("/definitions");
    expect(await screen.findByText("No API definitions yet")).toBeInTheDocument();
  });
});

it("API Definitions is now enabled in navigation", async () => {
  routes["GET /api/definitions"] = () => ({ status: 200, body: [] });
  renderAt("/definitions");
  await waitFor(() =>
    expect(screen.getByRole("link", { name: "API Definitions" })).toHaveAttribute(
      "aria-current",
      "page",
    ),
  );
});
