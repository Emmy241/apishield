import { render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";

function mockFetch(status: number, body: unknown) {
  vi.stubGlobal(
    "fetch",
    vi.fn().mockResolvedValue(
      new Response(JSON.stringify(body), {
        status,
        headers: { "content-type": "application/json", "x-request-id": "req-test-0001" },
      }),
    ),
  );
}

afterEach(() => vi.unstubAllGlobals());

describe("App shell", () => {
  it("renders primary navigation with unbuilt sections disabled", async () => {
    mockFetch(200, { status: "ready", checks: { database: "ok" } });
    render(<App />);
    expect(screen.getByRole("link", { name: "Overview" })).toHaveAttribute("aria-current", "page");
    expect(screen.getByText("Projects").closest("[aria-disabled]")).not.toBeNull();
    expect(await screen.findByText("Available")).toBeInTheDocument();
  });

  it("shows unavailable state with text, not colour alone", async () => {
    mockFetch(503, { status: "unavailable", checks: { database: "fail" } });
    render(<App />);
    expect(await screen.findByText("Unavailable")).toBeInTheDocument();
  });

  it("shows an error with request reference when the API fails", async () => {
    mockFetch(500, { detail: "Internal server error" });
    render(<App />);
    expect(
      await screen.findByText(/could not be reached \(reference req-test-0001\)/),
    ).toBeInTheDocument();
  });

  it("sends same-origin credentials only", async () => {
    mockFetch(200, { status: "ready", checks: { database: "ok" } });
    render(<App />);
    await screen.findByText("Available");
    const init = vi.mocked(fetch).mock.calls[0]?.[1];
    expect(init?.credentials).toBe("same-origin");
  });
});
