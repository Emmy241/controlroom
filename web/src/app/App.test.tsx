import { render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";

type Reply = { status: number; body: unknown };

function mockApi(routes: Record<string, Reply>) {
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string) => {
      const r = routes[url] ?? { status: 404, body: { detail: "Not found" } };
      return new Response(JSON.stringify(r.body), {
        status: r.status,
        headers: { "content-type": "application/json", "x-request-id": "req-test-0001" },
      });
    }),
  );
}

const READY: Reply = { status: 200, body: { status: "ready", checks: { database: "ok" } } };
afterEach(() => vi.unstubAllGlobals());

describe("App shell", () => {
  it("renders the SPEC navigation with unbuilt sections disabled", async () => {
    mockApi({ "/api/readyz": READY });
    render(<App />);
    expect(screen.getByRole("link", { name: "Overview" })).toHaveAttribute("aria-current", "page");
    const nav = within(screen.getByRole("complementary", { name: "Primary" }));
    for (const label of [
      "Risks",
      "Assets",
      "Controls",
      "Assessments",
      "Evidence",
      "Remediation",
      "Reports",
      "Settings",
    ]) {
      expect(nav.getByText(label).closest("[aria-disabled]")).not.toBeNull();
    }
    expect(await screen.findByText("Available")).toBeInTheDocument();
  });

  it("labels the environment and synthetic data in the top bar", async () => {
    mockApi({ "/api/readyz": READY });
    render(<App />);
    expect(screen.getByText("Synthetic data only")).toBeInTheDocument();
    expect(screen.getByText("Local environment")).toBeInTheDocument();
    await screen.findByText("Available");
  });

  it("shows the database as unavailable, with text not colour alone", async () => {
    mockApi({
      "/api/readyz": { status: 503, body: { status: "unavailable", checks: { database: "fail" } } },
    });
    render(<App />);
    expect(await screen.findByText("Unavailable")).toBeInTheDocument();
    expect(screen.getByText("Database")).toBeInTheDocument();
  });

  it("shows an error with request reference when the API fails", async () => {
    mockApi({
      "/api/readyz": { status: 500, body: { detail: "Internal server error" } },
    });
    render(<App />);
    expect(
      await screen.findByText(/could not be reached \(reference req-test-0001\)/),
    ).toBeInTheDocument();
  });

  it("sends same-origin credentials only", async () => {
    mockApi({ "/api/readyz": READY });
    render(<App />);
    await screen.findByText("Available");
    for (const call of vi.mocked(fetch).mock.calls) {
      expect(call[1]?.credentials).toBe("same-origin");
    }
  });
});
