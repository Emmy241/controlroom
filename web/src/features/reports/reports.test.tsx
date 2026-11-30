import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "../../app/App";

type Reply = { status: number; body?: unknown };
type Handler = (init: RequestInit) => Reply;

const VIEWER_WS = {
  id: "w1",
  name: "Northwind Payments (demo)",
  slug: "northwind",
  is_demo: true,
  created_at: "2026-11-28T10:00:00Z",
  my_role: "viewer",
  my_permissions: ["workspace.read"],
};

const TILES = [
  {
    key: "unsupported_reductions",
    label: "Unsupported risk reductions",
    count: 2,
    list: "risks",
    filter: { reduction: "unsupported" },
  },
  {
    key: "actions_overdue",
    label: "Overdue remediation actions",
    count: 1,
    list: "remediation",
    filter: { overdue: "true" },
  },
  {
    key: "controls_tested",
    label: "Controls tested (current)",
    count: 4,
    list: "controls",
    filter: { effectiveness: "tested" },
  },
  {
    key: "evidence_expired",
    label: "Stale (expired) evidence",
    count: 1,
    list: "evidence",
    filter: { freshness: "expired" },
  },
  {
    key: "acceptances_expiring",
    label: "Acceptances expiring within 30 days",
    count: 0,
    list: "risks",
    filter: { acceptance: "expiring" },
  },
];

const OVERVIEW = {
  workspace: "Northwind Payments (demo)",
  is_demo: true,
  timezone: "Europe/London",
  generated_at: "2026-11-30T09:00:00+00:00",
  today: "2026-11-30",
  tiles: TILES,
  top_risks: [
    {
      id: "r1",
      ref: "RSK-005",
      title: "Support staff export customer records in bulk",
      inherent_band: "Critical",
      residual_band: "Medium",
      residual: "Likelihood 1 (Rare) × Impact 4 (Major) → Medium",
      reduction: "unsupported",
      acceptance: "expired",
    },
  ],
  controls_effectiveness: { effective: 2, partially_effective: 0, ineffective: 1, not_tested: 3 },
  effectiveness_note: "Effectiveness is derived from concluded assessments.",
};

const STAMP = { created_at: "2026-11-28T10:00:00Z", updated_at: "2026-11-28T10:00:00Z" };
function risk(n: number) {
  return {
    id: `r${String(n)}`,
    ref: `RSK-00${String(n)}`,
    title: `Risk ${String(n)}`,
    scenario: "s",
    threat: "t",
    vulnerability: "v",
    impact_description: "i",
    treatment: "mitigate",
    status: "open",
    review_date: "2027-03-31",
    owner: { user_id: "u1", display_name: "Lee", is_member: true },
    archived_at: null,
    ...STAMP,
    inherent_band: "High",
    residual_band: "Low",
    acceptance: { state: "none", ref: null, expires_on: null },
  };
}

let routes: Record<string, Handler>;
const calls: string[] = [];

beforeEach(() => {
  calls.length = 0;
  routes = {
    "GET /api/auth/session": () => ({
      status: 200,
      body: {
        user: { id: "u-erin", email: "erin@demo.controlroom.local", display_name: "Erin" },
        csrf_token: "csrf",
        expires_at: "2026-11-28T18:00:00Z",
      },
    }),
    "GET /api/workspaces": () => ({ status: 200, body: [VIEWER_WS] }),
    "GET /api/readyz": () => ({
      status: 200,
      body: { status: "ready", checks: { database: "ok" } },
    }),
    "GET /api/workspaces/w1/overview": () => ({ status: 200, body: OVERVIEW }),
    "GET /api/workspaces/w1/risks?reduction=unsupported&limit=25&offset=0": () => ({
      status: 200,
      body: { items: [risk(1), risk(2)], total: 2 },
    }),
  };
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init: RequestInit = {}) => {
      const k = `${init.method ?? "GET"} ${url}`;
      calls.push(k);
      const handler = routes[k];
      const r = handler ? handler(init) : { status: 404, body: { detail: "Not found" } };
      return new Response(JSON.stringify(r.body ?? null), {
        status: r.status,
        headers: { "content-type": "application/json", "x-request-id": "req-1" },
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

describe("overview", () => {
  it("links every tile to its filtered list", async () => {
    renderAt("/");
    const figures = within(await screen.findByRole("region", { name: "Key figures" }));
    for (const tile of TILES) {
      const link = figures.getByRole("link", { name: `${tile.label}: ${String(tile.count)}` });
      const query = new URLSearchParams(tile.filter).toString();
      expect(link).toHaveAttribute("href", `/${tile.list}?${query}`);
    }
    expect(screen.getByText(/Northwind Payments \(demo\) · Demo data/)).toBeInTheDocument();
  });

  it("opens the list a tile counts, which shows the same number", async () => {
    renderAt("/");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("link", { name: "Unsupported risk reductions: 2" }));
    const table = await screen.findByRole("table");
    expect(within(table).getAllByRole("row")).toHaveLength(1 + 2);
    expect(calls).toContain("GET /api/workspaces/w1/risks?reduction=unsupported&limit=25&offset=0");
  });

  it("shows top risks as ordinal text and not tested as its own count", async () => {
    renderAt("/");
    const top = within(await screen.findByRole("region", { name: "Top risks by residual band" }));
    expect(
      top.getByText(/Likelihood 1 \(Rare\) × Impact 4 \(Major\) → Medium/),
    ).toBeInTheDocument();
    expect(top.getByText("Unsupported reduction")).toBeInTheDocument();
    expect(top.getByText("Acceptance expired")).toBeInTheDocument();
    const eff = within(screen.getByRole("region", { name: "Control effectiveness (current)" }));
    expect(eff.getByRole("link", { name: "3" })).toHaveAttribute(
      "href",
      "/controls?effectiveness=not_tested",
    );
    expect(eff.getByRole("link", { name: "2" })).toHaveAttribute(
      "href",
      "/controls?effectiveness=effective",
    );
  });
});

describe("reports", () => {
  it("offers every export to a viewer as a download from the API", async () => {
    renderAt("/reports");
    const executive = within(await screen.findByRole("region", { name: "Executive report" }));
    expect(executive.getByRole("link", { name: "Download Markdown" })).toHaveAttribute(
      "href",
      "/api/workspaces/w1/reports/executive?format=markdown",
    );
    const register = within(screen.getByRole("region", { name: "Risk register" }));
    expect(register.getByRole("link", { name: "Download CSV" })).toHaveAttribute(
      "href",
      "/api/workspaces/w1/reports/risk-register.csv",
    );
    expect(screen.getByText(/never a multiplied score/)).toBeInTheDocument();
    expect(screen.getByText(/not a certification, audit opinion/)).toBeInTheDocument();
  });
});
