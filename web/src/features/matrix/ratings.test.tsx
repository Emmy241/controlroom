import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "../../app/App";

type Reply = { status: number; body?: unknown };
type Handler = (init: RequestInit) => Reply;

const NOTE = "Ratings are ordinal judgements on a configured scale, not probabilities.";
const OWNER_WS = {
  id: "w1",
  name: "Northwind Payments (demo)",
  slug: "northwind",
  is_demo: true,
  created_at: "2026-11-28T10:00:00Z",
  my_role: "owner",
  my_permissions: [
    "assurance.perform",
    "audit.read",
    "data.delete",
    "governance.decide",
    "members.manage",
    "records.edit",
    "workspace.read",
  ],
};
const CONTRIBUTOR_WS = {
  ...OWNER_WS,
  my_role: "contributor",
  my_permissions: ["records.edit", "workspace.read"],
};
const ALICE = { user_id: "u-alice", display_name: "Alice", is_member: true };
const MATRIX = (version: number) => ({
  id: `mv${version}`,
  version,
  likelihood_levels: ["Rare", "Unlikely", "Possible", "Likely", "Almost certain"].map((label) => ({
    label,
    description: `${label} description`,
  })),
  impact_levels: ["Negligible", "Minor", "Moderate", "Major", "Severe"].map((label) => ({
    label,
    description: `${label} description`,
  })),
  bands: ["Low", "Medium", "High", "Critical"],
  cells: [
    ["Low", "Low", "Low", "Medium", "Medium"],
    ["Low", "Low", "Medium", "Medium", "High"],
    ["Low", "Medium", "Medium", "High", "High"],
    ["Medium", "Medium", "High", "High", "Critical"],
    ["Medium", "High", "High", "Critical", "Critical"],
  ],
  is_active: version === 2,
  created_at: "2026-11-28T10:00:00Z",
  ordinal_note: NOTE,
});
const INHERENT = {
  id: "g1",
  kind: "inherent",
  likelihood: 4,
  likelihood_label: "Likely",
  impact: 5,
  impact_label: "Severe",
  band: "Critical",
  rationale: "Order IDs are sequential and probed daily.",
  matrix_version: 1,
  on_active_matrix: false,
  actor_user_id: "u-alice",
  created_at: "2026-11-28T11:00:00Z",
};
const RESIDUAL = {
  ...INHERENT,
  id: "g2",
  kind: "residual",
  likelihood: 2,
  likelihood_label: "Unlikely",
  impact: 5,
  band: "High",
  matrix_version: 2,
  on_active_matrix: true,
};
const RISK = {
  id: "r1",
  ref: "RSK-001",
  title: "Card data exposed",
  scenario: "s",
  threat: "t",
  vulnerability: "v",
  impact_description: "i",
  treatment: "mitigate",
  status: "open",
  review_date: "2027-03-31",
  owner: ALICE,
  archived_at: null,
  created_at: "2026-11-28T10:00:00Z",
  updated_at: "2026-11-28T10:00:00Z",
  inherent_band: "Critical",
  residual_band: "High",
  acceptance: { state: "none", ref: null, expires_on: null },
  acceptances: [],
  remediation: [],
  acceptance_max_days: 365,
  findings: [],
  assets: [],
  controls: [],
  ratings: {
    inherent: INHERENT,
    residual: RESIDUAL,
    reduction: {
      state: "unsupported",
      reason: "The residual band is lower, but no control is linked.",
    },
    active_matrix_version: 2,
    ordinal_note: NOTE,
  },
};

let routes: Record<string, Handler>;
const calls: { key: string; init: RequestInit }[] = [];

beforeEach(() => {
  calls.length = 0;
  routes = {
    "GET /api/auth/session": () => ({
      status: 200,
      body: {
        user: { id: "u-alice", email: "alice@demo.controlroom.local", display_name: "Alice" },
        csrf_token: "csrf",
        expires_at: "2026-11-28T18:00:00Z",
      },
    }),
    "GET /api/readyz": () => ({
      status: 200,
      body: { status: "ready", checks: { database: "ok" } },
    }),
    "GET /api/workspaces": () => ({ status: 200, body: [OWNER_WS] }),
    "GET /api/workspaces/w1/members": () => ({
      status: 200,
      body: [
        {
          user_id: "u-alice",
          email: "alice@demo.controlroom.local",
          display_name: "Alice",
          role: "owner",
          added_at: "2026-11-28T10:00:00Z",
        },
      ],
    }),
    "GET /api/workspaces/w1/matrix": () => ({ status: 200, body: MATRIX(2) }),
    "GET /api/workspaces/w1/matrix/versions": () => ({ status: 200, body: [MATRIX(2), MATRIX(1)] }),
    "GET /api/workspaces/w1/risks/r1": () => ({ status: 200, body: RISK }),
    "GET /api/workspaces/w1/risks/r1/history?v=0": () => ({ status: 200, body: [] }),
    "GET /api/workspaces/w1/risks/r1/ratings?v=0": () => ({
      status: 200,
      body: [RESIDUAL, INHERENT],
    }),
    "GET /api/workspaces/w1/audit": () => ({ status: 200, body: [] }),
  };
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init: RequestInit = {}) => {
      const k = `${init.method ?? "GET"} ${url}`;
      calls.push({ key: k, init });
      const handler = routes[k];
      const r = handler ? handler(init) : { status: 404, body: { detail: "Not found" } };
      return new Response(r.status === 204 ? null : JSON.stringify(r.body ?? null), {
        status: r.status,
        headers: { "content-type": "application/json", "x-request-id": "req-1" },
      });
    }),
  );
});

afterEach(() => vi.unstubAllGlobals());

function card(heading: HTMLElement): HTMLElement {
  const parent = heading.parentElement;
  if (!parent) throw new Error("rating card not found");
  return parent;
}

function renderAt(path: string) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <App />
    </MemoryRouter>,
  );
}

describe("risk ratings", () => {
  it("shows inherent and residual separately, ordinal and never as a product", async () => {
    renderAt("/risks/r1");
    const section = await screen.findByRole("region", { name: "Ratings" });
    expect(within(section).getByText(NOTE)).toBeInTheDocument();
    const inherent = card(within(section).getByRole("heading", { name: "Inherent" }));
    expect(inherent).toHaveTextContent("Likelihood 4 (Likely) × Impact 5 (Severe) → Critical");
    expect(inherent).toHaveTextContent("Re-rate needed: the active matrix is v2");
    const residual = card(within(section).getByRole("heading", { name: "Residual" }));
    expect(residual).toHaveTextContent("Likelihood 2 (Unlikely) × Impact 5 (Severe) → High");
    expect(residual).not.toHaveTextContent("Re-rate needed");
    // 4 x 5 = 20 and 2 x 5 = 10 must never appear as a "score".
    expect(section.textContent).not.toMatch(/\b(20|10)\b/);
    expect(section.textContent?.toLowerCase()).not.toContain("score");
  });

  it("warns about an unsupported reduction", async () => {
    renderAt("/risks/r1");
    expect(
      await screen.findByText(/Unsupported reduction: The residual band is lower, but no control/),
    ).toBeInTheDocument();
  });

  it("marks the residual cell on the active matrix with text", async () => {
    renderAt("/risks/r1");
    const grid = await screen.findByRole("table", { name: /Matrix v2 \(active\)/ });
    expect(within(grid).getByLabelText("residual")).toHaveTextContent("R");
    expect(within(grid).queryByLabelText("inherent")).not.toBeInTheDocument(); // rated on v1
  });

  it("requires a 20-character rationale and sends levels, not a band", async () => {
    routes["POST /api/workspaces/w1/risks/r1/ratings"] = () => ({
      status: 201,
      body: RISK.ratings,
    });
    renderAt("/risks/r1");
    const user = userEvent.setup();
    const form = within(await screen.findByRole("form", { name: "Add rating" }));
    await user.selectOptions(form.getByLabelText(/^Likelihood/), "4");
    await user.selectOptions(form.getByLabelText(/^Impact/), "4");
    expect(form.getByText(/Resulting band on matrix v2/)).toHaveTextContent("High");
    const add = form.getByRole("button", { name: "Add rating" });
    await user.type(form.getByLabelText(/^Rationale/), "too short");
    expect(add).toBeDisabled();
    await user.type(form.getByLabelText(/^Rationale/), " but now it is long enough");
    await user.click(add);
    const post = calls.find((c) => c.key === "POST /api/workspaces/w1/risks/r1/ratings");
    expect(JSON.parse(post?.init.body as string)).toEqual({
      kind: "inherent",
      likelihood: 4,
      impact: 4,
      rationale: "too short but now it is long enough",
    });
  });

  it("lists the full rating history with matrix versions", async () => {
    renderAt("/risks/r1");
    const history = await screen.findByRole("list", { name: "Rating history" });
    expect(within(history).getAllByRole("listitem")).toHaveLength(2);
    expect(within(history).getByText("(matrix v1)")).toBeInTheDocument();
  });
});

describe("matrix settings", () => {
  it("lets owners create a version and activate an older one", async () => {
    renderAt("/settings");
    const section = await screen.findByRole("region", { name: "Risk matrix" });
    expect(await within(section).findByText(NOTE)).toBeInTheDocument();
    expect(within(section).getByRole("button", { name: "Make active" })).toBeInTheDocument();
    await userEvent.setup().click(within(section).getByRole("button", { name: "New version…" }));
    expect(within(section).getByRole("form", { name: "New matrix version" })).toBeInTheDocument();
  });

  it("shows the matrix read-only to non-owners", async () => {
    routes["GET /api/workspaces"] = () => ({ status: 200, body: [CONTRIBUTOR_WS] });
    renderAt("/settings");
    const section = await screen.findByRole("region", { name: "Risk matrix" });
    await within(section).findByText(NOTE);
    expect(within(section).queryByRole("button", { name: "New version…" })).not.toBeInTheDocument();
    expect(within(section).queryByRole("button", { name: "Make active" })).not.toBeInTheDocument();
  });
});
