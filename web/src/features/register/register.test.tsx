import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "../../app/App";

type Reply = { status: number; body?: unknown };
type Handler = (init: RequestInit) => Reply;

const CSRF = "csrf-test-token";
const SESSION = {
  user: { id: "u-alice", email: "alice@demo.controlroom.local", display_name: "Alice" },
  csrf_token: CSRF,
  expires_at: "2026-11-28T08:00:00Z",
};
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
const VIEWER_WS = { ...OWNER_WS, my_role: "viewer", my_permissions: ["workspace.read"] };
const MEMBERS = [
  {
    user_id: "u-alice",
    email: "alice@demo.controlroom.local",
    display_name: "Alice",
    role: "owner",
    added_at: "2026-11-28T10:00:00Z",
  },
];
const ALICE = { user_id: "u-alice", display_name: "Alice", is_member: true };
const STAMP = { created_at: "2026-11-28T10:00:00Z", updated_at: "2026-11-28T10:00:00Z" };
const RISK = {
  id: "r1",
  ref: "RSK-001",
  title: "Card data exposed",
  scenario: "Attacker reads other customers' orders",
  threat: "External attacker",
  vulnerability: "Missing object-level checks",
  impact_description: "Cardholder data disclosure",
  treatment: "mitigate",
  status: "open",
  review_date: "2027-03-31",
  owner: ALICE,
  archived_at: null,
  ...STAMP,
  acceptance: { state: "none", ref: null, expires_on: null },
  acceptances: [],
  remediation: [],
  acceptance_max_days: 365,
  findings: [],
};
const ASSET = {
  id: "a1",
  ref: "AST-001",
  kind: "application",
  name: "Payments API",
  description: "",
  classification: "confidential",
  criticality: 4,
  owner: { ...ALICE, user_id: "u-gone", display_name: "Former Owner", is_member: false },
  archived_at: null,
  ...STAMP,
};
const NEVER_ASSESSED = {
  state: "not_tested",
  reason: "never_assessed",
  label: "Not tested (never assessed)",
  design: "not_tested",
  operating: "not_tested",
  with_exceptions: false,
  assessment_ref: null,
  valid_until: null,
};
const CONTROL = {
  id: "c1",
  ref: "CTL-001",
  title: "Object-level authorization",
  statement: "Every handler checks ownership",
  objective: "Prevent cross-customer access",
  type: "preventive",
  nature: "automated",
  frequency: "continuous",
  status: "active",
  owner: ALICE,
  archived_at: null,
  effectiveness: NEVER_ASSESSED,
  ...STAMP,
};
const NO_RATINGS = {
  inherent: null,
  residual: null,
  reduction: { state: "no_reduction", reason: "Both inherent and residual ratings are needed." },
  active_matrix_version: 1,
  ordinal_note: "Ratings are ordinal judgements on a configured scale, not probabilities.",
};
const MATRIX_V1 = {
  id: "mv1",
  version: 1,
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
  is_active: true,
  created_at: "2026-11-28T10:00:00Z",
  ordinal_note: "Ratings are ordinal judgements on a configured scale, not probabilities.",
};
const DISCLAIMER =
  "Indicative mapping for orientation. Not a certification, audit opinion or statement of compliance.";

let routes: Record<string, Handler>;
const calls: { key: string; init: RequestInit }[] = [];

beforeEach(() => {
  calls.length = 0;
  routes = {
    "GET /api/auth/session": () => ({ status: 200, body: SESSION }),
    "GET /api/readyz": () => ({
      status: 200,
      body: { status: "ready", checks: { database: "ok" } },
    }),
    "GET /api/workspaces": () => ({ status: 200, body: [OWNER_WS] }),
    "GET /api/workspaces/w1/members": () => ({ status: 200, body: MEMBERS }),
    "GET /api/workspaces/w1/matrix": () => ({ status: 200, body: MATRIX_V1 }),
    "GET /api/workspaces/w1/risks/r1/ratings?v=0": () => ({ status: 200, body: [] }),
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

function renderAt(path: string) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <App />
    </MemoryRouter>,
  );
}

function sent(key: string): unknown {
  const call = calls.find((c) => c.key === key);
  return call?.init.body ? JSON.parse(call.init.body as string) : undefined;
}

describe("risks", () => {
  it("lists risks and sends filters to the API", async () => {
    routes["GET /api/workspaces/w1/risks?limit=25&offset=0"] = () => ({
      status: 200,
      body: { items: [RISK], total: 1 },
    });
    routes["GET /api/workspaces/w1/risks?status=open&limit=25&offset=0"] = () => ({
      status: 200,
      body: { items: [RISK], total: 1 },
    });
    renderAt("/risks");
    const table = await screen.findByRole("table", { name: "1 risks" });
    expect(within(table).getByRole("link", { name: /RSK-001 Card data exposed/ })).toHaveAttribute(
      "href",
      "/risks/r1",
    );
    await userEvent.setup().selectOptions(screen.getByLabelText("Status"), "open");
    await screen.findByRole("table", { name: "1 risks" });
    expect(calls.map((c) => c.key)).toContain(
      "GET /api/workspaces/w1/risks?status=open&limit=25&offset=0",
    );
  });

  it("creates a risk with CSRF and only draft or open as the status", async () => {
    routes["GET /api/workspaces/w1/risks?limit=25&offset=0"] = () => ({
      status: 200,
      body: { items: [], total: 0 },
    });
    routes["POST /api/workspaces/w1/risks"] = () => ({
      status: 201,
      body: { ...RISK, assets: [], controls: [], ratings: NO_RATINGS },
    });
    routes["GET /api/workspaces/w1/risks/r1"] = () => ({
      status: 200,
      body: { ...RISK, assets: [], controls: [], ratings: NO_RATINGS },
    });
    routes["GET /api/workspaces/w1/risks/r1/history?v=0"] = () => ({ status: 200, body: [] });
    renderAt("/risks");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "New risk" }));
    const form = within(screen.getByRole("form", { name: "New risk" }));
    expect(
      within(form.getByLabelText(/^Status/))
        .getAllByRole("option")
        .map((o) => o.textContent),
    ).toEqual(["Draft", "Open"]);
    await user.type(form.getByLabelText(/^Title/), "Card data exposed");
    for (const field of ["Scenario", "Threat", "Vulnerability", "Impact"]) {
      await user.type(form.getByLabelText(new RegExp(`^${field}`)), `${field} text`);
    }
    await user.selectOptions(form.getByLabelText(/^Owner/), "u-alice");
    await user.type(form.getByLabelText(/^Review by/), "2027-03-31");
    await user.click(form.getByRole("button", { name: "Create risk" }));
    expect(
      await screen.findByRole("heading", { name: /RSK-001 Card data exposed/ }),
    ).toBeInTheDocument();
    const post = calls.find((c) => c.key === "POST /api/workspaces/w1/risks");
    expect((post?.init.headers as Record<string, string>)["X-CSRF-Token"]).toBe(CSRF);
    expect(sent("POST /api/workspaces/w1/risks")).toMatchObject({
      title: "Card data exposed",
      owner_user_id: "u-alice",
      status: "draft",
      review_date: "2027-03-31",
    });
  });

  it("shows links, history, and never presents a control as tested", async () => {
    routes["GET /api/workspaces/w1/risks/r1"] = () => ({
      status: 200,
      body: {
        ...RISK,
        ratings: NO_RATINGS,
        assets: [
          { id: "a1", ref: "AST-001", name: "Payments API", kind: "application", archived: false },
        ],
        controls: [
          {
            id: "c1",
            ref: "CTL-001",
            title: "Object-level authorization",
            status: "active",
            archived: false,
            note: "Primary mitigation",
            effectiveness: NEVER_ASSESSED,
          },
        ],
      },
    });
    routes["GET /api/workspaces/w1/risks/r1/history?v=0"] = () => ({
      status: 200,
      body: [
        {
          field: "status",
          before: "draft",
          after: "open",
          actor_user_id: "u-alice",
          changed_at: "2026-11-28T11:00:00Z",
        },
      ],
    });
    routes["GET /api/workspaces/w1/assets?limit=200"] = () => ({
      status: 200,
      body: { items: [ASSET], total: 1 },
    });
    routes["GET /api/workspaces/w1/controls?limit=200"] = () => ({
      status: 200,
      body: { items: [CONTROL], total: 1 },
    });
    renderAt("/risks/r1");
    const controls = await screen.findByRole("region", { name: "Controls (1)" });
    expect(within(controls).getByText("Primary mitigation")).toBeInTheDocument();
    expect(within(controls).getByText("Not tested (never assessed)")).toBeInTheDocument();
    expect(within(controls).queryByText("Effective")).not.toBeInTheDocument();
    expect(screen.getByText(/not probabilities/)).toBeInTheDocument();
    const history = await screen.findByRole("list", { name: "Risk history" });
    expect(within(history).getByText(/Alice changed Status: Draft → Open/)).toBeInTheDocument();
  });
});

describe("controls", () => {
  it("shows mappings with the indicative-only disclaimer and requires a rationale", async () => {
    routes["GET /api/workspaces/w1/controls/c1"] = () => ({
      status: 200,
      body: {
        ...CONTROL,
        mappings: [
          {
            id: "m1",
            framework_ref: {
              id: 70,
              framework: "NIST-CSF",
              framework_version: "2.0",
              ref_id: "PR.AA-05",
              label: "Access permissions managed with least privilege and duty separation",
            },
            rationale: "Checks ownership on every request",
          },
        ],
        mapping_disclaimer: DISCLAIMER,
        risks: [],
        assessments: [],
        remediation: [],
        effectiveness_note: "Effectiveness is derived from concluded assessments.",
      },
    });
    routes["GET /api/workspaces/w1/framework-refs?framework=NIST-CSF&limit=300"] = () => ({
      status: 200,
      body: [
        { id: 70, framework: "NIST-CSF", framework_version: "2.0", ref_id: "PR.AA-05", label: "x" },
        { id: 71, framework: "NIST-CSF", framework_version: "2.0", ref_id: "PR.AA-06", label: "y" },
      ],
    });
    renderAt("/controls/c1");
    const section = await screen.findByRole("region", { name: "Framework references" });
    expect(within(section).getByText(DISCLAIMER)).toBeInTheDocument();
    expect(within(section).getByText("NIST CSF 2.0 PR.AA-05")).toBeInTheDocument();
    expect(screen.getByText("Not tested (never assessed)")).toBeInTheDocument();
    expect(screen.getByText("This control has never been assessed.")).toBeInTheDocument();
    const user = userEvent.setup();
    const form = within(within(section).getByRole("form", { name: "Add framework reference" }));
    await form.findByRole("option", { name: /PR.AA-06/ });
    await user.selectOptions(form.getByLabelText(/^Reference/), "71");
    const add = form.getByRole("button", { name: "Add reference" });
    await user.type(form.getByLabelText(/^Rationale/), "short");
    expect(add).toBeDisabled();
    await user.type(form.getByLabelText(/^Rationale/), " but now long enough");
    expect(add).toBeEnabled();
  });
});

describe("assets", () => {
  it("explains a refused cycle and labels former owners", async () => {
    routes["GET /api/workspaces/w1/assets/a1"] = () => ({
      status: 200,
      body: { ...ASSET, depends_on: [], depended_on_by: [], risks: [], findings: [] },
    });
    routes["GET /api/workspaces/w1/assets?limit=200"] = () => ({
      status: 200,
      body: { items: [ASSET, { ...ASSET, id: "a2", ref: "AST-002", name: "Orders DB" }], total: 2 },
    });
    routes["POST /api/workspaces/w1/assets/a1/dependencies"] = () => ({
      status: 422,
      body: { detail: "This dependency would create a cycle." },
    });
    renderAt("/assets/a1");
    expect(await screen.findByText("(no longer a member)")).toBeInTheDocument();
    const user = userEvent.setup();
    const form = within(await screen.findByRole("form", { name: "Add dependency" }));
    await form.findByRole("option", { name: /AST-002/ });
    await user.selectOptions(form.getByLabelText(/Add a dependency on/), "a2");
    await user.click(form.getByRole("button", { name: "Add" }));
    expect(await screen.findByText("This dependency would create a cycle.")).toBeInTheDocument();
    expect(sent("POST /api/workspaces/w1/assets/a1/dependencies")).toEqual({ to_asset_id: "a2" });
  });

  it("gives viewers no create, edit, link or archive controls", async () => {
    routes["GET /api/workspaces"] = () => ({ status: 200, body: [VIEWER_WS] });
    routes["GET /api/workspaces/w1/assets?limit=25&offset=0"] = () => ({
      status: 200,
      body: { items: [{ ...ASSET, archived_at: "2026-11-28T12:00:00Z" }], total: 1 },
    });
    renderAt("/assets");
    const table = await screen.findByRole("table", { name: "1 assets" });
    expect(within(table).getByText("Archived")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "New asset" })).not.toBeInTheDocument();
  });
});
