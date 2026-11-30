import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "../../app/App";

type Reply = { status: number; body?: unknown };
type Handler = (init: RequestInit) => Reply;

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
    "evidence.restricted_read",
    "governance.decide",
    "members.manage",
    "records.edit",
    "workspace.read",
  ],
};
const ALICE = { user_id: "u-alice", display_name: "Alice", is_member: true };
const LEE = { user_id: "u-lee", display_name: "Lee", is_member: true };
const SAM = { user_id: "u-sam", display_name: "Sam", is_member: true };
const STAMP = { created_at: "2026-11-28T10:00:00Z", updated_at: "2026-11-28T10:00:00Z" };
const RISK_BRIEF = {
  id: "r1",
  ref: "RSK-004",
  title: "Restore fails",
  status: "open",
  archived: false,
};

const ACTION = {
  id: "m1",
  ref: "RMD-002",
  title: "Extend the access review",
  description: "Two systems were missing.",
  risk: RISK_BRIEF,
  control: null,
  owner: SAM,
  due_date: "2026-11-16",
  status: "in_progress",
  overdue: true,
  days_overdue: 14,
  validated_by: null,
  validated_at: null,
  allowed_moves: ["cancelled", "open", "ready_for_validation"],
  ...STAMP,
};
const DETAIL = {
  ...ACTION,
  status: "ready_for_validation",
  overdue: false,
  days_overdue: 0,
  allowed_moves: ["cancelled", "in_progress"],
  validation_note: null,
  validation_evidence: [],
  caller_is_owner: false,
  timezone: "Europe/London",
};
const EVIDENCE = {
  id: "e1",
  ref: "EVD-006",
  title: "API authorization test results",
  current_version_no: 1,
  versions: [{ id: "v1", version_no: 1, has_file: true }],
  freshness: "current",
};

function acceptance(overrides: Record<string, unknown>) {
  return {
    id: "acc1",
    ref: "ACC-001",
    risk: RISK_BRIEF,
    requested_by: SAM,
    approver: ALICE,
    rationale: "Restore testing resumes next quarter; accept until then.",
    expires_on: "2027-02-28",
    status: "requested",
    state: "requested",
    bound_band: null,
    decided_at: null,
    decision_note: null,
    revoked_at: null,
    revoke_note: null,
    requested_at: "2026-11-28T10:00:00Z",
    can_decide: false,
    can_revoke: false,
    ...overrides,
  };
}

const RISK = {
  ...RISK_BRIEF,
  scenario: "s",
  threat: "t",
  vulnerability: "v",
  impact_description: "i",
  treatment: "accept",
  review_date: "2027-03-31",
  owner: LEE,
  archived_at: null,
  ...STAMP,
  inherent_band: "High",
  residual_band: "Medium",
  acceptance: { state: "requested", ref: "ACC-001", expires_on: "2027-02-28" },
  assets: [],
  controls: [],
  ratings: {
    inherent: null,
    residual: null,
    reduction: { state: "no_reduction", reason: "Both inherent and residual ratings are needed." },
    active_matrix_version: 1,
    ordinal_note: "Ratings are ordinal judgements on a configured scale, not probabilities.",
  },
  acceptances: [acceptance({ can_decide: true })],
  remediation: [ACTION],
  acceptance_max_days: 365,
  findings: [],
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
    "GET /api/workspaces": () => ({ status: 200, body: [OWNER_WS] }),
    "GET /api/workspaces/w1/remediation?limit=25&offset=0": () => ({
      status: 200,
      body: { items: [ACTION], total: 1 },
    }),
    "GET /api/workspaces/w1/remediation/m1": () => ({ status: 200, body: DETAIL }),
    "GET /api/workspaces/w1/evidence?limit=200": () => ({
      status: 200,
      body: { items: [EVIDENCE], total: 1 },
    }),
    "GET /api/workspaces/w1/evidence/e1": () => ({ status: 200, body: EVIDENCE }),
    "GET /api/workspaces/w1/risks/r1": () => ({ status: 200, body: RISK }),
    "GET /api/workspaces/w1/risks/r1/history?v=0": () => ({ status: 200, body: [] }),
    "GET /api/workspaces/w1/assets?limit=200": () => ({
      status: 200,
      body: { items: [], total: 0 },
    }),
    "GET /api/workspaces/w1/controls?limit=200": () => ({
      status: 200,
      body: { items: [], total: 0 },
    }),
    "GET /api/workspaces/w1/members": () => ({
      status: 200,
      body: [
        {
          user_id: "u-alice",
          email: "a@x.local",
          display_name: "Alice",
          role: "owner",
          added_at: "",
        },
        { user_id: "u-lee", email: "l@x.local", display_name: "Lee", role: "owner", added_at: "" },
        {
          user_id: "u-erin",
          email: "e@x.local",
          display_name: "Erin",
          role: "owner",
          added_at: "",
        },
        {
          user_id: "u-sam",
          email: "s@x.local",
          display_name: "Sam",
          role: "contributor",
          added_at: "",
        },
      ],
    }),
  };
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init: RequestInit = {}) => {
      const k = `${init.method ?? "GET"} ${url}`;
      calls.push({ key: k, init });
      const handler = Object.entries(routes).find(([key]) => k === key)?.[1];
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

function sentBody(suffix: string): unknown {
  const call = calls.find((c) => c.init.method === "POST" && c.key.endsWith(suffix));
  return JSON.parse(String(call?.init.body));
}

describe("remediation", () => {
  it("names the status and the overdue state in text", async () => {
    renderAt("/remediation");
    const row = within(await screen.findByRole("row", { name: /RMD-002/ }));
    expect(row.getByText("In progress")).toBeInTheDocument();
    expect(row.getByText("Overdue 14 days")).toBeInTheDocument();
  });

  it("validates with evidence and a note; closing is never a status button", async () => {
    routes["POST /api/workspaces/w1/remediation/m1/validate"] = () => ({
      status: 200,
      body: { ...DETAIL, status: "closed", allowed_moves: [] },
    });
    renderAt("/remediation/m1");
    const moves = within(await screen.findByRole("group", { name: "Change status" }));
    expect(moves.queryByRole("button", { name: /close/i })).not.toBeInTheDocument();
    const form = within(screen.getByRole("form", { name: "Validate action" }));
    const user = userEvent.setup();
    expect(form.getByRole("button", { name: "Validate and close" })).toBeDisabled();
    await form.findByRole("option", { name: /EVD-006/ });
    await user.selectOptions(form.getByLabelText(/^Evidence/), "e1");
    await user.click(await form.findByRole("button", { name: "Bind version" }));
    await user.type(form.getByLabelText(/Validation note/), "Re-ran the tests; all cases pass.");
    await user.click(form.getByRole("button", { name: "Validate and close" }));
    expect(sentBody("/validate")).toEqual({
      evidence_version_ids: ["v1"],
      validation_note: "Re-ran the tests; all cases pass.",
    });
  });

  it("tells the action owner someone else must validate", async () => {
    routes["GET /api/workspaces/w1/remediation/m1"] = () => ({
      status: 200,
      body: { ...DETAIL, caller_is_owner: true },
    });
    renderAt("/remediation/m1");
    expect(await screen.findByText(/You own this action/)).toBeInTheDocument();
    expect(screen.queryByRole("form", { name: "Validate action" })).not.toBeInTheDocument();
  });
});

describe("risk acceptance", () => {
  it("lets the nominated approver decide, and shows remediation on the risk", async () => {
    routes["POST /api/workspaces/w1/risks/r1/acceptances/acc1/decision"] = () => ({
      status: 200,
      body: acceptance({ status: "approved", state: "active" }),
    });
    renderAt("/risks/r1");
    const panel = within(await screen.findByRole("region", { name: "Acceptance and approvals" }));
    expect(panel.getAllByText("Acceptance requested").length).toBeGreaterThan(0);
    expect(panel.getByText(/at most 365 days/)).toBeInTheDocument();
    const user = userEvent.setup();
    await user.click(panel.getByRole("button", { name: "Approve acceptance" }));
    expect(sentBody("/decision")).toEqual({ decision: "approve", note: null });
    const remediation = within(screen.getByRole("region", { name: "Remediation (1)" }));
    expect(remediation.getByText("Overdue 14 days")).toBeInTheDocument();
  });

  it("shows derived expired and superseded states, never as accepted", async () => {
    routes["GET /api/workspaces/w1/risks/r1"] = () => ({
      status: 200,
      body: {
        ...RISK,
        acceptance: { state: "expired", ref: "ACC-001", expires_on: "2026-11-01" },
        acceptances: [
          acceptance({ status: "approved", state: "expired", bound_band: "Medium" }),
          acceptance({ id: "acc0", ref: "ACC-000", status: "approved", state: "superseded" }),
        ],
      },
    });
    renderAt("/risks/r1");
    const panel = within(await screen.findByRole("region", { name: "Acceptance and approvals" }));
    expect(panel.getAllByText("Acceptance expired").length).toBe(2);
    expect(panel.getByText("Acceptance superseded (re-rated)")).toBeInTheDocument();
    expect(panel.queryByText("Accepted")).not.toBeInTheDocument();
    expect(panel.getByText(/accepted at Medium/)).toBeInTheDocument();
  });

  it("only offers eligible approvers: owners other than me and the risk owner", async () => {
    routes["GET /api/workspaces/w1/risks/r1"] = () => ({
      status: 200,
      body: {
        ...RISK,
        acceptance: { state: "none", ref: null, expires_on: null },
        acceptances: [],
      },
    });
    renderAt("/risks/r1");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Request acceptance" }));
    const form = within(await screen.findByRole("form", { name: "Request acceptance" }));
    const options = within(form.getByLabelText(/^Approver/))
      .getAllByRole("option")
      .map((o) => o.textContent);
    expect(options).toEqual(["Choose…", "Erin"]); // not Alice (me) or Lee (risk owner)
  });
});
