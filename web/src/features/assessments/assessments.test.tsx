import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "../../app/App";

type Reply = { status: number; body?: unknown };
type Handler = (init: RequestInit) => Reply;

const ASSESSOR_WS = {
  id: "w1",
  name: "Northwind Payments (demo)",
  slug: "northwind",
  is_demo: true,
  created_at: "2026-11-28T10:00:00Z",
  my_role: "assessor",
  my_permissions: [
    "assurance.perform",
    "evidence.restricted_read",
    "records.edit",
    "workspace.read",
  ],
};
const VIEWER_WS = { ...ASSESSOR_WS, my_role: "viewer", my_permissions: ["workspace.read"] };
const SAM = { user_id: "u-sam", display_name: "Sam", is_member: true };
const DANA = { user_id: "u-dana", display_name: "Dana", is_member: true };
const STAMP = { created_at: "2026-11-28T10:00:00Z", updated_at: "2026-11-28T10:00:00Z" };

/**
 * The seeded Northwind scenarios (api/app/seed/assessments.py EXPECTED). The API test
 * `test_seeded_assessments_cover_every_state_and_the_api_agrees` checks the API returns these,
 * and `test_web_fixture_matches_the_seed` checks this list still matches the seed.
 */
const SEEDED: [string, string, string | null, string][] = [
  ["Object-level authorization on every API handler", "effective", null, "Effective"],
  ["Phishing-resistant MFA for administrators", "effective", null, "Effective, with exceptions"],
  ["Quarterly privileged access review", "ineffective", null, "Ineffective"],
  [
    "Payment processor due diligence and SLA monitoring",
    "not_tested",
    "operating_not_tested",
    "Not tested (operating effectiveness not tested)",
  ],
  [
    "Monthly restore test of the orders database",
    "not_tested",
    "expired",
    "Not tested (assessment expired)",
  ],
  [
    "API access logging and alerting",
    "not_tested",
    "never_assessed",
    "Not tested (never assessed)",
  ],
];

function control(index: number) {
  const [title, state, reason, label] = SEEDED[index] as (typeof SEEDED)[number];
  return {
    id: `c${String(index)}`,
    ref: `CTL-00${String(index + 1)}`,
    title,
    statement: "s",
    objective: "o",
    type: "preventive",
    nature: "automated",
    frequency: "continuous",
    status: "active",
    owner: SAM,
    archived_at: null,
    effectiveness: {
      state,
      reason,
      label,
      design: state === "ineffective" ? "ineffective" : state,
      operating: state === "ineffective" ? "not_tested" : state,
      with_exceptions: label.includes("exceptions"),
      assessment_ref: reason === "never_assessed" ? null : "ASM-001",
      valid_until: reason === "never_assessed" ? null : "2027-11-29",
    },
    ...STAMP,
  };
}

const EV = {
  evidence_id: "e1",
  evidence_ref: "EVD-006",
  evidence_title: "API authorization test results",
  version_id: "v1",
  version_no: 1,
  has_file: true,
  sha256_at_binding: "a".repeat(64),
  freshness: "current",
  expired_at_performance: false,
  integrity: "verified",
};

const TEST = {
  id: "t1",
  ref: "TST-001",
  kind: "design",
  procedure: "Walk through the authorization helper",
  population_description: "Every order handler",
  population_size: null,
  sample_size: 1,
  sampling_method: "Walkthrough",
  expected_result: "Every handler calls the helper",
  observed_result: "Every handler calls the helper",
  exceptions_count: 0,
  exceptions_detail: "",
  exception_rationale: "",
  result: "pass",
  performed_by: DANA,
  performed_at: "2026-11-28",
  created_at: "2026-11-28T10:00:00Z",
  evidence: [EV],
};

const OPEN = {
  id: "a1",
  ref: "ASM-007",
  period_start: "2026-09-01",
  period_end: "2026-11-29",
  status: "in_progress",
  design_conclusion: "not_tested",
  operating_conclusion: "not_tested",
  with_exceptions: false,
  valid_until: null,
  expired: false,
  integrity: "ok",
  control: {
    id: "c0",
    ref: "CTL-001",
    title: "Object-level authorization on every API handler",
    status: "active",
    archived: false,
  },
  assessor: DANA,
  concluded_at: null,
  concluded_by: null,
  test_count: 1,
  ...STAMP,
  design_rationale: null,
  operating_rationale: null,
  control_owner: SAM,
  tests: [TEST],
  eligibility: {
    design: { not_tested: [], ineffective: [], partially_effective: [], effective: [] },
    operating: {
      not_tested: [],
      ineffective: ["No performed operating test is recorded."],
      partially_effective: ["No performed operating test is recorded."],
      effective: ["No performed operating test is recorded."],
    },
  },
  caller_is_control_owner: false,
  effectiveness_note: "Effectiveness is derived from concluded assessments and their test records.",
};

let routes: Record<string, Handler>;
const calls: { key: string; init: RequestInit }[] = [];

beforeEach(() => {
  calls.length = 0;
  routes = {
    "GET /api/auth/session": () => ({
      status: 200,
      body: {
        user: { id: "u-dana", email: "dana@demo.controlroom.local", display_name: "Dana" },
        csrf_token: "csrf",
        expires_at: "2026-11-28T18:00:00Z",
      },
    }),
    "GET /api/workspaces": () => ({ status: 200, body: [ASSESSOR_WS] }),
    "GET /api/workspaces/w1/controls?limit=25&offset=0": () => ({
      status: 200,
      body: { items: SEEDED.map((_, i) => control(i)), total: SEEDED.length },
    }),
    "GET /api/workspaces/w1/assessments/a1": () => ({ status: 200, body: OPEN }),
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

describe("derived effectiveness", () => {
  it("shows every seeded scenario with the server's wording", async () => {
    renderAt("/controls");
    const table = await screen.findByRole("table");
    const rows = within(table).getAllByRole("row").slice(1);
    expect(rows).toHaveLength(SEEDED.length);
    SEEDED.forEach(([title, state, , label], i) => {
      const row = within(rows[i] as HTMLElement);
      expect(row.getByText(title)).toBeInTheDocument();
      expect(row.getByText(label)).toBeInTheDocument();
      if (state === "not_tested") {
        // A not-tested control never reads as effective, in any form.
        expect(row.queryByText(/^Effective/)).not.toBeInTheDocument();
        expect(row.getByText(label).textContent).not.toMatch(/(^|[^a-z])Effective/);
      }
    });
  });
});

describe("assessment detail", () => {
  it("shows tests with bound evidence, checksums and freshness", async () => {
    renderAt("/assessments/a1");
    const tests = await screen.findByRole("region", { name: "Test records (1)" });
    expect(within(tests).getByText("Design test")).toBeInTheDocument();
    expect(within(tests).getByText("Pass")).toBeInTheDocument();
    expect(within(tests).getByText(/EVD-006/)).toBeInTheDocument();
    expect(within(tests).getByText("Checksum verified")).toBeInTheDocument();
    expect(within(tests).getByText("Now current")).toBeInTheDocument();
    expect(within(tests).getByText(/sha256 aaaaaaaaaaaaaaaa/)).toBeInTheDocument();
    expect(screen.getByText(/derived from concluded assessments/)).toBeInTheDocument();
  });

  it("explains what the tests do not support and lists every refusal", async () => {
    routes["POST /api/workspaces/w1/assessments/a1/conclude"] = () => ({
      status: 422,
      body: {
        detail: [
          {
            kind: "operating",
            code: "operating_needs_design_effective",
            message: "Operating effective needs design effective in the same assessment.",
          },
          {
            kind: "operating",
            code: "no_performed_test",
            message: "A operating conclusion needs at least one performed operating test.",
          },
        ],
      },
    });
    renderAt("/assessments/a1");
    const form = within(await screen.findByRole("form", { name: "Conclude assessment" }));
    const user = userEvent.setup();
    await user.selectOptions(form.getByLabelText(/Operating effectiveness/), "effective");
    expect(form.getByText(/Not supported yet: No performed operating test/)).toBeInTheDocument();
    await user.type(form.getByLabelText(/Operating rationale/), "Sampled 25 of 120 occurrences.");
    await user.click(form.getByRole("button", { name: "Record conclusion" }));
    expect(await form.findByText("The conclusion was refused:")).toBeInTheDocument();
    expect(form.getByText(/Operating: Operating effective needs design/)).toBeInTheDocument();
    expect(form.getByText(/Operating: A operating conclusion needs/)).toBeInTheDocument();
    const sent = calls.find((c) => c.key.endsWith("/conclude"));
    const body = JSON.parse(String(sent?.init.body)) as Record<string, unknown>;
    expect(body).toEqual({
      design_conclusion: "not_tested",
      design_rationale: null,
      operating_conclusion: "effective",
      operating_rationale: "Sampled 25 of 120 occurrences.",
    });
    expect(body).not.toHaveProperty("effectiveness");
  });

  it("blocks self-assessment in the UI too", async () => {
    routes["GET /api/workspaces/w1/assessments/a1"] = () => ({
      status: 200,
      body: { ...OPEN, caller_is_control_owner: true },
    });
    renderAt("/assessments/a1");
    expect(await screen.findByText(/Self-assessment: you own this control/)).toBeInTheDocument();
    expect(screen.queryByRole("form", { name: "Conclude assessment" })).not.toBeInTheDocument();
  });

  it("shows a concluded assessment as final and flags failed integrity", async () => {
    routes["GET /api/workspaces/w1/assessments/a1"] = () => ({
      status: 200,
      body: {
        ...OPEN,
        status: "concluded",
        design_conclusion: "effective",
        operating_conclusion: "effective",
        design_rationale: "Walkthrough confirmed the design.",
        operating_rationale: "Sample of 25 handlers passed.",
        concluded_at: "2026-11-29T10:00:00Z",
        valid_until: "2027-11-29",
        integrity: "integrity_failed",
        eligibility: null,
        tests: [{ ...TEST, evidence: [{ ...EV, integrity: "integrity_failed" }] }],
      },
    });
    renderAt("/assessments/a1");
    expect(await screen.findByText(/a file this assessment relied on/)).toBeInTheDocument();
    expect(screen.getByText("Evidence integrity check failed")).toBeInTheDocument();
    const conclusion = within(screen.getByRole("region", { name: "Conclusion" }));
    expect(conclusion.getByText("Design: Effective")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Record a test" })).not.toBeInTheDocument();
    expect(screen.getByText(/can no longer change/)).toBeInTheDocument();
  });

  it("offers no assessment actions to viewers", async () => {
    routes["GET /api/workspaces"] = () => ({ status: 200, body: [VIEWER_WS] });
    renderAt("/assessments/a1");
    await screen.findByRole("region", { name: "Test records (1)" });
    expect(screen.queryByRole("form", { name: "Conclude assessment" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Record a test" })).not.toBeInTheDocument();
  });
});
