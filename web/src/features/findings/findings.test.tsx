import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "../../app/App";

type Reply = { status: number; body?: unknown };
type Handler = (init: RequestInit) => Reply;

const WS = {
  id: "w1",
  name: "Northwind Payments (demo)",
  slug: "northwind",
  is_demo: true,
  created_at: "2026-11-28T10:00:00Z",
  my_role: "contributor",
  my_permissions: ["records.edit", "workspace.read"],
};
const STAMP = "2026-11-30T09:00:00Z";
const HOSTILE =
  "See https://evil.example/steal?c=1 and javascript:alert(document.cookie) and " +
  '[click](https://evil.example) <a href="https://evil.example">here</a>';

const FINDING = {
  id: "f1",
  ref: "FND-001",
  source_tool: "cloudscope",
  source_key: "k1",
  rule_id: "CS-IAM-001",
  rule_version: "1.0",
  title: "ops-automation is admin-equivalent",
  severity: "high",
  confidence: "high",
  status_in_source: "open",
  asset_type: "iam_principal",
  asset_identifier: "arn:aws:iam::111122223333:role/ops-automation",
  asset_display: "ops-automation",
  asset: null,
  risk: null,
  first_seen_at: STAMP,
  last_seen_at: STAMP,
  status_changed_at: STAMP,
};
const DETAIL = {
  ...FINDING,
  observed: HOSTILE,
  inference: "Wildcard admin policy attached.",
  impact: "Full account takeover.",
  remediation_hint: "<script>alert(1)</script> Remove the wildcard.",
  verification: "Re-run the analysis.",
  framework_hints: ["NIST-CSF:PR.AA-05"],
  remediation: [],
  severity_note: "Severity is the tool's technical rating, not a business risk rating.",
};
const PREVIEW = {
  tool: "apishield",
  input_format: "apishield-report-1.0",
  format_version: "1.0",
  run_id: "run-1",
  generated_at: STAMP,
  is_demo: true,
  file_sha256: "a".repeat(64),
  file_size: 1234,
  findings_in_file: 9,
  counts: { new: 3, updated: 0, unchanged: 0, resolved: 0, not_retested: 0, ignored: 6 },
  samples: {
    new: [{ key: "k", title: "Object-level authorization bypass (BOLA)", severity: "high" }],
  },
  warnings: ["1 framework hint(s) are not in the catalog and were dropped."],
  limitations: [],
  confirm_token: "tok.123",
  expires_at: STAMP,
};

let routes: Record<string, Handler>;
const calls: { key: string; init: RequestInit }[] = [];

beforeEach(() => {
  calls.length = 0;
  routes = {
    "GET /api/auth/session": () => ({
      status: 200,
      body: {
        user: { id: "u-sam", email: "sam@demo.controlroom.local", display_name: "Sam" },
        csrf_token: "csrf",
        expires_at: "2026-11-28T18:00:00Z",
      },
    }),
    "GET /api/workspaces": () => ({ status: 200, body: [WS] }),
    "GET /api/workspaces/w1/findings/f1": () => ({ status: 200, body: DETAIL }),
    "GET /api/workspaces/w1/assets?limit=200": () => ({
      status: 200,
      body: { items: [], total: 0 },
    }),
    "GET /api/workspaces/w1/risks?limit=200": () => ({
      status: 200,
      body: { items: [], total: 0 },
    }),
    "GET /api/workspaces/w1/members": () => ({ status: 200, body: [] }),
    "GET /api/workspaces/w1/imports": () => ({ status: 200, body: [] }),
    "GET /api/workspaces/w1/findings?limit=200": () => ({
      status: 200,
      body: { items: [FINDING], total: 1 },
    }),
    "POST /api/workspaces/w1/imports/preview": () => ({ status: 200, body: PREVIEW }),
    "POST /api/workspaces/w1/imports?confirm_token=tok.123&attach_evidence=true": () => ({
      status: 201,
      body: { id: "i1", ref: "IMP-001", counts: PREVIEW.counts },
    }),
  };
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init: RequestInit = {}) => {
      const k = `${init.method ?? "GET"} ${url}`;
      calls.push({ key: k, init });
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

describe("imported findings", () => {
  it("never renders URLs, Markdown or markup in tool text as links or elements", async () => {
    const { container } = renderAt("/findings/f1");
    const observed = await screen.findByText(/javascript:alert\(document.cookie\)/);
    expect(observed.textContent).toBe(HOSTILE);
    expect(observed.querySelector("a")).toBeNull();
    for (const a of Array.from(container.querySelectorAll("a"))) {
      const href = a.getAttribute("href") ?? "";
      expect(href).not.toMatch(/evil|javascript:/);
    }
    expect(container.querySelector("script")).toBeNull();
    expect(
      screen.getByText(/<script>alert\(1\)<\/script> Remove the wildcard\./),
    ).toBeInTheDocument();
  });

  it("labels severity as the tool's, never as a risk rating", async () => {
    renderAt("/findings/f1");
    expect(await screen.findByText("tool severity: high")).toBeInTheDocument();
    expect(screen.getByText(/not a business risk rating/)).toBeInTheDocument();
    expect(screen.getByText(/not linked/, { selector: "span" })).toBeInTheDocument();
  });

  it("previews first, then imports the same file with the preview's token", async () => {
    renderAt("/settings/imports");
    const upload = within(await screen.findByRole("region", { name: "Import a findings file" }));
    const user = userEvent.setup();
    const file = new File(['{"report_version":"1.0"}'], "report.json", {
      type: "application/json",
    });
    await user.upload(upload.getByLabelText(/Findings file/), file);
    await user.click(upload.getByRole("button", { name: "Preview import" }));
    const preview = within(await upload.findByRole("region", { name: "Import preview" }));
    expect(preview.getByText(/Nothing has been imported yet/)).toBeInTheDocument();
    expect(preview.getByText("Ignored (never seen open)")).toBeInTheDocument();
    expect(preview.getByText(/framework hint/)).toBeInTheDocument();
    expect(calls.filter((c) => c.init.method === "POST")).toHaveLength(1);
    await user.click(preview.getByRole("button", { name: "Import findings" }));
    expect(await upload.findByText("Imported as IMP-001.")).toBeInTheDocument();
    const posts = calls.filter((c) => c.init.method === "POST");
    expect(posts.map((c) => c.key)).toEqual([
      "POST /api/workspaces/w1/imports/preview",
      "POST /api/workspaces/w1/imports?confirm_token=tok.123&attach_evidence=true",
    ]);
    expect(posts[1]?.init.body).toBe(posts[0]?.init.body); // the very same file
  });

  it("lists findings with their status in source and whether a risk is linked", async () => {
    renderAt("/settings/imports");
    const list = within(await screen.findByRole("list", { name: "Findings" }));
    expect(list.getByText("Open in source")).toBeInTheDocument();
    expect(list.getByText("not linked to a risk")).toBeInTheDocument();
  });
});
