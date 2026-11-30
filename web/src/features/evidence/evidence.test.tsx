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
const VIEWER_WS = { ...OWNER_WS, my_role: "viewer", my_permissions: ["workspace.read"] };
const SAM = { user_id: "u-sam", display_name: "Sam", is_member: true };
const SHA = "a".repeat(64);
const NOTE =
  "A SHA-256 match shows the stored file is unchanged since upload. It is integrity support, not proof of authenticity: it does not show who produced the file or when.";

const BASE = {
  id: "e1",
  ref: "EVD-001",
  title: "Quarterly access review",
  description: "",
  source: "IdP export",
  source_kind: "system_export",
  owner: SAM,
  collected_at: "2026-11-10",
  review_by: "2027-02-01",
  confidentiality: "confidential",
  freshness: "current",
  days_to_review: 63,
  current_version_no: 2,
  integrity: "verified",
  created_at: "2026-11-10T10:00:00Z",
  updated_at: "2026-11-10T10:00:00Z",
};
const V2 = {
  id: "v2",
  version_no: 2,
  has_file: true,
  original_filename: "access-review-q3.csv",
  media_type: "text/csv",
  size_bytes: 2048,
  sha256: SHA,
  note: null,
  uploaded_by: "u-sam",
  uploaded_at: "2026-11-10T10:00:00Z",
  integrity: "verified",
  can_download: true,
};
const V1 = { ...V2, id: "v1", version_no: 1, integrity: "integrity_failed" };
const DETAIL = {
  ...BASE,
  versions: [V2, V1],
  verifications: [
    {
      id: "r1",
      version_id: "v1",
      version_no: 1,
      result: "mismatch",
      expected_sha256: SHA,
      computed_sha256: "b".repeat(64),
      actor_user_id: "u-sam",
      verified_at: "2026-11-11T10:00:00Z",
    },
  ],
  can_download_files: true,
  integrity_note: NOTE,
  timezone: "Europe/London",
  used_by: [],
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
    "GET /api/workspaces/w1/members": () => ({
      status: 200,
      body: [
        {
          user_id: "u-sam",
          email: "sam@demo.controlroom.local",
          display_name: "Sam",
          role: "contributor",
          added_at: "2026-11-28T10:00:00Z",
        },
      ],
    }),
    "GET /api/workspaces/w1/evidence?limit=25&offset=0": () => ({
      status: 200,
      body: {
        total: 3,
        items: [
          BASE,
          {
            ...BASE,
            id: "e2",
            ref: "EVD-002",
            title: "MFA setting",
            freshness: "due_soon",
            days_to_review: 12,
          },
          {
            ...BASE,
            id: "e3",
            ref: "EVD-003",
            title: "Restore test",
            freshness: "expired",
            days_to_review: -35,
            integrity: "integrity_failed",
          },
        ],
      },
    }),
    "GET /api/workspaces/w1/evidence/e1": () => ({ status: 200, body: DETAIL }),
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

describe("evidence list", () => {
  it("names freshness and integrity in text, never colour alone", async () => {
    renderAt("/evidence");
    const table = await screen.findByRole("table");
    expect(within(table).getByText("Current")).toBeInTheDocument();
    expect(within(table).getByText("Due soon · 12 days left")).toBeInTheDocument();
    expect(within(table).getByText("Expired 35 days ago")).toBeInTheDocument();
    expect(within(table).getByText("Integrity check failed")).toBeInTheDocument();
  });
});

describe("evidence detail", () => {
  it("shows versions with checksums, the integrity note and verification history", async () => {
    renderAt("/evidence/e1");
    const versions = await screen.findByRole("list", { name: "Evidence versions" });
    expect(within(versions).getAllByRole("listitem")).toHaveLength(2);
    expect(within(versions).getAllByText(SHA)).toHaveLength(2);
    expect(screen.getByText(NOTE)).toBeInTheDocument();
    const history = screen.getByRole("list", { name: "Verification history" });
    expect(history).toHaveTextContent("✕ Mismatch on v1");
    expect(screen.getByText(/dates are judged in Europe\/London/)).toBeInTheDocument();
    const download = within(versions).getAllByRole("link", { name: "Download" })[0];
    expect(download).toHaveAttribute("href", "/api/workspaces/w1/evidence/e1/versions/v2/download");
  });

  it("warns when the integrity check failed on the current version", async () => {
    routes["GET /api/workspaces/w1/evidence/e1"] = () => ({
      status: 200,
      body: { ...DETAIL, integrity: "integrity_failed" },
    });
    renderAt("/evidence/e1");
    expect(
      await screen.findByText(/no longer matches the checksum taken at upload/),
    ).toBeInTheDocument();
  });

  it("shows restricted evidence to viewers as metadata only", async () => {
    routes["GET /api/workspaces"] = () => ({ status: 200, body: [VIEWER_WS] });
    routes["GET /api/workspaces/w1/evidence/e1"] = () => ({
      status: 200,
      body: {
        ...DETAIL,
        confidentiality: "restricted",
        can_download_files: false,
        versions: [{ ...V2, original_filename: null, can_download: false }],
      },
    });
    renderAt("/evidence/e1");
    expect(await screen.findByText(/You can see the metadata only/)).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Download" })).not.toBeInTheDocument();
    expect(screen.getByText("(name hidden: restricted)")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Verify checksum" })).not.toBeInTheDocument();
    expect(screen.queryByRole("form", { name: "Add a version" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Delete…" })).not.toBeInTheDocument();
  });

  it("uploads the file as the raw body with the filename as metadata", async () => {
    routes["POST /api/workspaces/w1/evidence/e1/versions?filename=q4%20review.csv"] = () => ({
      status: 201,
      body: DETAIL,
    });
    renderAt("/evidence/e1");
    const user = userEvent.setup();
    const form = within(await screen.findByRole("form", { name: "Add a version" }));
    const file = new File(["user,decision\n"], "q4 review.csv", { type: "text/csv" });
    await user.upload(form.getByLabelText(/^File/), file);
    await user.click(form.getByRole("button", { name: "Add version" }));
    const post = calls.find((c) =>
      c.key.startsWith("POST /api/workspaces/w1/evidence/e1/versions"),
    );
    expect(post?.init.body).toBe(file);
    expect(post?.init.headers).toMatchObject({
      "Content-Type": "application/octet-stream",
      "X-CSRF-Token": "csrf",
    });
  });

  it("refuses an oversized file before uploading", async () => {
    renderAt("/evidence/e1");
    const user = userEvent.setup();
    const form = within(await screen.findByRole("form", { name: "Add a version" }));
    const big = new File(["x"], "big.pdf", { type: "application/pdf" });
    Object.defineProperty(big, "size", { value: 10 * 1024 * 1024 + 1 });
    await user.upload(form.getByLabelText(/^File/), big);
    expect(form.getByText(/larger than the 10 MB limit/)).toBeInTheDocument();
    expect(form.getByRole("button", { name: "Add version" })).toBeDisabled();
  });

  it("verifies a checksum on request", async () => {
    routes["POST /api/workspaces/w1/evidence/e1/versions/v2/verify"] = () => ({
      status: 200,
      body: {},
    });
    renderAt("/evidence/e1");
    const user = userEvent.setup();
    const versions = await screen.findByRole("list", { name: "Evidence versions" });
    const [current] = within(versions).getAllByRole("button", { name: "Verify checksum" });
    if (!current) throw new Error("no verify button");
    await user.click(current);
    expect(
      calls.some((c) => c.key === "POST /api/workspaces/w1/evidence/e1/versions/v2/verify"),
    ).toBe(true);
  });

  it("deletes only after a server preview and the typed reference", async () => {
    routes["POST /api/workspaces/w1/evidence/e1/delete-preview"] = () => ({
      status: 200,
      body: {
        impact: { versions: 2, files: 2, verifications: 1, blocking_reasons: [] },
        confirm_token: "123.tok",
        expires_at: "2026-11-30T10:05:00Z",
        confirm_with: "EVD-001",
      },
    });
    routes["DELETE /api/workspaces/w1/evidence/e1"] = () => ({ status: 204 });
    routes["GET /api/workspaces/w1/evidence?limit=25&offset=0"] = () => ({
      status: 200,
      body: { total: 0, items: [] },
    });
    renderAt("/evidence/e1");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Delete…" }));
    const dialog = within(await screen.findByRole("dialog"));
    expect(dialog.getByText(/permanently deletes 2 version\(s\)/)).toBeInTheDocument();
    const confirm = dialog.getByRole("button", { name: "Delete permanently" });
    expect(confirm).toBeDisabled();
    await user.type(dialog.getByLabelText(/Type EVD-001 to confirm/), "EVD-001");
    await user.click(confirm);
    const del = calls.find((c) => c.key === "DELETE /api/workspaces/w1/evidence/e1");
    expect(JSON.parse(del?.init.body as string)).toEqual({
      confirm_token: "123.tok",
      confirm: "EVD-001",
    });
    expect(await screen.findByText("No evidence yet")).toBeInTheDocument();
  });
});
