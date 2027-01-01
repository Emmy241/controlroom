import { expect, test } from "@playwright/test";
import path from "node:path";
import { fileURLToPath } from "node:url";

// The real stack through nginx. The journey grows with each milestone.
// Required env: E2E_EMAIL / E2E_PASSWORD (owner of a workspace), E2E_MEMBER_EMAIL (another user).
const EMAIL = requireEnv("E2E_EMAIL");
const PASSWORD = requireEnv("E2E_PASSWORD");
const MEMBER_EMAIL = requireEnv("E2E_MEMBER_EMAIL");

function requireEnv(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`${name} must be set for the e2e smoke test`);
  return value;
}

test("sign in, manage a member with preview and typed confirmation, read the audit trail", async ({
  page,
}) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Sign in to ControlRoom" })).toBeVisible();
  await page.getByLabel(/Email/).fill(EMAIL);
  await page.getByLabel(/Password/).fill("definitely-not-the-password");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("alert")).toHaveText(/Email or password is incorrect/);
  await page.getByLabel(/Password/).fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();

  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
  await expect(page.getByText("Synthetic data only")).toBeVisible();
  const status = page.getByRole("region", { name: "System status" });
  await expect(status.getByText("Available")).toHaveCount(2); // database and evidence store
  await expect(status.getByText("Evidence store")).toBeVisible();

  await page.getByRole("link", { name: "Settings", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Settings" })).toBeVisible();
  const form = page.getByRole("form", { name: "Add member" });
  await form.getByLabel(/Member email/).fill(MEMBER_EMAIL);
  await form.getByLabel("Role").selectOption("contributor");
  await form.getByRole("button", { name: "Add member" }).click();
  const memberRow = page.getByRole("row").filter({ hasText: MEMBER_EMAIL });
  await expect(memberRow).toBeVisible();

  // Destructive-action protocol: the preview shows the impact; confirm needs the typed email.
  await memberRow.getByRole("button", { name: /^Remove / }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("will immediately lose access");
  await expect(dialog).toContainText("contributor");
  const confirm = dialog.getByRole("button", { name: "Remove member" });
  await expect(confirm).toBeDisabled();
  await dialog.getByLabel(/to confirm/).fill(MEMBER_EMAIL);
  await confirm.click();
  await expect(memberRow).toHaveCount(0);

  const audit = page.getByRole("region", { name: "Audit trail" });
  await page.reload();
  await expect(audit.getByText("member.add").first()).toBeVisible();
  await expect(audit.getByText("member.delete_previewed").first()).toBeVisible();
  await expect(audit.getByText("member.remove", { exact: true }).first()).toBeVisible();

  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByText("You have signed out.")).toBeVisible();
});

test("security headers are present on the app and the API", async ({ request }) => {
  const page = await request.get("/");
  expect(page.headers()["content-security-policy"]).toContain("default-src 'self'");
  expect(page.headers()["x-frame-options"]).toBe("DENY");
  const api = await request.get("/api/healthz");
  expect(api.headers()["x-content-type-options"]).toBe("nosniff");
  expect(api.headers()["x-request-id"]).toBeTruthy();
});

test("anonymous API calls are refused; cross-origin login is refused", async ({ request }) => {
  expect((await request.get("/api/workspaces")).status()).toBe(401);
  const login = await request.post("/api/auth/login", {
    data: { email: EMAIL, password: PASSWORD },
    headers: { Origin: "https://evil.example" },
  });
  expect(login.status()).toBe(403);
});

async function selectByText(select: import("@playwright/test").Locator, text: string | RegExp) {
  const value = await select.locator("option", { hasText: text }).first().getAttribute("value");
  expect(value).toBeTruthy();
  await select.selectOption(value ?? "");
}

async function signIn(page: import("@playwright/test").Page) {
  await page.goto("/");
  await page.getByLabel(/Email/).fill(EMAIL);
  await page.getByLabel(/Password/).fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
}

test("create an asset, a risk and a control, link them and map the control", async ({ page }) => {
  const tag = Date.now().toString(36);
  await signIn(page);

  await page.getByRole("link", { name: "Assets", exact: true }).click();
  await page.getByRole("button", { name: "New asset" }).click();
  const assetForm = page.getByRole("form", { name: "New asset" });
  await assetForm.getByLabel(/^Name/).fill(`Payments API ${tag}`);
  await assetForm.getByLabel(/^Owner/).selectOption({ index: 1 });
  await assetForm.getByRole("button", { name: "Create asset" }).click();
  await expect(
    page.getByRole("heading", { name: new RegExp(`Payments API ${tag}`) }),
  ).toBeVisible();

  await page.getByRole("link", { name: "Controls", exact: true }).click();
  await page.getByRole("button", { name: "New control" }).click();
  const controlForm = page.getByRole("form", { name: "New control" });
  await controlForm.getByLabel(/^Title/).fill(`Object-level checks ${tag}`);
  await controlForm.getByLabel(/^Control statement/).fill("Every handler checks ownership.");
  await controlForm.getByLabel(/^Objective/).fill("Prevent cross-customer access.");
  await controlForm.getByLabel(/^Owner/).selectOption({ index: 1 });
  await controlForm.getByRole("button", { name: "Create control" }).click();
  const mappings = page.getByRole("region", { name: "Framework references" });
  await expect(mappings.getByText(/Indicative mapping for orientation/)).toBeVisible();
  const mapForm = mappings.getByRole("form", { name: "Add framework reference" });
  await mapForm.getByLabel(/Filter references/).fill("PR.AA-05");
  await selectByText(mapForm.getByLabel(/^Reference/), /PR\.AA-05/);
  await mapForm.getByLabel(/^Rationale/).fill("Ownership is checked on every request.");
  await mapForm.getByRole("button", { name: "Add reference" }).click();
  await expect(mappings.getByText("NIST CSF 2.0 PR.AA-05")).toBeVisible();

  await page.getByRole("link", { name: "Risks", exact: true }).click();
  await page.getByRole("button", { name: "New risk" }).click();
  const riskForm = page.getByRole("form", { name: "New risk" });
  await riskForm.getByLabel(/^Title/).fill(`Customers read each other's orders ${tag}`);
  for (const field of ["Scenario", "Threat", "Vulnerability", "Impact"]) {
    await riskForm.getByLabel(new RegExp(`^${field}`)).fill(`${field} for the e2e journey`);
  }
  await riskForm.getByLabel(/^Owner/).selectOption({ index: 1 });
  await riskForm.getByLabel(/^Review by/).fill("2027-03-31");
  await riskForm.getByRole("button", { name: "Create risk" }).click();

  const assets = page.getByRole("region", { name: /^Assets/ });
  await selectByText(assets.getByLabel(/Link an asset/), new RegExp(tag));
  await assets.getByRole("button", { name: "Link" }).click();
  await expect(assets.getByRole("link", { name: new RegExp(`Payments API ${tag}`) })).toBeVisible();
  const controls = page.getByRole("region", { name: /^Controls/ });
  await selectByText(controls.getByLabel(/Link a control/), new RegExp(tag));
  await controls.getByRole("button", { name: "Link" }).click();
  await expect(controls.getByText("Not tested (never assessed)")).toBeVisible();

  await page.getByRole("button", { name: "Edit" }).click();
  await page
    .getByRole("form", { name: "Edit risk" })
    .getByLabel(/^Status/)
    .selectOption("open");
  await page.getByRole("button", { name: "Save changes" }).click();
  const history = page.getByRole("list", { name: "Risk history" });
  await expect(history.getByText(/changed Status: Draft → Open/)).toBeVisible();

  // M3: inherent and residual ratings on the ordinal matrix, with rationale.
  const ratings = page.getByRole("region", { name: "Ratings" });
  await expect(ratings.getByText(/not probabilities/)).toBeVisible();
  const rateForm = ratings.getByRole("form", { name: "Add rating" });
  await rateForm.getByLabel(/^Likelihood/).selectOption("4");
  await rateForm.getByLabel(/^Impact/).selectOption("4");
  await rateForm.getByLabel(/^Rationale/).fill("Order IDs are sequential and probed daily.");
  await rateForm.getByRole("button", { name: "Add rating" }).click();
  await expect(
    ratings.getByText("Likelihood 4 (Likely) × Impact 4 (Major) → High").first(),
  ).toBeVisible();
  await rateForm.getByLabel(/^Kind/).selectOption("residual");
  await rateForm.getByLabel(/^Likelihood/).selectOption("2");
  await rateForm.getByLabel(/^Impact/).selectOption("4");
  await rateForm.getByLabel(/^Rationale/).fill("Ownership checks deployed on every handler.");
  await rateForm.getByRole("button", { name: "Add rating" }).click();
  // M5: an untested control never supports a lower residual band.
  await expect(ratings.getByText(/Unsupported reduction: .*no current tested/)).toBeVisible();
  await expect(
    page.getByRole("list", { name: "Rating history" }).getByRole("listitem"),
  ).toHaveCount(2);
});

test("add evidence, upload a file, verify its checksum, download it and delete it", async ({
  page,
}) => {
  const tag = Date.now().toString(36);
  const content = `user,decision\nalice-${tag},keep\n`;
  await signIn(page);

  await page.getByRole("link", { name: "Evidence", exact: true }).click();
  await page.getByRole("button", { name: "New evidence" }).click();
  const form = page.getByRole("form", { name: "New evidence" });
  await form.getByLabel(/^Title/).fill(`Access review ${tag}`);
  await form.getByLabel(/^Source \(required\)/).fill("IdP admin console export");
  await form.getByLabel(/^Source kind/).selectOption("system_export");
  await form.getByLabel(/^Owner/).selectOption({ index: 1 });
  await form.getByLabel(/^Confidentiality/).selectOption("restricted");
  const today = new Date().toISOString().slice(0, 10);
  await form.getByLabel(/^Collected on/).fill(today);
  await form.getByLabel(/^Review by/).fill("2030-01-31");
  await form.getByRole("button", { name: "Create evidence" }).click();
  await expect(
    page.getByRole("heading", { name: new RegExp(`Access review ${tag}`) }),
  ).toBeVisible();
  await expect(page.getByText(/^.?Current$/).first()).toBeVisible();
  await expect(page.getByText("No file or attestation has been added yet.")).toBeVisible();

  const addVersion = page.getByRole("form", { name: "Add a version" });
  await addVersion.getByLabel(/^File/).setInputFiles({
    name: "access-review.csv",
    mimeType: "text/csv",
    buffer: Buffer.from(content),
  });
  await addVersion.getByRole("button", { name: "Add version" }).click();
  const versions = page.getByRole("list", { name: "Evidence versions" });
  await expect(versions.getByText("access-review.csv")).toBeVisible();
  await expect(versions.getByText("Not verified yet")).toBeVisible();

  await versions.getByRole("button", { name: "Verify checksum" }).click();
  await expect(versions.getByText("Checksum verified")).toBeVisible();
  await expect(
    page.getByRole("list", { name: "Verification history" }).getByText(/✓ Match on v1/),
  ).toBeVisible();

  // The download is an inert attachment carrying exactly the uploaded bytes.
  const href = await versions.getByRole("link", { name: "Download" }).getAttribute("href");
  const download = await page.request.get(href ?? "");
  expect(download.status()).toBe(200);
  expect(await download.text()).toBe(content);
  expect(download.headers()["content-disposition"]).toBe(
    'attachment; filename="access-review.csv"',
  );
  expect(download.headers()["content-security-policy"]).toBe("default-src 'none'; sandbox");
  expect(download.headers()["x-content-type-options"]).toBe("nosniff");

  // A disguised HTML file is refused with a reason.
  await addVersion.getByLabel(/^File/).setInputFiles({
    name: "report.pdf",
    mimeType: "application/pdf",
    buffer: Buffer.from("<html><script>alert(1)</script></html>"),
  });
  await addVersion.getByRole("button", { name: "Add version" }).click();
  await expect(addVersion.getByText(/content does not match its extension/)).toBeVisible();

  // Deletion: server preview, typed reference, then gone.
  await page.getByRole("button", { name: "Delete…" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByText(/permanently deletes 1 version\(s\)/)).toBeVisible();
  const ref = (await dialog.getByText(/^Type EVD-\d+ to confirm$/).textContent()) ?? "";
  await dialog.getByLabel(/to confirm/).fill(ref.replace(/^Type | to confirm$/g, ""));
  await dialog.getByRole("button", { name: "Delete permanently" }).click();
  await expect(page.getByRole("heading", { name: "Evidence", exact: true })).toBeVisible();
  await expect(page.getByText(`Access review ${tag}`)).toHaveCount(0);
});

test("assess a control: record a test bound to evidence, get refused, then conclude", async ({
  page,
}) => {
  const tag = Date.now().toString(36);
  const day = (offset: number) =>
    new Date(Date.now() + offset * 86_400_000).toISOString().slice(0, 10);
  await signIn(page);
  const me = ((await page.locator(`[title="${EMAIL}"]`).textContent()) ?? "").trim();

  // The control must belong to someone else: its owner may not conclude it (self-assessment).
  await page.getByRole("link", { name: "Settings", exact: true }).click();
  const addMember = page.getByRole("form", { name: "Add member" });
  await addMember.getByLabel(/Member email/).fill(MEMBER_EMAIL);
  await addMember.getByLabel("Role").selectOption("contributor");
  await addMember.getByRole("button", { name: "Add member" }).click();
  const memberRow = page.getByRole("row").filter({ hasText: MEMBER_EMAIL });
  await expect(memberRow).toBeVisible();

  await page.getByRole("link", { name: "Evidence", exact: true }).click();
  await page.getByRole("button", { name: "New evidence" }).click();
  const evidenceForm = page.getByRole("form", { name: "New evidence" });
  await evidenceForm.getByLabel(/^Title/).fill(`Restore log ${tag}`);
  await evidenceForm.getByLabel(/^Source \(required\)/).fill("Backup console export");
  await evidenceForm.getByLabel(/^Source kind/).selectOption("system_export");
  await evidenceForm.getByLabel(/^Owner/).selectOption({ index: 1 });
  await evidenceForm.getByLabel(/^Confidentiality/).selectOption("internal");
  await evidenceForm.getByLabel(/^Collected on/).fill(day(0));
  await evidenceForm.getByLabel(/^Review by/).fill("2030-01-31");
  await evidenceForm.getByRole("button", { name: "Create evidence" }).click();
  const addVersion = page.getByRole("form", { name: "Add a version" });
  await addVersion.getByLabel(/^File/).setInputFiles({
    name: "restore.csv",
    mimeType: "text/csv",
    buffer: Buffer.from(`job,result\nrestore-${tag},ok\n`),
  });
  await addVersion.getByRole("button", { name: "Add version" }).click();
  await expect(page.getByRole("list", { name: "Evidence versions" })).toContainText("restore.csv");

  await page.getByRole("link", { name: "Controls", exact: true }).click();
  await page.getByRole("button", { name: "New control" }).click();
  const controlForm = page.getByRole("form", { name: "New control" });
  await controlForm.getByLabel(/^Title/).fill(`Monthly restore test ${tag}`);
  await controlForm.getByLabel(/^Control statement/).fill("A restore is tested every month.");
  await controlForm.getByLabel(/^Objective/).fill("Prove backups can be restored.");
  const owner = controlForm.getByLabel(/^Owner/);
  const other = await owner
    .locator("option:not([disabled])")
    .evaluateAll(
      (opts, name) => opts.find((o) => o.textContent !== name)?.getAttribute("value"),
      me,
    );
  await owner.selectOption(other ?? "");
  await controlForm.getByRole("button", { name: "Create control" }).click();
  await expect(
    page.getByRole("heading", { name: new RegExp(`Monthly restore test ${tag}`) }),
  ).toBeVisible();
  await expect(page.getByText("This control has never been assessed.")).toBeVisible();
  await expect(page.getByText("Not tested (never assessed)")).toHaveCount(1);

  await page.getByRole("link", { name: "New assessment of this control" }).click();
  const newAssessment = page.getByRole("form", { name: "New assessment" });
  await newAssessment.getByLabel(/^Period start/).fill(day(-30));
  await newAssessment.getByLabel(/^Period end/).fill(day(0));
  await newAssessment.getByLabel(/^Assessor/).selectOption({ index: 1 });
  await newAssessment.getByRole("button", { name: "Create assessment" }).click();
  await expect(
    page.getByRole("heading", { name: new RegExp(`ASM-\\d+ Monthly restore test ${tag}`) }),
  ).toBeVisible();

  await page.getByRole("button", { name: "Record a test" }).click();
  const testForm = page.getByRole("form", { name: "Record a test" });
  await testForm
    .getByLabel(/^Procedure/)
    .fill("Walk through the restore runbook and job schedule.");
  await testForm.getByLabel(/^Population \(required\)/).fill("The monthly restore job");
  await testForm.getByLabel(/^Sampling method/).fill("Walkthrough");
  await testForm.getByLabel(/^Expected result/).fill("A restore job is scheduled monthly.");
  await testForm.getByLabel(/^Observed result/).fill("Scheduled monthly; last run succeeded.");
  await testForm.getByLabel(/^Performed on/).fill(day(0));
  await selectByText(testForm.getByLabel(/^Evidence/), new RegExp(`Restore log ${tag}`));
  await testForm.getByRole("button", { name: "Bind version" }).click();
  await expect(testForm.getByText(new RegExp(`EVD-\\d+ v1 Restore log ${tag}`))).toBeVisible();
  await testForm.getByRole("button", { name: "Record test" }).click();
  const tests = page.getByRole("region", { name: "Test records (1)" });
  await expect(tests.getByText("Checksum verified")).toBeVisible();
  await expect(tests.getByText(/sha256 [0-9a-f]{16}/)).toBeVisible();

  // Operating effective without an operating test is refused, with the reasons listed.
  const conclude = page.getByRole("form", { name: "Conclude assessment" });
  await conclude.getByLabel(/^Design effectiveness/).selectOption("effective");
  await conclude.getByLabel(/^Operating effectiveness/).selectOption("effective");
  await expect(conclude.getByText(/Not supported yet: No performed operating test/)).toBeVisible();
  await conclude.getByLabel(/^Design rationale/).fill("The walkthrough confirmed the design.");
  await conclude.getByLabel(/^Operating rationale/).fill("No operating sample was taken yet.");
  await conclude.getByRole("button", { name: "Record conclusion" }).click();
  await expect(conclude.getByText("The conclusion was refused:")).toBeVisible();
  await expect(conclude.getByText(/Operating: .*performed operating test/)).toBeVisible();

  await conclude.getByLabel(/^Operating effectiveness/).selectOption("not_tested");
  await conclude.getByRole("button", { name: "Record conclusion" }).click();
  const conclusion = page.getByRole("region", { name: "Conclusion" });
  await expect(conclusion.getByText("Design: Effective")).toBeVisible();
  await expect(conclusion.getByText("Operating: Not tested")).toBeVisible();
  await expect(page.getByRole("button", { name: "Record a test" })).toHaveCount(0);

  // Derived effectiveness: design alone is not "effective".
  await page
    .getByRole("link", { name: new RegExp(`Monthly restore test ${tag}`) })
    .first()
    .click();
  await expect(page.getByText("Not tested (operating effectiveness not tested)")).toBeVisible();

  // Clean up the membership (the destructive-action protocol again).
  await page.getByRole("link", { name: "Settings", exact: true }).click();
  await memberRow.getByRole("button", { name: /^Remove / }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel(/to confirm/).fill(MEMBER_EMAIL);
  await dialog.getByRole("button", { name: "Remove member" }).click();
  await expect(memberRow).toHaveCount(0);
});

test("accept a risk with an independent approver, supersede it, validate a remediation", async ({
  page,
  browser,
}) => {
  const tag = Date.now().toString(36);
  const day = (offset: number) =>
    new Date(Date.now() + offset * 86_400_000).toISOString().slice(0, 10);
  await signIn(page);
  const me = ((await page.locator(`[title="${EMAIL}"]`).textContent()) ?? "").trim();

  // A second owner: acceptance needs an approver other than the requester and risk owner.
  await page.getByRole("link", { name: "Settings", exact: true }).click();
  const addMember = page.getByRole("form", { name: "Add member" });
  await addMember.getByLabel(/Member email/).fill(MEMBER_EMAIL);
  await addMember.getByLabel("Role").selectOption("owner");
  await addMember.getByRole("button", { name: "Add member" }).click();
  const memberRow = page.getByRole("row").filter({ hasText: MEMBER_EMAIL });
  await expect(memberRow).toBeVisible();

  await page.getByRole("link", { name: "Evidence", exact: true }).click();
  await page.getByRole("button", { name: "New evidence" }).click();
  const evidenceForm = page.getByRole("form", { name: "New evidence" });
  await evidenceForm.getByLabel(/^Title/).fill(`Retest report ${tag}`);
  await evidenceForm.getByLabel(/^Source \(required\)/).fill("API test harness");
  await evidenceForm.getByLabel(/^Source kind/).selectOption("tool_report");
  await evidenceForm.getByLabel(/^Owner/).selectOption({ index: 1 });
  await evidenceForm.getByLabel(/^Confidentiality/).selectOption("internal");
  await evidenceForm.getByLabel(/^Collected on/).fill(day(0));
  await evidenceForm.getByLabel(/^Review by/).fill("2030-01-31");
  await evidenceForm.getByRole("button", { name: "Create evidence" }).click();
  const addVersion = page.getByRole("form", { name: "Add a version" });
  await addVersion.getByLabel(/^File/).setInputFiles({
    name: "retest.csv",
    mimeType: "text/csv",
    buffer: Buffer.from(`case,result\nexport-${tag},pass\n`),
  });
  await addVersion.getByRole("button", { name: "Add version" }).click();
  await expect(page.getByRole("list", { name: "Evidence versions" })).toContainText("retest.csv");

  await page.getByRole("link", { name: "Risks", exact: true }).click();
  await page.getByRole("button", { name: "New risk" }).click();
  const riskForm = page.getByRole("form", { name: "New risk" });
  await riskForm.getByLabel(/^Title/).fill(`Processor outage ${tag}`);
  for (const field of ["Scenario", "Threat", "Vulnerability", "Impact"]) {
    await riskForm.getByLabel(new RegExp(`^${field}`)).fill(`${field} for the M6 journey`);
  }
  await selectByText(riskForm.getByLabel(/^Owner/), me);
  await riskForm.getByLabel(/^Review by/).fill("2027-03-31");
  await riskForm.getByRole("button", { name: "Create risk" }).click();
  await expect(
    page.getByRole("heading", { name: new RegExp(`Processor outage ${tag}`) }),
  ).toBeVisible();
  const riskUrl = page.url();

  const ratings = page.getByRole("region", { name: "Ratings" });
  const rateForm = ratings.getByRole("form", { name: "Add rating" });
  async function rate(kind: string, likelihood: string) {
    await rateForm.getByLabel(/^Kind/).selectOption(kind);
    await rateForm.getByLabel(/^Likelihood/).selectOption(likelihood);
    await rateForm.getByLabel(/^Impact/).selectOption("4");
    await rateForm.getByLabel(/^Rationale/).fill(`Rated ${kind} in the M6 journey workshop.`);
    await rateForm.getByRole("button", { name: "Add rating" }).click();
    // The form clears once the rating is saved. Filling it again before then loses the text.
    await expect(rateForm.getByLabel(/^Rationale/)).toHaveValue("");
  }
  await rate("inherent", "4");
  await rate("residual", "2");
  await expect(
    page.getByRole("list", { name: "Rating history" }).getByRole("listitem"),
  ).toHaveCount(2);

  const panel = page.getByRole("region", { name: "Acceptance and approvals" });
  await panel.getByRole("button", { name: "Request acceptance" }).click();
  const request = panel.getByRole("form", { name: "Request acceptance" });
  await request
    .getByLabel(/^Rationale/)
    .fill("A second processor is not justified at current volumes.");
  await request.getByLabel(/^Expires on/).fill(day(90));
  await request.getByLabel(/^Approver/).selectOption({ index: 1 }); // the only eligible owner
  await request.getByRole("button", { name: "Send request" }).click();
  await expect(panel.getByText("Acceptance requested").first()).toBeVisible();
  // The requester cannot decide their own request.
  await expect(panel.getByRole("button", { name: "Approve acceptance" })).toHaveCount(0);

  // The nominated approver decides, in their own session.
  const other = await browser.newContext();
  const approver = await other.newPage();
  await approver.goto("/");
  await approver.getByLabel(/Email/).fill(MEMBER_EMAIL);
  await approver.getByLabel(/Password/).fill(PASSWORD);
  await approver.getByRole("button", { name: "Sign in" }).click();
  await expect(approver.getByRole("heading", { name: "Overview" })).toBeVisible();
  await approver.goto(riskUrl);
  const theirPanel = approver.getByRole("region", { name: "Acceptance and approvals" });
  await theirPanel.getByRole("button", { name: "Approve acceptance" }).click();
  await expect(theirPanel.getByText(/^.?Accepted$/).first()).toBeVisible();
  await other.close();

  await page.reload();
  await expect(panel.getByText(/^.?Accepted$/).first()).toBeVisible();
  await expect(panel.getByText(/accepted at Low|accepted at Medium/)).toBeVisible();
  // Re-rating the residual supersedes the acceptance: the accepted risk is no longer this one.
  await rate("residual", "3");
  await expect(panel.getByText("Acceptance superseded (re-rated)").first()).toBeVisible();

  // Remediation owned by the other owner, so this user can validate it.
  await page.getByRole("link", { name: "New remediation action" }).click();
  const actionForm = page.getByRole("form", { name: "New remediation action" });
  await actionForm.getByLabel(/^Title/).fill(`Add a fallback processor ${tag}`);
  const owner = actionForm.getByLabel(/^Owner/);
  const otherOwner = await owner
    .locator("option:not([disabled])")
    .evaluateAll(
      (opts, name) => opts.find((o) => o.textContent !== name)?.getAttribute("value"),
      me,
    );
  await owner.selectOption(otherOwner ?? "");
  await actionForm.getByLabel(/^Due date/).fill(day(-2));
  await actionForm.getByRole("button", { name: "Create action" }).click();
  await expect(page.getByText("Overdue 2 days")).toBeVisible();
  await page.getByRole("button", { name: "Ready for validation" }).click();
  const validate = page.getByRole("form", { name: "Validate action" });
  await selectByText(validate.getByLabel(/^Evidence/), new RegExp(`Retest report ${tag}`));
  await validate.getByRole("button", { name: "Bind version" }).click();
  await validate
    .getByLabel(/^Validation note/)
    .fill("Re-ran the failover test; payments continued.");
  await validate.getByRole("button", { name: "Validate and close" }).click();
  await expect(page.getByText("Closed (validated)")).toBeVisible();
  await expect(page.getByRole("list", { name: "Validation evidence" })).toContainText(
    "Checksum verified",
  );

  await page.getByRole("link", { name: "Settings", exact: true }).click();
  await memberRow.getByRole("button", { name: /^Remove / }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel(/to confirm/).fill(MEMBER_EMAIL);
  await dialog.getByRole("button", { name: "Remove member" }).click();
  await expect(memberRow).toHaveCount(0);
});

test("overview figures link to lists with the same count; reports download as attachments", async ({
  page,
}) => {
  await signIn(page);
  const figures = page.getByRole("region", { name: "Key figures" });
  const tiles = figures.getByRole("link");
  await expect(tiles.first()).toBeVisible();
  const count = await tiles.count();
  expect(count).toBeGreaterThanOrEqual(9);
  // Each figure's own filtered API list returns exactly that many items.
  for (let i = 0; i < count; i++) {
    const tile = tiles.nth(i);
    const [, number] = /: (\d+)$/.exec((await tile.getAttribute("aria-label")) ?? "") ?? [];
    const href = (await tile.getAttribute("href")) ?? "";
    const [list, query] = href.slice(1).split("?");
    // The workspace the app is showing: the remembered one, else the first (as the app does).
    const workspaceId = await page.evaluate(async () => {
      const remembered = window.localStorage.getItem("controlroom.selectedWorkspace");
      const r = await fetch("/api/workspaces");
      const items = (await r.json()) as { id: string }[];
      return items.find((w) => w.id === remembered)?.id ?? items[0]?.id ?? "";
    });
    const resp = await page.request.get(`/api/workspaces/${workspaceId}/${list}?${query}&limit=1`);
    expect(resp.status()).toBe(200);
    expect(((await resp.json()) as { total: number }).total).toBe(Number(number));
  }
  await figures.getByRole("link", { name: /^Overdue remediation actions/ }).click();
  await expect(page).toHaveURL(/\/remediation\?overdue=true/);
  await expect(page.getByRole("heading", { name: "Remediation" })).toBeVisible();

  await page.getByRole("link", { name: "Reports", exact: true }).click();
  const register = page.getByRole("region", { name: "Risk register" });
  const csvHref =
    (await register.getByRole("link", { name: "Download CSV" }).getAttribute("href")) ?? "";
  const csv = await page.request.get(csvHref);
  expect(csv.status()).toBe(200);
  expect(csv.headers()["content-disposition"]).toMatch(
    /^attachment; filename="controlroom-.*\.csv"$/,
  );
  expect(csv.headers()["content-security-policy"]).toBe("default-src 'none'; sandbox");
  expect((await csv.text()).split("\r\n")[0]).toContain('"ref","title","status"');
  const mdHref =
    (await page
      .getByRole("region", { name: "Executive report" })
      .getByRole("link", { name: "Download Markdown" })
      .getAttribute("href")) ?? "";
  const md = await (await page.request.get(mdHref)).text();
  expect(md).toContain("# Executive risk and control assurance report");
  expect(md).toContain("not probabilities");
  expect(md).not.toContain("<script>");
});

const FIXTURES = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "../../contracts/finding-exchange/v1/fixtures",
);

test("import real APIShield findings, act on one, re-import the fixed run", async ({ page }) => {
  const day = (offset: number) =>
    new Date(Date.now() + offset * 86_400_000).toISOString().slice(0, 10);
  await signIn(page);
  const me = ((await page.locator(`[title="${EMAIL}"]`).textContent()) ?? "").trim();
  await page.getByRole("link", { name: "Settings", exact: true }).click();
  await page.getByRole("link", { name: "Imports and findings" }).click();
  await expect(page.getByRole("heading", { name: "Imports" })).toBeVisible();

  const upload = page.getByRole("region", { name: "Import a findings file" });
  async function importFile(name: string) {
    await upload.getByLabel(/Findings file/).setInputFiles(path.join(FIXTURES, name));
    await upload.getByRole("button", { name: "Preview import" }).click();
    const preview = upload.getByRole("region", { name: "Import preview" });
    await expect(preview.getByText(/Nothing has been imported yet/)).toBeVisible();
    await expect(preview.getByText("apishield", { exact: true })).toBeVisible();
    await preview.getByRole("button", { name: "Import findings" }).click();
    await expect(upload.getByText(/Imported as IMP-\d+\./)).toBeVisible();
  }

  await importFile("apishield-report-v1.0-vuln.json");
  const findings = page.getByRole("list", { name: "Findings" });
  const bola = findings.getByRole("link", { name: /Object-level authorization bypass \(BOLA\)/ });
  await expect(bola).toBeVisible();
  await bola.click();
  await expect(page.getByText(/not a business risk rating/)).toBeVisible();
  await expect(page.getByText("tool severity: high")).toBeVisible();
  // Tool text is plain text: no link points outside the app.
  for (const href of await page
    .locator("main a")
    .evaluateAll((as) => as.map((a) => a.getAttribute("href") ?? ""))) {
    expect(href.startsWith("/")).toBe(true);
  }

  const form = page.getByRole("form", { name: "Create remediation from finding" });
  await selectByText(form.getByLabel(/^Owner/), me);
  await form.getByLabel(/^Due date/).fill(day(30));
  await form.getByRole("button", { name: "Create remediation action" }).click();
  await expect(
    page.getByRole("heading", { name: /RMD-\d+ Fix: Object-level authorization/ }),
  ).toBeVisible();
  const actionUrl = page.url();

  // The fixed run re-tested BOLA and it passes: resolved in source, but the action stays open.
  await page.goto("/settings/imports");
  await importFile("apishield-report-v1.0-fixed.json");
  await page.getByRole("list", { name: "Findings" }).getByRole("link", { name: /BOLA/ }).click();
  const findingPage = page.getByRole("article", { name: /Object-level authorization bypass/ });
  await expect(findingPage.getByText(/^.?Resolved in source$/).first()).toBeVisible();
  await page.goto(actionUrl);
  await expect(page.getByText(/^.?Open$/).first()).toBeVisible();
  await expect(page.getByText("Closed (validated)")).toHaveCount(0);

  // Leave the workspace as the vulnerable run found it, so the journey can run again.
  await page.goto("/settings/imports");
  await importFile("apishield-report-v1.0-vuln.json");
});

// --- M9: the PLAN journey, end to end, in a workspace of its own that it deletes at the end ---

const JOURNEY_WORKSPACE = process.env.E2E_JOURNEY_WORKSPACE ?? "";

async function shot(
  page: import("@playwright/test").Page,
  name: string,
  only?: import("@playwright/test").Locator,
) {
  // Documentation screenshots (docs/screenshots/), taken only when asked for.
  const dir = process.env.E2E_SCREENSHOTS;
  if (!dir) return;
  const path = `${dir}/${name}.png`;
  await (only ? only.screenshot({ path }) : page.screenshot({ path, fullPage: true }));
}

test("full journey: register, evidence, assessment, accepted residual, report, workspace deleted", async ({
  page,
  browser,
}) => {
  // CI always runs it; locally it needs a throwaway workspace (the journey deletes it).
  if (!JOURNEY_WORKSPACE && process.env.CI) throw new Error("E2E_JOURNEY_WORKSPACE must be set");
  test.skip(!JOURNEY_WORKSPACE, "set E2E_JOURNEY_WORKSPACE to a throwaway workspace");
  test.setTimeout(180_000);
  const tag = Date.now().toString(36);
  const day = (offset: number) =>
    new Date(Date.now() + offset * 86_400_000).toISOString().slice(0, 10);
  await signIn(page);
  const me = ((await page.locator(`[title="${EMAIL}"]`).textContent()) ?? "").trim();
  await selectByText(page.getByLabel("Workspace"), JOURNEY_WORKSPACE);
  const listed = (await (await page.request.get("/api/workspaces")).json()) as {
    id: string;
    name: string;
  }[];
  const journeyId = listed.find((w) => w.name === JOURNEY_WORKSPACE)?.id ?? "";
  expect(journeyId).toBeTruthy();
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();

  // A second owner: the control's owner and, later, the independent approver.
  await page.getByRole("link", { name: "Settings", exact: true }).click();
  await expect(page.getByRole("heading", { name: JOURNEY_WORKSPACE })).toBeVisible();
  const addMember = page.getByRole("form", { name: "Add member" });
  await addMember.getByLabel(/Member email/).fill(MEMBER_EMAIL);
  await addMember.getByLabel("Role").selectOption("owner");
  await addMember.getByRole("button", { name: "Add member" }).click();
  await expect(page.getByRole("row").filter({ hasText: MEMBER_EMAIL })).toBeVisible();

  // 1. Asset, control and risk, linked.
  await page.getByRole("link", { name: "Assets", exact: true }).click();
  await page.getByRole("button", { name: "New asset" }).click();
  const assetForm = page.getByRole("form", { name: "New asset" });
  await assetForm.getByLabel(/^Name/).fill(`Card payments API ${tag}`);
  await selectByText(assetForm.getByLabel(/^Owner/), me);
  await assetForm.getByRole("button", { name: "Create asset" }).click();
  await expect(
    page.getByRole("heading", { name: new RegExp(`Card payments API ${tag}`) }),
  ).toBeVisible();

  await page.getByRole("link", { name: "Controls", exact: true }).click();
  await page.getByRole("button", { name: "New control" }).click();
  const controlForm = page.getByRole("form", { name: "New control" });
  await controlForm.getByLabel(/^Title/).fill(`Object-level authorisation ${tag}`);
  await controlForm
    .getByLabel(/^Control statement/)
    .fill("Every handler checks the caller owns the object.");
  await controlForm.getByLabel(/^Objective/).fill("Prevent cross-customer data access.");
  const controlOwner = controlForm.getByLabel(/^Owner/);
  const memberValue = await controlOwner
    .locator("option:not([disabled])")
    .evaluateAll(
      (opts, name) =>
        opts.find((o) => o.getAttribute("value") && o.textContent !== name)?.getAttribute("value"),
      me,
    );
  await controlOwner.selectOption(memberValue ?? "");
  await controlForm.getByRole("button", { name: "Create control" }).click();
  await expect(page.getByText("This control has never been assessed.")).toBeVisible();
  const controlUrl = page.url();

  await page.getByRole("link", { name: "Risks", exact: true }).click();
  await page.getByRole("button", { name: "New risk" }).click();
  const riskForm = page.getByRole("form", { name: "New risk" });
  await riskForm.getByLabel(/^Title/).fill(`Customers read each other's payments ${tag}`);
  for (const field of ["Scenario", "Threat", "Vulnerability", "Impact"]) {
    await riskForm.getByLabel(new RegExp(`^${field}`)).fill(`${field} for the release journey`);
  }
  await selectByText(riskForm.getByLabel(/^Owner/), me);
  await riskForm.getByLabel(/^Review by/).fill("2027-06-30");
  await riskForm.getByRole("button", { name: "Create risk" }).click();
  await expect(
    page.getByRole("heading", { name: new RegExp(`Customers read each other's payments ${tag}`) }),
  ).toBeVisible();
  const riskUrl = page.url();
  const assets = page.getByRole("region", { name: /^Assets/ });
  await selectByText(assets.getByLabel(/Link an asset/), new RegExp(tag));
  await assets.getByRole("button", { name: "Link" }).click();
  await expect(
    assets.getByRole("link", { name: new RegExp(`Card payments API ${tag}`) }),
  ).toBeVisible();
  const controls = page.getByRole("region", { name: /^Controls/ });
  await selectByText(controls.getByLabel(/Link a control/), new RegExp(tag));
  await controls.getByRole("button", { name: "Link" }).click();
  await expect(controls.getByText("Not tested (never assessed)")).toBeVisible();

  // 2. Inherent rating, with rationale, on the ordinal matrix.
  const ratings = page.getByRole("region", { name: "Ratings" });
  const rateForm = ratings.getByRole("form", { name: "Add rating" });
  async function rate(kind: string, likelihood: string, why: string) {
    await rateForm.getByLabel(/^Kind/).selectOption(kind);
    await rateForm.getByLabel(/^Likelihood/).selectOption(likelihood);
    await rateForm.getByLabel(/^Impact/).selectOption("4");
    await rateForm.getByLabel(/^Rationale/).fill(why);
    await rateForm.getByRole("button", { name: "Add rating" }).click();
    // The form clears once the rating is saved. Filling it again before then loses the text.
    await expect(rateForm.getByLabel(/^Rationale/)).toHaveValue("");
  }
  await rate("inherent", "4", "Payment IDs are sequential and probed daily by scanners.");
  await expect(
    ratings.getByText("Likelihood 4 (Likely) × Impact 4 (Major) → High").first(),
  ).toBeVisible();

  // 3. Evidence with a file, its checksum verified.
  await page.getByRole("link", { name: "Evidence", exact: true }).click();
  await page.getByRole("button", { name: "New evidence" }).click();
  const evidenceForm = page.getByRole("form", { name: "New evidence" });
  await evidenceForm.getByLabel(/^Title/).fill(`Authorisation test run ${tag}`);
  await evidenceForm.getByLabel(/^Source \(required\)/).fill("APIShield baseline scan export");
  await evidenceForm.getByLabel(/^Source kind/).selectOption("tool_report");
  await selectByText(evidenceForm.getByLabel(/^Owner/), me);
  await evidenceForm.getByLabel(/^Confidentiality/).selectOption("internal");
  await evidenceForm.getByLabel(/^Collected on/).fill(day(0));
  await evidenceForm.getByLabel(/^Review by/).fill("2030-01-31");
  await evidenceForm.getByRole("button", { name: "Create evidence" }).click();
  const addVersion = page.getByRole("form", { name: "Add a version" });
  await addVersion.getByLabel(/^File/).setInputFiles({
    name: "authz-run.csv",
    mimeType: "text/csv",
    buffer: Buffer.from(`operation,caller,result\nGET /orders/{id},other-customer,denied-${tag}\n`),
  });
  await addVersion.getByRole("button", { name: "Add version" }).click();
  const versions = page.getByRole("list", { name: "Evidence versions" });
  await versions.getByRole("button", { name: "Verify checksum" }).click();
  await expect(versions.getByText("Checksum verified")).toBeVisible();
  await shot(page, "evidence-detail");

  // 4. Assess design and operating effectiveness, each test bound to the evidence.
  await page.goto(controlUrl);
  await page.getByRole("link", { name: "New assessment of this control" }).click();
  const newAssessment = page.getByRole("form", { name: "New assessment" });
  await newAssessment.getByLabel(/^Period start/).fill(day(-30));
  await newAssessment.getByLabel(/^Period end/).fill(day(0));
  await selectByText(newAssessment.getByLabel(/^Assessor/), me);
  await newAssessment.getByRole("button", { name: "Create assessment" }).click();
  await expect(
    page.getByRole("heading", { name: new RegExp(`ASM-\\d+ Object-level authorisation ${tag}`) }),
  ).toBeVisible();

  async function recordTest(kind: "design" | "operating", sample: string, observed: string) {
    await page.getByRole("button", { name: "Record a test" }).click();
    const form = page.getByRole("form", { name: "Record a test" });
    await form.getByLabel(/^Kind/).selectOption(kind);
    await form.getByLabel(/^Procedure/).fill(`${kind} test: request another customer's objects.`);
    await form.getByLabel(/^Population \(required\)/).fill("Object-scoped API operations");
    await form.getByLabel(/^Sample size/).fill(sample);
    await form
      .getByLabel(/^Sampling method/)
      .fill(kind === "design" ? "Walkthrough" : "Random sample");
    await form.getByLabel(/^Expected result/).fill("Every cross-customer request is denied.");
    await form.getByLabel(/^Observed result/).fill(observed);
    await form.getByLabel(/^Performed on/).fill(day(0));
    await selectByText(form.getByLabel(/^Evidence/), new RegExp(`Authorisation test run ${tag}`));
    await form.getByRole("button", { name: "Bind version" }).click();
    await form.getByRole("button", { name: "Record test" }).click();
    await expect(form).toHaveCount(0);
  }
  await recordTest("design", "1", "The ownership check is in the shared handler middleware.");
  await recordTest("operating", "25", "25 of 25 sampled cross-customer requests were denied.");
  await expect(page.getByRole("region", { name: "Test records (2)" })).toBeVisible();
  const conclude = page.getByRole("form", { name: "Conclude assessment" });
  await conclude.getByLabel(/^Design effectiveness/).selectOption("effective");
  await conclude.getByLabel(/^Operating effectiveness/).selectOption("effective");
  await conclude
    .getByLabel(/^Design rationale/)
    .fill("The walkthrough confirmed the check on every handler.");
  await conclude
    .getByLabel(/^Operating rationale/)
    .fill("A 25-request sample was denied with no exceptions.");
  await conclude.getByRole("button", { name: "Record conclusion" }).click();
  const conclusion = page.getByRole("region", { name: "Conclusion" });
  await expect(conclusion.getByText("Design: Effective")).toBeVisible();
  await expect(conclusion.getByText("Operating: Effective")).toBeVisible();
  await shot(page, "assessment");

  // 5. Residual rating: the lower band is now supported by a tested, effective control.
  await page.goto(riskUrl);
  await rate("residual", "2", "Ownership checks tested effective on every handler.");
  await expect(ratings.getByText(/Reduction supported/)).toBeVisible();

  // 6. Acceptance: requested here, approved by the other owner in their own session.
  const panel = page.getByRole("region", { name: "Acceptance and approvals" });
  await panel.getByRole("button", { name: "Request acceptance" }).click();
  const request = panel.getByRole("form", { name: "Request acceptance" });
  await request
    .getByLabel(/^Rationale/)
    .fill("The residual risk is within appetite after testing.");
  await request.getByLabel(/^Expires on/).fill(day(90));
  await request.getByLabel(/^Approver/).selectOption({ index: 1 });
  await request.getByRole("button", { name: "Send request" }).click();
  await expect(panel.getByText("Acceptance requested").first()).toBeVisible();
  await expect(panel.getByRole("button", { name: "Approve acceptance" })).toHaveCount(0);

  const other = await browser.newContext();
  const approver = await other.newPage();
  await approver.goto("/");
  await approver.getByLabel(/Email/).fill(MEMBER_EMAIL);
  await approver.getByLabel(/Password/).fill(PASSWORD);
  await approver.getByRole("button", { name: "Sign in" }).click();
  await expect(approver.getByRole("heading", { name: "Overview" })).toBeVisible();
  await approver.goto(riskUrl);
  const theirPanel = approver.getByRole("region", { name: "Acceptance and approvals" });
  await theirPanel.getByRole("button", { name: "Approve acceptance" }).click();
  await expect(theirPanel.getByText(/^.?Accepted$/).first()).toBeVisible();
  await other.close();
  await page.reload();
  await expect(panel.getByText(/^.?Accepted$/).first()).toBeVisible();
  await shot(page, "risk-detail");

  // 7. Reports reflect the records just made.
  await page.getByRole("link", { name: "Overview", exact: true }).click();
  await expect(page.getByRole("region", { name: "Key figures" })).toBeVisible();
  await shot(page, "overview");
  await page.getByRole("link", { name: "Reports", exact: true }).click();
  const csvHref =
    (await page
      .getByRole("region", { name: "Risk register" })
      .getByRole("link", { name: "Download CSV" })
      .getAttribute("href")) ?? "";
  // The register row carries the derived state: a supported reduction and an active acceptance.
  const csv = await (await page.request.get(csvHref)).text();
  const [header = "", ...lines] = csv.split("\r\n");
  const columns = header.split(",").map((c) => c.replaceAll('"', ""));
  const row = (lines.find((l) => l.includes(`payments ${tag}`)) ?? "").split('","');
  expect(row[columns.indexOf("reduction")]).toBe("supported");
  expect(row[columns.indexOf("acceptance")]).toBe("active");
  const mdHref =
    (await page
      .getByRole("region", { name: "Executive report" })
      .getByRole("link", { name: "Download Markdown" })
      .getAttribute("href")) ?? "";
  const md = await (await page.request.get(mdHref)).text();
  expect(md).toContain("# Executive risk and control assurance report");
  expect(md).toContain(JOURNEY_WORKSPACE);
  await shot(page, "reports");

  // 8. Delete the workspace: server dry run, typed name, then gone for everyone.
  await page.getByRole("link", { name: "Settings", exact: true }).click();
  await page.getByRole("button", { name: "Preview deletion" }).click();
  const dialog = page.getByRole("dialog");
  const impact = dialog.getByLabel("What will be deleted");
  await expect(impact.getByText("Risks", { exact: true })).toBeVisible();
  await expect(impact.getByText("Evidence versions")).toBeVisible();
  await expect(dialog.getByText(/audit trail, including this deletion, is kept/)).toBeVisible();
  await shot(page, "workspace-deletion", dialog);
  const confirm = dialog.getByRole("button", { name: "Delete workspace" });
  await dialog.getByLabel(/to confirm/).fill(JOURNEY_WORKSPACE.toUpperCase());
  await expect(confirm).toBeDisabled();
  await dialog.getByLabel(/to confirm/).fill(JOURNEY_WORKSPACE);
  await confirm.click();
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
  const remaining = (await (await page.request.get("/api/workspaces")).json()) as {
    name: string;
  }[];
  expect(remaining.map((w) => w.name)).not.toContain(JOURNEY_WORKSPACE);
  const riskId = riskUrl.split("/").pop() ?? "";
  for (const url of [
    `/api/workspaces/${journeyId}`,
    `/api/workspaces/${journeyId}/risks/${riskId}`,
  ]) {
    expect((await page.request.get(url)).status()).toBe(404);
  }
});
