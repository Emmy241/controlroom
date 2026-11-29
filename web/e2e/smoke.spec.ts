import { expect, test } from "@playwright/test";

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
  await expect(status.getByText("Available")).toHaveCount(1);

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
  await expect(controls.getByText(/Effectiveness: Not tested/)).toBeVisible();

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
  await expect(ratings.getByText(/control status unknown until assessed/)).toBeVisible();
  await expect(
    page.getByRole("list", { name: "Rating history" }).getByRole("listitem"),
  ).toHaveCount(2);
});
