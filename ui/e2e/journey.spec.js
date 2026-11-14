const { test, expect } = require("@playwright/test");

const operatorEmail = process.env.E2E_OPERATOR_EMAIL || "operator@localhost";
const operatorPassword = process.env.E2E_OPERATOR_PASSWORD || "operator-local-only";
const slug = `journey${Date.now().toString().slice(-6)}`;
const adminEmail = process.env.E2E_ADMIN_EMAIL || `admin-${slug}@example.com`;
const adminPassword = process.env.E2E_ADMIN_PASSWORD || "journey-admin-pass";

const floor = {
  metadata: { agent_name: "GlobalFloor" },
  fiscal_governance: { global_limits: { daily_budget_usd: 1000, recursive_tco_limit: 1000 } },
};
const tenantPolicy = {
  metadata: { agent_name: "TenantPolicy" },
  fiscal_governance: { global_limits: { daily_budget_usd: 100, recursive_tco_limit: 500 } },
  infrastructure: { routing_mode: "LOCAL_ONLY", default_provider: "scripted" },
};

async function signIn(page, email, password) {
  await page.goto("/");
  await page.getByTestId("sign-in-email").fill(email);
  await page.getByTestId("sign-in-password").fill(password);
  await page.getByTestId("sign-in-submit").click();
}

test("operator provisions a tenant and the admin governs a run", async ({ page }) => {
  await signIn(page, operatorEmail, operatorPassword);
  await expect(page.getByRole("heading", { name: "Tenants" })).toBeVisible();

  await page.getByTestId("tenant-slug").fill(slug);
  await page.getByTestId("tenant-name").fill("Journey Tenant");
  await page.getByLabel("Plan").selectOption({ label: "business" });
  await page.getByTestId("tenant-create").click();
  await expect(page.getByRole("cell", { name: slug })).toBeVisible();

  await page.getByTestId(`admin-${slug}`).click();
  await page.getByTestId("admin-email").fill(adminEmail);
  await page.getByTestId("admin-display").fill("Journey Admin");
  await page.getByTestId("admin-password").fill(adminPassword);
  await page.getByTestId("admin-submit").click();
  await expect(page.getByText("Initial tenant admin provisioned")).toBeVisible();

  await page.getByRole("link", { name: "Global policies" }).click();
  await page.getByTestId("global-policy-json").fill(JSON.stringify(floor, null, 2));
  await page.getByRole("button", { name: "Save draft" }).click();
  await page.getByRole("button", { name: "Activate" }).click();
  await expect(page.getByText("active").first()).toBeVisible();

  await page.getByRole("button", { name: "Sign out" }).click();
  await signIn(page, adminEmail, adminPassword);
  await expect(page.getByRole("heading", { name: "Journey Tenant" })).toBeVisible();

  await page.getByRole("link", { name: "Policies" }).click();
  await page.getByTestId("policy-name").fill("Operating policy");
  await page.getByTestId("policy-json").fill(JSON.stringify(tenantPolicy, null, 2));
  await page.getByTestId("policy-draft").click();
  await page.getByTestId("activate-Operating policy").click();
  await expect(page.getByText("Operating policy is active")).toBeVisible();

  await page.getByRole("link", { name: "Agents and tools" }).click();
  await page.getByTestId("tool-name").fill(`pay-${slug}`);
  await page.getByTestId("tool-approval").check();
  await page.getByLabel("Param schema JSON").fill('{"model":"FinancialTransactionIntent"}');
  await page.getByTestId("tool-create").click();
  await page.getByTestId("agent-name").fill(`payer-${slug}`);
  await page.getByTestId("agent-policy").selectOption({ label: "Operating policy (active)" });
  await page.getByTestId("agent-create").click();
  await expect(page.getByRole("cell", { name: `payer-${slug}` })).toBeVisible();

  await page.getByRole("link", { name: "Identity" }).click();
  await page.getByTestId("hitl-identity").selectOption({ label: adminEmail });
  await page.getByTestId("hitl-role").selectOption("Director");
  await page.getByTestId("hitl-assign").click();
  await expect(page.getByText("HITL role assigned")).toBeVisible();

  const task = `Record the controlled task [[govagent-script]]${JSON.stringify({
    tool: `pay-${slug}`,
    args: { amount: 1500 },
    tokens: 10,
    thought: "proceed",
  })}[[/govagent-script]]`;
  await page.getByRole("link", { name: "Evaluate" }).click();
  await page.getByTestId("eval-agent").selectOption({ label: `payer-${slug}` });
  await page.getByTestId("eval-task").fill(task);
  await page.getByTestId("eval-run").click();
  // The first evaluation of an agent loads the Presidio and sentence-transformer models, so allow time.
  await expect(page.getByTestId("eval-result")).toContainText("pending", { timeout: 120000 });

  await page.getByRole("link", { name: "Approvals" }).click();
  await page.getByRole("button", { name: "Open" }).first().click();
  await page.getByTestId("vote-approve").click();
  await expect(page.getByText("Vote recorded: APPROVED")).toBeVisible();

  await page.getByRole("link", { name: "Financials" }).click();
  await expect(page.getByRole("heading", { name: "CFO risk" })).toBeVisible();
  await page.getByRole("link", { name: "Compliance" }).click();
  await expect(page.getByTestId("download-dossier")).toBeEnabled();
  await expect(page.getByTestId("mapped-controls")).toContainText("not a certification");
  await expect(page.getByTestId("mapped-controls")).toContainText("EU-AI-ACT-ART-14");

  await page.getByRole("link", { name: "Policy packs" }).click();
  await expect(page.getByTestId("packs-disclaimer")).toContainText("not a certification");
  await page.getByTestId("toggle-transparency").click();
  await expect(page.getByTestId("evidence-transparency")).toBeVisible();
  await page.getByRole("link", { name: "Plan and billing" }).click();
  await expect(page.getByTestId("billing-tier")).toHaveText("Business");
});
