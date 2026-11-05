import { expect, test } from "@playwright/test";

test("unauthenticated dashboard routes return the operator to sign in", async ({ page }) => {
  await page.goto("/overview");
  await expect(page).toHaveURL(/\/login$/);
  await expect(page.getByRole("heading", { name: "AgentShield" }).first()).toBeVisible();
  await expect(page.getByLabel("Email address")).toBeVisible();
  await expect(page.getByLabel("Password")).toBeVisible();
  await expect(page.getByRole("button", { name: "Sign in" })).toBeVisible();
});

test("the login form explains backend authentication errors without exposing account details", async ({
  page,
}) => {
  await page.route("**/auth/login", (route) =>
    route.fulfill({
      status: 401,
      contentType: "application/json",
      body: JSON.stringify({
        error: { code: "AUTHENTICATION_FAILED", message: "Invalid credentials." },
      }),
    }),
  );
  await page.goto("/login");
  await page.getByLabel("Email address").fill("operator@example.com");
  await page.getByLabel("Password").fill("not-a-real-password");
  await page.getByRole("button", { name: "Sign in" }).click();
  const errorMessage = page.locator('div[role="alert"]').filter({ hasText: "Invalid credentials" });
  await expect(errorMessage).toBeVisible();
  await expect(errorMessage).not.toContainText("email not found");
});

test("authenticated operator can open every requested dashboard screen", async ({ page }) => {
  test.setTimeout(120_000);
  const email = process.env.E2E_EMAIL;
  const password = process.env.E2E_PASSWORD;
  test.skip(
    !email || !password,
    "Live dashboard verification uses an explicitly configured development-only admin fixture.",
  );

  await page.goto("/login");
  await page.getByLabel("Email address").fill(email!);
  await page.getByLabel("Password").fill(password!);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).toHaveURL(/\/overview$/);

  const screens = [
    ["/overview", "Security overview"],
    ["/agents", "Registered agents"],
    ["/tools", "Tools"],
    ["/policies", "Security policies"],
    ["/authorization-events", "Authorization events"],
    ["/approvals", "Approval queue"],
    ["/threat-signals", "Threat signals"],
    ["/audit-log", "Audit logs"],
    ["/settings", "Settings"],
  ];
  for (const [route, heading] of screens) {
    await page.goto(route);
    await expect(page.getByRole("heading", { name: heading, exact: true })).toBeVisible();
    await expect(page.locator("#main-content")).toBeVisible();
  }
});
