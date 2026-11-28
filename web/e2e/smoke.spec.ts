import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test, type Page } from "@playwright/test";

const EMAIL = requireEnv("E2E_EMAIL");
const PASSWORD = requireEnv("E2E_PASSWORD");
const LAB_PASSWORD = requireEnv("E2E_LAB_PASSWORD");
const HERE = dirname(fileURLToPath(import.meta.url));
const FIXTURE = resolve(HERE, "../../api/tests/fixtures/openapi/target_lab.yaml");
const SHOTS = process.env.E2E_SCREENSHOTS === "1";

function requireEnv(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`${name} must be set for the e2e smoke test`);
  return value;
}

async function shot(page: Page, name: string) {
  if (SHOTS)
    await page.screenshot({
      path: resolve(HERE, `../../docs/screenshots/${name}.png`),
      fullPage: true,
    });
}

test("full journey: sign in, import, register, scan, finding, report, sign out", async ({
  page,
}) => {
  // Sign-in, including a failed attempt with a generic message.
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Sign in to APIShield" })).toBeVisible();
  await shot(page, "01-sign-in");
  await page.getByLabel(/Email/).fill(EMAIL);
  await page.getByLabel(/Password/).fill("definitely-not-the-password");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("alert")).toHaveText(/Email or password is incorrect/);
  await page.getByLabel(/Password/).fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();

  // Project.
  const projectName = `Smoke ${Date.now()}`;
  await page.getByRole("link", { name: "Projects" }).click();
  await page.getByRole("button", { name: "New project" }).click();
  await page.getByLabel(/Project name/).fill(projectName);
  await page.getByRole("button", { name: "Create project" }).click();
  await page.getByRole("link", { name: projectName }).click();
  await expect(page.getByRole("heading", { level: 1, name: projectName })).toBeVisible();
  const projectUrl = page.url();

  // OpenAPI import -> inventory.
  await page.getByRole("button", { name: "Import definition" }).click();
  await page.getByLabel("Import an OpenAPI 3.x document").setInputFiles(FIXTURE);
  await expect(page.getByRole("heading", { level: 1, name: "APIShield Target Lab" })).toBeVisible();
  await expect(page.getByText("Showing 8 of 8 operations")).toBeVisible();
  await expect(page.getByText(/never sends requests to these URLs/)).toBeVisible();
  await shot(page, "02-endpoint-inventory");

  // Environment with recorded authorisation, connection check, identities.
  await page.goto(projectUrl);
  await page.getByRole("button", { name: "Register environment" }).click();
  const register = page.getByRole("form", { name: "Register environment" });
  await register.getByLabel(/^Label/).fill("Target lab (vulnerable)");
  await register.getByLabel(/I confirm I am authorised/).check();
  await register.getByRole("button", { name: "Register environment" }).click();
  const card = page.getByRole("article", { name: /Target lab \(vulnerable\)/ });
  await expect(card).toBeVisible();
  await card.getByRole("button", { name: "Check connection" }).click();
  await expect(card.getByText(/Reachable · HTTP/)).toBeVisible();
  for (const [label, role, user] of [
    ["Alice", "user", "alice"],
    ["Bob", "user", "bob"],
    ["Carol", "admin", "carol"],
  ] as const) {
    await card.getByRole("button", { name: "Add identity" }).click();
    const form = card.getByRole("form", { name: "Add test identity" });
    await form.getByLabel(/^Label/).fill(label);
    await form.getByLabel(/Role label/).fill(role);
    await form.getByLabel(/Username on the target/).fill(user);
    await form.getByLabel(/Password on the target/).fill(LAB_PASSWORD);
    await form.getByRole("button", { name: "Save identity" }).click();
    await expect(card.getByText(label, { exact: true })).toBeVisible();
  }
  await expect(page.getByText(LAB_PASSWORD)).toHaveCount(0);
  await shot(page, "03-project-environment");

  // Extended scan with typed host confirmation.
  await page.getByRole("button", { name: "New scan" }).click();
  const scan = page.getByRole("form", { name: "New scan" });
  await expect(scan.getByRole("button", { name: "Start scan" })).toBeDisabled();
  await scan.getByRole("radio", { name: /Extended/ }).check();
  await scan.getByLabel(/to confirm the target/).fill("target-lab");
  await scan.getByRole("button", { name: "Start scan" }).click();
  await expect(page.getByRole("heading", { name: "Scan run" })).toBeVisible();
  await expect(page.getByText("Completed", { exact: true })).toBeVisible({ timeout: 90_000 });
  await expect(page.getByRole("link", { name: /BOLA\) on GET \/orders/ })).toBeVisible();
  await shot(page, "04-scan-run");

  // Finding detail with redacted evidence.
  await page.getByRole("link", { name: /BOLA\) on GET \/orders/ }).click();
  await expect(page.getByText("Observed fact")).toBeVisible();
  await expect(page.getByText(/Authorization: Bearer \[REDACTED\]/).first()).toBeVisible();
  await shot(page, "05-finding");
  await page.getByRole("link", { name: "← Back to scan run" }).click();

  // Markdown report download contains no secrets.
  const download = page.waitForEvent("download");
  await page.getByRole("link", { name: "Download report (Markdown)" }).click();
  const file = await (await download).path();
  const md = readFileSync(file, "utf-8");
  expect(md).toContain("# APIShield scan report:");
  expect(md).toContain("Object-level authorization bypass");
  expect(md).not.toContain(LAB_PASSWORD);
  expect(md).not.toContain(PASSWORD);

  // Sign out ends the session.
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByText(/You have signed out/)).toBeVisible();
  await page.goto(projectUrl);
  await expect(page.getByRole("heading", { name: "Sign in to APIShield" })).toBeVisible();
});
