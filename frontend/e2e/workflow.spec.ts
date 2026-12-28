import { expect, test } from "@playwright/test";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url)), DEMO = path.resolve(here, "../../datasets/demo/heldout_mixed_attacks.csv"), SHOTS = path.resolve(here, "../../docs/screenshots");

test("upload, preprocess, detect, investigate, explain, compare and report", async ({ page }) => {
  const problems: string[] = [];
  page.on("pageerror", (e) => problems.push(e.message));
  page.on("response", (r) => { if (r.status() >= 400) problems.push(`${r.status()} ${r.url()}`); });
  const shot = async (name: string) => { await page.waitForTimeout(500); await page.screenshot({ path: `${SHOTS}/${name}.png` }); };
  const open = (name: string) => page.getByRole("navigation").getByRole("link", { name, exact: true }).click();

  await page.goto("/");
  await page.getByLabel("Email").fill("reviewer@example.test");
  await page.getByLabel(/Password/).fill("local-test-pass");
  await page.getByRole("button", { name: "Create account" }).click();
  await expect(page.getByText("Nothing has been analysed yet.")).toBeVisible();

  // 1-2: upload, validate, preprocess
  await open("Datasets");
  await page.getByLabel("CSV file").setInputFiles(DEMO);
  await page.getByRole("button", { name: "Upload" }).click();
  await expect(page.getByText(/columns match the CICFlowMeter schema/)).toBeVisible();
  await page.getByRole("button", { name: "Preprocess" }).click();
  await expect(page.getByRole("link", { name: "Run detection" })).toBeVisible();
  await shot("datasets");
  await open("Traffic explorer");
  await page.getByLabel("Address").fill("172.16.0.1");
  await page.getByRole("button", { name: "Apply filters" }).click();
  await expect(page.getByRole("cell", { name: "172.16.0.1" }).first()).toBeVisible();

  // 3-6: build graphs, select models, run inference, find suspicious traffic
  await open("Threat detection");
  for (const model of ["XGBoost v1", "GAT v1", "GraphSAGE v1"]) {
    await page.getByLabel("Model").selectOption({ label: model });
    await page.getByRole("button", { name: "Run detection" }).click();
    await expect(page.getByRole("heading", { name: new RegExp(`^Run \\d+: ${model.replace(" v1", "")} on`) })).toBeVisible();
  }
  expect(Number((await page.getByTestId("malicious").textContent())!.replace(/,/g, ""))).toBeGreaterThan(1000);
  await shot("detections");

  // 7: graph
  await open("Network graph");
  const graph = page.getByRole("img", { name: /Network graph with/ });
  await expect(graph).toBeVisible();
  expect(Number(await graph.getAttribute("data-edges"))).toBeGreaterThan(5);
  await shot("graph");
  await open("Anomaly analysis");
  await expect(page.getByRole("heading", { name: "Addresses with unusual structure" })).toBeVisible();
  await shot("anomalies");

  // 8: explanations for a graph model, attention and SHAP
  await open("Threat detection");
  await page.getByRole("link", { name: "Explain" }).first().click();
  await expect(page.getByRole("heading", { name: "Does the explanation hold up?" })).toBeVisible();
  await shot("explanation");
  const runs = page.getByLabel("Detection run"), option = async (t: string) => (await runs.locator("option", { hasText: t }).first().getAttribute("value"))!;
  await runs.selectOption(await option("GAT"));
  await page.getByLabel("Method").selectOption("attention");
  await expect(page.getByRole("heading", { name: "Attention on incoming messages" })).toBeVisible();
  await runs.selectOption(await option("XGBoost"));
  await expect(page.getByRole("heading", { name: "Which features moved the prediction" })).toBeVisible();
  await shot("shap");

  // 9: research pages
  await open("Model comparison");
  await expect(page.getByRole("heading", { name: "All metrics" })).toBeVisible();
  await page.getByLabel("Test condition").selectOption("unseen_web_attack");
  await expect(page.getByRole("heading", { name: /unseen web attack/ })).toBeVisible();
  await shot("comparison");
  await open("Model registry");
  await page.getByRole("button", { name: "Details" }).first().click();
  await expect(page.getByText(/Model SHA-256/)).toBeVisible();
  await page.getByRole("button", { name: "Deactivate" }).first().click();
  await page.getByRole("button", { name: "Activate", exact: true }).first().click();
  await expect(page.getByRole("button", { name: "Activate", exact: true })).toHaveCount(0);
  await open("Experiments");
  await page.getByRole("button", { name: "Import results from disk" }).click();
  await expect(page.getByText(/^Imported \d+ results/)).toBeVisible();

  // simulated replay really streams
  await open("Traffic replay");
  await page.getByLabel("Pause between minutes").selectOption("0.2");
  await page.getByRole("button", { name: "Start replay" }).click();
  await expect(page.getByText("Simulated replay finished")).toBeVisible();
  await shot("replay");

  // 10: report
  await open("Reports");
  await page.getByLabel("Title").fill("Held-out traffic review");
  await page.getByRole("button", { name: "Create report" }).click();
  const dl = page.waitForEvent("download");
  await page.getByRole("button", { name: "HTML" }).click();
  expect((await dl).suggestedFilename()).toMatch(/\.html$/);

  await open("Settings");
  await page.getByLabel("Default replay pause").selectOption("0.5");
  await expect(page.getByText("Settings saved.")).toBeVisible();
  await open("Overview");
  await expect(page.getByRole("heading", { name: /flows look malicious/ })).toBeVisible();
  await shot("overview");
  for (const p of ["/", "/graph", "/compare", "/explain", "/detections"]) {   // no horizontal page scroll on a phone
    await page.setViewportSize({ width: 390, height: 800 });
    await page.goto(p);
    await page.waitForLoadState("networkidle");
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), `page ${p} scrolls sideways`).toBe(true);
  }
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByRole("button", { name: "Sign in" })).toBeVisible();
  expect(problems).toEqual([]);
});
