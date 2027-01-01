import { randomUUID } from "node:crypto";

import { expect, type Page, test } from "../../../apps/web/node_modules/@playwright/test";

import { signIn } from "./fixture";

test.skip(process.env.OF_GROUP6_DRAFT !== "yes", "Requires an isolated, write-enabled synthetic case fixture.");

const button = (page: Page, name: string) => page.getByRole("button", { name, exact: true });
const prompt = (page: Page) => page.getByRole("dialog", { name: "Leave this case?" });
const back = (page: Page) => page.evaluate(() => history.back());
const file = { name: "handoff.txt", mimeType: "text/plain", buffer: Buffer.from("Read here. Read here.") };

test("dropping a file queues it next to the picker selection without submitting either file", async ({ page, baseURL }) => {
  const errors = await signIn(page, baseURL);
  await page.getByRole("link", { name: "Open Cases", exact: true }).click();
  await button(page, "New case").click();
  await page.locator("#case-title").fill("File queue " + randomUUID());
  await button(page, "Create case").click();
  const picker = page.locator("#evidence-files");
  await picker.setInputFiles(file);
  const original = page.url();
  const writes: string[] = [];
  page.on("request", (request) => {
    if (request.method() === "POST" && new URL(request.url()).pathname.includes("/artifacts"))
      writes.push(request.method());
  });
  const dataTransfer = await page.evaluateHandle(() => {
    const data = new DataTransfer();
    data.items.add(new File(["Training"], "drop.txt", { type: "text/plain" }));
    return data;
  });
  const evidence = page.getByRole("region", { name: "Evidence", exact: true });
  await evidence.getByRole("heading", { name: "Evidence", exact: true }).dispatchEvent("drop", { dataTransfer });
  await expect(button(page, "Remove drop.txt from selection")).toHaveCount(0);
  await button(page, "Add files").dispatchEvent("dragover", { dataTransfer });
  await button(page, "Add files").dispatchEvent("drop", { dataTransfer });
  await dataTransfer.dispose();
  await expect(evidence).toContainText("2 selected");
  await button(page, "Remove drop.txt from selection").click();
  await expect(button(page, "Remove handoff.txt from selection")).toBeVisible();
  await evidence.getByRole("button", { name: "Clear", exact: true }).click();
  await expect(evidence).toContainText("No files selected");
  await expect(page).toHaveURL(original);
  expect(writes).toEqual([]);
  expect(errors).toEqual([]);
});

test("an interrupted upload check keeps the attempted file distinct from a new selection", async ({ page, baseURL }) => {
  const errors = await signIn(page, baseURL);
  await page.getByRole("link", { name: "Open Cases", exact: true }).click();
  await button(page, "New case").click();
  await page.locator("#case-title").fill("Upload confirmation " + randomUUID());
  await button(page, "Create case").click();
  const picker = page.locator("#evidence-files");
  const evidence = page.getByRole("region", { name: "Evidence", exact: true });
  await picker.setInputFiles([file, { ...file, name: "queued.txt" }]);
  await expect(evidence).toContainText("Not uploaded");
  // Interrupt only the verification read after the server has returned the staged artifact.
  await page.route("**/api/v1/artifacts/*", (route) => route.abort("failed"), { times: 1 });
  await button(page, "Upload evidence").click();
  await expect(page.getByText(/The write is unconfirmed/)).toBeVisible();
  await expect(evidence).toContainText("Check first upload result");
  await expect(evidence).not.toContainText("Not uploaded");
  await button(page, "Remove queued.txt from selection").click();
  await expect(evidence).toContainText("Check upload result");
  await button(page, "Upload evidence").click();
  await expect(page.getByText("Evidence committed.", { exact: true })).toBeVisible();
  await expect(evidence.getByText("1 origin", { exact: true })).toBeVisible();
  await expect(evidence).toContainText("No files selected");
  await page.reload();
  await expect(evidence.getByText("1 origin", { exact: true })).toBeVisible();
  // Only the valid first entry reaches the write boundary. The next two files stay queued.
  let uploads = 0;
  page.on("request", (request) => {
    if (request.method() === "POST" && new URL(request.url()).pathname.endsWith("/artifacts")) uploads++;
  });
  await picker.setInputFiles([
    { ...file, name: "new.txt", buffer: Buffer.from("Second original.") },
    { ...file, name: "invalid.txt", buffer: Buffer.from([0xff]) },
    { ...file, name: "later.txt" },
  ]);
  await expect(evidence).toContainText("Not uploaded");
  await button(page, "Upload evidence").click();
  await expect(page.getByText(/not complete UTF-8 text/)).toBeVisible();
  await expect(evidence.getByText("2 origins", { exact: true })).toBeVisible();
  await expect(evidence).toContainText(/2 selected .*Not uploaded/);
  await expect(evidence).not.toContainText("Check first upload result");
  await button(page, "Remove invalid.txt from selection").click();
  await expect(button(page, "Remove later.txt from selection")).toBeVisible();
  await expect(evidence).toContainText(/1 selected .*Not uploaded/);
  expect(uploads).toBe(1);
  await evidence.getByRole("button", { name: "Clear", exact: true }).click();
  expect(errors).toEqual([]);
});

test("history navigation retains citation, focus and pending files, then saves or discards only on request", async ({
  page,
  baseURL,
}) => {
  const errors = await signIn(page, baseURL);
  const title = "Draft training " + randomUUID();
  const marker = "Unsaved " + randomUUID();
  const saved = "Confirmed once " + randomUUID();
  const editor = page.locator("#case-note");
  await page.getByRole("link", { name: "Open Cases", exact: true }).click();
  const create = button(page, "New case");
  await create.click();
  await page.locator("#case-title").fill(title);
  await button(page, "Create case").click();
  await page.locator("#evidence-files").setInputFiles(file);
  const url = page.url();
  const length = await page.evaluate(() => history.length);
  await back(page);
  await button(page, "Stay").click();
  await expect(page).toHaveURL(url);
  await expect(page.getByText(file.name, { exact: true })).toBeVisible();
  await button(page, "Upload evidence").click();
  await expect(page.getByText("Evidence committed.", { exact: true })).toBeVisible();
  await page.getByLabel("Literal search").fill("Read here");
  await button(page, "Search").press("Enter");
  await page.getByRole("button", { name: /Open match 2$/ }).press("Enter");
  await editor.fill(marker);
  const citation = page.getByRole("region", { name: "Selected passage" });
  const bytes = "Bytes [11, 20)";
  await expect(citation).toContainText(bytes);
  const home = page.getByRole("navigation", { name: "Case source" }).getByRole("link", { name: "Home" });
  await home.click();
  await button(page, "Stay").click();
  await expect(editor).toBeFocused();
  await editor.evaluate((field: HTMLTextAreaElement) => field.setSelectionRange(1, 7));
  for (const step of ["native", "back", "repeat", "escape"]) {
    if (step === "native") {
      const move = page.goBack({waitUntil: "commit",timeout: 2500}).catch(()=>null);
      await expect(prompt(page)).toBeVisible();
      await move;
    } else await back(page);
    await expect(prompt(page)).toBeVisible();
    if (step === "repeat") await back(page);
    if (step === "escape") await page.keyboard.press("Escape");
    else await button(page, "Stay").press("Enter");
    await expect(page).toHaveURL(url);
    await expect(editor).toHaveValue(marker);
    await expect(editor).toBeFocused();
    await expect(citation).toContainText(bytes);
    expect(await editor.evaluate((field: HTMLTextAreaElement) => [field.selectionStart, field.selectionEnd])).toEqual([1, 7]);
    expect(await page.evaluate(() => history.length)).toBe(length);
    expect(await page.evaluate(() => JSON.stringify([history.state, location.href, sessionStorage, localStorage]))).not.toContain(marker);
  }

  await page.keyboard.press("Control+k");
  await page.getByRole("dialog", { name: "Workspace navigation" }).getByRole("button", { name: "Detection", exact: true }).click();
  await button(page, "Evidence and notes").click();
  await expect(editor).toHaveValue(marker);
  const caseId = new URL(url).searchParams.get("id");
  await page.route("**/api/v1/cases/" + caseId, route => route.abort("failed"), { times: 1 });
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(page.getByRole("alert").filter({ hasText: "access check was interrupted" })).toBeVisible();
  await expect(editor).toHaveCount(1);
  await expect(editor).toBeHidden();
  await button(page, "Retry").click();
  await expect(editor).toBeVisible();
  await expect(editor).toHaveValue(marker);

  let posts = 0;
  let attempts = 0;
  let resume!: () => void;
  const wait = new Promise<void>((resolve) => { resume = resolve; });
  await page.route("**/api/v1/cases/*/notes", async (route) => {
    if (route.request().method() !== "POST") return route.continue();
    attempts++;
    if (attempts === 1) {
      await wait;
      return route.fulfill({ status: 422, json: { code: "rejected" } });
    }
    posts++;
    return route.continue();
  });
  await editor.fill(saved);
  await back(page);
  await button(page, "Save and leave").click();
  try {
    await expect.poll(() => attempts).toBe(1);
    await back(page);
    await expect(prompt(page)).toBeVisible();
    await expect(button(page, "Save and leave")).toHaveCount(0);
    await expect(button(page, "Discard and leave")).toHaveCount(0);
    await button(page, "Stay").click();
    await expect(editor).toBeDisabled();
  } finally {
    resume();
  }
  await expect(editor).toBeEnabled();
  await expect(editor).toHaveValue(saved);
  await expect(page).toHaveURL(url);
  expect(posts).toBe(0);
  await back(page);
  await button(page, "Save and leave").click();
  await expect(create).toBeVisible();
  await page.evaluate(() => history.forward());
  await expect(page).toHaveURL(url);
  await expect(page.getByText(saved, { exact: true })).toHaveCount(1);
  await page.getByRole("button", { name: /^Reopen citation/ }).click();
  await expect(citation).toContainText(bytes);
  await editor.fill(marker);
  await back(page);
  await button(page, "Discard and leave").click();
  await expect(create).toBeVisible();
  await create.click();
  await page.locator("#case-title").fill(marker);
  await page.evaluate(() => history.forward());
  await button(page, "Stay").click();
  await expect(page.locator("#case-title")).toHaveValue(marker);
  await button(page, "Cancel").click();
  await expect(create).toBeVisible();
  // Use the actual browser Forward control after a canceled script traversal.
  await page.goForward({ waitUntil: "commit", timeout: 10000 });
  await expect(page).toHaveURL(url);
  await expect(page.getByText(saved, { exact: true })).toHaveCount(1);
  await page.getByRole("button", { name: /^Reopen citation/ }).click();
  await expect(editor).toHaveValue("");
  expect(posts).toBe(1);
  let dropped = 0;
  await page.route("**/api/v1/cases/*/notes", async route => {
    if(route.request().method() !== "POST") return route.fallback();
    const result = await route.fetch({maxRedirects:0});
    expect(result.ok()).toBe(true);
    dropped++;
    await route.abort("failed");
  });
  await editor.fill(marker);
  await button(page,"Save note").click();
  await expect(editor).toHaveJSProperty("readOnly",true);
  await button(page,"Check saved note").click();
  await expect(page.getByText(marker,{exact:true})).toHaveCount(1);
  await page.reload();
  await expect(page.getByText(marker, { exact: true })).toHaveCount(1);
  expect(dropped).toBe(1);
  expect(errors).toEqual([]);
});

test("legacy history keeps the editor through refresh cancellation and an unmarked multi-entry jump", async ({
  page,
  baseURL,
}) => {
  await page.addInitScript(() => Object.defineProperty(window, "navigation", { value: undefined }));
  const errors = await signIn(page, baseURL);
  await page.evaluate(() => {
    const state = { ...history.state };
    delete state.casePosition;
    history.replaceState(state, "");
  });
  await page.getByRole("link", { name: "Open Cases", exact: true }).click();
  await button(page, "New case").click();
  const library = page.url();
  await page.locator("#case-title").fill("Legacy training " + randomUUID());
  await button(page, "Create case").click();
  await page.locator("#evidence-files").setInputFiles(file);
  const url = page.url();
  const length = await page.evaluate(() => history.length);
  const warning = page.waitForEvent("dialog").then(async (dialog) => {
    await dialog.dismiss();
    return dialog.type();
  });
  await page.evaluate(() => location.reload());
  expect(await warning).toBe("beforeunload");
  await page.evaluate(() => history.go(-2));
  await button(page, "Stay").click();
  await expect(page).toHaveURL(url);
  expect(await page.evaluate(() => history.length)).toBe(length);
  await expect(page.getByText(file.name, { exact: true })).toBeVisible();
  await button(page, "Upload evidence").click();
  await expect(page.getByText("Evidence committed.", { exact: true })).toBeVisible();
  await page.locator("#evidence-files").setInputFiles(file);
  await page.evaluate(() => history.forward());
  await button(page, "Discard and leave").click();
  await expect(page.getByRole("button", { name: "New case", exact: true })).toBeVisible();
  await expect(page).toHaveURL(library);
  expect(errors).toEqual([]);
});

async function createTrainingDraft(page: Page, text: string) {
  await page.getByRole("link", { name: "Open Cases", exact: true }).click();
  await button(page, "New case").click();
  await page.locator("#case-title").fill("Late training " + randomUUID());
  await button(page, "Create case").click();
  await page.locator("#evidence-files").setInputFiles(file);
  await button(page, "Upload evidence").click();
  await expect(page.getByText("Evidence committed.", { exact: true })).toBeVisible();
  await page.getByLabel("Literal search").fill("Read here");
  await button(page, "Search").click();
  await page.getByRole("button", { name: /Open match 2$/ }).click();
  await page.locator("#case-note").fill(text);
}

test("Stay cancels a pending departure even when the original save later succeeds", async ({ page, baseURL }) => {
  const errors = await signIn(page, baseURL);
  const text = "Late reply " + randomUUID();
  await createTrainingDraft(page, text);
  const url = page.url();
  let posts = 0;
  let resume!: () => void;
  const wait = new Promise<void>((resolve) => { resume = resolve; });
  await page.route("**/api/v1/cases/*/notes", async (route) => {
    if (route.request().method() !== "POST") return route.continue();
    posts++;
    const response = await route.fetch({ maxRedirects: 0, maxRetries: 0 });
    await wait;
    await route.fulfill({ response });
  });
  try {
    await back(page);
    await button(page, "Save and leave").click();
    await expect.poll(() => posts).toBe(1);
    await back(page);
    await button(page, "Stay").click();
  } finally {
    resume();
  }
  await expect(page.getByText("Note saved.", { exact: true })).toBeVisible();
  await expect(page).toHaveURL(url);
  await page.reload();
  await expect(page.getByText(text, { exact: true })).toHaveCount(1);
  expect(posts).toBe(1);
  expect(errors).toEqual([]);
});

test("rejections remain editable and recovery rechecks the same operation before retry and after reload", async ({
  page,
  baseURL,
}) => {
  const errors = await signIn(page, baseURL);
  const text = "Receipt " + randomUUID();
  await createTrainingDraft(page, text);
  const editor = page.locator("#case-note");
  const keys: string[] = [];
  let reads = 0;
  await page.route("**/api/v1/cases/*/notes", async (route) => {
    if (route.request().method() !== "POST") return route.continue();
    keys.push(route.request().headers()["idempotency-key"]);
    if (keys.length <= 2)
      return route.fulfill({ status: keys.length === 1 ? 413 : 422, json: { code: "rejected" } });
    if (keys.length === 4) {
      const response = await route.fetch({ maxRedirects: 0, maxRetries: 0 });
      expect(response.ok()).toBe(true);
    }
    // Drop the first request before submission, then the reply after commit.
    await route.abort("failed");
  });
  await page.route("**/api/v1/cases/*/note-receipt", async (route) => {
    expect(route.request().method()).toBe("GET");
    expect(route.request().headers()["idempotency-key"]).toBe(keys[2]);
    reads++;
    if (reads === 1) return route.fulfill({ status: 422, json: { code: "rejected" } });
    if (reads === 4) {
      const response = await route.fetch({ maxRedirects: 0, maxRetries: 0 });
      const receipt = await response.json();
      expect(receipt.operation_note_id).toBeTruthy();
      return route.fulfill({ response, json: { ...receipt, operation_note_id: null } });
    }
    return route.continue();
  });
  for (const message of [/exceeds the storage/, /could not validate/]) {
    await button(page, "Save note").click();
    await expect(page.getByRole("alert").filter({ hasText: message })).toBeVisible();
    await expect(editor).toBeEditable();
    await expect(editor).toHaveValue(text);
  }
  await button(page, "Save note").click();
  await expect(page.getByRole("alert").filter({ hasText: "Save unconfirmed." })).toContainText("Select “Check saved note”");
  const check = button(page, "Check saved note");
  await check.click();
  await expect.poll(() => reads).toBe(1);
  await expect(check).toBeEnabled();
  await expect(editor).toHaveJSProperty("readOnly", true);
  await check.click();
  await button(page, "Retry same note").click();
  await check.click();
  await expect(page.getByRole("alert").filter({ hasText: "matching note exists without a confirmed operation" })).toBeVisible();
  await expect(page.getByRole("alert").filter({ hasText: "The list may be out of date" })).toContainText("Select “Check saved note”");
  await expect(editor).toHaveValue(text);
  await expect(editor).toHaveJSProperty("readOnly", true);
  expect(keys[2]).toBeTruthy();
  expect(keys[3]).toBe(keys[2]);
  expect(new Set(keys).size).toBe(3);
  // The reload intentionally abandons only in-memory text. Re-entering the
  // same operation must verify its receipt, never submit a fresh write.
  page.once("dialog", (dialog) => dialog.accept());
  await page.reload();
  await expect(page.getByText(text, { exact: true })).toHaveCount(1);
  await page.getByRole("button", { name: /^Reopen citation/ }).click();
  await editor.fill(text);
  await button(page, "Save note").click();
  await expect(page.getByText("Note saved.", { exact: true })).toBeVisible();
  await expect(page.getByText(text, { exact: true })).toHaveCount(1);
  expect(reads).toBe(5);
  expect(keys).toHaveLength(4);
  expect(errors).toEqual([]);
});

test("an absent operation after a competing save permits explicit review before a fresh save", async ({ page, baseURL }) => {
  const errors = await signIn(page, baseURL);
  const text = "My draft " + randomUUID();
  await createTrainingDraft(page, text);
  const keys: string[] = [];
  await page.route("**/api/v1/cases/*/notes", async (route) => {
    const request = route.request();
    if (request.method() !== "POST") return route.continue();
    keys.push(request.headers()["idempotency-key"]);
    if (keys.length === 1) {
      const other = await route.fetch({
        headers: { ...request.headers(), "idempotency-key": randomUUID() },
        postData: { ...request.postDataJSON(), text: "Other saved note" },
        maxRedirects: 0, maxRetries: 0,
      });
      expect(other.status()).toBe(201);
    }
    return route.continue();
  });
  await button(page, "Save note").click();
  await button(page, "Check saved note").click();
  await button(page, "Review current revision").click();
  const editor = page.locator("#case-note");
  await expect(editor).toBeEditable();
  await expect(editor).toHaveValue(text);
  expect(keys).toHaveLength(1);
  await button(page, "Save note").click();
  await expect(page.getByText("Note saved.", { exact: true })).toBeVisible();
  await expect(page.getByText(text, { exact: true })).toHaveCount(1);
  await expect(page.getByText("Other saved note", { exact: true })).toHaveCount(1);
  expect(new Set(keys).size).toBe(2);
  expect(errors).toEqual([]);
});

test("a confirmed save gates stale revisions until a complete case refresh succeeds", async ({ page, baseURL }) => {
  const errors = await signIn(page, baseURL);
  const text = "Refresh check " + randomUUID();
  await createTrainingDraft(page, text);
  let writes = 0;
  let failures = 0;
  await page.route((url) => url.origin === baseURL && /^\/api\/v1\/cases\/[^/]+\/notes$/.test(url.pathname), async (route) => {
    if (route.request().method() === "POST") writes++;
    if (writes && route.request().method() === "GET" && failures < 2) {
      failures++;
      return route.fulfill({ status: 503, json: {} });
    }
    return route.fallback();
  });
  await button(page, "Save note").click();
  const refresh = button(page, "Refresh case");
  for (const count of [1, 2]) {
    await expect.poll(() => failures).toBe(count);
    await expect(page.getByText(/Note saved\. Refresh this case/)).toBeVisible();
    await expect(refresh).toBeFocused();
    await expect(page.locator("#evidence-files")).toHaveCount(0);
    await expect(button(page, "Save note")).toHaveCount(0);
    await refresh.press("Enter");
  }
  await expect(page.getByText(text, { exact: true })).toHaveCount(1);
  await expect(page.locator("#evidence-files")).toBeAttached();
  expect(writes).toBe(1);
  expect(errors).toEqual([]);
});
