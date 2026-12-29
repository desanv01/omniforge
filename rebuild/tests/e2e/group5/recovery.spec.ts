import { randomUUID } from "node:crypto";
import { lstat, readFile, realpath } from "node:fs/promises";
import { createConnection } from "node:net";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";

import { expect, type Page, test } from "../../../apps/web/node_modules/@playwright/test";

const button = (page: Page, name: string) => page.getByRole("button", { name, exact: true });

// The disposable harness may supply one fresh proof after enrollment.
// Accept only the local named pipe and a single multiprocessing send_bytes frame.
function fixtureProof(pipe: string): Promise<string> {
  if (process.platform !== "win32" || !/^\\\\\.\\pipe\\[A-Za-z0-9._-]{1,160}$/.test(pipe))
    throw new Error("Expected a local disposable proof pipe");
  return new Promise((resolveProof, reject) => {
    const socket = createConnection(pipe);
    let data = Buffer.alloc(0);
    const fail = () => {
      socket.destroy();
      reject(new Error("Disposable console proof unavailable"));
    };
    socket.setTimeout(10_000, fail);
    socket.on("error", fail);
    socket.on("end", fail);
    socket.on("data", chunk => {
      if (data.length + chunk.length > 20) return fail();
      data = Buffer.concat([data, chunk]);
      if (data.length < 20) return;
      const proof = data.subarray(4).toString("latin1");
      if (data.readInt32BE(0) !== 16 || !/^[A-Z2-7]{16}$/.test(proof)) return fail();
      data.fill(0);
      socket.destroy();
      resolveProof(proof);
    });
  });
}

// Keep synthetic values out of step labels, diagnostics and source assertions.
async function enter(page: Page, id: string, value: string) {
  await page.locator("#" + id).evaluate((input, text) => {
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
    if (!setter || !(input instanceof HTMLInputElement) || input.disabled) throw new Error("Input unavailable");
    setter.call(input, text);
    input.dispatchEvent(new Event("input", { bubbles: true }));
  }, value);
}

async function signIn(page: Page, password: string) {
  await enter(page, "password", password);
  await page.locator("#agree-terms").click();
  await page.locator('form button[type="submit"]').click();
  await page.waitForURL(/\/cases\/?$/);
}

async function access(page: Page, state: RegExp) {
  await button(page, "Access").click();
  await expect(page.locator("#workbench-access strong")).toHaveText(state);
}

async function issue(page: Page, password: string, replace: boolean) {
  await enter(page, "recovery-current", password);
  await button(page, replace ? "Replace factor" : "Enroll recovery").press("Enter");
  const hide = button(page, "Hide factor");
  await expect(hide).toBeFocused();
  const factor = await page.locator("#single-use-factor").innerText();
  if (!/^[A-Za-z0-9_-]{43}$/.test(factor)) throw new Error("Invalid factor shape");
  await hide.press("Enter");
  const cleared = await page.evaluate(value =>
    !document.body.textContent?.includes(value) && !location.href.includes(value) &&
    !JSON.stringify([sessionStorage, localStorage]).includes(value), factor);
  expect(cleared).toBe(true);
  await button(page, "Access").click();
  await access(page, /^enrolled$/i);
  return factor;
}

async function recover(page: Page, factor: string, proof: string, replacement: string, expected: number) {
  await button(page, "Recover local password").click();
  await enter(page, "reset-factor", factor);
  await enter(page, "reset-proof", proof);
  await enter(page, "reset-replacement", replacement);
  await enter(page, "reset-confirmation", replacement);
  const [response] = await Promise.all([
    page.waitForResponse(r => r.url().endsWith("/api/auth/recovery/reset")),
    button(page, "Reset password").press("Enter"),
  ]);
  expect(response.status()).toBe(expected);
  const clear = await page.evaluate(values => {
    const exposed = JSON.stringify([location.href, localStorage, sessionStorage, document.body.textContent]);
    return values.every(value => !exposed.includes(value)) &&
      Array.from(document.querySelectorAll<HTMLInputElement>('[id^="reset-"]')).every(el => !el.value);
  }, [factor, proof, replacement]);
  expect(clear).toBe(true);
}

test("local recovery checks enrollment, rotation, refusal and persistence", async ({ page, baseURL }) => {
  const root = process.env.OF_GROUP5_DIR;
  const password = process.env.OF_GROUP5_PASSWORD;
  const phase = process.env.OF_GROUP5_RECOVERY;
  const pipe = process.env.OF_GROUP5_PROOF_PIPE;
  if (!password || !baseURL || new URL(baseURL).hostname !== "127.0.0.1" || process.env.OF_DISPOSABLE_FIXTURE !== "yes" ||
      !root || !isAbsolute(root) || root.startsWith("\\\\") || resolve(root) === dirname(resolve(root)) ||
      !(await lstat(root)).isDirectory() || relative(resolve(root), await realpath(root)) !== "" ||
      (phase !== "initial" && phase !== "restart"))
    throw new Error("A disposable two-pass recovery fixture is required");
  let failures = 0;
  page.on("pageerror", () => failures++);
  const keys = new Set<string>();
  await page.route("**/*", async route => {
    const req = route.request();
    const url = new URL(req.url());
    if (url.origin !== baseURL || url.pathname.startsWith("/api/v1/ai/")) {
      failures++;
      return route.abort();
    }
    if (url.pathname.startsWith("/api/auth/recovery/")) {
      const headers = req.headers();
      if (url.search || (url.pathname.endsWith("/reset") === !!headers["x-omniforge-session"])) failures++;
      if (req.method() === "POST") {
        const key = headers["idempotency-key"];
        if (!key || keys.has(key) || headers["content-type"] !== "application/json") failures++;
        keys.add(key);
      }
    }
    return route.continue();
  });
  const mode = await (await page.request.get("/api/auth/status", { maxRedirects: 0 })).json();
  expect(mode).toMatchObject({ integrated: true, workbench: true, initialized: phase === "restart" });
  await page.goto("/login/");
  if (phase === "initial") {
    await page.waitForURL(/\/setup\/?$/);
    const setup = join(root, "setup-code.txt");
    if (!(await lstat(setup)).isFile()) throw new Error("Disposable setup code required");
    await enter(page, "setup-code", (await readFile(setup, "utf8")).trim());
    await enter(page, "password", password);
    await enter(page, "confirm", password);
    await page.locator('form button[type="submit"]').click();
    await page.waitForURL(/\/cases\/?$/);
    await access(page, /^unenrolled$/i);
  } else {
    await signIn(page, password);
    await access(page, /^enrolled$/i);
    await expect(page.getByText(/Recovery attempts remaining/)).toContainText("4 of 5");
  }
  const first = await issue(page, password, phase !== "initial");
  const second = await issue(page, password, true);
  expect(first === second).toBe(false);
  const loggedOut = await page.evaluate(async () => {
    const session = await (await fetch("/api/auth/session", { cache: "no-store", redirect: "error" })).json();
    return (await fetch("/api/auth/logout", {
      method: "POST", cache: "no-store", redirect: "error", headers: { "X-OmniForge-Session": session.session_id },
    })).ok;
  });
  expect(loggedOut).toBe(true);
  await page.goto("/login/");
  const replacement = process.env.OF_GROUP5_NEW_PASSWORD ?? randomUUID();
  await recover(page, first, "AAAAAAAAAAAAAAAA", replacement, 403);
  await expect(page.getByRole("alert").filter({ hasText: "Recovery could not be verified" })).toBeVisible();
  await button(page, "Back to sign in").click();
  if (phase === "restart" && pipe) {
    await test.step("reset with a fresh disposable console proof", async () => {
      await recover(page, second, await fixtureProof(pipe), replacement, 200);
      await expect(page.getByRole("status").filter({ hasText: "Password reset." })).toBeVisible();
      await signIn(page, replacement);
      await access(page, /^consumed$/i);
      await issue(page, replacement, false);
    });
  } else {
    await signIn(page, password);
    await access(page, /^enrolled$/i);
    await expect(page.getByText(/Recovery attempts remaining/)).toContainText("4 of 5");
  }
  expect(failures).toBe(0);
});
