import { createHash } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";

import { expect, type Page, test } from "../../../apps/web/node_modules/@playwright/test";

const title = "Group One · release review";
const objective = "Check whether the retry completed after the second checkpoint.";
const phrase = "checkpoint reached";
const note = "The second checkpoint followed the retry.";
const log = "09:14 " + phrase + "\r\n09:15 café · 東京 → retry\r\n09:16 " + phrase + "\r\n";
const event = '{"time":"09:15","action":"retry","sequence":2}\r\n';
const start = Buffer.byteLength(log.slice(0, log.lastIndexOf(phrase)));
const end = start + Buffer.byteLength(phrase);
const interval = "[" + start + ", " + end + ")";
const file = { name: "review.txt", mimeType: "text/plain", buffer: Buffer.from(log) };
const jsonl = { name: "retry.jsonl", mimeType: "application/x-ndjson", buffer: Buffer.from(event) };
const root = process.env.OF_GROUP1_DIR!;
const packagePath = join(root, "package.json");
const sum = (value: string | Buffer) => createHash("sha256").update(value).digest("hex");
const button = (page: Page, name: string) => page.getByRole("button", { name, exact: true });
const cases = (page: Page) => page.getByRole("navigation", { name: "Case source" });
const item = (page: Page) => page.getByRole("link").filter({hasText: title});
const origins = (page: Page) => page.getByRole("region", {name:"Evidence"}).locator("summary");

test.beforeEach(async ({ page, baseURL }) => {
  const password = process.env.OF_GROUP1_PASSWORD;
  if (!password) throw new Error("Supply a disposable Group 1 owner password in memory.");
  await page.route("**/*", route => {
    const target = new URL(route.request().url());
    return target.origin === baseURL ? route.continue() : route.abort();
  });
  const status = await page.request.get("/api/auth/status", { maxRedirects: 0 });
  expect(status.ok()).toBe(true);
  const mode = await status.json();
  expect(mode.integrated).toBe(true);
  await page.goto("/login/");
  if (mode.initialized === false) {
    await page.waitForURL(/\/setup\/?$/);
    await page.locator("#setup-code").fill((await readFile(join(root,"setup-code.txt"), "utf8")).trim());
    await page.locator("#password").fill(password);
    await page.locator("#confirm").fill(password);
  } else {
    await page.locator("#password").fill(password);
    await page.locator("#agree-terms").click();
  }
  await page.locator('form button[type="submit"]').click();
  await page.waitForURL(/\/cases\/?$/);
  await expect(button(page, "New case")).toBeEnabled();
  expect(await page.evaluate(() => localStorage.getItem("artex_token") === null)).toBe(true);
});

async function history(page: Page) {
  await cases(page).getByText("Historical", {exact:true}).click();
  for (const label of ["Group One History", "Group One Linked"]) {
    await page.getByRole("link").filter({ hasText:label }).click();
    await expect(page).toHaveURL(/source=historical&id=\d+$/);
    await page.reload();
    await expect(page.getByRole("heading", { name:label,exact:true })).toBeVisible();
    await expect(page.getByText(label.endsWith("Linked") ? "Finding snapshot" : "Independent case", {exact:true})).toBeVisible();
    await expect(button(page, "Export original")).toBeEnabled();
    await expect(page.locator("#evidence-files")).toHaveCount(0);
    await page.getByRole("link", { name:"Historical cases",exact:true }).click();
  }
  await cases(page).getByText("New workspace", {exact:true}).click();
}

// Drop only the acknowledgement, after the real service accepted the write.
// On retry the UI must keep the same key even if the first operation committed.
async function loseReply(page:Page, routeURL:RegExp, action:string) {
  const keys:string[]=[];
  let status=0;
  await page.route(routeURL,async route=>{
    if(route.request().method()!=="POST")return route.fallback();
    keys.push(route.request().headers()["idempotency-key"]);
    if(keys.length>1)return route.fallback();
    const reply=await route.fetch({maxRedirects:0});
    status=reply.status();
    await reply.dispose();
    await route.abort("failed");
  });
  await button(page,action).click();
  await expect(page.getByText(/The write is unconfirmed/)).toBeVisible();
  expect(status).toBe(201);
  await button(page,action).click();
  await expect.poll(()=>keys.length).toBe(2);
  await page.unroute(routeURL);
  expect(Boolean(keys[0]) && keys[0]===keys[1]).toBe(true);
}

async function checkCitation(page:Page) {
  await expect(page.getByRole("heading",{name:title,exact:true})).toBeVisible();
  await expect(page.getByText(objective,{exact:true})).toBeVisible();
  await expect(origins(page)).toHaveCount(3);
  await expect(origins(page).filter({hasText:"review.txt"})).toHaveCount(2);
  await expect(page.getByText(note,{exact:true})).toBeVisible();
  await page.getByRole("button",{name:/^Reopen citation · review\.txt · .+ · revision \d+ · bytes \[/}).click();
  const selected=page.getByRole("region",{name:"Selected passage"});
  await expect(selected.locator("mark")).toHaveText(phrase);
  await expect(selected).toContainText("Bytes "+interval);
}

async function download(page:Page, name:string, path:string) {
  const [result] = await Promise.all([page.waitForEvent("download"), button(page,name).click()]);
  expect(await result.failure()).toBeNull();
  const bytes=await readFile(await result.path());
  // Never replace an earlier run's package or report.
  await writeFile(path,bytes,{flag:"wx"});
  return bytes;
}

test("group1 create",async ({page})=>{
  await history(page);
  await button(page,"New case").click();
  await page.getByLabel("Title",{exact:true}).fill(title);
  await page.getByLabel("Objective",{exact:true}).fill(objective);
  await loseReply(page,/\/api\/v1\/cases$/, "Create case");
  await expect(page).toHaveURL(/source=core&id=[a-f0-9-]+$/);
  const picker=page.getByLabel("Choose evidence files");
  await picker.setInputFiles(file);
  await loseReply(page,/\/api\/v1\/cases\/[a-f0-9-]+\/artifacts\?expected_revision=\d+$/, "Upload evidence");
  await expect(origins(page)).toHaveCount(1);
  await expect(picker).toBeEnabled();
  await picker.setInputFiles([jsonl,file]);
  await button(page,"Upload evidence").click();
  await expect(origins(page).filter({hasText:"committed"})).toHaveCount(3);
  await page.getByLabel("Literal search").fill(phrase);
  await button(page,"Search").click();
  await expect(page.getByText(/4 of 4 matches/)).toBeVisible();
  await page.getByRole("button",{name:/Open match 2$/}).click();
  const selected=page.getByRole("region",{name:"Selected passage"});
  await expect(selected.locator("mark")).toHaveText(phrase);
  await expect(selected).toContainText("Bytes "+interval);
  await selected.getByText("Citation details",{exact:true}).click();
  const origin=(await selected.getByText(/^Association /).innerText()).split(" ")[1];
  await page.getByLabel("Note text",{exact:true}).fill(note);
  await button(page,"Save note").click();
  await expect(page.getByText("Note saved.",{exact:true})).toBeVisible();
  await page.reload();
  await checkCitation(page);
  const report=await download(page,"Download report",join(root,"report.md"));
  expect(report.toString("utf8")).toContain(note);
  expect(report.toString("utf8")).toContain("Origin "+origin+", bytes "+interval);
  const data=JSON.parse((await download(page,"Download package",packagePath)).toString("utf8"));
  const saved=data.metadata.snapshot;
  expect(saved.case).toMatchObject({title,objective,revision:5});
  expect(saved.origins).toHaveLength(3);
  expect(new Set(saved.origins.map((a:{source_id:string})=>a.source_id)).size).toBe(3);
  expect(new Set(saved.origins.map((a:{id:string})=>a.id)).size).toBe(3);
  expect(saved.notes).toHaveLength(1);
  expect(saved.notes[0]).toMatchObject({association_id:origin,sha256:sum(log),passage_sha256:sum(phrase),
    text:note,status:"unverified",start_byte:start,end_byte:end});
  expect(data.originals).toEqual({[sum(log)]:file.buffer.toString("base64"),[sum(event)]:jsonl.buffer.toString("base64")});
  await page.getByRole("link",{name:"All workspace cases"}).click();
  await expect(item(page)).toHaveCount(1);
});

test("group1 restart",async ({page})=>{
  await expect(item(page)).toHaveCount(1);
  await item(page).click();
  await checkCitation(page);
  const saved=JSON.parse(await readFile(packagePath,"utf8")).metadata.snapshot;
  expect(new URL(page.url()).searchParams.get("id")).toBe(saved.case.id);
  await page.getByText("Citation details",{exact:true}).click();
  await expect(page.getByRole("region",{name:"Selected passage"})).toContainText(saved.notes[0].association_id);
});

test("group1 draft stays with the original after a failed reread", async ({page})=>{
  await item(page).click();
  await page.getByLabel("Literal search").fill(phrase);
  await button(page,"Search").click();
  const open = (n:number)=>page.getByRole("button",{name:new RegExp("Open match "+n+"$")}).click();
  await open(2);
  const draft="Only for the original second occurrence";
  // A restored textarea has text content inside the wrapping label. Its
  // accessible name stays constant even when that DOM text changes.
  const input=page.getByRole("textbox",{name:"Note text",exact:true});
  await input.fill(draft);
  const ranges=/\/api\/v1\/artifacts\/[^/]+\/ranges\?/;
  await page.route(ranges,r=>r.fulfill({status:503,json:{code:"unavailable"}}),{times:1});
  await open(2);
  const held=page.getByRole("region",{name:"Unresolved draft"});
  await expect(held).toContainText(draft);
  await open(4); // Same bytes and half-open range, different association.
  await expect(page.getByText(/Save or discard the current draft/)).toBeVisible();
  await expect(input).toHaveCount(0);
  await expect(button(page,"Save note")).toHaveCount(0);
  await button(page,"Retry original citation").click();
  await expect(input).toHaveValue(draft);
  await open(1); // Same association, different range.
  await expect(page.getByText(/Save or discard the current draft/)).toBeVisible();
  await button(page,"Discard draft").click();
  await open(4);
  await expect(input).toHaveValue("");
  await expect(button(page,"Save note")).toBeDisabled();
});

test("group1 session binds workspace and historical requests to the discovered generation",async ({page})=>{
  const discovery=await page.request.get("/api/auth/session",{maxRedirects:0});
  expect(discovery.ok()).toBe(true);
  const {session_id}=await discovery.json();
  expect(typeof session_id==="string" && session_id.length>0).toBe(true);
  const mismatches:string[]=[];
  const seen=new Set<string>();
  page.on("request",req=>{
    const path=new URL(req.url()).pathname;
    const value=req.headers()["x-omniforge-session"];
    if(path==="/api/auth/session" && value!==undefined)mismatches.push("discovery");
    if(path.startsWith("/api/v1/") || path.startsWith("/api/defensive/cases")){
      seen.add(path);
      if(value!==session_id)mismatches.push(path);
    }
  });
  await history(page);
  await expect(button(page,"New case")).toBeEnabled();
  expect(seen.has("/api/defensive/cases") && seen.has("/api/v1/cases")).toBe(true);
  expect(mismatches).toEqual([]);
});

for(const status of [401,403]){
  test("group1 session retires the page on "+status+" authentication loss",async ({page})=>{
    await page.evaluate(()=>{
      window.addEventListener("omniforge:auth-lost",()=>sessionStorage.setItem("test.retired","true"),{once:true});
    });
    await page.route("**/api/auth/session",r=>r.fulfill({status:401,json:{}}));
    await page.route("**/api/v1/capabilities",r=>r.fulfill({status,json:{
      code:status===403?"pairing_mismatch":"authentication_required",
    }}),{times:1});
    await button(page,"Refresh library").click();
    await page.waitForURL(/\/login\/?$/);
    expect(await page.evaluate(()=>sessionStorage.getItem("test.retired"))).toBe("true");
    await expect(button(page,"New case")).toHaveCount(0);
  });
}

test("group1 identifiers preserve nonzero canonical package IDs without UUID version restrictions",async ({page})=>{
  const id="00000000-0000-0000-0000-000000000001";
  const row={id,title:"Preserved package identity",objective:"",revision:1,
    created_at:"2026-12-19T00:00:00Z",updated_at:"2026-12-19T00:00:00Z"};
  await page.route("**/api/v1/cases?*",r=>r.fulfill({json:{items:[row],next_cursor:null}}));
  await page.route("**/api/v1/cases/"+id,r=>r.fulfill({json:row}));
  await page.route("**/api/v1/cases/"+id+"/artifacts?*",r=>r.fulfill({json:{items:[],next_cursor:null}}));
  await page.route("**/api/v1/cases/"+id+"/notes",r=>r.fulfill({json:{items:[]}}));
  await button(page,"Refresh library").click();
  await page.getByRole("link").filter({hasText:row.title}).click();
  await expect(page.getByRole("heading",{name:row.title})).toBeVisible();
  await page.reload();
  await expect(page.getByRole("heading",{name:row.title})).toBeVisible();
  for(const invalid of [id.slice(0,-1)+"0",id.slice(0,-1)+"A",id.replaceAll("-","")]){
    await page.goto("/cases/?source=core&id="+invalid);
    await expect(page.getByText(/Invalid case link/)).toBeVisible();
  }
});

test("group1 restore",async ({page})=>{
  const bytes=await readFile(packagePath);
  const saved=JSON.parse(bytes.toString("utf8")).metadata.snapshot;
  const damaged=Buffer.from(bytes);
  const offset=damaged.indexOf(file.buffer.toString("base64"));
  expect(offset).toBeGreaterThan(0);
  damaged[offset]=damaged[offset]===65?66:65;
  await expect(page.getByText("No cases in this workspace")).toBeVisible();
  await button(page,"Restore package").click();
  const input=page.getByLabel("Case package",{exact:true});
  await input.setInputFiles({name:"damaged.json",mimeType:"application/json",buffer:damaged});
  await button(page,"Preview package").click();
  await expect(page.getByRole("alert").filter({hasText:/incomplete, changed or unsupported/})).toBeVisible();
  await expect(button(page,"Restore case")).toHaveCount(0);
  await page.reload();
  await expect(page.getByText("No cases in this workspace")).toBeVisible();
  for(let attempt=0;attempt<2;attempt++){
    await button(page,"Restore package").click();
    await input.setInputFiles(packagePath);
    await button(page,"Preview package").click();
    await expect(page.getByText("SHA-256 "+sum(bytes),{exact:true})).toBeVisible();
    await expect(button(page,"Restore case")).toBeDisabled();
    await page.getByRole("checkbox",{name:/I confirm this is the intended/}).check();
    await button(page,"Restore case").click();
    await checkCitation(page);
    expect(new URL(page.url()).searchParams.get("id")).toBe(saved.case.id);
    await page.getByText("Citation details",{exact:true}).click();
    await expect(page.getByRole("region",{name:"Selected passage"})).toContainText(saved.notes[0].association_id);
    await page.getByRole("link",{name:"All workspace cases"}).click();
    await expect(item(page)).toHaveCount(1);
  }
});
