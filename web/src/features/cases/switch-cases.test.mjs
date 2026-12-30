import { readSwitchCases, switchMatches } from "./switch-cases.ts";
import assert from "node:assert/strict";
import test from "node:test";

const record = (id) => ({ id: String(id), updated_at: new Date(id * 1000).toISOString() });

for (const count of [0, 1, 16, 17, 20, 21, 499, 500, 501]) {
  test(`Switch searches up to 500 distinct authorized cases from ${count}`, async () => {
    const items = Array.from({ length: count }, (_, id) => record(id));
    const read = async () => ({ items: items.reverse().slice(0, 500), limited: count > 500 });
    const result = await readSwitchCases(read, () => true);
    assert.deepEqual(result.items, items.slice(0, 500));
    assert.equal(result.limited, count > 500);
  });
}

test("Switch distinguishes same-title cases by full ID and preserves Unicode search", () => {
  const first = "a1234567-0000-0000-0000-000000000001";
  const second = "a1234567-0000-0000-0000-000000000002";
  const title = "Café 東京";
  const matches = switchMatches(" " + second.toUpperCase() + " ");
  assert.equal(matches(title, first), false);
  assert.equal(matches(title, second), true);
  assert.equal(switchMatches("CAFE\u0301 東京")(title, first), true);
  assert.equal(switchMatches("東京")(title, second), true);
  assert.equal(switchMatches("  ")("Cases"), true);
});

test("Switch drops stale, duplicate and inconsistent snapshots", async () => {
  const read = async () => ({ items: [record(1)], limited: false });
  assert.equal(await readSwitchCases(read, () => false), undefined);
  for (const data of [
    { items: [record(1), record(1)], limited: false },
    { items: [], limited: true },
  ]) {
    await assert.rejects(
      readSwitchCases(
        async () => data,
        () => true,
      ),
      /Invalid case snapshot/,
    );
  }
});
