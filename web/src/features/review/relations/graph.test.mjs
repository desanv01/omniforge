import { options, safeNumbers, validateGraph } from "./graph.ts";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";

const digest = (value) => createHash("sha256").update(value).digest("hex");
const scope = {
  selection_id: crypto.randomUUID(),
  root: crypto.randomUUID(),
  radius: 1,
  predicate: null,
  status: null,
};
const node = {
  id: scope.root,
  label: "Handbook",
  kind: "link",
  text: "café",
  pin: {
    id: crypto.randomUUID(),
    kind: "link",
    side: "page",
    start_byte: 10,
    end_byte: 15,
    passage_sha256: digest("café"),
  },
};
function result(overrides = {}) {
  const payload = JSON.stringify({
    schema_version: 1,
    query: scope,
    nodes: [node],
    edges: [],
    partial: false,
    reasons: [],
    ...overrides,
  });
  return { payload, reportSha256: digest(payload), report_sha256: digest("authorized context") };
}
test("initial and refreshed selections require a visible endpoint for every node", () => {
  const selection = { id: scope.selection_id, label: "Training", node_ids: [scope.root], edge_ids: [], head_ids: [] };
  const catalog = { nodes: [node], selections: [selection] };
  assert.equal(options.safeParse(catalog).success, true);
  assert.equal(options.safeParse({ ...catalog, nodes: [] }).success, false);
  assert.equal(
    options.safeParse({ ...catalog, selections: [{ ...selection, head_ids: [crypto.randomUUID()] }] }).success,
    false,
  );
  assert.equal(options.safeParse(undefined).success, false);
});
test("scoped projections validate both pins and the exact supplied bytes", async () => {
  const value = result();
  const checked = await validateGraph(value, value, scope, [node]);
  assert.equal(checked.graph.nodes[0].text, "café");
  await assert.rejects(validateGraph(value, { ...value, report_sha256: digest("other") }, scope, [node]));
  await assert.rejects(validateGraph(value, value, scope, []));
  const corrupt = result({ nodes: [{ ...node, text: "wrong" }] });
  await assert.rejects(validateGraph(corrupt, corrupt, scope, [node]));
});
test("unsafe numeric forms cannot enter a graph through JSON rounding", () => {
  assert.equal(safeNumbers('{"x":9007199254740991,"name":"-1.1"}'), true);
  for (const value of ["-1", "0.1", "9007199254740992", "9007199254740991.01", "1e3"])
    assert.equal(safeNumbers(`{"x":${value}}`), false);
});
test("single declaration may omit an unrelated root but must match the exact visible declaration", async () => {
  const root = { ...node, id: crypto.randomUUID() };
  const query = { ...scope, root: root.id, edge_id: crypto.randomUUID() };
  const entry = {
    source: node.id,
    target: null,
    selection_id: scope.selection_id,
    id: query.edge_id,
    status: "unresolved",
    reason: "Training",
    provenance: "declared",
    predicate: "references",
    revision: 2,
    previous_id: null,
    valid_from: null,
    valid_until: null,
    citations: [{ id: node.id, stance: "support" }],
  };
  const value = result({ query, edges: [entry] });
  const verified = await validateGraph(value, value, query, [node, root]);
  assert.equal(verified.graph.edges[0].id, query.edge_id);
  const wrong = result({ query, edges: [{ ...entry, id: crypto.randomUUID() }] });
  await assert.rejects(validateGraph(wrong, wrong, query, [node, root]));
  const extra = result({ query, edges: [entry], nodes: [node, root] });
  await assert.rejects(validateGraph(extra, extra, query, [node, root]));
});
