import type { Condition, Rule } from "./api";

export type Edit = {
  group: number;
  before?: Condition;
  after?: Condition;
};

function same(a: Condition, b: Condition) {
  return a.field === b.field && a.op === b.op && a.value === b.value && a.case_sensitive === b.case_sensitive;
}

// Preserve the order of OR groups. Align unchanged AND clauses inside
// each group so a single insertion does not rename every later condition.
export function ruleChanges(baseline: Rule, candidate: Rule): Edit[] {
  const edits: Edit[] = [];
  for (let g = 0; g < Math.max(baseline.any.length, candidate.any.length); g++) {
    const left = baseline.any[g]?.all ?? [];
    const right = candidate.any[g]?.all ?? [];
    const group = g + 1;
    // At most 12 conditions per side. Unit substitution cost prefers a
    // single edit to a removal followed by an insertion.
    const cost = Array.from({ length: left.length + 1 }, () => new Array<number>(right.length + 1));
    for (let i = left.length; i >= 0; i--) {
      for (let j = right.length; j >= 0; j--) {
        if (i === left.length) cost[i][j] = right.length - j;
        else if (j === right.length) cost[i][j] = left.length - i;
        else if (same(left[i], right[j])) cost[i][j] = cost[i + 1][j + 1];
        else cost[i][j] = 1 + Math.min(cost[i + 1][j + 1], cost[i + 1][j], cost[i][j + 1]);
      }
    }
    let i = 0;
    let j = 0;
    while (i < left.length || j < right.length) {
      if (i < left.length && j < right.length && same(left[i], right[j])) {
        i++;
        j++;
      } else if (i < left.length && j < right.length && cost[i][j] === 1 + cost[i + 1][j + 1]) {
        edits.push({ group, before: left[i++], after: right[j++] });
      } else if (i < left.length && cost[i][j] === 1 + cost[i + 1][j]) {
        edits.push({ group, before: left[i++] });
      } else {
        edits.push({ group, after: right[j++] });
      }
    }
  }
  return edits;
}
