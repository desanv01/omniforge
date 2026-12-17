import { test, expect } from '../../../apps/web/node_modules/@playwright/test';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { checkedRelationReport, createRelationsViewClient } from '../../../apps/web/src/evidence-relations-model';
import type { RelationViewContext } from '../../../apps/web/src/evidence-relations-model';

type WireCase = { raw: string; context: RelationViewContext; authorizedReportSha256: string };

function fixture(): Record<'complete' | 'capped' | 'hidden' | 'wideRevision', WireCase> {
  const path = resolve(dirname(test.info().file), '../../fixtures/investigation/graph-view-wire.json');
  return JSON.parse(readFileSync(path, 'utf8'));
}

function load(wire: WireCase, context = wire.context, raw = wire.raw) {
  return createRelationsViewClient({
    current: () => context,
    subscribe: () => () => {},
    select: async () => raw,
  }).load();
}

test('actual authorized traversal bytes load through the relations view', async () => {
  const wire = fixture();
  for (const [input, status, steps, reasons] of [
    [wire.complete, 'complete', 2, []],
    [wire.capped, 'incomplete', 1, ['radius_limit']],
    [wire.hidden, 'complete_empty', 0, []],
  ] as const) {
    expect(createHash('sha256').update(input.raw, 'utf8').digest('hex')).toBe(input.context.reportSha256);
    const result = await load(input);
    expect(result.status).toBe('ready');
    if (result.status !== 'ready') throw Error('Authorized fixture refused by the relations model');
    expect(result.context).toEqual(input.context);
    expect(result.report).toMatchObject({
      status, limit_reasons: reasons, truth: 'unknown', coverage: 'eligible_visible_supplied_relations_only',
    });
    expect(result.report.visits[0].node).toEqual({ kind: 'case', identity: input.context.caseId });
    expect(result.report.steps).toHaveLength(steps);
    if (steps) expect(Object.isFrozen(result.report.steps[0].citations[0])).toBe(true);
  }
  const complete = checkedRelationReport(JSON.parse(wire.complete.raw));
  expect(complete.steps.map(({ mode, truth, citations }) => [mode, truth, citations.length]))
    .toEqual([['declared', 'unknown', 1], ['inferred', 'unknown', 1]]);
});

test('view pins bind the raw payload, selected graph and visible case', async () => {
  const { complete } = fixture();
  expect(complete.authorizedReportSha256).not.toEqual(complete.context.reportSha256);
  expect(await load(complete, { ...complete.context, reportSha256: complete.authorizedReportSha256 }))
    .toEqual({ status: 'stale' });
  expect(await load(complete, complete.context, complete.raw + '\n')).toEqual({ status: 'stale' });
  for (const pins of [
    { caseId: '00000000-0000-0000-0000-000000000002' },
    { visibilitySha256: '0'.repeat(64) },
    { selectionSha256: '0'.repeat(64) },
    { accessRevision: 2 },
  ]) {
    expect(await load(complete, { ...complete.context, ...pins })).toEqual({ status: 'invalid' });
  }
});

test('a real backend revision above the safe integer limit is refused by the view', async () => {
  const { wideRevision } = fixture();
  expect(JSON.parse(wideRevision.raw).steps[0].revision).toBe(2 ** 53);
  expect(await load(wideRevision)).toEqual({ status: 'invalid' });
});
