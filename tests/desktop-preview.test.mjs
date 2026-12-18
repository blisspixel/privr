// Run with node --test tests/desktop-preview.test.mjs. No browser, disk
// fixtures or cleanup commands are used by the sample state tests.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';

const html = readFileSync(new URL('../docs/desktop-preview.html', import.meta.url), 'utf8');
const source = html.match(/<script id="sample-model">([\s\S]*?)<\/script>/)[1];
const { Sample, UpdateSample, rows, total } = runInNewContext(source + '\n;({Sample,UpdateSample,rows,total})');
test('the update preview requires a check and makes no network requests', () => {
  const sample = new UpdateSample();
  sample.install();
  assert.equal(sample.version, '0.4.0');
  sample.check();
  assert.equal(sample.available, true);
  sample.install();
  sample.check();
  assert.equal(sample.version, '0.5.0');
  assert.equal(sample.available, false);
  assert.match(html, /default-src 'none'/);
  assert.doesNotMatch(html, /\b(fetch|XMLHttpRequest|localStorage|sessionStorage|indexedDB|WebSocket)\b/);
});

const temp = rows.findIndex(row => row[4] === 'temp');
const shaders = rows.findIndex(row => row[4] === 'thumbnail,shader');

test('a late Temp estimate cannot expand an existing selection', () => {
  const demo = new Sample();
  demo.select(temp, true);
  const review = demo.plan();
  assert.equal(review.items.some(item => item.id === temp), false);
  demo.tempReady = true;
  assert.deepEqual(demo.plan(), review);
  demo.select(temp, true);
  assert.equal(total(demo.plan().items, 'count') - total(review.items, 'count'), 375);
  assert.equal(demo.plan(false).items.length, 0);
  assert.equal(demo.plan(true, false).changes.length, 0);
});

test('stopping preserves unstarted work and never applies settings', () => {
  const demo = new Sample();
  const plan = demo.plan();
  const result = demo.finish(plan, 1, true, 1000);
  assert.equal(demo.polished, false);
  assert.equal(result.pending, plan.items.length - 1);
  assert.equal(result.count, plan.items[0].count);
  assert.equal(result.applied, 0);
  assert.equal(result.held, plan.changes.length);
  assert.equal(demo.undoUntil.size, 0);
  assert.deepEqual(demo.plan().items, plan.items.slice(1));
});

test('receipt balances with retained data and a repeat cannot double count', () => {
  const demo = new Sample();
  demo.lockShader = true;
  const approved = demo.plan();
  const result = demo.finish(approved, approved.items.length, false, 0);
  assert.equal(demo.polished, false);
  assert.equal(result.count + 1, total(approved.items, 'count'));
  assert.equal(result.mb + 2, total(approved.items, 'mb'));
  assert.equal(demo.files[shaders].count, 1);
  assert.equal(demo.plan().items.length, 0);
  demo.select(shaders, true);
  const retry = demo.finish(demo.plan(), 1, false, 1);
  assert.equal(retry.count, 0);
  assert.equal(retry.mb, 0);
  demo.undo(10);
  assert.equal(demo.off.size, 0);
  assert.equal(demo.files[shaders].count, 1);
  assert.equal(demo.files[0].count, 0);
});

test('each settings change expires independently, including a suspended timer', () => {
  const demo = new Sample();
  demo.fixes.delete(1);
  demo.finish(demo.plan(false), 0, false, 0);
  demo.fixes.add(1);
  demo.finish(demo.plan(false), 0, false, 60000);
  assert.equal(demo.undoUntil.size, 2);
  demo.undo(300000);
  assert.equal(demo.off.has(0), true);
  assert.equal(demo.off.has(1), false);
  assert.equal(demo.undoUntil.size, 0);
  demo.finish(demo.plan(false), 0, false, 400000);
  demo.expire(800000);
  assert.equal(demo.undoUntil.size, 0);
  assert.equal(demo.off.size, 2);
});

test('the clean shield follows completion and clears on undo', () => {
  const demo = new Sample();
  assert.equal(demo.polished, false);
  const plan = demo.plan();
  const receipt = demo.finish(plan, plan.items.length, false, 0);
  assert.equal(demo.polished, true);
  assert.equal(receipt.undone, false);
  assert.equal(receipt.count, 5547);
  assert.equal(receipt.mb, 1266);
  assert.equal(receipt.skipped, 0);
  assert.equal(demo.plan().items.length, 0);
  demo.undo(1);
  assert.equal(demo.receipt.undone, true);
  assert.equal(demo.polished, false);
  assert.equal(demo.plan().items.length, 0);
});
