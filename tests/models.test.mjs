// Model catalog + resolution tests (offline).
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  CATALOG, THINKING_MODES, binaryModelFor, mergeLiveModels,
  normalizeThinkingMode, publicModel, resolveThinking, selectModel,
} from '../src/models.mjs';

test('catalog has the expected friendly ids', () => {
  const ids = CATALOG.map((m) => m.id);
  for (const id of [
    'gemini-3.6-flash', 'gemini-auto', 'gemini-3.5-flash-lite',
    'gemini-4-hydrogen', 'gemini-4-neon', 'gemini-4-carbon',
    'gemini-2.5-flash', 'gemini-3.0-flash', 'gemini-2.5-pro', 'gemini-3.0-pro',
    'gemini-everyday-help', 'gemini-deeper-analysis-neon',
    'gemini-code-and-complex-work-carbon',
  ]) assert.ok(ids.includes(id), `missing ${id}`);
  assert.equal(CATALOG.length, 13);
});

test('aliases resolve to their canonical model by design', () => {
  assert.equal(selectModel('gemini-2.5-flash').id, 'gemini-2.5-flash');
  assert.equal(selectModel('gemini-2.5-flash').upstreamModelId, 'fbb127bbb056c959');
  assert.equal(selectModel('gemini-3.0-flash').upstreamModelId, '56fdd199312815e2');
  assert.equal(selectModel('gemini-2.5-pro').upstreamModelId, 'e6fa609c3fa255c0');
  assert.equal(selectModel('gemini-3.0-pro').upstreamModelId, '95a4c0abcba24364');
  assert.equal(selectModel('gemini-2.5-flash').isAlias, true);
  assert.equal(selectModel('gemini-3.6-flash').isAlias, false);
});

test('presets pin to the right upstream models', () => {
  assert.equal(selectModel('gemini-everyday-help').upstreamModelId, '56fdd199312815e2');
  assert.equal(selectModel('gemini-deeper-analysis-neon').upstreamModelId, 'e6fa609c3fa255c0');
  assert.equal(selectModel('gemini-code-and-complex-work-carbon').upstreamModelId, '95a4c0abcba24364');
});

test('resolution: exact, alias, auto, unknown fallback', () => {
  assert.equal(selectModel('gemini-4-hydrogen').id, 'gemini-4-hydrogen');
  assert.equal(selectModel('hydrogen').id, 'gemini-4-hydrogen');
  assert.equal(selectModel('lite').id, 'gemini-3.5-flash-lite');
  assert.equal(selectModel('').id, 'gemini-auto');
  assert.equal(selectModel('auto').id, 'gemini-auto');
  assert.equal(selectModel(undefined).id, 'gemini-auto');
  assert.equal(selectModel('does-not-exist').id, 'gemini-3.6-flash');
  assert.equal(selectModel('GEMINI-4-NEON').id, 'gemini-4-neon');
  assert.equal(selectModel('gemini-4-hydrogen-thinking').id, 'gemini-4-hydrogen');
});

test('thinking mode normalisation', () => {
  assert.equal(normalizeThinkingMode('off'), 'off');
  assert.equal(normalizeThinkingMode('none'), 'off');
  assert.equal(normalizeThinkingMode(false), 'off');
  assert.equal(normalizeThinkingMode('high'), 'high');
  assert.equal(normalizeThinkingMode('deep'), 'high');
  assert.equal(normalizeThinkingMode('medium'), 'medium');
  assert.equal(normalizeThinkingMode('med'), 'medium');
  assert.equal(normalizeThinkingMode('low'), 'low');
  assert.equal(normalizeThinkingMode('minimal'), 'minimal');
  assert.equal(normalizeThinkingMode('auto'), 'auto');
  assert.equal(normalizeThinkingMode(undefined), 'auto');
  assert.equal(normalizeThinkingMode('weird'), 'auto');
});

test('resolveThinking: auto follows the original "naturally thinking" rule', () => {
  // Per geminiwebapi: auto -> high only when the name contains
  // thinking/reasoning/pro/neon/research/carbon/argon. Hydrogen's name has
  // none of those, so auto means off for it — same as the original.
  const hydrogen = selectModel('gemini-4-hydrogen');
  assert.deepEqual(resolveThinking(hydrogen, 'auto'), { mode: 'off', thinkingEnabled: false, wire: 1 });
  const neon = selectModel('gemini-4-neon');
  assert.deepEqual(resolveThinking(neon, 'auto'), { mode: 'high', thinkingEnabled: true, wire: 2 });
  const carbon = selectModel('gemini-4-carbon');
  assert.deepEqual(resolveThinking(carbon, 'auto'), { mode: 'high', thinkingEnabled: true, wire: 2 });
  const flash = selectModel('gemini-3.6-flash');
  assert.deepEqual(resolveThinking(flash, 'auto'), { mode: 'off', thinkingEnabled: false, wire: 1 });
  assert.deepEqual(resolveThinking(flash, 'high'), { mode: 'high', thinkingEnabled: true, wire: 2 });
  assert.deepEqual(resolveThinking(hydrogen, 'off'), { mode: 'off', thinkingEnabled: false, wire: 1 });
  assert.deepEqual(resolveThinking(flash, 'minimal'), { mode: 'minimal', thinkingEnabled: true, wire: 1 });
});

test('binaryModelFor: twin routing', () => {
  const hydrogen = selectModel('gemini-4-hydrogen');
  assert.deepEqual(binaryModelFor(hydrogen, 'medium'), { id: 'gemini-4-hydrogen-thinking-medium', reasoningEffort: 'medium' });
  assert.deepEqual(binaryModelFor(hydrogen, 'high'), { id: 'gemini-4-hydrogen-thinking', reasoningEffort: 'high' });
  assert.deepEqual(binaryModelFor(hydrogen, 'off'), { id: 'gemini-4-hydrogen', reasoningEffort: 'none' });
  assert.deepEqual(binaryModelFor(hydrogen, 'low'), { id: 'gemini-4-hydrogen', reasoningEffort: 'low' });
  // Twin only applied when the binary lists it.
  assert.deepEqual(
    binaryModelFor(hydrogen, 'high', ['gemini-4-hydrogen']),
    { id: 'gemini-4-hydrogen', reasoningEffort: 'high' },
  );
});

test('binaryModelFor: auto, aliases and picker pins translate to the canonical model the binary knows', () => {
  // The binary rejects the friendly names with "unknown model: gemini-auto".
  assert.deepEqual(binaryModelFor(selectModel('gemini-auto'), 'off'), { id: 'gemini-3.6-flash', reasoningEffort: 'none' });
  assert.deepEqual(binaryModelFor(selectModel('gemini-2.5-flash'), 'off'), { id: 'gemini-3.6-flash', reasoningEffort: 'none' });
  assert.deepEqual(binaryModelFor(selectModel('gemini-3.0-flash'), 'off'), { id: 'gemini-4-hydrogen', reasoningEffort: 'none' });
  assert.deepEqual(binaryModelFor(selectModel('gemini-2.5-pro'), 'off'), { id: 'gemini-4-neon', reasoningEffort: 'none' });
  assert.deepEqual(binaryModelFor(selectModel('gemini-3.0-pro'), 'off'), { id: 'gemini-4-carbon', reasoningEffort: 'none' });
  assert.deepEqual(binaryModelFor(selectModel('gemini-everyday-help'), 'off'), { id: 'gemini-4-hydrogen', reasoningEffort: 'none' });
  assert.deepEqual(binaryModelFor(selectModel('gemini-deeper-analysis-neon'), 'off'), { id: 'gemini-4-neon', reasoningEffort: 'none' });
  assert.deepEqual(binaryModelFor(selectModel('gemini-code-and-complex-work-carbon'), 'off'), { id: 'gemini-4-carbon', reasoningEffort: 'none' });
  // Canonical models pass through unchanged, and twins still route after translation.
  assert.deepEqual(binaryModelFor(selectModel('gemini-3.6-flash'), 'off'), { id: 'gemini-3.6-flash', reasoningEffort: 'none' });
  assert.deepEqual(binaryModelFor(selectModel('gemini-auto'), 'high'), { id: 'gemini-3.6-flash-thinking', reasoningEffort: 'high' });
  // Live-discovered models carry no hex id and pass through unchanged.
  const liveOnly = selectModel('gemini-video', [{ id: 'gemini-video' }]);
  assert.deepEqual(binaryModelFor(liveOnly, 'off'), { id: 'gemini-video', reasoningEffort: 'none' });
});

test('mergeLiveModels: ALL backend models shown, nothing hidden', () => {
  const merged = mergeLiveModels([
    'gemini-3.6-flash', 'gemini-3.6-flash-thinking', 'gemini-4-hydrogen',
    'gemini-4-hydrogen-thinking-medium', 'gemini-video', 'gemini-image',
    'gemini-canvas', 'gemini-music', 'gemini-deep-research',
  ]);
  assert.deepEqual(merged.map((m) => m.id), [
    'gemini-3.6-flash', 'gemini-3.6-flash-thinking', 'gemini-4-hydrogen',
    'gemini-4-hydrogen-thinking-medium', 'gemini-video', 'gemini-image',
    'gemini-canvas', 'gemini-music', 'gemini-deep-research',
  ]);
  assert.equal(merged[0].liveDiscovered, true);
  assert.equal(merged[0].displayName, 'gemini-3.6-flash');
  // Media/twin ids route to the binary exactly as listed.
  for (const id of ['gemini-video', 'gemini-image', 'gemini-canvas']) {
    const live = selectModel(id, [{ id }]);
    assert.equal(live.id, id);
    assert.deepEqual(binaryModelFor(live, 'off'), { id, reasoningEffort: 'none' });
  }
  const twin = selectModel('gemini-3.6-flash-thinking', [{ id: 'gemini-3.6-flash-thinking' }]);
  assert.deepEqual(binaryModelFor(twin, 'high'), { id: 'gemini-3.6-flash-thinking', reasoningEffort: 'high' });
  const catalog = mergeLiveModels([]);
  assert.equal(catalog.length, 13);
  assert.equal(catalog[0].id, 'gemini-3.6-flash');
});

test('publicModel drops internal aliases field', () => {
  const pub = publicModel(selectModel('gemini-4-hydrogen'));
  assert.equal(pub.aliases, undefined);
  assert.equal(pub.id, 'gemini-4-hydrogen');
  assert.equal(pub.protocols.includes('openai'), true);
});

test('thinking modes catalog', () => {
  assert.deepEqual(THINKING_MODES.map((m) => m.id), ['off', 'auto', 'minimal', 'low', 'medium', 'high']);
});
