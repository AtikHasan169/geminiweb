// Admin photo messages: inline thumbnail in the bubble,
// lazy-but-visible auto-load, tap full view, filename/size
// below, download remains. No View-photo-only file card.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const card = fs.readFileSync(
  path.join(root, 'ui/src/components/DeviceGroupsAdminCard.tsx'), 'utf8');

test('photo bubble: inline thumbnail auto-loads when visible', () => {
  for (const label of [
    'function PhotoPreview',
    'IntersectionObserver',
    "rootMargin: '400px 0px'",
    'aspect-[4/3]',
    'Loading photo…',
    'Photo could not load',
    'Tap to retry',
    'object-contain',
    'loading="lazy"',
    'decoding="async"',
    'onVisible={() => loadAttachmentImage(message)}',
    'attachmentQueueRef',
    'attachmentActiveRef.current < 3',
    'attachmentQueuedIdsRef',
    '{ silent: true }',
  ]) assert.ok(card.includes(label), label);
  // No tap-to-load-only photo button remains.
  assert.ok(!card.includes('View photo'));
  assert.ok(!card.includes('Retry photo'));
});

test('photo bubble: tap full view, filename/size + download below', () => {
  for (const label of [
    'Open full photo',
    'Full view',
    'setFullPhoto({ message, url })',
    'role="dialog"',
    'aria-modal="true"',
    'Close full photo',
    "event.key === 'Escape'",
    'Download photo',
    'void downloadAttachment(message)',
    'void downloadAttachment(fullPhoto.message)',
    'const fileLine =',
    'title={fileLine}',
  ]) assert.ok(card.includes(label), label);
  // Filename/size line renders under the thumbnail, before caption.
  const thumb = card.indexOf('<PhotoPreview');
  const fileLine = card.indexOf('title={fileLine}');
  assert.ok(thumb > 0 && fileLine > thumb);
});

test('photo load: own-conversation path, cache survives switch', () => {
  assert.match(
    card,
    /convKeyOfMessage\(message\) \|\| currentConvKeyRef\.current/);
  // Loaded URL is cached, not revoked when conversation changes.
  assert.ok(!card.includes(
    'if (currentConvKeyRef.current !== key) {\n        URL.revokeObjectURL(url);'));
  assert.match(card, /handlePhotoImageError/);
});
