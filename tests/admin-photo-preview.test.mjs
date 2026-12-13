// Admin photo messages: plain file card (Atik correction — the
// inline thumbnail auto-load/lightbox-in-bubble was cancelled).
// Nothing loads until View photo is tapped; View photo opens the
// full view, Download remains on the card and in the full view.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const card = fs.readFileSync(
  path.join(root, 'ui/src/components/DeviceGroupsAdminCard.tsx'), 'utf8');

test('photo bubble: View photo/Download file card, no inline thumbnail', () => {
  for (const label of [
    'View photo',
    'Retry photo',
    'Loading photo…',
    'Download photo',
    'void viewPhoto(message)',
    'void downloadAttachment(message)',
    'async function viewPhoto(message: ChatMessage)',
    'title={fileLine}',
  ]) assert.ok(card.includes(label), label);
  // No inline thumbnail / auto-load machinery remains.
  for (const gone of [
    'function PhotoPreview',
    '<PhotoPreview',
    'IntersectionObserver',
    'attachmentQueueRef',
    'attachmentQueuedIdsRef',
    'onVisible={() => loadAttachmentImage(message)}',
    'Open full photo',
    'aspect-[4/3]',
  ]) assert.ok(!card.includes(gone), gone);
  // Photo-message <img> is only the full view dialog; the other
  // <img> is the composer pending-file preview chip.
  assert.equal((card.match(/<img/g) || []).length, 2);
  assert.ok(card.includes('src={pendingPreviewUrl}'));
  assert.ok(card.includes('src={fullPhoto.url}'));
});

test('photo card: View photo loads on tap, full view + download remain', () => {
  for (const label of [
    'setFullPhoto({ message, url:',
    'role="dialog"',
    'aria-modal="true"',
    'Close full photo',
    "event.key === 'Escape'",
    'void downloadAttachment(fullPhoto.message)',
    'onError={() => handlePhotoImageError(fullPhoto.message)}',
    'convKeyOfMessage(message) || currentConvKeyRef.current',
  ]) assert.ok(card.includes(label), label);
});
