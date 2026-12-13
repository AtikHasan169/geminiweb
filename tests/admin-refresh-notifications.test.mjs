// Admin refresh flicker + browser-notification clarity:
// refresh must preserve DOM/scroll/tab/conversation/drafts/call
// (stable merges, coalesced loads, no blanking), and the
// notification button must show Enabled/Blocked/Default/
// Unsupported with help, request permission clearly, and raise
// a deduped system Notification for messages/calls only when
// the tab is hidden (own/read/Public-off excluded).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (...parts) => fs.readFileSync(path.join(root, ...parts), 'utf8');
const card = read('ui', 'src', 'components', 'DeviceGroupsAdminCard.tsx');
const devices = read('ui', 'src', 'components', 'DevicesAdminCard.tsx');

test('chat refresh: stable merges, coalesced, never blanks', () => {
  for (const label of [
    'stableListById', 'stableValue', 'sameJson',
    'loadAllInFlightRef', 'loadAllQueuedRef',
    'loadMessagesInFlightRef', 'messagesCacheRef',
    'composerSnapshotsRef', 'captureUiPosition', 'restoreUiPosition',
    'memberPickerRef', 'sectionRef',
    "loadAll(\n                { manual: true, reloadMessages: true })",
    'animate-spin', 'aria-busy={refreshing}',
    'Refresh failed — showing the previous data',
    'gemini_admin_chat_ui', 'gemini_admin_chat_drafts',
  ]) assert.ok(card.includes(label), label);
  // No blanking of lists/messages/draft on refresh or switch.
  assert.ok(!card.includes('setMessages([])'));
  assert.ok(!card.includes('setGroups(next)'));
  assert.ok(!card.includes('setDmConversations(convs)'));
  assert.ok(!card.includes('setLoading'));
  // Selected conversation preserved, incl. mid-call.
  assert.match(card, /callKeyRef\.current === `group:\$\{prev\}`/);
  assert.match(card, /callKeyRef\.current === `dm:\$\{prev\}`/);
  // Refresh requests are silent: one deduped failure banner,
  // not a stack of layout-shifting errors.
  assert.match(card, /request\('\/api\/admin\/device-groups', \{\}, \{ silent: true \}\)/);
  // Read POST only when something is actually unread.
  assert.match(card, /fetched\.some\(\(m\) => !m\.mine && !m\.read\)/);
  // Attachment/voice caches survive conversation switches.
  assert.ok(!card.includes('attachmentLoadingRef.current.clear()'));
});

test('devices refresh: stable list, error keeps previous list', () => {
  for (const label of [
    'stableDevices', 'sameDeviceJson',
    'loadDevicesInFlightRef', 'loadDevicesQueuedRef',
    'void loadDevices(true)', 'animate-spin',
    'prev === null ? [] : prev',
  ]) assert.ok(devices.includes(label), label);
  assert.ok(!devices.includes('setDevices([]);\n        setFeedback'));
  assert.ok(!devices.includes('setDevices(body.devices || [])'));
});

test('notification button: clear Enabled/Blocked/Default states', () => {
  for (const label of [
    'Enable notifications', 'Notifications enabled',
    'Notifications blocked', 'Notifications unavailable',
    'Asking browser…', 'currentNotificationPermission',
    'Notification.requestPermission()',
    'allow notifications for this',
    'browser/site settings',
    'system alert when this tab is hidden',
    'In-page popups still work',
    "navigator.permissions",
    "name: 'notifications' as PermissionName",
    'aria-pressed={notifyPermission === \'granted\'}',
  ]) assert.ok(card.includes(label), label);
  // Button is always visible, not only in the default state.
  assert.ok(!card.includes("notifyPermission === 'default' && ("));
});

test('system notifications: hidden-only, deduped, exclusions', () => {
  for (const label of [
    'showSystemNotification', 'seenSystemNotificationIdsRef',
    'systemNotificationsRef', 'closeSystemNotifications',
    "Notification.permission !== 'granted'",
    '!document.hidden', 'renotify: true',
    'requireInteraction', 'window.focus()',
    'openConversation(key)', 'scrollIntoView',
    'Incoming call —', 'call-${incoming.sessionId}',
    'fc-call-${key}', 'fc-chat-${key}',
    '{ systemNotification: false }',
  ]) assert.ok(card.includes(label), label);
  // Own + already-read live messages never popup/notify;
  // Public-off is excluded before the toast path.
  assert.match(card, /!own && !chat\.read && key/);
  assert.match(card, /key === 'public' && !publicEnabledRef\.current/);
  // Missed-sync summary is the single system alert; individual
  // latest toasts stay in-page only.
  assert.match(
    card,
    /showMessageToast\(chat, key, 10000, \{ systemNotification: false \}\)/);
});
