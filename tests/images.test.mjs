// Image handling + multipart parser tests (offline).
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  dataUriFor, detectMime, extractValidJson, isValidJson,
  normalizeImage, normalizeImages, parseMultipart,
} from '../src/images.mjs';

// 1x1 PNG (transparent), JPEG and WEBP magic bytes + tiny payloads.
const PNG_1X1 = Buffer.from(
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==',
  'base64',
);
const JPEG_MIN = Buffer.concat([
  Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01]),
  Buffer.alloc(64, 0),
]);
const WEBP_MIN = Buffer.concat([
  Buffer.from('RIFF', 'ascii'), Buffer.from([0x10, 0, 0, 0]), Buffer.from('WEBP', 'ascii'),
  Buffer.alloc(32, 0),
]);

test('detectMime by magic bytes', () => {
  assert.equal(detectMime(PNG_1X1), 'image/png');
  assert.equal(detectMime(JPEG_MIN), 'image/jpeg');
  assert.equal(detectMime(WEBP_MIN), 'image/webp');
  // Unknown bytes fall back to the declared type (geminiwebapi rule).
  assert.equal(detectMime(Buffer.from('hello')), 'image/jpeg');
  assert.equal(detectMime(Buffer.from('hello'), 'image/gif'), 'image/jpeg');
  assert.equal(detectMime(Buffer.from('hello'), 'image/png'), 'image/png');
});

test('normalizeImage: raw base64, data URI, object forms', async () => {
  const b64 = PNG_1X1.toString('base64');
  const a = await normalizeImage(b64);
  assert.equal(a.mime, 'image/png');
  assert.equal(a.base64, b64);
  assert.equal(a.bytes, PNG_1X1.length);

  const b = await normalizeImage(dataUriFor('image/png', b64));
  assert.equal(b.mime, 'image/png');

  const c = await normalizeImage({ data: b64, mime_type: 'image/png' });
  assert.equal(c.mime, 'image/png');

  const d = await normalizeImage({ base64: b64 });
  assert.equal(d.mime, 'image/png');

  const e = await normalizeImage(Buffer.from(PNG_1X1));
  assert.equal(e.mime, 'image/png');
});

test('normalizeImage rejects non-images and bad input', async () => {
  // Bare base64 of non-image bytes: mime falls back to jpeg (geminiwebapi).
  const hello = await normalizeImage('aGVsbG8=');
  assert.equal(hello.mime, 'image/jpeg');
  await assert.rejects(() => normalizeImage(''), /Empty base64 image payload at index 1/);
  await assert.rejects(() => normalizeImage({}), /Invalid image entry at index 1/);
  await assert.rejects(() => normalizeImage(42), /Invalid image entry at index 1/);
  await assert.rejects(
    () => normalizeImage('data:image/png;base64,!!!not-base64!!!'),
    /Invalid base64 image string at index 1/,
  );
});

test('normalizeImages enforces the total limit', async () => {
  const big = Buffer.concat([PNG_1X1, Buffer.alloc(21_000_000, 0)]);
  await assert.rejects(() => normalizeImages([big]), /exceeds/);
});

test('parseMultipart: fields + files', () => {
  const boundary = '----testboundary';
  const body = Buffer.concat([
    Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="prompt"\r\n\r\nhello world\r\n`),
    Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="model"\r\n\r\ngemini-3.6-flash\r\n`),
    Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="files"; filename="photo.png"\r\nContent-Type: image/png\r\n\r\n`),
    PNG_1X1,
    Buffer.from(`\r\n--${boundary}--\r\n`),
  ]);
  const { fields, files } = parseMultipart(body, `multipart/form-data; boundary=${boundary}`);
  assert.equal(fields.prompt, 'hello world');
  assert.equal(fields.model, 'gemini-3.6-flash');
  assert.equal(files.length, 1);
  assert.equal(files[0].name, 'files');
  assert.equal(files[0].filename, 'photo.png');
  assert.equal(files[0].mime, 'image/png');
  assert.deepEqual(files[0].buffer, PNG_1X1);
});

test('parseMultipart: repeated fields become arrays', () => {
  const boundary = 'b2';
  const body = Buffer.from(
    `--${boundary}\r\nContent-Disposition: form-data; name="images_base64"\r\n\r\nAAA\r\n` +
    `--${boundary}\r\nContent-Disposition: form-data; name="images_base64"\r\n\r\nBBB\r\n` +
    `--${boundary}--\r\n`,
  );
  const { fields } = parseMultipart(body, `multipart/form-data; boundary=${boundary}`);
  assert.deepEqual(fields.images_base64, ['AAA', 'BBB']);
});

test('extractValidJson finds balanced JSON inside prose', () => {
  assert.equal(extractValidJson('here is {"a": 1, "b": [2, 3]} done'), '{"a": 1, "b": [2, 3]}');
  assert.equal(extractValidJson('[{"x":1}]'), '[{"x":1}]');
  assert.equal(extractValidJson('```json\n{"a":1}\n```'), '{"a":1}');
  assert.equal(extractValidJson('no json here'), null);
  assert.equal(extractValidJson('{"unclosed": true'), null);
  assert.equal(isValidJson('{"a":1}'), true);
  assert.equal(isValidJson('{bad'), false);
});
