// Download + verify the gemini-web2api-go binary.
// Used by the Dockerfile at build time and as a runtime fallback (via
// src/binary.mjs). Exits non-zero on failure.
import { downloadBinary } from '../src/binary.mjs';

try {
  const result = await downloadBinary();
  console.log(`binary ready: ${result.path} (sha256 ${result.sha256.slice(0, 16)}…)`);
} catch (err) {
  console.error(`binary download failed: ${err.message}`);
  process.exit(1);
}
