// Reads vector files from vectors/trust in place, with the web verifier's own
// strict parser (duplicate member names refused, "__proto__" kept as data).
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseJsonBytes } from '../src/ward-verify.mjs';

export const VECTORS = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..', 'vectors', 'trust');

export function load(rel) {
  return parseJsonBytes(new Uint8Array(readFileSync(join(VECTORS, rel))));
}
