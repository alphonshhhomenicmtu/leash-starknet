// Regenerates tests/fixtures/sdk_vector.txt from the SDK.
// Run after changing anything in src/policy.ts, src/signer.ts or src/vector.ts, then run both
// `npm test` (drift check) and `snforge test test_sdk_vector` (on-chain replay).

import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildVector, vectorFelts, verifyVector } from '../src/vector.js';

export const FIXTURE_PATH = resolve(
  dirname(fileURLToPath(import.meta.url)),
  '../../tests/fixtures/sdk_vector.txt',
);

const vector = await buildVector();
if (!verifyVector(vector)) throw new Error('vector signature does not verify');
mkdirSync(dirname(FIXTURE_PATH), { recursive: true });
writeFileSync(FIXTURE_PATH, `${vectorFelts(vector).join('\n')}\n`);
console.log(`wrote ${FIXTURE_PATH}`);
console.log(`tx hash   ${vector.txHash}`);
console.log(`signature ${vector.signature.join(' ')}`);
