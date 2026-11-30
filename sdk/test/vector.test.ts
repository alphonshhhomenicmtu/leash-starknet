import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { buildVector, vectorFelts, verifyVector } from '../src/vector.js';

const fixture = fileURLToPath(new URL('../../tests/fixtures/sdk_vector.txt', import.meta.url));

describe('cross-implementation vector', () => {
  it('verifies with the Stark curve', async () => {
    assert.ok(verifyVector(await buildVector()));
  });

  it('is deterministic', async () => {
    const [a, b] = await Promise.all([buildVector(), buildVector()]);
    assert.deepEqual(a.signature, b.signature);
    assert.equal(a.txHash, b.txHash);
  });

  it('matches the fixture snforge replays (run `npm run vector` if this fails)', async () => {
    const onDisk = readFileSync(fixture, 'utf8').trim().split('\n');
    assert.deepEqual(onDisk, vectorFelts(await buildVector()));
  });

  it('puts the execute calldata in Array<Call> Serde order', async () => {
    const v = await buildVector();
    // [n_calls, to, selector, calldata_len, recipient, low, high]
    assert.equal(v.executeCalldata.length, 7);
    assert.equal(v.executeCalldata[0], '0x1');
    assert.equal(v.executeCalldata[3], '0x3');
  });
});
