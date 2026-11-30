import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { Signer, ec, num, shortString, stark } from 'starknet';
import { LeashSessionSigner, SESSION_MAGIC, invokeTransactionHash, transferCall, wrapSessionSignature } from '../src/index.js';
import { VECTOR, vectorDetails } from '../src/vector.js';

const calls = [transferCall(VECTOR.token, VECTOR.recipient, 120n)];

describe('LeashSessionSigner', () => {
  it('uses the same magic felt as SESSION_MAGIC in interfaces.cairo', () => {
    assert.equal(SESSION_MAGIC, '0x6c656173682d73657373696f6e');
    assert.equal(shortString.decodeShortString(SESSION_MAGIC), 'leash-session');
  });

  it('exposes the x-only Stark public key the account stores', async () => {
    const signer = new LeashSessionSigner(VECTOR.sessionSecret);
    const expected = num.toHex(ec.starkCurve.getStarkKey(VECTOR.sessionSecret));
    assert.equal(signer.publicKey, expected);
    assert.equal(await signer.getPubKey(), expected);
  });

  it('produces [magic, pubkey, r, s] over the v3 INVOKE hash', async () => {
    const signer = new LeashSessionSigner(VECTOR.sessionSecret);
    const details = vectorDetails();
    const sig = (await signer.signTransaction(calls, details)) as string[];
    assert.equal(sig.length, 4);
    assert.equal(sig[0], SESSION_MAGIC);
    assert.equal(sig[1], signer.publicKey);

    const txHash = invokeTransactionHash(calls, details);
    const parsed = new ec.starkCurve.Signature(BigInt(sig[2]!), BigInt(sig[3]!));
    assert.ok(ec.starkCurve.verify(parsed, txHash, stark.getFullPublicKey(VECTOR.sessionSecret)));
  });

  it('signs the same hash as the stock starknet.js Signer', async () => {
    // The inner (r, s) must be exactly what an ordinary account signer would produce, so the
    // hash the account sees in get_tx_info matches what we signed.
    const details = vectorDetails();
    const plain = stark.signatureToHexArray(
      await new Signer(VECTOR.sessionSecret).signTransaction(calls, details),
    );
    const session = (await new LeashSessionSigner(VECTOR.sessionSecret).signTransaction(
      calls,
      details,
    )) as string[];
    assert.deepEqual(session.slice(2), plain);
  });

  it('binds the signature to the nonce', async () => {
    const signer = new LeashSessionSigner(VECTOR.sessionSecret);
    const a = (await signer.signTransaction(calls, vectorDetails())) as string[];
    const b = (await signer.signTransaction(calls, { ...vectorDetails(), nonce: 2n })) as string[];
    assert.notDeepEqual(a.slice(2), b.slice(2));
  });

  it('refuses everything except INVOKE', async () => {
    const signer = new LeashSessionSigner(VECTOR.sessionSecret);
    await assert.rejects(signer.signMessage({} as never, VECTOR.account), /off-chain messages/);
    await assert.rejects(signer.signDeclareTransaction({} as never), /declare/);
    await assert.rejects(signer.signDeployAccountTransaction({} as never), /deploy_account/);
  });

  it('wrapSessionSignature accepts array-form signatures', () => {
    const wrapped = wrapSessionSignature('0x1', ['0x2', '0x3']);
    assert.deepEqual(wrapped, [SESSION_MAGIC, '0x1', '0x2', '0x3']);
  });
});
