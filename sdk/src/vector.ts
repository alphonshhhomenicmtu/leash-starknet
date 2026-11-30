// Deterministic cross-implementation test vector.
//
// The SDK builds a real v3 INVOKE for a session transfer, hashes it, and signs it with a fixed
// test key (RFC 6979 nonces, so the output never changes). `scripts/write_vector.ts` writes the
// result to tests/fixtures/sdk_vector.txt, and tests/test_sdk_vector.cairo deserializes that file
// with snforge's `FileParser` and replays it against the real contract.
//
// The keys below are public test constants that also appear in tests/utils.cairo. They protect
// nothing and must never be reused on a live network.

import {
  type Call,
  type V3InvocationsSignerDetails,
  constants,
  ec,
  num,
  stark,
  transaction,
} from 'starknet';
import { type SessionPolicy, addSessionCall, encodeAddSession, splitU256, transferCall } from './policy.js';
import { LeashSessionSigner, invokeTransactionHash } from './signer.js';

export const VECTOR = {
  /** Same as SESSION_SECRET in tests/utils.cairo. Test-only. */
  sessionSecret: '0x7654321',
  account: '0x1ea5',
  token: '0x70ce',
  recipient: '0x5eed',
  expiry: 1_800_003_600n,
  budget: 500n,
  amount: 120n,
  nonce: 1n,
} as const;

export interface SdkVector {
  sessionPublicKey: string;
  policy: SessionPolicy;
  calls: Call[];
  details: V3InvocationsSignerDetails;
  txHash: string;
  signature: string[];
  executeCalldata: string[];
  addSessionCalldata: string[];
}

export function vectorDetails(): V3InvocationsSignerDetails {
  return {
    walletAddress: VECTOR.account,
    chainId: constants.StarknetChainId.SN_SEPOLIA,
    cairoVersion: '1',
    version: '0x3',
    nonce: VECTOR.nonce,
    resourceBounds: {
      l1_gas: { max_amount: 0n, max_price_per_unit: 0n },
      l2_gas: { max_amount: 2_000_000n, max_price_per_unit: 10_000_000_000n },
      l1_data_gas: { max_amount: 1_000n, max_price_per_unit: 1_000_000_000n },
    },
    tip: 0n,
    paymasterData: [],
    accountDeploymentData: [],
    nonceDataAvailabilityMode: 'L1',
    feeDataAvailabilityMode: 'L1',
  };
}

export async function buildVector(): Promise<SdkVector> {
  const signer = new LeashSessionSigner(VECTOR.sessionSecret);
  const sessionPublicKey = signer.publicKey;
  const policy: SessionPolicy = {
    sessionKey: sessionPublicKey,
    expiry: VECTOR.expiry,
    allowed: [{ to: VECTOR.token, selector: 'transfer' }],
    budgets: [{ token: VECTOR.token, maxAmount: VECTOR.budget }],
  };
  const calls = [transferCall(VECTOR.token, VECTOR.recipient, VECTOR.amount)];
  const details = vectorDetails();
  const signature = (await signer.signTransaction(calls, details)) as string[];
  return {
    sessionPublicKey,
    policy,
    calls,
    details,
    txHash: invokeTransactionHash(calls, details),
    signature,
    executeCalldata: transaction.getExecuteCalldata(calls, '1').map((v) => num.toHex(v)),
    addSessionCalldata: addSessionCall(VECTOR.account, policy).calldata as string[],
  };
}

/** Verifies the inner (r, s) against the hash with the curve, independent of the account. */
export function verifyVector(v: SdkVector): boolean {
  const [, pubkey, r, s] = v.signature;
  // starkCurve.verify wants the full curve point; the account only stores its x coordinate,
  // so derive the point from the test secret and check the x coordinate separately.
  if (num.toHex(pubkey!) !== num.toHex(ec.starkCurve.getStarkKey(VECTOR.sessionSecret))) {
    return false;
  }
  const sig = new ec.starkCurve.Signature(num.toBigInt(r!), num.toBigInt(s!));
  return ec.starkCurve.verify(sig, v.txHash, stark.getFullPublicKey(VECTOR.sessionSecret));
}

/**
 * Felts in the Serde order of `SdkVector` in tests/test_sdk_vector.cairo:
 * session_pubkey, expiry, budget (u256), tx_hash, signature (Array), calls (Array<Call>),
 * add_session_calldata (Array), expected_spend (u256).
 */
export function vectorFelts(v: SdkVector): string[] {
  const arr = (xs: string[]): string[] => [num.toHex(xs.length), ...xs];
  return [
    v.sessionPublicKey,
    num.toHex(VECTOR.expiry),
    ...splitU256(VECTOR.budget),
    v.txHash,
    ...arr(v.signature),
    ...v.executeCalldata,
    ...arr(encodeAddSession(v.policy)),
    ...splitU256(VECTOR.amount),
  ].map((x) => num.toHex(x));
}
