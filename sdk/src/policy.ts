// Calldata encoding and a local mirror of the policy in src/session.cairo.
//
// Everything here must stay byte-for-byte compatible with the Cairo side:
// - `encodeAddSession` follows the Serde layout of
//   `add_session(felt252, u64, Array<AllowedCall>, Array<TokenBudget>)`.
// - `spendAmount` mirrors `spend_amount` (same selectors, same length rules, same errors).
// - `preflight` mirrors `check_session_calls` so an agent can refuse a call locally instead of
//   paying for a round trip that `__validate__` will reject anyway.
//
// tests/test_sdk_vector.cairo replays a vector produced by this file inside snforge.

import { type BigNumberish, type Call, hash, num, shortString } from 'starknet';

/** First signature felt of a session transaction. Matches `SESSION_MAGIC` in interfaces.cairo. */
export const SESSION_MAGIC: string = shortString.encodeShortString('leash-session');

const U128_MASK = (1n << 128n) - 1n;
export const U256_MAX = (1n << 256n) - 1n;

export interface AllowedCall {
  to: BigNumberish;
  /** Entrypoint name (`"transfer"`) or an already computed selector felt. */
  selector: string;
}

export interface TokenBudget {
  token: BigNumberish;
  maxAmount: bigint;
}

export interface SessionPolicy {
  sessionKey: BigNumberish;
  /** Unix seconds, exclusive. */
  expiry: number | bigint;
  allowed: AllowedCall[];
  budgets: TokenBudget[];
}

/** Error strings raised by the contract. Kept identical so callers can match on them. */
export const LeashError = {
  BadSpendCalldata: 'LEASH: bad spend calldata',
  BadAmount: 'LEASH: bad amount',
  OverBudget: 'LEASH: over budget',
  CallNotAllowed: 'LEASH: call not allowed',
  SelfCallForbidden: 'LEASH: self call forbidden',
  SessionExpired: 'LEASH: session expired',
  EmptyMulticall: 'LEASH: empty multicall',
} as const;

export class LeashPolicyError extends Error {
  constructor(readonly code: (typeof LeashError)[keyof typeof LeashError]) {
    super(code);
    this.name = 'LeashPolicyError';
  }
}

export function toSelector(nameOrSelector: string): string {
  return nameOrSelector.startsWith('0x')
    ? num.toHex(nameOrSelector)
    : hash.getSelectorFromName(nameOrSelector);
}

const felt = (value: BigNumberish): string => num.toHex(value);

export function splitU256(value: bigint): [string, string] {
  if (value < 0n || value > U256_MAX) throw new RangeError(`u256 out of range: ${value}`);
  return [felt(value & U128_MASK), felt(value >> 128n)];
}

/** Calldata for `add_session`, in Cairo Serde order. */
export function encodeAddSession(policy: SessionPolicy): string[] {
  const out: string[] = [felt(policy.sessionKey), felt(policy.expiry)];
  out.push(felt(policy.allowed.length));
  for (const a of policy.allowed) out.push(felt(a.to), toSelector(a.selector));
  out.push(felt(policy.budgets.length));
  for (const b of policy.budgets) out.push(felt(b.token), ...splitU256(b.maxAmount));
  return out;
}

/** The owner-signed self-call that registers a session. */
export function addSessionCall(account: BigNumberish, policy: SessionPolicy): Call {
  return {
    contractAddress: felt(account),
    entrypoint: 'add_session',
    calldata: encodeAddSession(policy),
  };
}

export function revokeSessionCall(account: BigNumberish, sessionKey: BigNumberish): Call {
  return { contractAddress: felt(account), entrypoint: 'revoke_session', calldata: [felt(sessionKey)] };
}

export function transferCall(token: BigNumberish, recipient: BigNumberish, amount: bigint): Call {
  return {
    contractAddress: felt(token),
    entrypoint: 'transfer',
    calldata: [felt(recipient), ...splitU256(amount)],
  };
}

export function approveCall(token: BigNumberish, spender: BigNumberish, amount: bigint): Call {
  return {
    contractAddress: felt(token),
    entrypoint: 'approve',
    calldata: [felt(spender), ...splitU256(amount)],
  };
}

/** Entrypoints charged against the budget, grouped by calldata shape. */
export const SPEND_ENTRYPOINTS = {
  /** (address, low, high) */
  threeFelt: ['transfer', 'approve', 'increase_allowance', 'increaseAllowance'],
  /** (sender, recipient, low, high) */
  fourFelt: ['transfer_from', 'transferFrom'],
} as const;
const THREE_FELT_SPENDS: string[] = SPEND_ENTRYPOINTS.threeFelt.map((n) => hash.getSelectorFromName(n));
const FOUR_FELT_SPENDS: string[] = SPEND_ENTRYPOINTS.fourFelt.map((n) => hash.getSelectorFromName(n));

function readU256(low: BigNumberish, high: BigNumberish): bigint {
  const lo = num.toBigInt(low);
  const hi = num.toBigInt(high);
  if (lo > U128_MASK || hi > U128_MASK || lo < 0n || hi < 0n) {
    throw new LeashPolicyError(LeashError.BadAmount);
  }
  return (hi << 128n) | lo;
}

function callSelector(call: Call): string {
  return toSelector(call.entrypoint);
}

function callCalldata(call: Call): string[] {
  const data = call.calldata ?? [];
  if (!Array.isArray(data)) {
    throw new TypeError('Leash preflight needs raw calldata arrays, not named arguments');
  }
  return (data as BigNumberish[]).map((v) => felt(v));
}

/** Mirrors `spend_amount` in session.cairo. `undefined` means the selector moves no tokens. */
export function spendAmount(selector: string, calldata: BigNumberish[]): bigint | undefined {
  const sel = num.toHex(selector);
  if (THREE_FELT_SPENDS.includes(sel)) {
    if (calldata.length !== 3) throw new LeashPolicyError(LeashError.BadSpendCalldata);
    return readU256(calldata[1]!, calldata[2]!);
  }
  if (FOUR_FELT_SPENDS.includes(sel)) {
    if (calldata.length !== 4) throw new LeashPolicyError(LeashError.BadSpendCalldata);
    return readU256(calldata[2]!, calldata[3]!);
  }
  return undefined;
}

export interface PreflightInput {
  account: BigNumberish;
  policy: SessionPolicy;
  /** Spend already recorded on-chain, per token (`get_budget(...).1`). */
  spent?: Map<string, bigint>;
  /** Block timestamp to check expiry against. */
  now: number | bigint;
  calls: Call[];
}

/**
 * Local copy of `check_session_calls`. Returns per-token totals for the multicall.
 * Does not check revocation or the signature; the chain is the source of truth for those.
 */
export function preflight({ account, policy, spent, now, calls }: PreflightInput): Map<string, bigint> {
  if (BigInt(now) >= BigInt(policy.expiry)) throw new LeashPolicyError(LeashError.SessionExpired);
  if (calls.length === 0) throw new LeashPolicyError(LeashError.EmptyMulticall);

  const self = felt(account);
  const allowed = new Set(policy.allowed.map((a) => `${felt(a.to)}:${toSelector(a.selector)}`));
  const totals = new Map<string, bigint>();

  for (const call of calls) {
    const to = felt(call.contractAddress);
    const sel = callSelector(call);
    if (to === self) throw new LeashPolicyError(LeashError.SelfCallForbidden);
    if (!allowed.has(`${to}:${sel}`)) throw new LeashPolicyError(LeashError.CallNotAllowed);
    const amount = spendAmount(sel, callCalldata(call));
    if (amount !== undefined) {
      const sum = (totals.get(to) ?? 0n) + amount;
      if (sum > U256_MAX) throw new LeashPolicyError(LeashError.OverBudget);
      totals.set(to, sum);
    }
  }

  for (const [token, amount] of totals) {
    const max = policy.budgets.find((b) => felt(b.token) === token)?.maxAmount ?? 0n;
    const total = (spent?.get(token) ?? 0n) + amount;
    if (total > U256_MAX || total > max) throw new LeashPolicyError(LeashError.OverBudget);
  }
  return totals;
}
