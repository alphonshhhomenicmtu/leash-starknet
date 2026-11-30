import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { hash } from 'starknet';
import {
  LeashError,
  type SessionPolicy,
  SPEND_ENTRYPOINTS,
  U256_MAX,
  addSessionCall,
  approveCall,
  encodeAddSession,
  preflight,
  revokeSessionCall,
  spendAmount,
  splitU256,
  transferCall,
} from '../src/index.js';

const cairoSession = readFileSync(
  fileURLToPath(new URL('../../src/session.cairo', import.meta.url)),
  'utf8',
);

const ACCOUNT = '0x1ea5';
const TOKEN_A = '0xa';
const TOKEN_B = '0xb';
const TARGET = '0xc';
const SOMEONE = '0x5eed';
const NOW = 1_800_000_000n;

const policy: SessionPolicy = {
  sessionKey: '0x1234',
  expiry: NOW + 3600n,
  allowed: [
    { to: TOKEN_A, selector: 'transfer' },
    { to: TOKEN_A, selector: 'approve' },
    { to: TOKEN_A, selector: 'increase_allowance' },
    { to: TOKEN_B, selector: 'transfer' },
    { to: TARGET, selector: 'ping' },
  ],
  budgets: [{ token: TOKEN_A, maxAmount: 500n }],
};

const run = (calls: Parameters<typeof preflight>[0]['calls'], spent?: Map<string, bigint>) =>
  preflight({ account: ACCOUNT, policy, spent, now: NOW, calls });

const rejects = (fn: () => unknown, code: string) =>
  assert.throws(fn, (e: Error) => e.message === code);

describe('parity with src/session.cairo', () => {
  it('charges exactly the selectors spend_amount charges', () => {
    const body = cairoSession.slice(
      cairoSession.indexOf('pub fn spend_amount'),
      cairoSession.indexOf('fn read_u256'),
    );
    const inCairo = [...body.matchAll(/selector!\("([A-Za-z_]+)"\)/g)].map((m) => m[1]).sort();
    const inSdk = [...SPEND_ENTRYPOINTS.threeFelt, ...SPEND_ENTRYPOINTS.fourFelt].sort();
    assert.deepEqual(inSdk, inCairo);
  });

  it('uses error strings that exist verbatim in the contract', () => {
    for (const code of Object.values(LeashError)) {
      assert.ok(cairoSession.includes(`'${code}'`), `missing in session.cairo: ${code}`);
    }
  });

  it('encodes add_session in Cairo Serde order', () => {
    const data = encodeAddSession({
      sessionKey: '0x1234',
      expiry: 99n,
      allowed: [{ to: TOKEN_A, selector: 'transfer' }, { to: TARGET, selector: 'ping' }],
      budgets: [{ token: TOKEN_A, maxAmount: (7n << 128n) + 5n }],
    });
    assert.deepEqual(data, [
      '0x1234',
      '0x63',
      '0x2',
      TOKEN_A,
      hash.getSelectorFromName('transfer'),
      TARGET,
      hash.getSelectorFromName('ping'),
      '0x1',
      TOKEN_A,
      '0x5',
      '0x7',
    ]);
  });

  it('builds the owner self-calls against the account', () => {
    const add = addSessionCall(ACCOUNT, policy);
    assert.equal(add.contractAddress, ACCOUNT);
    assert.equal(add.entrypoint, 'add_session');
    assert.deepEqual(revokeSessionCall(ACCOUNT, '0x1234'), {
      contractAddress: ACCOUNT,
      entrypoint: 'revoke_session',
      calldata: ['0x1234'],
    });
  });

  it('splits u256 into (low, high) and rejects out-of-range values', () => {
    assert.deepEqual(splitU256(U256_MAX), [
      '0xffffffffffffffffffffffffffffffff',
      '0xffffffffffffffffffffffffffffffff',
    ]);
    assert.throws(() => splitU256(U256_MAX + 1n), RangeError);
    assert.throws(() => splitU256(-1n), RangeError);
  });
});

describe('spendAmount', () => {
  const sel = (n: string) => hash.getSelectorFromName(n);

  it('reads the amount for every charged selector', () => {
    for (const n of SPEND_ENTRYPOINTS.threeFelt) {
      assert.equal(spendAmount(sel(n), [SOMEONE, '0x2a', '0x0']), 42n);
    }
    for (const n of SPEND_ENTRYPOINTS.fourFelt) {
      assert.equal(spendAmount(sel(n), [ACCOUNT, SOMEONE, '0x0', '0x1']), 1n << 128n);
    }
    assert.equal(spendAmount(sel('ping'), ['0x1']), undefined);
  });

  it('rejects padded or truncated calldata', () => {
    rejects(() => spendAmount(sel('transfer'), [SOMEONE, '0x1', '0x0', '0x0']), LeashError.BadSpendCalldata);
    rejects(() => spendAmount(sel('transfer'), [SOMEONE, '0x1']), LeashError.BadSpendCalldata);
    rejects(() => spendAmount(sel('transfer_from'), [SOMEONE, '0x1', '0x0']), LeashError.BadSpendCalldata);
  });

  it('rejects a low word that does not fit in u128', () => {
    rejects(() => spendAmount(sel('transfer'), [SOMEONE, (1n << 128n).toString(), '0x0']), LeashError.BadAmount);
  });
});

describe('preflight mirrors check_session_calls', () => {
  it('passes a transfer within budget and reports the total', () => {
    const totals = run([transferCall(TOKEN_A, SOMEONE, 400n)]);
    assert.equal(totals.get(TOKEN_A), 400n);
  });

  it('allows exactly the budget, not one more', () => {
    run([transferCall(TOKEN_A, SOMEONE, 500n)]);
    rejects(() => run([transferCall(TOKEN_A, SOMEONE, 501n)]), LeashError.OverBudget);
  });

  it('aggregates multicall legs and earlier spend', () => {
    rejects(
      () => run([transferCall(TOKEN_A, SOMEONE, 300n), transferCall(TOKEN_A, SOMEONE, 300n)]),
      LeashError.OverBudget,
    );
    rejects(() => run([transferCall(TOKEN_A, SOMEONE, 300n)], new Map([[TOKEN_A, 300n]])), LeashError.OverBudget);
    run([approveCall(TOKEN_A, SOMEONE, 200n), transferCall(TOKEN_A, SOMEONE, 100n)], new Map([[TOKEN_A, 200n]]));
  });

  it('rejects infinite approvals and overflow attempts', () => {
    rejects(() => run([approveCall(TOKEN_A, SOMEONE, U256_MAX)]), LeashError.OverBudget);
    rejects(
      () => run([approveCall(TOKEN_A, SOMEONE, U256_MAX), approveCall(TOKEN_A, SOMEONE, 1n)]),
      LeashError.OverBudget,
    );
  });

  it('treats an allowlisted token without a budget as budget zero', () => {
    run([transferCall(TOKEN_B, SOMEONE, 0n)]);
    rejects(() => run([transferCall(TOKEN_B, SOMEONE, 1n)]), LeashError.OverBudget);
  });

  it('enforces the allowlist and the self-call ban', () => {
    rejects(() => run([{ contractAddress: TARGET, entrypoint: 'pong', calldata: ['0x1'] }]), LeashError.CallNotAllowed);
    rejects(() => run([{ contractAddress: TOKEN_A, entrypoint: 'ping', calldata: ['0x1'] }]), LeashError.CallNotAllowed);
    rejects(() => run([revokeSessionCall(ACCOUNT, '0x1234')]), LeashError.SelfCallForbidden);
  });

  it('rejects expired sessions and empty multicalls', () => {
    rejects(
      () => preflight({ account: ACCOUNT, policy, now: policy.expiry, calls: [transferCall(TOKEN_A, SOMEONE, 1n)] }),
      LeashError.SessionExpired,
    );
    rejects(() => run([]), LeashError.EmptyMulticall);
  });
});
