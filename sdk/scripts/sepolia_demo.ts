// Leash demo on Starknet Sepolia.
//
//   npm run demo:dry    offline: verify the signing vector and preflight the demo calls
//   npm run demo:live   online: declare, deploy, fund, then run the demo transactions
//
// --live reads everything from the environment. Nothing is written to disk and no key is
// printed. Required:
//   STARKNET_RPC_URL           Sepolia JSON-RPC endpoint
//   DEPLOYER_ADDRESS           funded Sepolia account that pays for declare/deploy/funding
//   DEPLOYER_PRIVATE_KEY
//   LEASH_OWNER_PRIVATE_KEY    owner key of the new Leash account
//   LEASH_SESSION_PRIVATE_KEY  session key handed to the "agent"
// Optional:
//   LEASH_ACCOUNT_ADDRESS      reuse an already deployed Leash account (skips declare/deploy/fund)
//   LEASH_TOKEN                token to budget (default: STRK)
//   LEASH_BUDGET_WEI           session budget (default 0.01 STRK)
//   LEASH_FUND_WEI             STRK sent to the Leash account for fees + demo (default 3 STRK)
//   LEASH_RECIPIENT            where the demo transfer goes (default: DEPLOYER_ADDRESS)

import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Account, type Call, RpcProvider, ec, json, num, shortString } from 'starknet';
import {
  LeashError,
  LeashSessionSigner,
  type SessionPolicy,
  addSessionCall,
  preflight,
  revokeSessionCall,
  transferCall,
} from '../src/index.js';
import { buildVector, vectorFelts, verifyVector } from '../src/vector.js';

const STRK = '0x04718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d';
const ONE_STRK = 10n ** 18n;
const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const explorer = (tx: string) => `https://sepolia.voyager.online/tx/${tx}`;

function env(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`missing env var ${name} (see the header of this script)`);
  return value;
}

function demoPolicy(sessionKey: string, token: string, budget: bigint, now: bigint): SessionPolicy {
  return {
    sessionKey,
    expiry: now + 2n * 3600n,
    allowed: [{ to: token, selector: 'transfer' }],
    budgets: [{ token, maxAmount: budget }],
  };
}

/** The four demo steps, as calls. Shared by --dry-run and --live so they can't drift. */
function demoSteps(account: string, policy: SessionPolicy, token: string, recipient: string, budget: bigint) {
  const within = budget / 2n;
  return {
    addSession: addSessionCall(account, policy),
    withinBudget: transferCall(token, recipient, within),
    overBudget: transferCall(token, recipient, budget - within + 1n),
    revoke: revokeSessionCall(account, policy.sessionKey),
    within,
  };
}

function printCall(label: string, call: Call) {
  console.log(`  ${label}: ${call.entrypoint} on ${call.contractAddress}`);
  console.log(`    calldata [${(call.calldata as string[]).join(', ')}]`);
}

function isLeashRejection(err: unknown, code: string): boolean {
  const text = err instanceof Error ? `${err.message} ${JSON.stringify(err)}` : String(err);
  return text.includes(code) || text.toLowerCase().includes(shortString.encodeShortString(code).slice(2));
}

async function dryRun() {
  console.log('Leash demo, dry run (no network)\n');

  const vector = await buildVector();
  const fixture = readFileSync(resolve(ROOT, 'tests/fixtures/sdk_vector.txt'), 'utf8').trim().split('\n');
  const sameAsFixture = JSON.stringify(fixture) === JSON.stringify(vectorFelts(vector));
  console.log(`vector tx hash      ${vector.txHash}`);
  console.log(`vector signature    [${vector.signature.join(', ')}]`);
  console.log(`curve verification  ${verifyVector(vector) ? 'ok' : 'FAILED'}`);
  console.log(`matches snforge fixture tests/fixtures/sdk_vector.txt: ${sameAsFixture ? 'yes' : 'NO, run npm run vector'}`);

  // Placeholder addresses; --live uses the real ones.
  const account = '0x1ea5';
  const recipient = '0x5eed';
  const budget = ONE_STRK / 100n;
  const now = BigInt(Math.floor(Date.now() / 1000));
  const sessionKey = num.toHex(ec.starkCurve.getStarkKey(ec.starkCurve.utils.randomPrivateKey()));
  const policy = demoPolicy(sessionKey, STRK, budget, now);
  const steps = demoSteps(account, policy, STRK, recipient, budget);

  console.log(`\nplanned calls (budget ${budget} wei STRK, placeholder account ${account}):`);
  printCall('1 owner   add_session', steps.addSession);
  printCall('2 session transfer within budget', steps.withinBudget);
  printCall('3 session transfer over budget', steps.overBudget);
  printCall('4 owner   revoke_session', steps.revoke);

  const spent = new Map<string, bigint>();
  const t1 = preflight({ account, policy, now, calls: [steps.withinBudget] });
  spent.set(num.toHex(STRK), t1.get(num.toHex(STRK)) ?? 0n);
  console.log(`\npreflight step 2: ok, charges ${steps.within} wei`);
  try {
    preflight({ account, policy, spent, now, calls: [steps.overBudget] });
    console.log('preflight step 3: UNEXPECTEDLY PASSED');
    process.exitCode = 1;
  } catch (e) {
    console.log(`preflight step 3: rejected with '${(e as Error).message}' (expected)`);
  }

  if (!verifyVector(vector) || !sameAsFixture) process.exitCode = 1;
}

async function live() {
  const provider = new RpcProvider({ nodeUrl: env('STARKNET_RPC_URL') });
  const chainId = await provider.getChainId();
  if (chainId !== '0x534e5f5345504f4c4941') {
    throw new Error(`refusing to run: RPC chain id is ${chainId}, expected SN_SEPOLIA`);
  }
  const deployer = new Account({
    provider,
    address: env('DEPLOYER_ADDRESS'),
    signer: env('DEPLOYER_PRIVATE_KEY'),
  });
  const ownerKey = env('LEASH_OWNER_PRIVATE_KEY');
  const sessionSigner = new LeashSessionSigner(env('LEASH_SESSION_PRIVATE_KEY'));
  const token = process.env.LEASH_TOKEN ?? STRK;
  const budget = BigInt(process.env.LEASH_BUDGET_WEI ?? (ONE_STRK / 100n).toString());
  const fund = BigInt(process.env.LEASH_FUND_WEI ?? (3n * ONE_STRK).toString());
  const recipient = process.env.LEASH_RECIPIENT ?? deployer.address;
  const wait = async (tx: string) => {
    const receipt = await provider.waitForTransaction(tx);
    if ('execution_status' in receipt && receipt.execution_status === 'REVERTED') {
      throw new Error(`transaction ${tx} reverted: ${'revert_reason' in receipt ? receipt.revert_reason : 'unknown'}`);
    }
    return receipt;
  };

  let leash = process.env.LEASH_ACCOUNT_ADDRESS;
  if (!leash) {
    const sierra = json.parse(readFileSync(resolve(ROOT, 'target/dev/leash_LeashAccount.contract_class.json'), 'utf8'));
    const casm = json.parse(readFileSync(resolve(ROOT, 'target/dev/leash_LeashAccount.compiled_contract_class.json'), 'utf8'));
    const declared = await deployer.declareIfNot({ contract: sierra, casm });
    if (declared.transaction_hash) await wait(declared.transaction_hash);
    console.log(`class hash        ${declared.class_hash}`);

    const ownerPub = num.toHex(ec.starkCurve.getStarkKey(ownerKey));
    const deployed = await deployer.deployContract({
      classHash: declared.class_hash,
      constructorCalldata: [ownerPub],
    });
    await wait(deployed.transaction_hash);
    leash = deployed.contract_address;
    console.log(`leash account     ${leash}  ${explorer(deployed.transaction_hash)}`);

    const funded = await deployer.execute(transferCall(STRK, leash, fund));
    await wait(funded.transaction_hash);
    console.log(`funded ${fund} wei STRK  ${explorer(funded.transaction_hash)}`);
  }

  const owner = new Account({ provider, address: leash, signer: ownerKey, cairoVersion: '1' });
  const session = new Account({ provider, address: leash, signer: sessionSigner, cairoVersion: '1' });
  const block = await provider.getBlock('latest');
  const policy = demoPolicy(sessionSigner.publicKey, token, budget, BigInt(block.timestamp));
  const steps = demoSteps(leash, policy, token, recipient, budget);

  const add = await owner.execute(steps.addSession, { skipValidate: false });
  await wait(add.transaction_hash);
  console.log(`1 add_session          ${explorer(add.transaction_hash)}`);

  const ok = await session.execute(steps.withinBudget, { skipValidate: false });
  await wait(ok.transaction_hash);
  console.log(`2 transfer ${steps.within} wei  ${explorer(ok.transaction_hash)}`);

  try {
    const bad = await session.execute(steps.overBudget, { skipValidate: false });
    console.log(`3 over-budget transfer was ACCEPTED (bug): ${explorer(bad.transaction_hash)}`);
    process.exitCode = 1;
  } catch (err) {
    const matched = isLeashRejection(err, LeashError.OverBudget);
    console.log(`3 over-budget transfer rejected in __validate__${matched ? ` ('${LeashError.OverBudget}')` : ' (unexpected error, see below)'}`);
    if (!matched) {
      console.error(err);
      process.exitCode = 1;
    }
  }

  const revoke = await owner.execute(steps.revoke, { skipValidate: false });
  await wait(revoke.transaction_hash);
  console.log(`4 revoke_session       ${explorer(revoke.transaction_hash)}`);
}

const mode = process.argv.includes('--live') ? 'live' : process.argv.includes('--dry-run') ? 'dry' : undefined;
if (!mode) {
  console.error('usage: sepolia_demo.ts --dry-run | --live');
  process.exit(2);
}
await (mode === 'live' ? live() : dryRun());
