// Session-key signer for starknet.js `Account`.
//
// The Leash account recognises a session transaction by its signature shape:
//   [SESSION_MAGIC, session_pubkey, r, s]
// where (r, s) is a Stark ECDSA signature over the INVOKE transaction hash. Owner transactions
// keep the plain `[r, s]` shape, so the owner can use starknet.js's stock `Signer`.
//
// A session key must never sign anything other than INVOKE transactions: the contract refuses
// session signatures for declare, deploy_account and SNIP-6 `is_valid_signature`, and this
// signer refuses them locally so a misconfigured agent fails fast.

import {
  type Call,
  type DeclareSignerDetails,
  type DeployAccountSignerDetails,
  type InvocationsSignerDetails,
  type Signature,
  Signer,
  type TypedData,
  type V3InvocationsSignerDetails,
  ec,
  hash,
  num,
  stark,
  transaction,
} from 'starknet';
import { SESSION_MAGIC } from './policy.js';

export class LeashSessionSigner extends Signer {
  readonly publicKey: string;

  constructor(sessionPrivateKey: string) {
    super(sessionPrivateKey);
    this.publicKey = num.toHex(ec.starkCurve.getStarkKey(sessionPrivateKey));
  }

  override async getPubKey(): Promise<string> {
    return this.publicKey;
  }

  override async signTransaction(
    transactions: Call[],
    details: InvocationsSignerDetails,
  ): Promise<Signature> {
    const raw = await super.signTransaction(transactions, details);
    return wrapSessionSignature(this.publicKey, raw);
  }

  override async signMessage(_typedData: TypedData, _accountAddress: string): Promise<Signature> {
    throw new Error('Leash session keys cannot sign off-chain messages');
  }

  override async signDeclareTransaction(_details: DeclareSignerDetails): Promise<Signature> {
    throw new Error('Leash session keys cannot sign declare transactions');
  }

  override async signDeployAccountTransaction(
    _details: DeployAccountSignerDetails,
  ): Promise<Signature> {
    throw new Error('Leash session keys cannot sign deploy_account transactions');
  }
}

/** `[SESSION_MAGIC, pubkey, r, s]` from a plain Stark signature. */
export function wrapSessionSignature(sessionPublicKey: string, raw: Signature): string[] {
  const [r, s] = stark.signatureToHexArray(raw);
  if (r === undefined || s === undefined) throw new Error('expected an (r, s) signature');
  return [SESSION_MAGIC, num.toHex(sessionPublicKey), r, s];
}

/** Hash a session INVOKE exactly the way `Signer.signTransaction` does, for vectors and logs. */
export function invokeTransactionHash(calls: Call[], details: V3InvocationsSignerDetails): string {
  return hash.calculateInvokeTransactionHash({
    ...details,
    senderAddress: details.walletAddress,
    compiledCalldata: transaction.getExecuteCalldata(calls, details.cairoVersion),
    version: details.version,
    nonceDataAvailabilityMode: stark.intDAM(details.nonceDataAvailabilityMode),
    feeDataAvailabilityMode: stark.intDAM(details.feeDataAvailabilityMode),
  });
}
