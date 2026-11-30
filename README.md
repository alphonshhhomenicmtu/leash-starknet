# Leash

Spend-limited session keys for AI agents on Starknet.

An agent that pays or trades on-chain usually holds either the owner's private key or a hot wallet with whatever balance someone left in it. If the agent's host is compromised, the attacker gets everything that key can reach.

Leash moves the limit into the account contract. The owner registers a session key for the agent with three constraints:

1. an **expiry** (unix seconds),
2. an **allowlist** of exact `(contract, selector)` pairs,
3. a **cumulative per-token budget** that covers `transfer`, `approve`, `increase_allowance` and their camelCase / `transfer_from` variants.

`__validate__` checks all three before the sequencer accepts the transaction. `__execute__` checks them again and records the spend. If the agent's machine is taken over, the attacker inherits a key that can only do what the owner wrote down, until the expiry or a revoke, whichever comes first.

Status: proof of concept. 47 snforge tests pass locally. Not audited. Not yet deployed to Sepolia (instructions below).

## Layout

```
src/
  lib.cairo                module tree
  interfaces.cairo         ISessionManager, IAccount, data types, SESSION_MAGIC, SRC-5/6 ids
  session.cairo            SessionPolicyComponent: storage, add/revoke, policy check, spend accounting
  account.cairo            LeashAccount: SRC-6 account wired to the component
  mocks/mock_erc20.cairo   test-only ERC-20
  mocks/mock_target.cairo  test-only non-token contract
tests/
  utils.cairo              deploy helpers, signers, tx simulation (validate + execute)
  test_owner.cairo         owner path, signatures, SRC-6/SNIP-6 behaviour
  test_management.cairo    add_session / revoke_session access control and input checks
  test_budget.cairo        budget math, multicall aggregation, calldata parsing, fuzz tests
  test_access.cairo        expiry, revocation, allowlist, self-call ban
```

## How it works

```mermaid
flowchart TD
    A[Agent host<br/>holds session key only] -->|INVOKE tx<br/>sig = leash-session, pubkey, r, s| S[Sequencer]
    O[Owner wallet<br/>holds owner key] -->|INVOKE tx<br/>sig = r, s| S
    S --> V{__validate__}
    V -->|owner sig| VO[ECDSA check vs owner key]
    V -->|session sig| VS[ECDSA check vs session key]
    VS --> P[check_session_calls<br/>registered? not revoked? not expired?<br/>every call allowlisted? no self-calls?<br/>stored spend + multicall spend <= budget?]
    VO --> E{__execute__}
    P -->|pass| E
    P -->|fail| R[tx rejected, no fee]
    E -->|session tx| P2[check_session_calls again<br/>with exact block timestamp]
    P2 --> C[commit_spend]
    C --> X[call_contract_syscall per call]
    E -->|owner tx| X
    X -->|self-call: add_session / revoke_session| M[SessionPolicyComponent storage]
```

### Signatures

| Signer  | Signature layout                           |
|---------|--------------------------------------------|
| Owner   | `[r, s]`                                   |
| Session | `['leash-session', session_pubkey, r, s]`  |

Both sign the transaction hash, which already commits to chain id, account address and nonce.

### Owner-only management

`add_session` and `revoke_session` require `get_caller_address() == get_contract_address()`. The only way to produce that caller is an owner-signed multicall that calls the account itself. Session transactions can never target the account (`LEASH: self call forbidden`), so a session key cannot widen its own leash, mint itself a new session, or rotate the owner key.

### Budget accounting

For every call in a session multicall, Leash parses the amount if the selector is one of:

| Selector                                   | Calldata                              |
|--------------------------------------------|---------------------------------------|
| `transfer`, `approve`, `increase_allowance`, `increaseAllowance` | `(address, low, high)`, exactly 3 felts |
| `transfer_from`, `transferFrom`            | `(sender, recipient, low, high)`, exactly 4 felts |

Amounts are summed per token across the whole multicall with checked addition, then added to the stored spend from earlier transactions. The total must stay at or under the budget. Details that matter:

- A token with **no budget entry has a budget of zero**. Allowlisting `transfer` on a token without a budget allows only zero-amount transfers. Forgetting a budget fails closed.
- Calldata with the wrong length is rejected, and a `low` word that does not fit in `u128` is rejected, so the parser and the token can't disagree about the amount.
- `approve` is charged at the approved amount, even though ERC-20 `approve` overwrites rather than adds. That is conservative on purpose: without it, approve-then-`transfer_from` from a second address would move tokens without touching the budget. Setting an allowance back to 0 is free but does not refund budget.
- Each `add_session` gets a fresh internal id. Re-adding a key after revoke starts with an empty allowlist and zero spend; nothing carries over.

### Why check twice

On Starknet, `__validate__` runs with a coarsened block timestamp, so a session could look alive in validation shortly after it expired. `__execute__` re-runs the full policy against the real timestamp and charges the budget before the first call. `execute_rechecks_expiry_after_validate` covers this.

## Threat model

Assumed attacker: full control of the agent host. They have the session private key and can submit any transaction with any calldata.

What Leash stops:

| Attack | Result |
|---|---|
| Transfer more than the budget in one call | `LEASH: over budget` in validate |
| Split an over-budget spend across a multicall or across many transactions | aggregated per token, `LEASH: over budget` |
| `approve(spender, u256::MAX)` / oversized `increase_allowance` | `LEASH: over budget` |
| Overflow the running sum to wrap back under the cap | checked add, `LEASH: over budget` |
| Use camelCase or `transfer_from` selectors to dodge parsing | same accounting as snake_case |
| Padded or truncated calldata, out-of-range `low` word | `LEASH: bad spend calldata` / `LEASH: bad amount` |
| Call a contract or selector the owner did not allowlist | `LEASH: call not allowed` |
| Call the account itself (add_session, set_owner_public_key, ...) | `LEASH: self call forbidden` |
| Use the key after expiry or after revoke | `LEASH: session expired` / `LEASH: session revoked` |
| Sign permits or SNIP-12 messages with the session key | `is_valid_signature` accepts the owner key only |
| Use the session key for declare / deploy_account | owner key only |

What Leash does **not** stop yet (planned for month 1 of the grant):

- **Fee drain.** A session can send many transactions and burn the account's STRK on fees. The fix is a resource-bound cap in `__validate__`.
- **Selectors Leash doesn't understand.** If the owner allowlists a token entrypoint that moves value but isn't in the table above (say `transfer_with_memo`), it isn't charged. Only allowlist selectors you know.
- **Existing allowances.** If the owner already gave a DEX router an allowance and allowlists the router's `swap`, the session can spend that allowance without touching its own budget. Approvals made by the session are charged; approvals made earlier by the owner are not.
- **Value-in-kind.** Leash meters token movement, not economic value. A session allowed to swap can still trade at a bad price within its budget.
- **Outside execution (SNIP-9).** Not implemented, so there's nothing to bypass today. When it lands, it must route through the same policy.

## Build and test

Toolchain used for the results below:

```
scarb 2.22.0 (5452a2aff 2026-11-25)
cairo: 2.22.0
sierra: 1.10.0
snforge 0.64.1
sncast 0.64.1
```

Install with [starkup](https://github.com/software-mansion/starkup), which pins compatible versions through asdf:

```sh
curl --proto '=https' --tlsv1.2 -sSf https://sh.starkup.sh | sh
```

Then:

```sh
scarb build
snforge test
```

Run one area:

```sh
snforge test test_budget
snforge test test_access::execute_rechecks_expiry_after_validate
```

Output from the last local run (gas columns trimmed):

```
Collected 47 test(s) from leash package
Running 47 test(s) from tests/
[PASS] leash_tests::test_access::allowlisted_non_token_call_passes
[PASS] leash_tests::test_access::empty_session_multicall_is_rejected
[PASS] leash_tests::test_access::execute_rechecks_expiry_after_validate
[PASS] leash_tests::test_access::expired_session_is_rejected
[PASS] leash_tests::test_access::non_allowlisted_contract_is_rejected
[PASS] leash_tests::test_access::non_allowlisted_selector_is_rejected
[PASS] leash_tests::test_access::one_bad_leg_rejects_the_whole_multicall
[PASS] leash_tests::test_access::revoked_session_is_rejected
[PASS] leash_tests::test_access::session_cannot_call_the_account_itself
[PASS] leash_tests::test_access::session_signature_from_wrong_key_is_rejected
[PASS] leash_tests::test_access::session_works_until_the_last_second
[PASS] leash_tests::test_access::two_sessions_have_independent_budgets
[PASS] leash_tests::test_access::unknown_session_key_is_rejected
[PASS] leash_tests::test_budget::approve_transfer_and_increase_allowance_share_one_budget
[PASS] leash_tests::test_budget::budget_is_cumulative_across_transactions
[PASS] leash_tests::test_budget::camel_case_and_transfer_from_selectors_are_charged
[PASS] leash_tests::test_budget::fuzz_single_transfer_respects_budget (runs: 64)
[PASS] leash_tests::test_budget::fuzz_two_leg_multicall_respects_budget (runs: 64)
[PASS] leash_tests::test_budget::malformed_spend_calldata_is_rejected
[PASS] leash_tests::test_budget::multicall_of_many_small_transfers_is_aggregated
[PASS] leash_tests::test_budget::multicall_split_spend_over_budget_is_rejected
[PASS] leash_tests::test_budget::overflowing_multicall_is_rejected_not_wrapped
[PASS] leash_tests::test_budget::oversized_approve_is_rejected
[PASS] leash_tests::test_budget::oversized_increase_allowance_is_rejected
[PASS] leash_tests::test_budget::single_over_budget_transfer_is_rejected_in_validate
[PASS] leash_tests::test_budget::token_without_budget_defaults_to_zero
[PASS] leash_tests::test_budget::transfer_of_exactly_the_budget_passes
[PASS] leash_tests::test_budget::transfer_within_budget_passes_and_is_charged
[PASS] leash_tests::test_budget::zero_amount_approve_can_clear_an_allowance
[PASS] leash_tests::test_management::add_session_expiry_is_checked_against_current_time
[PASS] leash_tests::test_management::add_session_rejects_bad_parameters
[PASS] leash_tests::test_management::non_owner_cannot_add_session
[PASS] leash_tests::test_management::non_owner_cannot_revoke_session
[PASS] leash_tests::test_management::re_adding_a_key_starts_a_clean_session
[PASS] leash_tests::test_management::revoke_unknown_or_twice_is_rejected
[PASS] leash_tests::test_management::session_lifecycle_emits_events
[PASS] leash_tests::test_owner::declare_and_deploy_validation_reject_session_keys
[PASS] leash_tests::test_owner::execute_from_non_protocol_caller_is_rejected
[PASS] leash_tests::test_owner::malformed_signature_length_is_rejected
[PASS] leash_tests::test_owner::off_chain_signatures_are_owner_only
[PASS] leash_tests::test_owner::owner_can_transfer_without_limits
[PASS] leash_tests::test_owner::owner_key_rotation_by_stranger_is_rejected
[PASS] leash_tests::test_owner::owner_key_rotation_is_self_only
[PASS] leash_tests::test_owner::owner_registers_session_through_signed_self_call
[PASS] leash_tests::test_owner::owner_signature_over_other_hash_is_rejected
[PASS] leash_tests::test_owner::supports_src6_and_src5
[PASS] leash_tests::test_owner::wrong_owner_signature_is_rejected
Running 0 test(s) from src/
Tests: 47 passed, 0 failed, 0 ignored, 0 filtered out
```

snforge prints tests in completion order; the list above is sorted.

### How the tests simulate a transaction

snforge calls contracts directly, so `tests/utils.cairo` reproduces what the sequencer does: it sets the transaction hash and signature with `start_cheat_transaction_hash` / `start_cheat_signature`, sets the caller to address 0, then calls `__validate__` followed by `__execute__` through a safe dispatcher and returns the first panic felt. Keys come from snforge's Stark-curve signer, so every signature in the suite is a real ECDSA signature over the cheated hash.

One test (`owner_registers_session_through_signed_self_call`) limits the caller cheat to one call per phase with `CheatSpan::TargetCalls(1)`. That way the inner self-call to `add_session` sees the account as its caller, the same as on-chain.

## Deploying to Sepolia

Nothing secret lives in this repo. Keys stay in sncast's accounts file or a keystore on your machine.

1. Create and fund a deployer account (any standard OZ account works):

   ```sh
   sncast account create --network sepolia --name leash-deployer
   # fund the printed address with Sepolia STRK from the faucet, then:
   sncast account deploy --network sepolia --name leash-deployer
   ```

2. Declare the Leash account class:

   ```sh
   sncast --account leash-deployer declare --network sepolia --contract-name LeashAccount
   ```

3. Pick the Leash owner key. Generate a fresh Stark keypair offline and keep the private half out of this directory. Only the public key goes on-chain:

   ```sh
   sncast --account leash-deployer deploy --network sepolia \
     --class-hash <LEASH_CLASS_HASH> \
     --constructor-calldata <OWNER_PUBLIC_KEY>
   ```

4. Fund the deployed Leash account with test STRK and send it an owner-signed multicall that calls its own `add_session`.

sncast can't produce the `['leash-session', pubkey, r, s]` signature, so the session-signed demo transactions (within budget, over budget, expired, revoked) need a small starknet.js signer. That signer is the first piece of `leash-mcp` in the grant plan and isn't in this PoC yet.

## Roadmap

| Month | Deliverable |
|---|---|
| 1 | Fee cap in `__validate__`, SNIP-9 outside execution routed through the policy, more fuzzing, CI, Sepolia deployment with demo transactions |
| 2 | `leash-mcp`: MCP server that holds only the session key and builds calls with starknet.js; TypeScript SDK; integration with a Sepolia DEX |
| 3 | External review of the Cairo component, mainnet class declaration, written post-mortem of review findings |

## License

Apache-2.0. See [LICENSE](LICENSE).
