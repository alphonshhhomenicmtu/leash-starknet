use leash::interfaces::{
    AllowedCall, IAccountDispatcher, IAccountSafeDispatcher, IAccountSafeDispatcherTrait,
    IMockERC20Dispatcher, IMockTargetDispatcher, ISessionManagerDispatcher,
    ISessionManagerDispatcherTrait, SESSION_MAGIC, TokenBudget,
};
use snforge_std::signature::stark_curve::{
    StarkCurveKeyPair, StarkCurveKeyPairImpl, StarkCurveSignerImpl,
};
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, declare, start_cheat_block_timestamp_global,
    start_cheat_caller_address, start_cheat_signature, start_cheat_transaction_hash,
    stop_cheat_caller_address, stop_cheat_signature, stop_cheat_transaction_hash,
};
use starknet::account::Call;
use starknet::{ContractAddress, VALIDATED};

pub const OWNER_SECRET: felt252 = 0x1234567;
pub const SESSION_SECRET: felt252 = 0x7654321;
pub const OTHER_SECRET: felt252 = 0xabcdef;

pub const NOW: u64 = 1_800_000_000;
pub const EXPIRY: u64 = NOW + 3600;
pub const BUDGET_A: u256 = 500;
pub const SUPPLY: u256 = 1_000_000;

pub fn recipient() -> ContractAddress {
    0x5eed.try_into().unwrap()
}

pub fn stranger() -> ContractAddress {
    0xbad.try_into().unwrap()
}

pub fn zero() -> ContractAddress {
    0.try_into().unwrap()
}

#[derive(Drop, Copy)]
pub struct Env {
    pub account: ContractAddress,
    pub token_a: ContractAddress,
    pub token_b: ContractAddress,
    pub target: ContractAddress,
    pub owner: StarkCurveKeyPair,
    pub session: StarkCurveKeyPair,
}

#[generate_trait]
pub impl EnvImpl of EnvTrait {
    fn account(self: @Env) -> IAccountDispatcher {
        IAccountDispatcher { contract_address: *self.account }
    }

    fn manager(self: @Env) -> ISessionManagerDispatcher {
        ISessionManagerDispatcher { contract_address: *self.account }
    }

    fn token_a(self: @Env) -> IMockERC20Dispatcher {
        IMockERC20Dispatcher { contract_address: *self.token_a }
    }

    fn token_b(self: @Env) -> IMockERC20Dispatcher {
        IMockERC20Dispatcher { contract_address: *self.token_b }
    }

    fn target(self: @Env) -> IMockTargetDispatcher {
        IMockTargetDispatcher { contract_address: *self.target }
    }
}

/// Deploys the account, two tokens funded to the account, and a plain target contract.
pub fn deploy_env() -> Env {
    start_cheat_block_timestamp_global(NOW);
    let owner = StarkCurveKeyPairImpl::from_secret_key(OWNER_SECRET);
    let session = StarkCurveKeyPairImpl::from_secret_key(SESSION_SECRET);

    let account_class = declare("LeashAccount").unwrap().contract_class();
    let (account, _) = account_class.deploy(@array![owner.public_key]).unwrap();

    let token_class = declare("MockERC20").unwrap().contract_class();
    let mut token_args: Array<felt252> = array![];
    account.serialize(ref token_args);
    SUPPLY.serialize(ref token_args);
    let (token_a, _) = token_class.deploy(@token_args).unwrap();
    let (token_b, _) = token_class.deploy(@token_args).unwrap();

    let target_class = declare("MockTarget").unwrap().contract_class();
    let (target, _) = target_class.deploy(@array![]).unwrap();

    Env { account, token_a, token_b, target, owner, session }
}

/// Default policy: token A may be transferred/approved/increased up to BUDGET_A; token B
/// `transfer` is allowlisted but has no budget (so only zero-amount transfers pass);
/// target `ping` is allowlisted, `pong` is not.
pub fn default_allowlist(env: @Env) -> Array<AllowedCall> {
    array![
        AllowedCall { to: *env.token_a, selector: selector!("transfer") },
        AllowedCall { to: *env.token_a, selector: selector!("approve") },
        AllowedCall { to: *env.token_a, selector: selector!("increase_allowance") },
        AllowedCall { to: *env.token_b, selector: selector!("transfer") },
        AllowedCall { to: *env.target, selector: selector!("ping") },
    ]
}

pub fn default_budgets(env: @Env) -> Array<TokenBudget> {
    array![TokenBudget { token: *env.token_a, max_amount: BUDGET_A }]
}

/// Calls `add_session` as the account itself, which is what an owner-signed multicall does.
pub fn add_session_as_owner(
    env: @Env,
    session_key: felt252,
    expiry: u64,
    allowed: Array<AllowedCall>,
    budgets: Array<TokenBudget>,
) {
    start_cheat_caller_address(*env.account, *env.account);
    env.manager().add_session(session_key, expiry, allowed, budgets);
    stop_cheat_caller_address(*env.account);
}

pub fn revoke_as_owner(env: @Env, session_key: felt252) {
    start_cheat_caller_address(*env.account, *env.account);
    env.manager().revoke_session(session_key);
    stop_cheat_caller_address(*env.account);
}

/// Env with the default session already registered.
pub fn setup() -> Env {
    let env = deploy_env();
    add_session_as_owner(
        @env, env.session.public_key, EXPIRY, default_allowlist(@env), default_budgets(@env),
    );
    env
}

// ---------------------------------------------------------------------------------------------
// Call builders
// ---------------------------------------------------------------------------------------------

pub fn u256_calldata(addr: ContractAddress, amount: u256) -> Span<felt252> {
    let mut data: Array<felt252> = array![];
    addr.serialize(ref data);
    amount.serialize(ref data);
    data.span()
}

pub fn transfer_call(token: ContractAddress, to: ContractAddress, amount: u256) -> Call {
    Call { to: token, selector: selector!("transfer"), calldata: u256_calldata(to, amount) }
}

pub fn approve_call(token: ContractAddress, spender: ContractAddress, amount: u256) -> Call {
    Call { to: token, selector: selector!("approve"), calldata: u256_calldata(spender, amount) }
}

pub fn increase_allowance_call(
    token: ContractAddress, spender: ContractAddress, amount: u256,
) -> Call {
    Call {
        to: token,
        selector: selector!("increase_allowance"),
        calldata: u256_calldata(spender, amount),
    }
}

pub fn ping_call(target: ContractAddress, value: felt252) -> Call {
    Call { to: target, selector: selector!("ping"), calldata: array![value].span() }
}

// ---------------------------------------------------------------------------------------------
// Transaction simulation. The protocol calls `__validate__` then `__execute__` with caller 0
// and the transaction hash + signature visible through `get_tx_info`.
// ---------------------------------------------------------------------------------------------

pub fn session_signature(
    kp: StarkCurveKeyPair, signer_pubkey: felt252, hash: felt252,
) -> Span<felt252> {
    let (r, s) = kp.sign(hash).unwrap();
    array![SESSION_MAGIC, signer_pubkey, r, s].span()
}

pub fn owner_signature(kp: StarkCurveKeyPair, hash: felt252) -> Span<felt252> {
    let (r, s) = kp.sign(hash).unwrap();
    array![r, s].span()
}

pub fn begin_tx(account: ContractAddress, hash: felt252, signature: Span<felt252>) {
    start_cheat_transaction_hash(account, hash);
    start_cheat_signature(account, signature);
    start_cheat_caller_address(account, zero());
}

pub fn end_tx(account: ContractAddress) {
    stop_cheat_transaction_hash(account);
    stop_cheat_signature(account);
    stop_cheat_caller_address(account);
}

/// Runs validate + execute with an arbitrary signature. Returns the first panic felt from
/// whichever phase failed, or `Ok` if both succeeded.
#[feature("safe_dispatcher")]
pub fn run_tx(
    account: ContractAddress, hash: felt252, signature: Span<felt252>, calls: Array<Call>,
) -> Result<(), felt252> {
    let safe = IAccountSafeDispatcher { contract_address: account };
    begin_tx(account, hash, signature);
    let result = match safe.__validate__(calls.clone()) {
        Result::Ok(v) => {
            assert(v == VALIDATED, 'validate returned non-VALIDATED');
            match safe.__execute__(calls) {
                Result::Ok(_) => Result::Ok(()),
                Result::Err(data) => Result::Err(*data.at(0)),
            }
        },
        Result::Err(data) => Result::Err(*data.at(0)),
    };
    end_tx(account);
    result
}

pub fn run_session_tx(env: @Env, hash: felt252, calls: Array<Call>) -> Result<(), felt252> {
    let sig = session_signature(*env.session, (*env.session).public_key, hash);
    run_tx(*env.account, hash, sig, calls)
}

pub fn run_owner_tx(env: @Env, hash: felt252, calls: Array<Call>) -> Result<(), felt252> {
    let sig = owner_signature(*env.owner, hash);
    run_tx(*env.account, hash, sig, calls)
}

/// Runs only `__validate__`, the phase where a rejected transaction costs the account nothing.
#[feature("safe_dispatcher")]
pub fn validate_only(
    account: ContractAddress, hash: felt252, signature: Span<felt252>, calls: Array<Call>,
) -> Result<(), felt252> {
    let safe = IAccountSafeDispatcher { contract_address: account };
    begin_tx(account, hash, signature);
    let result = match safe.__validate__(calls) {
        Result::Ok(_) => Result::Ok(()),
        Result::Err(data) => Result::Err(*data.at(0)),
    };
    end_tx(account);
    result
}

pub fn session_validate_only(env: @Env, hash: felt252, calls: Array<Call>) -> Result<(), felt252> {
    let sig = session_signature(*env.session, (*env.session).public_key, hash);
    validate_only(*env.account, hash, sig, calls)
}

pub fn assert_rejected(result: Result<(), felt252>, expected: felt252) {
    match result {
        Result::Ok(()) => panic!("expected rejection, transaction passed"),
        Result::Err(err) => assert_eq!(err, expected),
    }
}

pub fn assert_ok(result: Result<(), felt252>) {
    match result {
        Result::Ok(()) => {},
        Result::Err(err) => panic!("expected success, got {}", err),
    }
}

pub fn other_key() -> StarkCurveKeyPair {
    StarkCurveKeyPairImpl::from_secret_key(OTHER_SECRET)
}

pub fn spent_a(env: @Env) -> u256 {
    let (_, spent) = env.manager().get_budget((*env.session).public_key, *env.token_a);
    spent
}

pub fn safe_account(env: @Env) -> IAccountSafeDispatcher {
    IAccountSafeDispatcher { contract_address: *env.account }
}
