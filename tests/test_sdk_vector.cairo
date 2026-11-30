//! Replays tests/fixtures/sdk_vector.txt, produced by `npm run vector` in sdk/.
//!
//! The fixture holds a real v3 INVOKE hash and a session signature computed by starknet.js and
//! `LeashSessionSigner`, plus the `add_session` calldata from the SDK encoder. If either side
//! drifts (signature layout, Serde order, u256 split, selector), this test fails.

use leash::interfaces::{
    IAccountDispatcher, IAccountDispatcherTrait, IAccountSafeDispatcher,
    IAccountSafeDispatcherTrait, IMockERC20Dispatcher, IMockERC20DispatcherTrait,
    ISessionManagerDispatcher, ISessionManagerDispatcherTrait, SESSION_MAGIC,
};
use snforge_std::fs::{FileParser, FileTrait};
use snforge_std::signature::stark_curve::StarkCurveKeyPairImpl;
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, declare, start_cheat_block_timestamp_global,
    start_cheat_caller_address, start_cheat_signature, start_cheat_transaction_hash,
    stop_cheat_caller_address,
};
use starknet::account::Call;
use starknet::syscalls::call_contract_syscall;
use starknet::{ContractAddress, SyscallResultTrait, VALIDATED};
use crate::utils::{NOW, OWNER_SECRET, SESSION_SECRET, SUPPLY, zero};

#[derive(Drop, Serde)]
struct SdkVector {
    session_pubkey: felt252,
    expiry: u64,
    budget: u256,
    tx_hash: felt252,
    signature: Array<felt252>,
    calls: Array<Call>,
    add_session_calldata: Array<felt252>,
    expected_spend: u256,
}

fn addr(value: felt252) -> ContractAddress {
    value.try_into().unwrap()
}

// Must match VECTOR in sdk/src/vector.ts.
fn account_addr() -> ContractAddress {
    addr(0x1ea5)
}
fn token_addr() -> ContractAddress {
    addr(0x70ce)
}
fn recipient_addr() -> ContractAddress {
    addr(0x5eed)
}

fn load() -> SdkVector {
    let file = FileTrait::new("tests/fixtures/sdk_vector.txt");
    FileParser::<SdkVector>::parse_txt(@file).expect('sdk vector does not parse')
}

fn deploy_at_vector_addresses() {
    start_cheat_block_timestamp_global(NOW);
    let owner = StarkCurveKeyPairImpl::from_secret_key(OWNER_SECRET);
    let account_class = declare("LeashAccount").unwrap().contract_class();
    account_class.deploy_at(@array![owner.public_key], account_addr()).unwrap();

    let token_class = declare("MockERC20").unwrap().contract_class();
    let mut args: Array<felt252> = array![];
    account_addr().serialize(ref args);
    SUPPLY.serialize(ref args);
    token_class.deploy_at(@args, token_addr()).unwrap();
}

fn register_from_sdk_calldata(v: @SdkVector) {
    // What an owner-signed multicall does: the account calls its own add_session.
    start_cheat_caller_address(account_addr(), account_addr());
    call_contract_syscall(account_addr(), selector!("add_session"), v.add_session_calldata.span())
        .unwrap_syscall();
    stop_cheat_caller_address(account_addr());
}

#[test]
fn sdk_vector_layout_matches_contract() {
    let v = load();
    // Same key derivation on both sides.
    assert_eq!(v.session_pubkey, StarkCurveKeyPairImpl::from_secret_key(SESSION_SECRET).public_key);
    assert_eq!(v.signature.len(), 4);
    assert_eq!(*v.signature.at(0), SESSION_MAGIC);
    assert_eq!(*v.signature.at(1), v.session_pubkey);
    assert_eq!(v.calls.len(), 1);
    let call = *v.calls.at(0);
    assert_eq!(call.to, token_addr());
    assert_eq!(call.selector, selector!("transfer"));
    assert_eq!(
        leash::session::spend_amount(call.selector, call.calldata), Option::Some(v.expected_spend)
    );
}

#[test]
fn sdk_add_session_calldata_registers_expected_policy() {
    let v = load();
    deploy_at_vector_addresses();
    register_from_sdk_calldata(@v);

    let manager = ISessionManagerDispatcher { contract_address: account_addr() };
    let info = manager.get_session(v.session_pubkey);
    assert_eq!(info.id, 1);
    assert_eq!(info.expiry, v.expiry);
    assert!(!info.revoked);
    assert!(manager.is_call_allowed(v.session_pubkey, token_addr(), selector!("transfer")));
    assert_eq!(manager.get_budget(v.session_pubkey, token_addr()), (v.budget, 0));
}

#[test]
fn sdk_signed_transaction_validates_and_executes() {
    let v = load();
    deploy_at_vector_addresses();
    register_from_sdk_calldata(@v);

    start_cheat_transaction_hash(account_addr(), v.tx_hash);
    start_cheat_signature(account_addr(), v.signature.span());
    start_cheat_caller_address(account_addr(), zero());
    let account = IAccountDispatcher { contract_address: account_addr() };
    assert_eq!(account.__validate__(v.calls.clone()), VALIDATED);
    account.__execute__(v.calls.clone());

    let token = IMockERC20Dispatcher { contract_address: token_addr() };
    assert_eq!(token.balance_of(recipient_addr()), v.expected_spend);
    let manager = ISessionManagerDispatcher { contract_address: account_addr() };
    assert_eq!(manager.get_budget(v.session_pubkey, token_addr()), (v.budget, v.expected_spend));
}

#[test]
#[feature("safe_dispatcher")]
fn sdk_signature_is_bound_to_the_hash() {
    let v = load();
    deploy_at_vector_addresses();
    register_from_sdk_calldata(@v);

    start_cheat_transaction_hash(account_addr(), v.tx_hash + 1);
    start_cheat_signature(account_addr(), v.signature.span());
    start_cheat_caller_address(account_addr(), zero());
    let safe = IAccountSafeDispatcher { contract_address: account_addr() };
    match safe.__validate__(v.calls.clone()) {
        Result::Ok(_) => panic!("signature accepted for a different hash"),
        Result::Err(data) => assert_eq!(*data.at(0), 'LEASH: invalid signature'),
    }
}
