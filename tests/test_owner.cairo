use leash::interfaces::{
    AllowedCall, IAccountDispatcherTrait, IAccountSafeDispatcherTrait, IMockERC20DispatcherTrait,
    ISRC5_ID, ISRC6_ID, ISessionManagerDispatcherTrait, TokenBudget,
};
use snforge_std::signature::stark_curve::StarkCurveSignerImpl;
use snforge_std::{
    CheatSpan, cheat_caller_address, start_cheat_caller_address, start_cheat_signature,
    start_cheat_transaction_hash, stop_cheat_caller_address, stop_cheat_signature,
    stop_cheat_transaction_hash,
};
use starknet::VALIDATED;
use starknet::account::Call;
use crate::utils::{
    BUDGET_A, EXPIRY, EnvTrait, SUPPLY, assert_ok, assert_rejected, begin_tx, deploy_env, end_tx,
    other_key, owner_signature, recipient, run_owner_tx, run_tx, safe_account, session_signature,
    setup, stranger, transfer_call, validate_only, zero,
};

#[test]
fn owner_can_transfer_without_limits() {
    let env = setup();
    // Far above the session budget: the owner key is not on a leash.
    let amount: u256 = 10_000;
    assert_ok(run_owner_tx(@env, 0x1001, array![transfer_call(env.token_a, recipient(), amount)]));
    assert_eq!(env.token_a().balance_of(recipient()), amount);
    assert_eq!(env.token_a().balance_of(env.account), SUPPLY - amount);
}

#[test]
fn owner_registers_session_through_signed_self_call() {
    let env = deploy_env();
    let mut calldata: Array<felt252> = array![];
    env.session.public_key.serialize(ref calldata);
    EXPIRY.serialize(ref calldata);
    array![AllowedCall { to: env.token_a, selector: selector!("transfer") }]
        .serialize(ref calldata);
    array![TokenBudget { token: env.token_a, max_amount: BUDGET_A }].serialize(ref calldata);
    let add = Call {
        to: env.account, selector: selector!("add_session"), calldata: calldata.span(),
    };

    // Protocol entry has caller 0, but the inner self-call must see the account as its caller,
    // so the caller cheat is limited to exactly one call into the account per phase.
    let hash = 0x1002;
    start_cheat_transaction_hash(env.account, hash);
    start_cheat_signature(env.account, owner_signature(env.owner, hash));
    let one: NonZero<usize> = 1_usize.try_into().unwrap();
    cheat_caller_address(env.account, zero(), CheatSpan::TargetCalls(one));
    assert_eq!(env.account().__validate__(array![add]), VALIDATED);
    cheat_caller_address(env.account, zero(), CheatSpan::TargetCalls(one));
    env.account().__execute__(array![add]);
    stop_cheat_transaction_hash(env.account);
    stop_cheat_signature(env.account);

    let info = env.manager().get_session(env.session.public_key);
    assert_eq!(info.id, 1);
    assert_eq!(info.expiry, EXPIRY);
    assert!(!info.revoked);
    assert!(
        env.manager().is_call_allowed(env.session.public_key, env.token_a, selector!("transfer"))
    );
    assert_eq!(env.manager().get_budget(env.session.public_key, env.token_a), (BUDGET_A, 0));
}

#[test]
fn wrong_owner_signature_is_rejected() {
    let env = setup();
    let forged = owner_signature(other_key(), 0x1003);
    assert_rejected(
        validate_only(
            env.account, 0x1003, forged, array![transfer_call(env.token_a, recipient(), 1)],
        ),
        'LEASH: invalid signature',
    );
}

#[test]
fn owner_signature_over_other_hash_is_rejected() {
    let env = setup();
    let sig = owner_signature(env.owner, 0xaaaa);
    assert_rejected(
        run_tx(env.account, 0xbbbb, sig, array![transfer_call(env.token_a, recipient(), 1)]),
        'LEASH: invalid signature',
    );
}

#[test]
fn malformed_signature_length_is_rejected() {
    let env = setup();
    let (r, s) = env.owner.sign(0x1004).unwrap();
    assert_rejected(
        validate_only(env.account, 0x1004, array![r, s, 0].span(), array![]),
        'LEASH: invalid signature',
    );
}

#[test]
#[should_panic(expected: 'LEASH: invalid caller')]
fn execute_from_non_protocol_caller_is_rejected() {
    let env = setup();
    start_cheat_caller_address(env.account, stranger());
    env.account().__execute__(array![transfer_call(env.token_a, recipient(), 1)]);
}

#[test]
fn off_chain_signatures_are_owner_only() {
    let env = setup();
    let hash = 0x1005;
    let (r, s) = env.owner.sign(hash).unwrap();
    assert_eq!(env.account().is_valid_signature(hash, array![r, s]), VALIDATED);

    // A session key must not be able to sign permits or outside-execution payloads.
    let session_sig = session_signature(env.session, env.session.public_key, hash);
    let mut as_array: Array<felt252> = array![];
    for felt in session_sig {
        as_array.append(*felt);
    }
    assert_eq!(env.account().is_valid_signature(hash, as_array), 0);
    let (sr, ss) = env.session.sign(hash).unwrap();
    assert_eq!(env.account().is_valid_signature(hash, array![sr, ss]), 0);
}

#[test]
#[feature("safe_dispatcher")]
fn declare_and_deploy_validation_reject_session_keys() {
    let env = setup();
    let hash = 0x1006;
    begin_tx(env.account, hash, session_signature(env.session, env.session.public_key, hash));
    match safe_account(@env).__validate_declare__(0x123) {
        Result::Ok(_) => panic!("session key validated a declare"),
        Result::Err(data) => assert_eq!(*data.at(0), 'LEASH: invalid signature'),
    }
    match safe_account(@env).__validate_deploy__(0x123, 0, env.owner.public_key) {
        Result::Ok(_) => panic!("session key validated a deploy"),
        Result::Err(data) => assert_eq!(*data.at(0), 'LEASH: invalid signature'),
    }
    end_tx(env.account);

    begin_tx(env.account, hash, owner_signature(env.owner, hash));
    assert_eq!(env.account().__validate_declare__(0x123), VALIDATED);
    end_tx(env.account);
}

#[test]
fn supports_src6_and_src5() {
    let env = setup();
    assert!(env.account().supports_interface(ISRC6_ID));
    assert!(env.account().supports_interface(ISRC5_ID));
    assert!(!env.account().supports_interface(0x1234));
}

#[test]
fn owner_key_rotation_is_self_only() {
    let env = setup();
    let new_owner = other_key();
    start_cheat_caller_address(env.account, env.account);
    env.account().set_owner_public_key(new_owner.public_key);
    stop_cheat_caller_address(env.account);
    assert_eq!(env.account().get_owner_public_key(), new_owner.public_key);

    // Old owner key no longer validates.
    assert_rejected(
        run_owner_tx(@env, 0x1007, array![transfer_call(env.token_a, recipient(), 1)]),
        'LEASH: invalid signature',
    );
}

#[test]
#[should_panic(expected: 'LEASH: only self')]
fn owner_key_rotation_by_stranger_is_rejected() {
    let env = setup();
    start_cheat_caller_address(env.account, stranger());
    env.account().set_owner_public_key(0x42);
}
