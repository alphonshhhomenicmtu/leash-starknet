use leash::interfaces::{
    AllowedCall, IAccountSafeDispatcherTrait, IMockERC20DispatcherTrait, IMockTargetDispatcherTrait,
    TokenBudget,
};
use snforge_std::start_cheat_block_timestamp_global;
use starknet::account::Call;
use crate::utils::{
    EXPIRY, EnvTrait, add_session_as_owner, assert_ok, assert_rejected, begin_tx, deploy_env,
    end_tx, other_key, ping_call, recipient, revoke_as_owner, run_session_tx, run_tx, safe_account,
    session_signature, session_validate_only, setup, spent_a, transfer_call, validate_only,
};

#[test]
fn allowlisted_non_token_call_passes() {
    let env = setup();
    assert_ok(run_session_tx(@env, 0x5001, array![ping_call(env.target, 77)]));
    assert_eq!(env.target().last_value(), 77);
}

#[test]
fn expired_session_is_rejected() {
    let env = setup();
    start_cheat_block_timestamp_global(EXPIRY);
    // Expiry is exclusive: at `expiry` the key is already dead.
    assert_rejected(
        session_validate_only(@env, 0x5002, array![ping_call(env.target, 1)]),
        'LEASH: session expired',
    );
    start_cheat_block_timestamp_global(EXPIRY + 86400);
    assert_rejected(
        run_session_tx(@env, 0x5003, array![transfer_call(env.token_a, recipient(), 1)]),
        'LEASH: session expired',
    );
}

#[test]
fn session_works_until_the_last_second() {
    let env = setup();
    start_cheat_block_timestamp_global(EXPIRY - 1);
    assert_ok(run_session_tx(@env, 0x5004, array![ping_call(env.target, 1)]));
}

#[test]
#[feature("safe_dispatcher")]
fn execute_rechecks_expiry_after_validate() {
    // `__validate__` on Starknet sees a coarse block timestamp. Model a tx that passes
    // validation just before expiry and executes after it: `__execute__` must still refuse.
    let env = setup();
    let hash = 0x5005;
    let calls = array![transfer_call(env.token_a, recipient(), 100)];
    begin_tx(env.account, hash, session_signature(env.session, env.session.public_key, hash));
    start_cheat_block_timestamp_global(EXPIRY - 1);
    assert!(safe_account(@env).__validate__(calls.clone()).is_ok());
    start_cheat_block_timestamp_global(EXPIRY);
    match safe_account(@env).__execute__(calls) {
        Result::Ok(_) => panic!("execute ran on an expired session"),
        Result::Err(data) => assert_eq!(*data.at(0), 'LEASH: session expired'),
    }
    end_tx(env.account);
    assert_eq!(env.token_a().balance_of(recipient()), 0);
    assert_eq!(spent_a(@env), 0);
}

#[test]
fn revoked_session_is_rejected() {
    let env = setup();
    assert_ok(run_session_tx(@env, 0x5006, array![ping_call(env.target, 1)]));
    revoke_as_owner(@env, env.session.public_key);
    assert_rejected(
        run_session_tx(@env, 0x5007, array![ping_call(env.target, 2)]), 'LEASH: session revoked',
    );
    assert_eq!(env.target().last_value(), 1);
}

#[test]
fn unknown_session_key_is_rejected() {
    let env = setup();
    let stranger_key = other_key();
    let hash = 0x5008;
    let sig = session_signature(stranger_key, stranger_key.public_key, hash);
    assert_rejected(
        validate_only(env.account, hash, sig, array![ping_call(env.target, 1)]),
        'LEASH: unknown session',
    );
}

#[test]
fn session_signature_from_wrong_key_is_rejected() {
    let env = setup();
    let hash = 0x5009;
    // Claims to be the registered session key but is signed by someone else.
    let forged = session_signature(other_key(), env.session.public_key, hash);
    assert_rejected(
        run_tx(env.account, hash, forged, array![ping_call(env.target, 1)]),
        'LEASH: invalid signature',
    );
}

#[test]
fn non_allowlisted_contract_is_rejected() {
    let env = setup();
    // Same selector, different contract: `ping` is allowed on `target` only.
    let other_target = env.token_a;
    assert_rejected(
        run_session_tx(@env, 0x500a, array![ping_call(other_target, 1)]), 'LEASH: call not allowed',
    );
}

#[test]
fn non_allowlisted_selector_is_rejected() {
    let env = setup();
    let pong = Call { to: env.target, selector: selector!("pong"), calldata: array![1].span() };
    assert_rejected(run_session_tx(@env, 0x500b, array![pong]), 'LEASH: call not allowed');

    let mut data: Array<felt252> = array![];
    env.account.serialize(ref data);
    recipient().serialize(ref data);
    1_u256.serialize(ref data);
    let pull = Call {
        to: env.token_a, selector: selector!("transfer_from"), calldata: data.span(),
    };
    assert_rejected(run_session_tx(@env, 0x500c, array![pull]), 'LEASH: call not allowed');
}

#[test]
fn one_bad_leg_rejects_the_whole_multicall() {
    let env = setup();
    let pong = Call { to: env.target, selector: selector!("pong"), calldata: array![1].span() };
    let calls = array![ping_call(env.target, 5), transfer_call(env.token_a, recipient(), 10), pong];
    assert_rejected(run_session_tx(@env, 0x500d, calls), 'LEASH: call not allowed');
    assert_eq!(env.target().last_value(), 0);
    assert_eq!(env.token_a().balance_of(recipient()), 0);
}

#[test]
fn session_cannot_call_the_account_itself() {
    let env = setup();
    // Even a call that looks harmless is refused: the account's own entrypoints
    // (add_session, revoke_session, set_owner_public_key) are owner territory.
    let mut calldata: Array<felt252> = array![];
    env.session.public_key.serialize(ref calldata);
    (EXPIRY + 1_000_000).serialize(ref calldata);
    array![AllowedCall { to: env.token_a, selector: selector!("transfer") }]
        .serialize(ref calldata);
    let max = core::num::traits::Bounded::<u256>::MAX;
    array![TokenBudget { token: env.token_a, max_amount: max }].serialize(ref calldata);
    let escalate = Call {
        to: env.account, selector: selector!("add_session"), calldata: calldata.span(),
    };
    assert_rejected(run_session_tx(@env, 0x500e, array![escalate]), 'LEASH: self call forbidden');

    let rotate = Call {
        to: env.account,
        selector: selector!("set_owner_public_key"),
        calldata: array![env.session.public_key].span(),
    };
    assert_rejected(run_session_tx(@env, 0x500f, array![rotate]), 'LEASH: self call forbidden');
}

#[test]
fn empty_session_multicall_is_rejected() {
    let env = setup();
    assert_rejected(run_session_tx(@env, 0x5010, array![]), 'LEASH: empty multicall');
}

#[test]
fn two_sessions_have_independent_budgets() {
    let env = deploy_env();
    let second = other_key();
    let allow = array![AllowedCall { to: env.token_a, selector: selector!("transfer") }];
    add_session_as_owner(
        @env,
        env.session.public_key,
        EXPIRY,
        allow.clone(),
        array![TokenBudget { token: env.token_a, max_amount: 100 }],
    );
    add_session_as_owner(
        @env,
        second.public_key,
        EXPIRY,
        allow,
        array![TokenBudget { token: env.token_a, max_amount: 50 }],
    );
    assert_ok(run_session_tx(@env, 0x5011, array![transfer_call(env.token_a, recipient(), 100)]));

    let hash = 0x5012;
    let sig = session_signature(second, second.public_key, hash);
    assert_rejected(
        run_tx(env.account, hash, sig, array![transfer_call(env.token_a, recipient(), 51)]),
        'LEASH: over budget',
    );
    let hash = 0x5013;
    let sig = session_signature(second, second.public_key, hash);
    assert_ok(run_tx(env.account, hash, sig, array![transfer_call(env.token_a, recipient(), 50)]));
    assert_eq!(env.token_a().balance_of(recipient()), 150);
}
