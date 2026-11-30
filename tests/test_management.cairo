use leash::interfaces::{
    AllowedCall, ISessionManagerDispatcherTrait, ISessionManagerSafeDispatcher,
    ISessionManagerSafeDispatcherTrait, TokenBudget,
};
use leash::session::SessionPolicyComponent;
use snforge_std::{
    EventSpyAssertionsTrait, spy_events, start_cheat_block_timestamp_global,
    start_cheat_caller_address, stop_cheat_caller_address,
};
use crate::utils::{
    EXPIRY, Env, EnvTrait, NOW, add_session_as_owner, assert_ok, assert_rejected, default_allowlist,
    default_budgets, deploy_env, recipient, revoke_as_owner, run_session_tx, setup, spent_a,
    stranger, transfer_call,
};

#[feature("safe_dispatcher")]
fn try_add(
    env: @Env,
    caller: starknet::ContractAddress,
    key: felt252,
    expiry: u64,
    allowed: Array<AllowedCall>,
    budgets: Array<TokenBudget>,
) -> Result<(), felt252> {
    let safe = ISessionManagerSafeDispatcher { contract_address: *env.account };
    start_cheat_caller_address(*env.account, caller);
    let res = match safe.add_session(key, expiry, allowed, budgets) {
        Result::Ok(()) => Result::Ok(()),
        Result::Err(data) => Result::Err(*data.at(0)),
    };
    stop_cheat_caller_address(*env.account);
    res
}

#[test]
fn non_owner_cannot_add_session() {
    let env = deploy_env();
    assert_rejected(
        try_add(
            @env,
            stranger(),
            env.session.public_key,
            EXPIRY,
            default_allowlist(@env),
            default_budgets(@env),
        ),
        'LEASH: only self',
    );
    // A session key holder calling the account directly is just another stranger.
    assert_rejected(
        try_add(
            @env,
            env.target,
            env.session.public_key,
            EXPIRY,
            default_allowlist(@env),
            default_budgets(@env),
        ),
        'LEASH: only self',
    );
    assert_eq!(env.manager().get_session(env.session.public_key).id, 0);
}

#[test]
#[should_panic(expected: 'LEASH: only self')]
fn non_owner_cannot_revoke_session() {
    let env = setup();
    start_cheat_caller_address(env.account, stranger());
    env.manager().revoke_session(env.session.public_key);
}

#[test]
fn add_session_rejects_bad_parameters() {
    let env = deploy_env();
    let me = env.account;
    let key = env.session.public_key;

    assert_rejected(
        try_add(@env, me, 0, EXPIRY, default_allowlist(@env), default_budgets(@env)),
        'LEASH: zero session key',
    );
    assert_rejected(
        try_add(@env, me, key, NOW, default_allowlist(@env), default_budgets(@env)),
        'LEASH: bad expiry',
    );
    assert_rejected(
        try_add(@env, me, key, EXPIRY, array![], default_budgets(@env)), 'LEASH: empty allowlist',
    );
    assert_rejected(
        try_add(
            @env,
            me,
            key,
            EXPIRY,
            array![AllowedCall { to: env.account, selector: selector!("add_session") }],
            array![],
        ),
        'LEASH: self call forbidden',
    );
    assert_rejected(
        try_add(
            @env,
            me,
            key,
            EXPIRY,
            array![AllowedCall { to: 0.try_into().unwrap(), selector: selector!("transfer") }],
            array![],
        ),
        'LEASH: zero address',
    );
    assert_rejected(
        try_add(
            @env,
            me,
            key,
            EXPIRY,
            default_allowlist(@env),
            array![
                TokenBudget { token: env.token_a, max_amount: 1 },
                TokenBudget { token: env.token_a, max_amount: 1_000_000 },
            ],
        ),
        'LEASH: duplicate budget',
    );
    assert_eq!(env.manager().get_session(key).id, 0);
}

#[test]
fn revoke_unknown_or_twice_is_rejected() {
    let env = setup();
    assert_rejected(try_revoke(@env, 0x999), 'LEASH: unknown session');
    assert_ok(try_revoke(@env, env.session.public_key));
    assert_rejected(try_revoke(@env, env.session.public_key), 'LEASH: session revoked');
}

#[feature("safe_dispatcher")]
fn try_revoke(env: @Env, key: felt252) -> Result<(), felt252> {
    let safe = ISessionManagerSafeDispatcher { contract_address: *env.account };
    start_cheat_caller_address(*env.account, *env.account);
    let res = match safe.revoke_session(key) {
        Result::Ok(()) => Result::Ok(()),
        Result::Err(data) => Result::Err(*data.at(0)),
    };
    stop_cheat_caller_address(*env.account);
    res
}

#[test]
fn re_adding_a_key_starts_a_clean_session() {
    let env = setup();
    assert_ok(run_session_tx(@env, 0x2001, array![transfer_call(env.token_a, recipient(), 400)]));
    assert_eq!(spent_a(@env), 400);
    revoke_as_owner(@env, env.session.public_key);

    // New registration: only target ping, nothing on token A.
    add_session_as_owner(
        @env,
        env.session.public_key,
        EXPIRY,
        array![AllowedCall { to: env.target, selector: selector!("ping") }],
        array![],
    );
    let info = env.manager().get_session(env.session.public_key);
    assert_eq!(info.id, 2);
    assert!(!info.revoked);
    // Old allowlist entries and spend counters belong to id 1 and are gone.
    assert!(
        !env.manager().is_call_allowed(env.session.public_key, env.token_a, selector!("transfer")),
    );
    assert_eq!(spent_a(@env), 0);
    assert_rejected(
        run_session_tx(@env, 0x2002, array![transfer_call(env.token_a, recipient(), 1)]),
        'LEASH: call not allowed',
    );
}

#[test]
fn session_lifecycle_emits_events() {
    let env = deploy_env();
    let mut spy = spy_events();
    add_session_as_owner(
        @env, env.session.public_key, EXPIRY, default_allowlist(@env), default_budgets(@env),
    );
    assert_ok(run_session_tx(@env, 0x2003, array![transfer_call(env.token_a, recipient(), 120)]));
    revoke_as_owner(@env, env.session.public_key);

    spy
        .assert_emitted(
            @array![
                (
                    env.account,
                    SessionPolicyComponent::Event::SessionAdded(
                        SessionPolicyComponent::SessionAdded {
                            session_key: env.session.public_key,
                            id: 1,
                            expiry: EXPIRY,
                            allowed_count: 5,
                            budget_count: 1,
                        },
                    ),
                ),
                (
                    env.account,
                    SessionPolicyComponent::Event::SessionSpent(
                        SessionPolicyComponent::SessionSpent {
                            session_key: env.session.public_key,
                            token: env.token_a,
                            amount: 120,
                            total_spent: 120,
                        },
                    ),
                ),
                (
                    env.account,
                    SessionPolicyComponent::Event::SessionRevoked(
                        SessionPolicyComponent::SessionRevoked {
                            session_key: env.session.public_key, id: 1,
                        },
                    ),
                ),
            ],
        );
}

#[test]
fn add_session_expiry_is_checked_against_current_time() {
    let env = deploy_env();
    start_cheat_block_timestamp_global(EXPIRY + 10);
    assert_rejected(
        try_add(
            @env,
            env.account,
            env.session.public_key,
            EXPIRY,
            default_allowlist(@env),
            default_budgets(@env),
        ),
        'LEASH: bad expiry',
    );
}
