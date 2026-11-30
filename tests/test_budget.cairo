use leash::interfaces::{AllowedCall, IMockERC20DispatcherTrait, TokenBudget};
use starknet::account::Call;
use crate::utils::{
    BUDGET_A, EXPIRY, EnvTrait, SUPPLY, add_session_as_owner, approve_call, assert_ok,
    assert_rejected, deploy_env, increase_allowance_call, recipient, run_session_tx,
    session_validate_only, setup, spent_a, stranger, transfer_call,
};

#[test]
fn transfer_within_budget_passes_and_is_charged() {
    let env = setup();
    assert_ok(run_session_tx(@env, 0x3001, array![transfer_call(env.token_a, recipient(), 400)]));
    assert_eq!(env.token_a().balance_of(recipient()), 400);
    assert_eq!(env.token_a().balance_of(env.account), SUPPLY - 400);
    assert_eq!(spent_a(@env), 400);
}

#[test]
fn transfer_of_exactly_the_budget_passes() {
    let env = setup();
    assert_ok(
        run_session_tx(@env, 0x3002, array![transfer_call(env.token_a, recipient(), BUDGET_A)]),
    );
    assert_eq!(spent_a(@env), BUDGET_A);
    // Budget is now exhausted; even 1 more unit is refused.
    assert_rejected(
        run_session_tx(@env, 0x3003, array![transfer_call(env.token_a, recipient(), 1)]),
        'LEASH: over budget',
    );
}

#[test]
fn single_over_budget_transfer_is_rejected_in_validate() {
    let env = setup();
    assert_rejected(
        session_validate_only(
            @env, 0x3004, array![transfer_call(env.token_a, recipient(), BUDGET_A + 1)],
        ),
        'LEASH: over budget',
    );
    assert_eq!(env.token_a().balance_of(recipient()), 0);
    assert_eq!(spent_a(@env), 0);
}

#[test]
fn budget_is_cumulative_across_transactions() {
    let env = setup();
    assert_ok(run_session_tx(@env, 0x3005, array![transfer_call(env.token_a, recipient(), 300)]));
    assert_rejected(
        run_session_tx(@env, 0x3006, array![transfer_call(env.token_a, recipient(), 300)]),
        'LEASH: over budget',
    );
    assert_ok(run_session_tx(@env, 0x3007, array![transfer_call(env.token_a, recipient(), 200)]));
    assert_eq!(spent_a(@env), 500);
    assert_eq!(env.token_a().balance_of(recipient()), 500);
}

#[test]
fn multicall_split_spend_over_budget_is_rejected() {
    let env = setup();
    // Each leg is under budget on its own; together they are not.
    let calls = array![
        transfer_call(env.token_a, recipient(), 300), transfer_call(env.token_a, recipient(), 300),
    ];
    assert_rejected(session_validate_only(@env, 0x3008, calls.clone()), 'LEASH: over budget');
    assert_rejected(run_session_tx(@env, 0x3008, calls), 'LEASH: over budget');
    assert_eq!(spent_a(@env), 0);
}

#[test]
fn multicall_of_many_small_transfers_is_aggregated() {
    let env = setup();
    let mut calls: Array<Call> = array![];
    for _ in 0..10_u32 {
        calls.append(transfer_call(env.token_a, recipient(), 50));
    }
    assert_ok(run_session_tx(@env, 0x3009, calls.clone()));
    assert_eq!(spent_a(@env), 500);
    // The eleventh 50 does not fit.
    assert_rejected(
        run_session_tx(@env, 0x300a, array![transfer_call(env.token_a, recipient(), 50)]),
        'LEASH: over budget',
    );
}

#[test]
fn approve_transfer_and_increase_allowance_share_one_budget() {
    let env = setup();
    let calls = array![
        approve_call(env.token_a, stranger(), 200), transfer_call(env.token_a, recipient(), 200),
        increase_allowance_call(env.token_a, stranger(), 101),
    ];
    assert_rejected(run_session_tx(@env, 0x300b, calls), 'LEASH: over budget');

    let calls = array![
        approve_call(env.token_a, stranger(), 200), transfer_call(env.token_a, recipient(), 200),
        increase_allowance_call(env.token_a, stranger(), 100),
    ];
    assert_ok(run_session_tx(@env, 0x300c, calls));
    assert_eq!(spent_a(@env), 500);
    assert_eq!(env.token_a().allowance(env.account, stranger()), 300);
}

#[test]
fn oversized_approve_is_rejected() {
    let env = setup();
    assert_rejected(
        run_session_tx(@env, 0x300d, array![approve_call(env.token_a, stranger(), BUDGET_A + 1)]),
        'LEASH: over budget',
    );
    // The classic "infinite approval" is the main thing this has to stop.
    let max = core::num::traits::Bounded::<u256>::MAX;
    assert_rejected(
        run_session_tx(@env, 0x300e, array![approve_call(env.token_a, stranger(), max)]),
        'LEASH: over budget',
    );
    assert_eq!(env.token_a().allowance(env.account, stranger()), 0);
}

#[test]
fn oversized_increase_allowance_is_rejected() {
    let env = setup();
    assert_rejected(
        run_session_tx(
            @env, 0x300f, array![increase_allowance_call(env.token_a, stranger(), BUDGET_A + 1)],
        ),
        'LEASH: over budget',
    );
    // Splitting the increase across calls does not help either.
    assert_rejected(
        run_session_tx(
            @env,
            0x3010,
            array![
                increase_allowance_call(env.token_a, stranger(), 250),
                increase_allowance_call(env.token_a, stranger(), 251),
            ],
        ),
        'LEASH: over budget',
    );
    assert_eq!(env.token_a().allowance(env.account, stranger()), 0);
}

#[test]
fn overflowing_multicall_is_rejected_not_wrapped() {
    let env = setup();
    let max = core::num::traits::Bounded::<u256>::MAX;
    // MAX + 1 would wrap to 0 with unchecked math.
    let calls = array![
        approve_call(env.token_a, stranger(), max), approve_call(env.token_a, stranger(), 1),
    ];
    assert_rejected(run_session_tx(@env, 0x3011, calls), 'LEASH: over budget');
}

#[test]
fn token_without_budget_defaults_to_zero() {
    let env = setup();
    // token B `transfer` is allowlisted but has no budget entry: it is capped at 0, not unlimited.
    assert_rejected(
        run_session_tx(@env, 0x3012, array![transfer_call(env.token_b, recipient(), 1)]),
        'LEASH: over budget',
    );
    assert_ok(run_session_tx(@env, 0x3013, array![transfer_call(env.token_b, recipient(), 0)]));
    assert_eq!(env.token_b().balance_of(recipient()), 0);
}

#[test]
fn zero_amount_approve_can_clear_an_allowance() {
    let env = setup();
    assert_ok(run_session_tx(@env, 0x3014, array![approve_call(env.token_a, stranger(), 100)]));
    assert_ok(run_session_tx(@env, 0x3015, array![approve_call(env.token_a, stranger(), 0)]));
    assert_eq!(env.token_a().allowance(env.account, stranger()), 0);
    // Clearing does not refund budget: approvals are charged when made.
    assert_eq!(spent_a(@env), 100);
}

#[test]
fn camel_case_and_transfer_from_selectors_are_charged() {
    let env = deploy_env();
    add_session_as_owner(
        @env,
        env.session.public_key,
        EXPIRY,
        array![
            AllowedCall { to: env.token_a, selector: selector!("increaseAllowance") },
            AllowedCall { to: env.token_a, selector: selector!("transfer_from") },
            AllowedCall { to: env.token_a, selector: selector!("transferFrom") },
        ],
        array![TokenBudget { token: env.token_a, max_amount: 100 }],
    );
    let mut camel: Array<felt252> = array![];
    stranger().serialize(ref camel);
    101_u256.serialize(ref camel);
    let mut from: Array<felt252> = array![];
    env.account.serialize(ref from);
    recipient().serialize(ref from);
    101_u256.serialize(ref from);

    // Validation only: these selectors do not exist on the mock, we just need the policy check.
    assert_rejected(
        session_validate_only(
            @env,
            0x3016,
            array![
                Call {
                    to: env.token_a,
                    selector: selector!("increaseAllowance"),
                    calldata: camel.span()
                },
            ],
        ),
        'LEASH: over budget',
    );
    assert_rejected(
        session_validate_only(
            @env,
            0x3017,
            array![
                Call {
                    to: env.token_a, selector: selector!("transfer_from"), calldata: from.span()
                }
            ],
        ),
        'LEASH: over budget',
    );
    assert_rejected(
        session_validate_only(
            @env,
            0x3018,
            array![
                Call { to: env.token_a, selector: selector!("transferFrom"), calldata: from.span() }
            ],
        ),
        'LEASH: over budget',
    );
}

#[test]
fn malformed_spend_calldata_is_rejected() {
    let env = setup();
    // Extra trailing felt.
    let mut extra: Array<felt252> = array![];
    recipient().serialize(ref extra);
    1_u256.serialize(ref extra);
    extra.append(0);
    assert_rejected(
        session_validate_only(
            @env,
            0x3019,
            array![
                Call { to: env.token_a, selector: selector!("transfer"), calldata: extra.span() }
            ],
        ),
        'LEASH: bad spend calldata',
    );
    // Missing high word.
    let short = array![recipient().into(), 1];
    assert_rejected(
        session_validate_only(
            @env,
            0x301a,
            array![
                Call { to: env.token_a, selector: selector!("transfer"), calldata: short.span() }
            ],
        ),
        'LEASH: bad spend calldata',
    );
    // A "low" word that does not fit in u128 cannot be used to smuggle a large value.
    let big_low: felt252 = 0x100000000000000000000000000000000; // 2^128
    let wide = array![recipient().into(), big_low, 0];
    assert_rejected(
        session_validate_only(
            @env,
            0x301b,
            array![
                Call { to: env.token_a, selector: selector!("transfer"), calldata: wide.span() }
            ],
        ),
        'LEASH: bad amount',
    );
}

#[test]
#[feature("safe_dispatcher")]
#[fuzzer(runs: 64, seed: 20261130)]
fn fuzz_single_transfer_respects_budget(raw: u128) {
    let env = setup();
    let amount: u256 = (raw % 1001).into();
    let result = run_session_tx(
        @env, 0x4000, array![transfer_call(env.token_a, recipient(), amount)],
    );
    if amount <= BUDGET_A {
        assert_ok(result);
        assert_eq!(spent_a(@env), amount);
    } else {
        assert_rejected(result, 'LEASH: over budget');
        assert_eq!(spent_a(@env), 0);
    }
}

#[test]
#[fuzzer(runs: 64, seed: 7)]
fn fuzz_two_leg_multicall_respects_budget(a: u16, b: u16) {
    let env = setup();
    let a: u256 = (a % 400).into();
    let b: u256 = (b % 400).into();
    let calls = array![
        transfer_call(env.token_a, recipient(), a), approve_call(env.token_a, stranger(), b),
    ];
    let result = run_session_tx(@env, 0x4001, calls);
    if a + b <= BUDGET_A {
        assert_ok(result);
        assert_eq!(spent_a(@env), a + b);
    } else {
        assert_rejected(result, 'LEASH: over budget');
    }
}
