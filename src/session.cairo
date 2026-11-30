//! Session policy component.
//!
//! A session is a Stark public key the owner registers with:
//! - an expiry (unix seconds, exclusive),
//! - an allowlist of exact (contract, selector) pairs,
//! - a per-token cumulative budget.
//!
//! Every call the session makes that can move or approve tokens is parsed and charged against
//! the budget of the contract being called. A token with no configured budget has a budget of
//! zero, so an allowlisted spend selector on an unbudgeted token can only be used with amount 0.

use starknet::ContractAddress;

/// Token-moving selectors that are charged against the budget. Both snake_case and camelCase
/// spellings are covered so a token exposing the legacy names cannot be used to slip past.
pub fn spend_amount(selector: felt252, calldata: Span<felt252>) -> Option<u256> {
    // (spender|recipient, amount_low, amount_high)
    if selector == selector!("transfer")
        || selector == selector!("approve")
        || selector == selector!("increase_allowance")
        || selector == selector!("increaseAllowance") {
        assert(calldata.len() == 3, 'LEASH: bad spend calldata');
        return Option::Some(read_u256(*calldata.at(1), *calldata.at(2)));
    }
    // (sender, recipient, amount_low, amount_high)
    if selector == selector!("transfer_from") || selector == selector!("transferFrom") {
        assert(calldata.len() == 4, 'LEASH: bad spend calldata');
        return Option::Some(read_u256(*calldata.at(2), *calldata.at(3)));
    }
    Option::None
}

fn read_u256(low: felt252, high: felt252) -> u256 {
    let low: Option<u128> = low.try_into();
    let high: Option<u128> = high.try_into();
    match (low, high) {
        (Option::Some(low), Option::Some(high)) => u256 { low, high },
        _ => core::panic_with_felt252('LEASH: bad amount'),
    }
}

#[derive(Copy, Drop, Serde, PartialEq, Debug)]
pub struct SpendDelta {
    pub token: ContractAddress,
    pub amount: u256,
}

#[starknet::component]
pub mod SessionPolicyComponent {
    use core::num::traits::{CheckedAdd, Zero};
    use starknet::account::Call;
    use starknet::storage::{
        Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess,
        StoragePointerWriteAccess,
    };
    use starknet::{ContractAddress, get_block_timestamp, get_caller_address, get_contract_address};
    use crate::interfaces::{AllowedCall, ISessionManager, SessionInfo, TokenBudget};
    use super::{SpendDelta, spend_amount};

    #[storage]
    pub struct Storage {
        Leash_sessions: Map<felt252, SessionInfo>,
        Leash_last_id: u64,
        Leash_allowed: Map<(u64, ContractAddress, felt252), bool>,
        Leash_budget: Map<(u64, ContractAddress), u256>,
        Leash_spent: Map<(u64, ContractAddress), u256>,
    }

    #[event]
    #[derive(Drop, PartialEq, starknet::Event)]
    pub enum Event {
        SessionAdded: SessionAdded,
        SessionRevoked: SessionRevoked,
        SessionSpent: SessionSpent,
    }

    #[derive(Drop, PartialEq, starknet::Event)]
    pub struct SessionAdded {
        #[key]
        pub session_key: felt252,
        pub id: u64,
        pub expiry: u64,
        pub allowed_count: u32,
        pub budget_count: u32,
    }

    #[derive(Drop, PartialEq, starknet::Event)]
    pub struct SessionRevoked {
        #[key]
        pub session_key: felt252,
        pub id: u64,
    }

    #[derive(Drop, PartialEq, starknet::Event)]
    pub struct SessionSpent {
        #[key]
        pub session_key: felt252,
        #[key]
        pub token: ContractAddress,
        pub amount: u256,
        pub total_spent: u256,
    }

    #[embeddable_as(SessionManagerImpl)]
    impl SessionManager<
        TContractState, +HasComponent<TContractState>,
    > of ISessionManager<ComponentState<TContractState>> {
        fn add_session(
            ref self: ComponentState<TContractState>,
            session_key: felt252,
            expiry: u64,
            allowed_calls: Array<AllowedCall>,
            token_budgets: Array<TokenBudget>,
        ) {
            self.assert_only_self();
            assert(session_key != 0, 'LEASH: zero session key');
            assert(expiry > get_block_timestamp(), 'LEASH: bad expiry');
            assert(allowed_calls.len() > 0, 'LEASH: empty allowlist');

            // A fresh id per registration: re-adding a key never inherits old allowlist
            // entries or old spend counters.
            let id = self.Leash_last_id.read() + 1;
            self.Leash_last_id.write(id);

            let this = get_contract_address();
            for call in allowed_calls.span() {
                assert(call.to.is_non_zero(), 'LEASH: zero address');
                assert(*call.to != this, 'LEASH: self call forbidden');
                self.Leash_allowed.write((id, *call.to, *call.selector), true);
            }

            let mut seen: Array<ContractAddress> = array![];
            for budget in token_budgets.span() {
                assert(budget.token.is_non_zero(), 'LEASH: zero address');
                for prev in seen.span() {
                    assert(prev != budget.token, 'LEASH: duplicate budget');
                }
                seen.append(*budget.token);
                self.Leash_budget.write((id, *budget.token), *budget.max_amount);
            }

            self.Leash_sessions.write(session_key, SessionInfo { id, expiry, revoked: false });
            self
                .emit(
                    SessionAdded {
                        session_key,
                        id,
                        expiry,
                        allowed_count: allowed_calls.len(),
                        budget_count: token_budgets.len(),
                    },
                );
        }

        fn revoke_session(ref self: ComponentState<TContractState>, session_key: felt252) {
            self.assert_only_self();
            let mut info = self.Leash_sessions.read(session_key);
            assert(info.id != 0, 'LEASH: unknown session');
            assert(!info.revoked, 'LEASH: session revoked');
            info.revoked = true;
            self.Leash_sessions.write(session_key, info);
            self.emit(SessionRevoked { session_key, id: info.id });
        }

        fn get_session(self: @ComponentState<TContractState>, session_key: felt252) -> SessionInfo {
            self.Leash_sessions.read(session_key)
        }

        fn is_call_allowed(
            self: @ComponentState<TContractState>,
            session_key: felt252,
            to: ContractAddress,
            selector: felt252,
        ) -> bool {
            let info = self.Leash_sessions.read(session_key);
            if info.id == 0 {
                return false;
            }
            self.Leash_allowed.read((info.id, to, selector))
        }

        fn get_budget(
            self: @ComponentState<TContractState>, session_key: felt252, token: ContractAddress,
        ) -> (u256, u256) {
            let info = self.Leash_sessions.read(session_key);
            if info.id == 0 {
                return (0, 0);
            }
            (self.Leash_budget.read((info.id, token)), self.Leash_spent.read((info.id, token)))
        }
    }

    #[generate_trait]
    pub impl InternalImpl<
        TContractState, +HasComponent<TContractState>,
    > of InternalTrait<TContractState> {
        /// Owner-only guard. The account is "owner" only when it calls itself, which only
        /// happens through `__execute__` on an owner-signed transaction: session transactions
        /// are never allowed to target the account (see `check_session_calls`).
        fn assert_only_self(self: @ComponentState<TContractState>) {
            assert(get_caller_address() == get_contract_address(), 'LEASH: only self');
        }

        /// Full policy check for a batch of calls signed by `session_key`.
        /// Returns per-token spend totals for the whole multicall. Panics on any violation.
        /// Read-only, so it is safe to call from `__validate__`.
        fn check_session_calls(
            self: @ComponentState<TContractState>, session_key: felt252, calls: Span<Call>,
        ) -> Array<SpendDelta> {
            let info = self.Leash_sessions.read(session_key);
            assert(info.id != 0, 'LEASH: unknown session');
            assert(!info.revoked, 'LEASH: session revoked');
            assert(get_block_timestamp() < info.expiry, 'LEASH: session expired');
            assert(calls.len() > 0, 'LEASH: empty multicall');

            let this = get_contract_address();
            let mut deltas: Array<SpendDelta> = array![];
            for call in calls {
                assert(*call.to != this, 'LEASH: self call forbidden');
                assert(
                    self.Leash_allowed.read((info.id, *call.to, *call.selector)),
                    'LEASH: call not allowed',
                );
                if let Option::Some(amount) = spend_amount(*call.selector, *call.calldata) {
                    deltas = add_delta(deltas, *call.to, amount);
                }
            }

            // Budget = stored spend from earlier transactions + everything in this multicall.
            for delta in deltas.span() {
                let max = self.Leash_budget.read((info.id, *delta.token));
                let spent = self.Leash_spent.read((info.id, *delta.token));
                let total = match spent.checked_add(*delta.amount) {
                    Option::Some(t) => t,
                    Option::None => core::panic_with_felt252('LEASH: over budget'),
                };
                assert(total <= max, 'LEASH: over budget');
            }
            deltas
        }

        /// Writes the spend from an already-checked batch. Only `__execute__` calls this.
        fn commit_spend(
            ref self: ComponentState<TContractState>,
            session_key: felt252,
            deltas: Span<SpendDelta>,
        ) {
            let id = self.Leash_sessions.read(session_key).id;
            for delta in deltas {
                let total = self.Leash_spent.read((id, *delta.token)) + *delta.amount;
                self.Leash_spent.write((id, *delta.token), total);
                self
                    .emit(
                        SessionSpent {
                            session_key,
                            token: *delta.token,
                            amount: *delta.amount,
                            total_spent: total,
                        },
                    );
            }
        }
    }

    /// Adds `amount` to the running total for `token`, keeping one entry per token.
    fn add_delta(
        deltas: Array<SpendDelta>, token: ContractAddress, amount: u256,
    ) -> Array<SpendDelta> {
        let mut out: Array<SpendDelta> = array![];
        let mut found = false;
        for d in deltas.span() {
            if *d.token == token {
                let sum = match (*d.amount).checked_add(amount) {
                    Option::Some(s) => s,
                    Option::None => core::panic_with_felt252('LEASH: over budget'),
                };
                out.append(SpendDelta { token, amount: sum });
                found = true;
            } else {
                out.append(*d);
            }
        }
        if !found {
            out.append(SpendDelta { token, amount });
        }
        out
    }
}
