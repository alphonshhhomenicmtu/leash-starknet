//! Minimal SRC-6 account with Leash session keys.
//!
//! Two signers can authorize a transaction:
//! - the owner key, signature `[r, s]`: no restrictions;
//! - a session key, signature `[SESSION_MAGIC, session_pubkey, r, s]`: every call is checked
//!   against the session policy in `__validate__`, then checked again and charged in
//!   `__execute__`.
//!
//! Off-chain signatures (`is_valid_signature`) are owner-only. A session key must never be
//! able to sign permits or outside-execution payloads, because those would skip the policy.

#[starknet::contract(account)]
pub mod LeashAccount {
    use core::ecdsa::check_ecdsa_signature;
    use core::num::traits::Zero;
    use starknet::account::Call;
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};
    use starknet::syscalls::call_contract_syscall;
    use starknet::{
        SyscallResultTrait, VALIDATED, get_caller_address, get_contract_address, get_tx_info,
    };
    use crate::interfaces::{IAccount, ISRC5_ID, ISRC6_ID, SESSION_MAGIC};
    use crate::session::SessionPolicyComponent;

    component!(path: SessionPolicyComponent, storage: session, event: SessionEvent);

    #[abi(embed_v0)]
    impl SessionManagerImpl =
        SessionPolicyComponent::SessionManagerImpl<ContractState>;
    impl SessionInternalImpl = SessionPolicyComponent::InternalImpl<ContractState>;

    #[storage]
    struct Storage {
        owner_public_key: felt252,
        #[substorage(v0)]
        session: SessionPolicyComponent::Storage,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    enum Event {
        OwnerChanged: OwnerChanged,
        #[flat]
        SessionEvent: SessionPolicyComponent::Event,
    }

    #[derive(Drop, starknet::Event)]
    struct OwnerChanged {
        new_public_key: felt252,
    }

    #[constructor]
    fn constructor(ref self: ContractState, owner_public_key: felt252) {
        assert(owner_public_key != 0, 'LEASH: zero owner key');
        self.owner_public_key.write(owner_public_key);
    }

    #[abi(embed_v0)]
    impl AccountImpl of IAccount<ContractState> {
        fn __validate__(self: @ContractState, calls: Array<Call>) -> felt252 {
            let tx_info = get_tx_info().unbox();
            let signature = tx_info.signature;
            if is_session_signature(signature) {
                let session_key = *signature.at(1);
                let r = *signature.at(2);
                let s = *signature.at(3);
                assert(
                    check_ecdsa_signature(tx_info.transaction_hash, session_key, r, s),
                    'LEASH: invalid signature',
                );
                self.session.check_session_calls(session_key, calls.span());
            } else {
                assert(
                    self.is_owner_signature(tx_info.transaction_hash, signature),
                    'LEASH: invalid signature',
                );
            }
            VALIDATED
        }

        fn __execute__(ref self: ContractState, calls: Array<Call>) -> Array<Span<felt252>> {
            // Only the protocol may invoke `__execute__`.
            assert(get_caller_address().is_zero(), 'LEASH: invalid caller');

            let signature = get_tx_info().unbox().signature;
            if is_session_signature(signature) {
                // `__validate__` sees a rounded block timestamp; re-check against the real one
                // and charge the budget before any call runs.
                let session_key = *signature.at(1);
                let deltas = self.session.check_session_calls(session_key, calls.span());
                self.session.commit_spend(session_key, deltas.span());
            }

            let mut results: Array<Span<felt252>> = array![];
            for call in calls.span() {
                let result = call_contract_syscall(*call.to, *call.selector, *call.calldata)
                    .unwrap_syscall();
                results.append(result);
            }
            results
        }

        fn is_valid_signature(
            self: @ContractState, hash: felt252, signature: Array<felt252>,
        ) -> felt252 {
            if self.is_owner_signature(hash, signature.span()) {
                VALIDATED
            } else {
                0
            }
        }

        fn __validate_declare__(self: @ContractState, class_hash: felt252) -> felt252 {
            self.assert_owner_tx();
            VALIDATED
        }

        fn __validate_deploy__(
            self: @ContractState,
            class_hash: felt252,
            contract_address_salt: felt252,
            owner_public_key: felt252,
        ) -> felt252 {
            self.assert_owner_tx();
            VALIDATED
        }

        fn supports_interface(self: @ContractState, interface_id: felt252) -> bool {
            interface_id == ISRC6_ID || interface_id == ISRC5_ID
        }

        fn get_owner_public_key(self: @ContractState) -> felt252 {
            self.owner_public_key.read()
        }

        fn set_owner_public_key(ref self: ContractState, new_public_key: felt252) {
            assert(get_caller_address() == get_contract_address(), 'LEASH: only self');
            assert(new_public_key != 0, 'LEASH: zero owner key');
            self.owner_public_key.write(new_public_key);
            self.emit(OwnerChanged { new_public_key });
        }
    }

    fn is_session_signature(signature: Span<felt252>) -> bool {
        signature.len() == 4 && *signature.at(0) == SESSION_MAGIC
    }

    #[generate_trait]
    impl PrivateImpl of PrivateTrait {
        fn is_owner_signature(
            self: @ContractState, hash: felt252, signature: Span<felt252>,
        ) -> bool {
            if signature.len() != 2 {
                return false;
            }
            check_ecdsa_signature(
                hash, self.owner_public_key.read(), *signature.at(0), *signature.at(1),
            )
        }

        fn assert_owner_tx(self: @ContractState) {
            let tx_info = get_tx_info().unbox();
            assert(
                self.is_owner_signature(tx_info.transaction_hash, tx_info.signature),
                'LEASH: invalid signature',
            );
        }
    }
}
