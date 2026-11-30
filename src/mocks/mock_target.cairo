//! Non-token contract used to test the (contract, selector) allowlist. Not for deployment.

#[starknet::contract]
pub mod MockTarget {
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};
    use crate::interfaces::IMockTarget;

    #[storage]
    struct Storage {
        last: felt252,
    }

    #[abi(embed_v0)]
    impl MockTargetImpl of IMockTarget<ContractState> {
        fn ping(ref self: ContractState, value: felt252) -> felt252 {
            self.last.write(value);
            value
        }

        fn pong(ref self: ContractState, value: felt252) -> felt252 {
            self.last.write(value + 1);
            value + 1
        }

        fn last_value(self: @ContractState) -> felt252 {
            self.last.read()
        }
    }
}
