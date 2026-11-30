//! Leash: spend-limited session keys for AI agents on Starknet.
//!
//! `session` holds the policy component (storage, owner-only management, call/budget checks).
//! `account` is a minimal SRC-6 account that plugs the component into `__validate__` and
//! `__execute__`. `mocks` contains test-only contracts used by the snforge suite.

pub mod account;
pub mod interfaces;
pub mod session;
pub mod mocks {
    pub mod mock_erc20;
    pub mod mock_target;
}
