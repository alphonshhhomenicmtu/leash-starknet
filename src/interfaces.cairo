use starknet::ContractAddress;
use starknet::account::Call;

/// SRC-6 interface id.
pub const ISRC6_ID: felt252 = 0x2ceccef7f994940b3962a6c67e0ba4fcd37df7d131417c604f91e03caecc1cd;
/// SRC-5 interface id.
pub const ISRC5_ID: felt252 = 0x3f918d17e5ee77373b56385708f855659a07f75997f365cf87748628532a055;

/// First signature element that marks a transaction as signed by a session key.
/// Session signature layout: `[SESSION_MAGIC, session_pubkey, r, s]`.
/// Owner signature layout:   `[r, s]`.
pub const SESSION_MAGIC: felt252 = 'leash-session';

/// One (contract, selector) pair a session may call.
#[derive(Copy, Drop, Serde, PartialEq, Debug)]
pub struct AllowedCall {
    pub to: ContractAddress,
    pub selector: felt252,
}

/// Cumulative spend cap for one token over the whole life of a session.
#[derive(Copy, Drop, Serde, PartialEq, Debug)]
pub struct TokenBudget {
    pub token: ContractAddress,
    pub max_amount: u256,
}

/// Stored session record. `id == 0` means the key was never registered.
#[derive(Copy, Drop, Serde, PartialEq, Debug, starknet::Store)]
pub struct SessionInfo {
    pub id: u64,
    pub expiry: u64,
    pub revoked: bool,
}

#[starknet::interface]
pub trait ISessionManager<TState> {
    /// Owner-only (the account must call itself). Registers or replaces a session key.
    fn add_session(
        ref self: TState,
        session_key: felt252,
        expiry: u64,
        allowed_calls: Array<AllowedCall>,
        token_budgets: Array<TokenBudget>,
    );
    /// Owner-only. Permanently disables the current registration of `session_key`.
    fn revoke_session(ref self: TState, session_key: felt252);
    fn get_session(self: @TState, session_key: felt252) -> SessionInfo;
    fn is_call_allowed(
        self: @TState, session_key: felt252, to: ContractAddress, selector: felt252,
    ) -> bool;
    /// Returns `(max_amount, spent)` for the session's budget on `token`.
    fn get_budget(self: @TState, session_key: felt252, token: ContractAddress) -> (u256, u256);
}

#[starknet::interface]
pub trait IAccount<TState> {
    fn __validate__(self: @TState, calls: Array<Call>) -> felt252;
    fn __execute__(ref self: TState, calls: Array<Call>) -> Array<Span<felt252>>;
    fn is_valid_signature(self: @TState, hash: felt252, signature: Array<felt252>) -> felt252;
    fn __validate_declare__(self: @TState, class_hash: felt252) -> felt252;
    fn __validate_deploy__(
        self: @TState,
        class_hash: felt252,
        contract_address_salt: felt252,
        owner_public_key: felt252,
    ) -> felt252;
    fn supports_interface(self: @TState, interface_id: felt252) -> bool;
    fn get_owner_public_key(self: @TState) -> felt252;
    /// Owner-only. Rotates the owner key.
    fn set_owner_public_key(ref self: TState, new_public_key: felt252);
}

#[starknet::interface]
pub trait IMockERC20<TState> {
    fn transfer(ref self: TState, recipient: ContractAddress, amount: u256) -> bool;
    fn transfer_from(
        ref self: TState, sender: ContractAddress, recipient: ContractAddress, amount: u256,
    ) -> bool;
    fn approve(ref self: TState, spender: ContractAddress, amount: u256) -> bool;
    fn increase_allowance(ref self: TState, spender: ContractAddress, added_value: u256) -> bool;
    fn balance_of(self: @TState, account: ContractAddress) -> u256;
    fn allowance(self: @TState, owner: ContractAddress, spender: ContractAddress) -> u256;
}

#[starknet::interface]
pub trait IMockTarget<TState> {
    fn ping(ref self: TState, value: felt252) -> felt252;
    fn pong(ref self: TState, value: felt252) -> felt252;
    fn last_value(self: @TState) -> felt252;
}
