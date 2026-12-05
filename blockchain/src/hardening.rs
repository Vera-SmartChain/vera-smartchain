//! Activation switch for the execution rules introduced together in v0.3.4. Like VIP-001,
//! the first block at or above the activation height writes a record into the state, and
//! every execution path (block, admission, simulation) reads it from there.

use crate::account::Address;
use crate::csmt::CSMT;

/// The record is this tag followed by `hash256(chain_id)`.
const TAG: &[u8] = b"v1";

/// Not an EVM address (non-zero leading bytes), so no contract can write here.
pub fn record_key() -> Address {
    crate::chain_hash::hash256(b"VERA:EXECUTION-HARDENING")
}

/// `hash256` of the chain id of the active rules; None while inactive.
pub fn chain_id_hash(csmt: &CSMT) -> Option<[u8; 32]> {
    csmt.get(&record_key())?.strip_prefix(TAG)?.try_into().ok()
}

pub fn is_active(csmt: &CSMT) -> bool {
    chain_id_hash(csmt).is_some()
}

pub fn activate_if_due(csmt: &mut CSMT, height: u64, activation: Option<u64>, chain_id_hash: [u8; 32]) {
    if activation.map_or(false, |a| height >= a) && !is_active(csmt) {
        csmt.insert(record_key(), [TAG, &chain_id_hash[..]].concat());
    }
}

/// Lowest gas price accepted once active, on a chain with no fee parameters on chain
/// (with them, their minimum rules).
pub const FALLBACK_MIN_GAS_PRICE: u64 = 1_000_000_000;

/// Most gas one transaction may ask for. The costliest work measured takes ~2.5 s at this.
pub const MAX_TX_GAS: u64 = 30_000_000;
/// Most gas the wallet (EVM) transactions of a block may ask for, together.
pub const MAX_BLOCK_EVM_GAS: u64 = 60_000_000;
/// Most gas all transactions of a block may ask for, together.
pub const MAX_BLOCK_GAS: u64 = 500_000_000;

/// Gas asked for so far by the transactions of one block.
#[derive(Default)]
pub struct BlockGas {
    total: u64,
    evm: u64,
}

impl BlockGas {
    /// Counts `tx` in, or says which ceiling it does not fit under (nothing is counted then).
    /// Only wallet transactions can run the EVM once these rules are active.
    pub fn add(&mut self, tx: &crate::transaction::Transaction) -> Result<(), String> {
        if tx.gas_limit > MAX_TX_GAS {
            return Err(format!("transaction gas limit {} above the maximum {}", tx.gas_limit, MAX_TX_GAS));
        }
        let total = self.total.saturating_add(tx.gas_limit);
        let evm = if tx.raw_evm.is_some() { self.evm.saturating_add(tx.gas_limit) } else { self.evm };
        if total > MAX_BLOCK_GAS || evm > MAX_BLOCK_EVM_GAS {
            return Err(format!("block gas above the maximum: {} in all, {} in wallet transactions", total, evm));
        }
        (self.total, self.evm) = (total, evm);
        Ok(())
    }
}
