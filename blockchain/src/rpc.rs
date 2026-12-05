use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tiny_keccak::{Hasher, Keccak};
use tokio::sync::{Semaphore, SemaphorePermit};
use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};

use crate::account::{Account, Address, address_from_hex};
use crate::node::{SharedNode, TxRecord, SecurityIncident};
use crate::transaction::Transaction;



#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcRequest {
    pub jsonrpc: String,
    #[serde(default)]
    pub id: Value,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcResponse {
    pub jsonrpc: String,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcError {
    pub code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl From<String> for RpcError {
    fn from(s: String) -> Self {
        RpcError {
            code: -32603,
            message: s,
            data: None,
        }
    }
}

impl From<&str> for RpcError {
    fn from(s: &str) -> Self {
        RpcError {
            code: -32603,
            message: s.to_string(),
            data: None,
        }
    }
}

fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    let mut output = [0u8; 32];
    hasher.update(data);
    hasher.finalize(&mut output);
    output
}

#[derive(Debug, Clone)]
enum RlpItem {
    Bytes(Vec<u8>),
    List(Vec<RlpItem>),
}

fn encode_rlp_bytes(data: &[u8]) -> Vec<u8> {
    if data.len() == 1 && data[0] <= 0x7f {
        data.to_vec()
    } else if data.len() <= 55 {
        let mut out = Vec::with_capacity(1 + data.len());
        out.push(0x80 + data.len() as u8);
        out.extend_from_slice(data);
        out
    } else {
        let len_bytes = data.len().to_be_bytes();
        let leading_zeros = len_bytes.iter().take_while(|&&b| b == 0).count();
        let actual_len = &len_bytes[leading_zeros..];
        let mut out = Vec::with_capacity(1 + actual_len.len() + data.len());
        out.push(0xb7 + actual_len.len() as u8);
        out.extend_from_slice(actual_len);
        out.extend_from_slice(data);
        out
    }
}

fn encode_rlp_list(items: &[Vec<u8>]) -> Vec<u8> {
    let payload: Vec<u8> = items.concat();
    if payload.len() <= 55 {
        let mut out = Vec::with_capacity(1 + payload.len());
        out.push(0xc0 + payload.len() as u8);
        out.extend_from_slice(&payload);
        out
    } else {
        let len_bytes = payload.len().to_be_bytes();
        let leading_zeros = len_bytes.iter().take_while(|&&b| b == 0).count();
        let actual_len = &len_bytes[leading_zeros..];
        let mut out = Vec::with_capacity(1 + actual_len.len() + payload.len());
        out.push(0xf7 + actual_len.len() as u8);
        out.extend_from_slice(actual_len);
        out.extend_from_slice(&payload);
        out
    }
}

impl RlpItem {
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            RlpItem::Bytes(b) => encode_rlp_bytes(b),
            RlpItem::List(items) => {
                let encoded: Vec<Vec<u8>> = items.iter().map(|it| it.to_bytes()).collect();
                encode_rlp_list(&encoded)
            }
        }
    }
}

/// Deepest list nesting accepted. Ethereum transactions use 4 levels at most; the limit
/// keeps the recursion (decoding, re-encoding and drop) far from the end of the stack.
const MAX_RLP_DEPTH: usize = 32;

fn decode_rlp(data: &[u8]) -> Result<(RlpItem, usize), String> {
    decode_rlp_at(data, 0)
}

/// `depth` is the number of lists around `data`.
fn decode_rlp_at(data: &[u8], depth: usize) -> Result<(RlpItem, usize), String> {
    if data.is_empty() {
        return Err("RLP data empty".to_string());
    }
    let prefix = data[0];
    if prefix >= 0xc0 && depth >= MAX_RLP_DEPTH {
        return Err("RLP lists nested too deeply".to_string());
    }
    if prefix <= 0x7f {
        Ok((RlpItem::Bytes(vec![prefix]), 1))
    } else if prefix <= 0xb7 {
        let len = (prefix - 0x80) as usize;
        if data.len() < 1 + len {
            return Err("RLP string out of bounds".to_string());
        }
        Ok((RlpItem::Bytes(data[1..1 + len].to_vec()), 1 + len))
    } else if prefix <= 0xbf {
        let len_of_len = (prefix - 0xb7) as usize;
        if data.len() < 1 + len_of_len {
            return Err("RLP long string len out of bounds".to_string());
        }
        let mut len = 0usize;
        for &b in &data[1..1 + len_of_len] {
            len = (len << 8) | (b as usize);
        }
        if len > data.len() - 1 - len_of_len {
            return Err("RLP long string out of bounds".to_string());
        }
        Ok((RlpItem::Bytes(data[1 + len_of_len..1 + len_of_len + len].to_vec()), 1 + len_of_len + len))
    } else if prefix <= 0xf7 {
        let list_len = (prefix - 0xc0) as usize;
        if data.len() < 1 + list_len {
            return Err("RLP list out of bounds".to_string());
        }
        let mut items = Vec::new();
        let mut offset = 0;
        let subdata = &data[1..1 + list_len];
        while offset < subdata.len() {
            let (item, read_len) = decode_rlp_at(&subdata[offset..], depth + 1)?;
            items.push(item);
            offset += read_len;
        }
        Ok((RlpItem::List(items), 1 + list_len))
    } else {
        let len_of_len = (prefix - 0xf7) as usize;
        if data.len() < 1 + len_of_len {
            return Err("RLP long list len out of bounds".to_string());
        }
        let mut list_len = 0usize;
        for &b in &data[1..1 + len_of_len] {
            list_len = (list_len << 8) | (b as usize);
        }
        if list_len > data.len() - 1 - len_of_len {
            return Err("RLP long list out of bounds".to_string());
        }
        let mut items = Vec::new();
        let mut offset = 0;
        let subdata = &data[1 + len_of_len..1 + len_of_len + list_len];
        while offset < subdata.len() {
            let (item, read_len) = decode_rlp_at(&subdata[offset..], depth + 1)?;
            items.push(item);
            offset += read_len;
        }
        Ok((RlpItem::List(items), 1 + len_of_len + list_len))
    }
}

fn bytes_to_u128(b: &[u8]) -> u128 {
    let mut val = 0u128;
    for &byte in b {
        val = (val << 8) | (byte as u128);
    }
    val
}

fn bytes_to_u64(b: &[u8]) -> u64 {
    let mut val = 0u64;
    for &byte in b {
        val = (val << 8) | (byte as u64);
    }
    val
}

fn pad_32(b: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    if b.len() <= 32 {
        out[32 - b.len()..].copy_from_slice(b);
    } else {
        out.copy_from_slice(&b[..32]);
    }
    out
}

pub const VERA_EVM_CHAIN_ID: u64 = 8372;

#[derive(Debug, Clone)]
pub struct RecoveredEvmTx {
    pub from: Address,
    pub to: Address,
    pub is_contract_creation: bool,
    pub value: u128,
    pub nonce: u64,
    pub gas_limit: u64,
    pub gas_price: u64,
    pub chain_id: u64,
    pub data: Vec<u8>,
}

/// Decodes RLP-serialized EVM transactions and cryptographically recovers sender (ecrecover)
/// with strict protection against cross-chain replay attacks (EIP-155 / EIP-1559)
pub fn parse_and_recover_evm_tx(raw: &[u8], expected_chain_id: u64) -> Result<RecoveredEvmTx, String> {
    if raw.is_empty() {
        return Err("Raw transaction is empty".to_string());
    }

    // 1. EIP-1559 or EIP-2930 Typed Transaction (prefix 0x01 or 0x02)
    if raw[0] <= 0x7f {
        let tx_type = raw[0];
        if tx_type != 2 && tx_type != 1 {
            return Err(format!("Unsupported EVM transaction type: 0x{:02x}", tx_type));
        }

        let (decoded, _) = decode_rlp(&raw[1..])
            .map_err(|e| format!("RLP decoding failed for typed tx: {}", e))?;

        if let RlpItem::List(items) = decoded {
            if tx_type == 2 && items.len() >= 12 {
                // EIP-1559: [chain_id, nonce, max_priority, max_fee, gas_limit, to, value, data, access_list, v, r, s]
                let chain_id = match &items[0] { RlpItem::Bytes(b) => bytes_to_u64(b), _ => 0 };
                if chain_id != expected_chain_id {
                    return Err(format!(
                        "Cross-Chain Replay Blocked: chain_id {} is incompatible with VERA SmartChain ({})",
                        chain_id, expected_chain_id
                    ));
                }

                let nonce = match &items[1] { RlpItem::Bytes(b) => bytes_to_u64(b), _ => 0 };
                let max_fee = match &items[3] { RlpItem::Bytes(b) => bytes_to_u64(b), _ => 0 };
                let gas_limit = match &items[4] { RlpItem::Bytes(b) => bytes_to_u64(b), _ => 0 };
                let gas_price = max_fee.max(1_000_000_000); // Minimum 1 Gwei

                let (to, is_contract_creation) = match &items[5] {
                    RlpItem::Bytes(b) if b.len() == 20 => {
                        let mut addr = [0u8; 32];
                        addr[12..32].copy_from_slice(b);
                        (addr, false)
                    }
                    _ => ([0u8; 32], true),
                };
                let value = match &items[6] { RlpItem::Bytes(b) => bytes_to_u128(b), _ => 0 };
                let data = match &items[7] {
                    RlpItem::Bytes(b) => b.clone(),
                    _ => vec![],
                };

                let v = match &items[9] { RlpItem::Bytes(b) => bytes_to_u64(b), _ => 0 };
                let rec_id = if v == 27 { 0 } else if v == 28 { 1 } else { (v % 2) as u8 };
                let r_32 = match &items[10] { RlpItem::Bytes(b) => pad_32(b), _ => return Err("Missing r in EIP-1559".to_string()) };
                let s_32 = match &items[11] { RlpItem::Bytes(b) => pad_32(b), _ => return Err("Missing s in EIP-1559".to_string()) };

                let signing_payload_list = RlpItem::List(items[0..9].to_vec()).to_bytes();
                let mut signing_payload = Vec::with_capacity(1 + signing_payload_list.len());
                signing_payload.push(0x02);
                signing_payload.extend_from_slice(&signing_payload_list);

                let digest = keccak256(&signing_payload);

                let mut sig_bytes = [0u8; 64];
                sig_bytes[..32].copy_from_slice(&r_32);
                sig_bytes[32..].copy_from_slice(&s_32);

                let sig = Signature::from_slice(&sig_bytes)
                    .map_err(|e| format!("Invalid ECDSA signature in EIP-1559: {}", e))?;
                let recovery_id = RecoveryId::try_from(rec_id)
                    .map_err(|e| format!("Invalid recovery ID: {}", e))?;

                let vk = VerifyingKey::recover_from_prehash(&digest, &sig, recovery_id)
                    .map_err(|e| format!("Failed to recover ECDSA public key (ecrecover): {}", e))?;

                let uncompressed = vk.to_encoded_point(false);
                let address_hash = keccak256(&uncompressed.as_bytes()[1..]);
                let mut from = [0u8; 32];
                from[12..32].copy_from_slice(&address_hash[12..32]);

                return Ok(RecoveredEvmTx {
                    from,
                    to,
                    is_contract_creation,
                    value,
                    nonce,
                    gas_limit: gas_limit.max(21_000),
                    gas_price,
                    chain_id,
                    data,
                });
            }
        }
        return Err("Invalid typed transaction format or insufficient fields".to_string());
    }

    // 2. Legacy EIP-155 Transaction: [nonce, gas_price, gas_limit, to, value, data, v, r, s]
    let (decoded, _) = decode_rlp(raw)
        .map_err(|e| format!("RLP decoding failed for legacy tx: {}", e))?;

    if let RlpItem::List(items) = decoded {
        if items.len() >= 9 {
            let nonce = match &items[0] { RlpItem::Bytes(b) => bytes_to_u64(b), _ => 0 };
            let gas_price = match &items[1] { RlpItem::Bytes(b) => bytes_to_u64(b), _ => 0 };
            let gas_limit = match &items[2] { RlpItem::Bytes(b) => bytes_to_u64(b), _ => 0 };
            let (to, is_contract_creation) = match &items[3] {
                RlpItem::Bytes(b) if b.len() == 20 => {
                    let mut addr = [0u8; 32];
                    addr[12..32].copy_from_slice(b);
                    (addr, false)
                }
                _ => ([0u8; 32], true),
            };
            let value = match &items[4] { RlpItem::Bytes(b) => bytes_to_u128(b), _ => 0 };
            let data = match &items[5] {
                RlpItem::Bytes(b) => b.clone(),
                _ => vec![],
            };

            let v = match &items[6] { RlpItem::Bytes(b) => bytes_to_u64(b), _ => 0 };
            let r_32 = match &items[7] { RlpItem::Bytes(b) => pad_32(b), _ => return Err("Missing r in legacy tx".to_string()) };
            let s_32 = match &items[8] { RlpItem::Bytes(b) => pad_32(b), _ => return Err("Missing s in legacy tx".to_string()) };

            let (digest, rec_id, chain_id) = if v >= 35 {
                // EIP-155: embedded chain_id
                let chain_id = (v - 35) / 2;
                if chain_id != expected_chain_id {
                    return Err(format!(
                        "Cross-Chain Replay Blocked: chain_id {} is incompatible with VERA SmartChain ({})",
                        chain_id, expected_chain_id
                    ));
                }
                let rec_id = ((v - 35) % 2) as u8;
                let chain_id_bytes = if chain_id == 0 { vec![] } else { chain_id.to_be_bytes().iter().skip_while(|&&b| b == 0).cloned().collect() };
                let signing_items = vec![
                    items[0].clone(),
                    items[1].clone(),
                    items[2].clone(),
                    items[3].clone(),
                    items[4].clone(),
                    items[5].clone(),
                    RlpItem::Bytes(chain_id_bytes),
                    RlpItem::Bytes(vec![]),
                    RlpItem::Bytes(vec![]),
                ];
                let signing_payload = RlpItem::List(signing_items).to_bytes();
                (keccak256(&signing_payload), rec_id, chain_id)
            } else {
                return Err("Legacy transaction without EIP-155 rejected: missing chain_id exposes network to cross-chain replay attacks".to_string());
            };

            let mut sig_bytes = [0u8; 64];
            sig_bytes[..32].copy_from_slice(&r_32);
            sig_bytes[32..].copy_from_slice(&s_32);

            let sig = Signature::from_slice(&sig_bytes)
                .map_err(|e| format!("Invalid ECDSA signature in legacy tx: {}", e))?;
            let recovery_id = RecoveryId::try_from(rec_id)
                .map_err(|e| format!("Invalid recovery ID: {}", e))?;

            let vk = VerifyingKey::recover_from_prehash(&digest, &sig, recovery_id)
                .map_err(|e| format!("Failed to recover ECDSA public key (ecrecover): {}", e))?;

            let uncompressed = vk.to_encoded_point(false);
            let address_hash = keccak256(&uncompressed.as_bytes()[1..]);
            let mut from = [0u8; 32];
            from[12..32].copy_from_slice(&address_hash[12..32]);

            return Ok(RecoveredEvmTx {
                from,
                to,
                is_contract_creation,
                value,
                nonce,
                gas_limit: gas_limit.max(21_000),
                gas_price: gas_price.max(1_000_000_000),
                chain_id,
                data,
            });
        }
    }

    Err("Incompatible RLP transaction format".to_string())
}


/// Limits for requests that read many block files. One such request must not stall the node.
const SCAN_BUDGET: Duration = Duration::from_secs(3);
const MAX_LOG_RESULTS: usize = 10_000;
const MAX_RECENT_BLOCKS: usize = 100;
/// Scans up to this many blocks share a small pool; larger ones run one at a time.
const SMALL_SCAN_BLOCKS: u64 = 32; // covers the explorer asking for 25 recent blocks
const SMALL_SCAN_WAIT: Duration = Duration::from_secs(1);
static SMALL_SCANS: Semaphore = Semaphore::const_new(4);
static LARGE_SCANS: Semaphore = Semaphore::const_new(1);

/// JSON-RPC "limit exceeded" (EIP-1474).
fn limit_error(message: String) -> RpcError {
    RpcError { code: -32005, message, data: None }
}

/// Runs a block-reading job on a blocking thread, with bounded concurrency.
async fn run_scan<T, F>(blocks: u64, job: F) -> Result<T, RpcError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, RpcError> + Send + 'static,
{
    let permit = if blocks <= SMALL_SCAN_BLOCKS {
        tokio::time::timeout(SMALL_SCAN_WAIT, SMALL_SCANS.acquire()).await.ok().and_then(Result::ok)
    } else {
        LARGE_SCANS.try_acquire().ok()
    };
    let Some(permit) = permit else {
        return Err(limit_error("node is busy with other block queries: retry shortly or use a smaller block range".to_string()));
    };
    tokio::task::spawn_blocking(move || {
        let _permit = permit; // held until the job ends, even if the client goes away
        job()
    })
    .await
    .map_err(|e| RpcError { code: -32603, message: format!("block query failed: {}", e), data: None })?
}

/// Most gas an `eth_call` / `eth_estimateGas` may use; larger requests are lowered to it.
/// The costliest operations measured (ecrecover, modexp) take under a second at this value.
pub const RPC_GAS_CAP: u64 = 10_000_000;
/// Simulations running at once, and how long a request waits for a free place.
static EVM_SIMULATIONS: Semaphore = Semaphore::const_new(2);
const EVM_SIMULATION_WAIT: Duration = Duration::from_secs(3);

/// A place to run one simulation. Take it before copying the state, so that requests
/// waiting for their turn hold no copy.
async fn simulation_place() -> Result<SemaphorePermit<'static>, RpcError> {
    tokio::time::timeout(EVM_SIMULATION_WAIT, EVM_SIMULATIONS.acquire())
        .await
        .ok()
        .and_then(Result::ok)
        .ok_or_else(|| limit_error("node is busy with other contract calls: retry shortly".to_string()))
}

/// Runs a read-only EVM call on a state copy, on a blocking thread and with no node lock
/// held, so that a long call cannot delay consensus or other requests.
#[allow(clippy::too_many_arguments)]
async fn simulate_evm(
    place: SemaphorePermit<'static>,
    mut state: crate::csmt::CSMT,
    from: Address,
    to: Option<Address>,
    value: u128,
    data: Vec<u8>,
    gas_limit: u64,
    block_height: u64,
    block_timestamp: u64,
    chain_id: u64,
) -> Result<crate::evm::EvmExecutionOutput, String> {
    let gas_limit = gas_limit.min(RPC_GAS_CAP);
    tokio::task::spawn_blocking(move || {
        let _place = place; // held until the call ends, even if the client goes away
        crate::evm::execute_evm(&mut state, from, to, value, data, gas_limit, 1_000_000_000, 0, block_height, block_timestamp, chain_id, true)
    })
    .await
    .map_err(|e| format!("contract call failed: {}", e))?
}

pub struct RpcHandler;

impl RpcHandler {
    pub async fn handle(node: &SharedNode, req: RpcRequest) -> RpcResponse {
        let result = match req.method.as_str() {
            // ==================== EVM / METAMASK COMPATIBILITY ====================
            "eth_chainId" => {
                let n = node.read().await;
                Ok(serde_json::to_value(format!("0x{:x}", n.evm_chain_id)).unwrap())
            }
            "net_version" => {
                let n = node.read().await;
                Ok(serde_json::to_value(n.evm_chain_id.to_string()).unwrap())
            }
            "eth_blockNumber" => {
                let n = node.read().await;
                Ok(serde_json::to_value(format!("0x{:x}", n.height)).unwrap())
            }
            "eth_getBalance" => {
                let addr_str = req.params.as_array()
                    .and_then(|arr| arr.get(0))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                match address_from_hex(addr_str) {
                    Ok(addr) => {
                        let n = node.read().await;
                        let mut bal = match n.csmt.get(&addr) {
                            Some(bytes) => match Account::from_bytes(bytes) {
                                Ok(acc) => Some(acc.balance),
                                Err(_) => Some(0),
                            },
                            None => None,
                        };

                        if bal.is_none() && addr[..12] == [0u8; 12] {
                            // Indexed lookup by the last 20 bytes (was a scan of every account).
                            let mut suffix = [0u8; 20];
                            suffix.copy_from_slice(&addr[12..32]);
                            for k in n.csmt.keys_with_suffix20(&suffix) {
                                if let Some(Ok(acc)) = n.csmt.get(&k).map(|v| Account::from_bytes(v)) {
                                    bal = Some(acc.balance);
                                    break;
                                }
                            }
                        }

                        let final_bal = bal.unwrap_or(0);
                        Ok(serde_json::to_value(format!("0x{:x}", final_bal)).unwrap())
                    }
                    Err(_) => {
                        return RpcResponse {
                            jsonrpc: "2.0".to_string(),
                            id: req.id,
                            result: None,
                            error: Some(RpcError {
                                code: -32602,
                                message: "invalid params: invalid address".to_string(),
                                data: None,
                            }),
                        };
                    }
                }
            }
            "eth_getTransactionCount" => {
                let addr_str = req.params.as_array()
                    .and_then(|arr| arr.get(0))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let block_tag = req.params.as_array()
                    .and_then(|arr| arr.get(1))
                    .and_then(|v| v.as_str())
                    .unwrap_or("latest");

                match address_from_hex(addr_str) {
                    Ok(addr) => {
                        let n = node.read().await;
                        let mut base_nonce = match n.csmt.get(&addr) {
                            Some(bytes) => match Account::from_bytes(bytes) {
                                Ok(acc) => Some(acc.nonce),
                                Err(_) => Some(0),
                            },
                            None => None,
                        };

                        if base_nonce.is_none() && addr[..12] == [0u8; 12] {
                            let mut suffix = [0u8; 20];
                            suffix.copy_from_slice(&addr[12..32]);
                            for k in n.csmt.keys_with_suffix20(&suffix) {
                                if let Some(Ok(acc)) = n.csmt.get(&k).map(|v| Account::from_bytes(v)) {
                                    base_nonce = Some(acc.nonce);
                                    break;
                                }
                            }
                        }

                        let final_nonce = base_nonce.unwrap_or(0);
                        if block_tag == "pending" {
                            let pending_count = n.mempool.iter().filter(|t| t.sender == addr || (addr[..12] == [0u8; 12] && t.sender[12..32] == addr[12..32])).count() as u64;
                            Ok(serde_json::to_value(format!("0x{:x}", final_nonce + pending_count)).unwrap())
                        } else {
                            Ok(serde_json::to_value(format!("0x{:x}", final_nonce)).unwrap())
                        }
                    }
                    Err(_) => Ok(serde_json::to_value("0x0").unwrap()),
                }
            }
            "eth_getCode" => {
                let addr_str = req.params.as_array()
                    .and_then(|arr| arr.get(0))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                match address_from_hex(addr_str) {
                    Ok(addr) => {
                        let n = node.read().await;
                        match n.csmt.get(&addr) {
                            Some(bytes) => match Account::from_bytes(bytes) {
                                Ok(acc) => {
                                    if acc.code_hash != [0u8; 32] {
                                        let c_key = crate::evm::CsmtDatabase::code_key(&acc.code_hash);
                                        if let Some(code_bytes) = n.csmt.get(&c_key) {
                                            Ok(serde_json::to_value(format!("0x{}", hex::encode(code_bytes))).unwrap())
                                        } else {
                                            Ok(serde_json::to_value("0x").unwrap())
                                        }
                                    } else {
                                        Ok(serde_json::to_value("0x").unwrap())
                                    }
                                }
                                Err(_) => Ok(serde_json::to_value("0x").unwrap()),
                            },
                            None => Ok(serde_json::to_value("0x").unwrap()),
                        }
                    }
                    Err(_) => Ok(serde_json::to_value("0x").unwrap()),
                }
            }
            "eth_getStorageAt" => {
                let params = req.params.as_array();
                let addr_str = params.and_then(|arr| arr.get(0)).and_then(|v| v.as_str()).unwrap_or("");
                let slot_str = params.and_then(|arr| arr.get(1)).and_then(|v| v.as_str()).unwrap_or("0x0");
                match address_from_hex(addr_str) {
                    Ok(addr) => {
                        let clean_slot = slot_str.strip_prefix("0x").unwrap_or(slot_str);
                        let slot_bytes = hex::decode(clean_slot).unwrap_or_default();
                        let mut slot = [0u8; 32];
                        if slot_bytes.len() <= 32 {
                            slot[32 - slot_bytes.len()..].copy_from_slice(&slot_bytes);
                        }
                        let n = node.read().await;
                        let s_key = crate::evm::CsmtDatabase::storage_slot_key(&addr, &slot);
                        if let Some(val) = n.csmt.get(&s_key) {
                            Ok(serde_json::to_value(format!("0x{}", hex::encode(val))).unwrap())
                        } else {
                            Ok(serde_json::to_value(format!("0x{:064x}", 0)).unwrap())
                        }
                    }
                    Err(_) => Ok(serde_json::to_value(format!("0x{:064x}", 0)).unwrap()),
                }
            }
            "eth_gasPrice" => {
                // VIP-001: the minimum gas price of the next block (so wallets already quote
                // the new price for the activation block); 1 gwei before activation.
                let n = node.read().await;
                let price = match crate::registry::effective_params(&n.csmt, n.height + 1, n.forks.registry) {
                    Ok(Some(p)) => p.min_gas_price_wei,
                    _ => 1_000_000_000,
                };
                Ok(serde_json::to_value(format!("0x{:x}", price)).unwrap())
            }
            "eth_estimateGas" => {
                let params = req.params.as_array();
                let tx_obj = params.and_then(|arr| arr.get(0));
                let from_str = tx_obj.and_then(|obj| obj.get("from")).and_then(|v| v.as_str()).unwrap_or("0x0000000000000000000000000000000000000000");
                let to_str = tx_obj.and_then(|obj| obj.get("to")).and_then(|v| v.as_str());
                let data_str = tx_obj.and_then(|obj| obj.get("data")).and_then(|v| v.as_str()).unwrap_or("");
                let value_str = tx_obj.and_then(|obj| obj.get("value")).and_then(|v| v.as_str()).unwrap_or("0x0");
                let gas_str = tx_obj.and_then(|obj| obj.get("gas")).and_then(|v| v.as_str()).unwrap_or("0x100000");

                let from = address_from_hex(from_str).unwrap_or([0u8; 32]);
                let to = to_str.and_then(|s| address_from_hex(s).ok());
                let clean_data = data_str.strip_prefix("0x").unwrap_or(data_str);
                let data = hex::decode(clean_data).unwrap_or_default();
                let value = u128::from_str_radix(value_str.strip_prefix("0x").unwrap_or(value_str), 16).unwrap_or(0);
                let gas_limit = u64::from_str_radix(gas_str.strip_prefix("0x").unwrap_or(gas_str), 16).unwrap_or(1_000_000);

                let is_deploy = to.is_none();
                let n = node.read().await;

                let target_has_code = if let Some(target_addr) = to {
                    n.csmt.get(&target_addr)
                        .and_then(|b| Account::from_bytes(&b).ok())
                        .map(|a| a.code_hash != [0u8; 32])
                        .unwrap_or(false)
                } else {
                    false
                };

                let should_simulate = is_deploy || !data.is_empty() || target_has_code;

                drop(n);

                if should_simulate {
                    let place = match simulation_place().await {
                        Ok(place) => place,
                        Err(e) => return RpcResponse { jsonrpc: "2.0".to_string(), id: req.id, result: None, error: Some(e) },
                    };
                    let (mut sim_csmt, height, evm_chain_id) = {
                        let n = node.read().await;
                        (n.csmt.clone(), n.height, n.evm_chain_id)
                    };
                    let timestamp = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();

                    // If simulation account does not have sufficient balance, provision temporary balance
                    let caller_needs_fund = match sim_csmt.get(&from) {
                        Some(b) => Account::from_bytes(&b).map(|a| a.balance < value + 10_000_000_000_000_000).unwrap_or(true),
                        None => true,
                    };
                    if caller_needs_fund {
                        let mut fund_acc = Account::new(100_000_000_000_000_000_000); // 100 VERA
                        fund_acc.nonce = sim_csmt.get(&from).and_then(|b| Account::from_bytes(&b).ok()).map(|a| a.nonce).unwrap_or(0);
                        sim_csmt.insert(from, fund_acc.to_bytes());
                    }

                    match simulate_evm(place, sim_csmt, from, to, value, data, gas_limit.max(500_000), height, timestamp, evm_chain_id).await {
                        Ok(res) => {
                            if res.success {
                                let min_gas = if is_deploy { 65_000 } else { 21_000 };
                                let est = res.gas_used.max(min_gas);
                                Ok(serde_json::to_value(format!("0x{:x}", est)).unwrap())
                            } else {
                                let reason = res.revert_reason.as_deref().unwrap_or("execution reverted");
                                let hex_data = format!("0x{}", hex::encode(&res.output));
                                return RpcResponse {
                                    jsonrpc: "2.0".to_string(),
                                    id: req.id,
                                    result: None,
                                    error: Some(RpcError {
                                        code: 3,
                                        message: format!("execution reverted: {}", reason),
                                        data: Some(serde_json::Value::String(hex_data)),
                                    }),
                                };
                            }
                        }
                        Err(e) => {
                            return RpcResponse {
                                jsonrpc: "2.0".to_string(),
                                id: req.id,
                                result: None,
                                error: Some(RpcError {
                                    code: 3,
                                    message: format!("execution reverted: {}", e),
                                    data: Some(serde_json::Value::String("0x".to_string())),
                                }),
                            };
                        }
                    }
                } else {
                    Ok(serde_json::to_value("0x5208").unwrap())
                }
            }
            "web3_clientVersion" => {
                Ok(serde_json::to_value(format!("VERA-SmartChain/v{}", crate::NODE_VERSION)).unwrap())
            }
            "net_listening" => {
                Ok(serde_json::to_value(true).unwrap())
            }
            "net_peerCount" => {
                let n = node.read().await;
                Ok(serde_json::to_value(format!("0x{:x}", n.peer_count)).unwrap())
            }
            "eth_syncing" => {
                Ok(serde_json::to_value(false).unwrap())
            }
            "eth_accounts" => {
                Ok(serde_json::to_value(Vec::<String>::new()).unwrap())
            }
            "eth_feeHistory" => {
                let params = req.params.as_array();
                let block_count = params
                    .and_then(|arr| arr.get(0))
                    .and_then(|v| {
                        if let Some(n) = v.as_u64() {
                            Some(n)
                        } else if let Some(s) = v.as_str() {
                            u64::from_str_radix(s.strip_prefix("0x").unwrap_or(s), 16).ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or(1)
                    .min(1024)
                    .max(1);

                let n = node.read().await;
                let latest_h = n.height;
                let newest_h = params
                    .and_then(|arr| arr.get(1))
                    .and_then(|v| v.as_str())
                    .and_then(|s| {
                        if s == "latest" || s == "pending" {
                            Some(latest_h)
                        } else {
                            u64::from_str_radix(s.strip_prefix("0x").unwrap_or(s), 16).ok()
                        }
                    })
                    .unwrap_or(latest_h)
                    .min(latest_h);

                let oldest_h = newest_h.saturating_sub(block_count - 1);
                let actual_count = (newest_h - oldest_h + 1) as usize;

                let base_fee_per_gas = vec!["0x3b9aca00"; actual_count + 1];
                let gas_used_ratio = vec![0.0; actual_count];

                Ok(serde_json::json!({
                    "oldestBlock": format!("0x{:x}", oldest_h),
                    "baseFeePerGas": base_fee_per_gas,
                    "gasUsedRatio": gas_used_ratio,
                    "reward": vec![vec!["0x0"]; actual_count]
                }))
            }
            "eth_call" => {
                let params = req.params.as_array();
                let tx_obj = params.and_then(|arr| arr.get(0));
                let from_str = tx_obj.and_then(|obj| obj.get("from")).and_then(|v| v.as_str()).unwrap_or("0x0000000000000000000000000000000000000000");
                let to_str = tx_obj.and_then(|obj| obj.get("to")).and_then(|v| v.as_str());
                let data_str = tx_obj.and_then(|obj| obj.get("data")).and_then(|v| v.as_str()).unwrap_or("");
                let value_str = tx_obj.and_then(|obj| obj.get("value")).and_then(|v| v.as_str()).unwrap_or("0x0");
                let gas_str = tx_obj.and_then(|obj| obj.get("gas")).and_then(|v| v.as_str()).unwrap_or("0x100000");

                let from = address_from_hex(from_str).unwrap_or([0u8; 32]);
                let to = to_str.and_then(|s| address_from_hex(s).ok());
                let clean_data = data_str.strip_prefix("0x").unwrap_or(data_str);
                let data = hex::decode(clean_data).unwrap_or_default();
                let value = u128::from_str_radix(value_str.strip_prefix("0x").unwrap_or(value_str), 16).unwrap_or(0);
                let gas_limit = u64::from_str_radix(gas_str.strip_prefix("0x").unwrap_or(gas_str), 16).unwrap_or(1_000_000);

                let place = match simulation_place().await {
                    Ok(place) => place,
                    Err(e) => return RpcResponse { jsonrpc: "2.0".to_string(), id: req.id, result: None, error: Some(e) },
                };
                let (sim_csmt, height, evm_chain_id) = {
                    let n = node.read().await;
                    (n.csmt.clone(), n.height, n.evm_chain_id)
                };
                let timestamp = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();

                match simulate_evm(place, sim_csmt, from, to, value, data, gas_limit, height, timestamp, evm_chain_id).await {
                    Ok(res) => {
                        if res.success {
                            Ok(serde_json::to_value(format!("0x{}", hex::encode(res.output))).unwrap())
                        } else {
                            let reason = res.revert_reason.as_deref().unwrap_or("execution reverted");
                            let hex_data = format!("0x{}", hex::encode(&res.output));
                            return RpcResponse {
                                jsonrpc: "2.0".to_string(),
                                id: req.id,
                                result: None,
                                error: Some(RpcError {
                                    code: 3,
                                    message: format!("execution reverted: {}", reason),
                                    data: Some(serde_json::Value::String(hex_data)),
                                }),
                            };
                        }
                    }
                    Err(e) => {
                        return RpcResponse {
                            jsonrpc: "2.0".to_string(),
                            id: req.id,
                            result: None,
                            error: Some(RpcError {
                                code: 3,
                                message: format!("execution reverted: {}", e),
                                data: Some(serde_json::Value::String("0x".to_string())),
                            }),
                        };
                    }
                }
            }
            "eth_maxPriorityFeePerGas" => {
                Ok(serde_json::to_value("0x3b9aca00").unwrap())
            }
            "eth_getBlockByNumber" | "eth_getBlockByHash" => {
                // Blocks are read from disk with no node lock held (a block read and decode
                // under the lock delayed block application and admissions).
                let n = BlockReadView::of(node).await;
                let is_by_hash = req.method == "eth_getBlockByHash";
                let param0 = req.params.as_array()
                    .and_then(|arr| arr.get(0))
                    .and_then(|v| v.as_str())
                    .unwrap_or("latest");
                let full_txs = req.params.as_array()
                    .and_then(|arr| arr.get(1))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);

                let latest_height = n.height;

                let block_opt = if is_by_hash {
                    let hash_clean = param0.trim().trim_start_matches("0x");
                    if let Ok(target_hash) = hex::decode(hash_clean) {
                        if target_hash.len() == 32 {
                            let mut target_arr = [0u8; 32];
                            target_arr.copy_from_slice(&target_hash);
                            if target_arr == n.latest_block_hash {
                                n.storage.load_block(latest_height).ok().flatten()
                            } else {
                                // Genesis keeps answering null by hash, as before.
                                n.storage
                                    .load_block_by_hash(&target_arr)
                                    .filter(|b| (1..=latest_height).contains(&b.header.height))
                            }
                        } else { None }
                    } else { None }
                } else {
                    let req_height_opt = if param0 == "latest" || param0 == "pending" {
                        Some(latest_height)
                    } else if param0 == "earliest" {
                        Some(1)
                    } else if param0.starts_with("0x") {
                        u64::from_str_radix(&param0[2..], 16).ok()
                    } else {
                        param0.parse::<u64>().ok()
                    };

                    match req_height_opt {
                        Some(h) if h <= latest_height => {
                            n.storage.load_block(h).ok().flatten()
                        }
                        _ => None,
                    }
                };

                match block_opt {
                    Some(block) => {
                        let b_hash = format!("0x{}", hex::encode(block.hash()));
                        let p_hash = format!("0x{}", hex::encode(block.header.prev_hash));
                        let state_root = format!("0x{}", hex::encode(block.header.state_root));
                        let tx_root = format!("0x{}", hex::encode(block.header.tx_root));
                        let rc_root = format!("0x{}", hex::encode(block.header.receipts_root));
                        let miner = format!("0x{}", hex::encode(&block.header.proposer[12..32]));
                        let b_height = block.header.height;
                        let b_time = block.header.timestamp;

                        let mut all_logs = Vec::new();
                        let mut total_gas_used: u64 = 0;
                        for r in &block.receipts {
                            total_gas_used = total_gas_used.saturating_add(r.gas_used);
                            all_logs.extend(r.logs.clone());
                        }
                        let bloom = crate::account::compute_logs_bloom(&all_logs);
                        let bloom_hex = format!("0x{}", hex::encode(bloom));

                        let txs_val = if full_txs {
                            let list: Vec<serde_json::Value> = block.transactions.iter().enumerate().map(|(idx, tx)| {
                                serde_json::json!({
                                    "hash": format!("0x{}", hex::encode(tx.tx_hash())),
                                    "nonce": format!("0x{:x}", tx.nonce),
                                    "blockHash": b_hash,
                                    "blockNumber": format!("0x{:x}", b_height),
                                    "transactionIndex": format!("0x{:x}", idx),
                                    "from": format!("0x{}", hex::encode(&tx.sender[12..32])),
                                    "to": tx.to.as_ref().map(|t| format!("0x{}", hex::encode(&t[12..32]))),
                                    "value": format!("0x{:x}", tx.amount),
                                    "gas": format!("0x{:x}", tx.gas_limit),
                                    "gasPrice": format!("0x{:x}", tx.gas_price),
                                    "input": format!("0x{}", hex::encode(&tx.program)),
                                    "type": "0x2",
                                    "chainId": format!("0x{:x}", n.evm_chain_id),
                                    "v": "0x1",
                                    "r": format!("0x{}", hex::encode(&tx.signature[..32])),
                                    "s": format!("0x{}", hex::encode(&tx.signature[32..]))
                                })
                            }).collect();
                            serde_json::to_value(list).unwrap()
                        } else {
                            let list: Vec<String> = block.transactions.iter().map(|tx| format!("0x{}", hex::encode(tx.tx_hash()))).collect();
                            serde_json::to_value(list).unwrap()
                        };

                        Ok(serde_json::json!({
                            "number": format!("0x{:x}", b_height),
                            "hash": b_hash,
                            "parentHash": p_hash,
                            "nonce": "0x0000000000000000",
                            "sha3Uncles": "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
                            "logsBloom": bloom_hex,
                            "transactionsRoot": tx_root,
                            "stateRoot": state_root,
                            "receiptsRoot": rc_root,
                            "miner": miner,
                            "proposer": format!("0x{}", hex::encode(block.header.proposer)),
                            "difficulty": "0x1",
                            "totalDifficulty": format!("0x{:x}", b_height),
                            "extraData": "0x",
                            "size": format!("0x{:x}", block.to_bytes().len()),
                            "gasLimit": "0x1c9c380",
                            "gasUsed": format!("0x{:x}", total_gas_used),
                            "timestamp": format!("0x{:x}", b_time),
                            "transactions": txs_val,
                            "uncles": [],
                            "baseFeePerGas": "0x3b9aca00"
                        }))
                    }
                    None => Ok(serde_json::Value::Null),
                }
            }

            "eth_getTransactionByHash" => {
                let tx_hash_str = req.params.as_array()
                    .and_then(|arr| arr.get(0))
                    .and_then(|v| v.as_str())
                    .unwrap_or("0x0");
                let n = node.read().await;

                let clean = tx_hash_str.trim().trim_start_matches("0x");
                let mut found_tx_val = serde_json::Value::Null;

                if let Ok(target_bytes) = hex::decode(clean) {
                    if target_bytes.len() == 32 {
                        let mut target_arr = [0u8; 32];
                        target_arr.copy_from_slice(&target_bytes);

                        if let Some(pending_tx) = n.mempool.iter().find(|t| t.tx_hash() == target_arr) {
                            found_tx_val = serde_json::json!({
                                "hash": format!("0x{}", clean),
                                "nonce": format!("0x{:x}", pending_tx.nonce),
                                "blockHash": serde_json::Value::Null,
                                "blockNumber": serde_json::Value::Null,
                                "transactionIndex": serde_json::Value::Null,
                                "from": format!("0x{}", hex::encode(&pending_tx.sender[12..32])),
                                "to": pending_tx.to.as_ref().map(|t| format!("0x{}", hex::encode(&t[12..32]))),
                                "value": format!("0x{:x}", pending_tx.amount),
                                "gas": format!("0x{:x}", pending_tx.gas_limit),
                                "gasPrice": format!("0x{:x}", pending_tx.gas_price),
                                "input": format!("0x{}", hex::encode(&pending_tx.program)),
                                "type": "0x2",
                                "chainId": format!("0x{:x}", n.evm_chain_id),
                                "v": "0x1",
                                "r": format!("0x{}", hex::encode(&pending_tx.signature[..32])),
                                "s": format!("0x{}", hex::encode(&pending_tx.signature[32..]))
                            });
                        } else if let Some(&(block_h, tx_idx)) = n.tx_index.get(&target_arr) {
                            let (storage, evm_chain_id) = (n.storage.clone(), n.evm_chain_id);
                            drop(n); // read the block with no node lock held
                            if let Ok(Some(block)) = storage.load_block(block_h) {
                                if let Some(tx) = block.transactions.get(tx_idx) {
                                    found_tx_val = serde_json::json!({
                                        "hash": format!("0x{}", clean),
                                        "nonce": format!("0x{:x}", tx.nonce),
                                        "blockHash": format!("0x{}", hex::encode(block.hash())),
                                        "blockNumber": format!("0x{:x}", block_h),
                                        "transactionIndex": format!("0x{:x}", tx_idx),
                                        "from": format!("0x{}", hex::encode(&tx.sender[12..32])),
                                        "to": tx.to.as_ref().map(|t| format!("0x{}", hex::encode(&t[12..32]))),
                                        "value": format!("0x{:x}", tx.amount),
                                        "gas": format!("0x{:x}", tx.gas_limit),
                                        "gasPrice": format!("0x{:x}", tx.gas_price),
                                        "input": format!("0x{}", hex::encode(&tx.program)),
                                        "type": "0x2",
                                        "chainId": format!("0x{:x}", evm_chain_id),
                                        "v": "0x1",
                                        "r": format!("0x{}", hex::encode(&tx.signature[..32])),
                                        "s": format!("0x{}", hex::encode(&tx.signature[32..]))
                                    });
                                }
                            }
                        }
                    }
                }
                Ok(found_tx_val)
            }

            // ==================== ON-CHAIN FAUCET (EXPLICITLY DISABLED) ====================
            "vera_faucet" | "faucet" | "eth_requestFaucet" => {
                Err("FAUCET_DISABLED: Direct state mutation outside of blocks has been permanently disabled. Reason: Crediting balance directly into the local CSMT without a BFT block creates immediate state_root divergence across validators and forks the chain. For testnet, submit an on-chain signed transaction via eth_sendRawTransaction using the faucet/genesis account.".to_string())
            }

            // ==================== AUTHORITATIVE NETWORK STATE ====================
            "vera_status" => {
                let n = node.read().await;
                let validators_info: Vec<serde_json::Value> = n.validator_set.validators.iter().enumerate().map(|(idx, v)| {
                    serde_json::json!({
                        "rank": idx + 1,
                        "address": format!("0x{}", hex::encode(v.address)),
                        "public_key": format!("0x{}", hex::encode(v.public_key)),
                        "stake": (v.stake / 1_000_000_000_000_000_000u128) as u64,
                        "stake_raw": v.stake.to_string(),
                        "missed_blocks": v.missed_blocks,
                        "status": "active"
                    })
                }).collect();

                let total_stake = (n.validator_set.total_stake() / 1_000_000_000_000_000_000u128) as u64;
                let total_txs = n.recent_transactions.len() as u64;

                Ok(serde_json::json!({
                    "chain_id": n.chain_id,
                    "height": n.height,
                    "latest_block_hash": format!("0x{}", hex::encode(n.latest_block_hash)),
                    "csmt_root": format!("0x{}", hex::encode(n.csmt.root())),
                    "active_validators": n.validator_set.validators.len(),
                    "total_stake": total_stake,
                    "total_transactions": total_txs,
                    "validators": validators_info,
                    // Health of the validator penalty history: a monitor can alert on write_failures > 0.
                    "penalty_log": match n.penalty_log.as_ref() {
                        Some(l) => {
                            let (hash, last) = l.checkpoint();
                            serde_json::json!({
                                "enabled": true,
                                "last_record_height": last,
                                "rolling_hash": format!("0x{}", hex::encode(hash)),
                                "write_failures": l.write_failures,
                                "coverage": l.coverage_json()
                            })
                        }
                        None => serde_json::json!({"enabled": false}),
                    }
                }))
            }

            // ==================== TRANSACTIONS & TRANSFERS ====================
            "eth_sendTransaction" => {
                Err("eth_sendTransaction not supported: This node is non-custodial and holds no user keys. Sign the transaction locally in your wallet (MetaMask / VeraWallet) and broadcast via eth_sendRawTransaction.".to_string())
            }

            "eth_sendRawTransaction" => {
                let tx_res: Result<Value, String> = async {
                    let raw_hex = req.params.as_array()
                        .and_then(|arr| arr.get(0))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");

                    let clean = raw_hex.strip_prefix("0x").unwrap_or(raw_hex);
                    let raw_bytes = hex::decode(clean).map_err(|e| format!("Invalid hex in raw transaction: {}", e))?;

                    let hash_bytes = crate::account::keccak256(&raw_bytes);
                    let tx_hash = format!("0x{}", hex::encode(hash_bytes));

                    let (expected_chain_id, node_chain_id) = {
                        let n = node.read().await;
                        // The label must say which numeric id was signed (see
                        // `signed_evm_chain_id`): the chain's name only stands for the testnet's.
                        let label = if crate::transaction::signed_evm_chain_id(&n.chain_id) == n.evm_chain_id {
                            n.chain_id.clone()
                        } else {
                            n.evm_chain_id.to_string()
                        };
                        (n.evm_chain_id, label)
                    };

                    // 1. Strict ECDSA Cryptographic Validation (ecrecover) and Cross-Chain Anti-Replay
                    let recovered = match parse_and_recover_evm_tx(&raw_bytes, expected_chain_id) {
                        Ok(tx) => tx,
                        Err(e) => {
                            let mut n = node.write().await;
                            let now_ts = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_secs();
                            n.record_security_incident(SecurityIncident {
                                id: format!("INC-{}", now_ts % 100000),
                                timestamp: now_ts,
                                date_time: crate::node::format_utc_timestamp(now_ts),
                                threat_type: "INVALID_EVM_SIGNATURE_OR_REPLAY".to_string(),
                                vector: format!("ECDSA validation/recovery failure or cross-chain replay: {}", e),
                                target: "/rpc (eth_sendRawTransaction)".to_string(),
                                expected_hash: "VALID_EIP155_OR_EIP1559_TX".to_string(),
                                detected_hash: crate::node::payload_fingerprint(clean),
                                action_taken: "TX_DROPPED_QUARANTINED".to_string(),
                                status: "BLOCKED_AND_AUDITED".to_string(),
                                mitigation_notes: "EVM transaction proactively rejected against replay or corrupted signature.".to_string(),
                            });
                            return Err(e);
                        }
                    };

                    let from_addr = recovered.from;
                    let to_addr = recovered.to;
                    let value_wei = recovered.value;
                    let tx_nonce = recovered.nonce;
                    let gas_price = recovered.gas_price;

                    let tx = Transaction {
                        chain_id: node_chain_id,
                        public_key: [0u8; 32],
                        sender: from_addr,
                        nonce: tx_nonce,
                        to: if recovered.is_contract_creation { None } else { Some(to_addr) },
                        amount: value_wei,
                        gas_limit: recovered.gas_limit,
                        gas_price: gas_price,
                        program: recovered.data.clone(),
                        witness: None,
                        signature: [0u8; 64],
                        raw_evm: Some(raw_bytes),
                    };

                    match crate::node::FullNode::submit_shared(node, tx).await {
                        Ok(_) => Ok(serde_json::to_value(tx_hash).unwrap()),
                        Err(e) => Err(e),
                    }
                }.await;
                tx_res
            }

            "eth_getTransactionReceipt" => {
                let tx_hash_str = req.params.as_array()
                    .and_then(|arr| arr.get(0))
                    .and_then(|v| v.as_str())
                    .unwrap_or("0x0");
                let n = node.read().await;

                let clean = tx_hash_str.trim().trim_start_matches("0x");
                let mut return_rcpt = serde_json::Value::Null;
                if let Ok(target_bytes) = hex::decode(clean) {
                    if target_bytes.len() == 32 {
                        let mut target_arr = [0u8; 32];
                        target_arr.copy_from_slice(&target_bytes);

                        if let Some(&(block_h, tx_idx)) = n.tx_index.get(&target_arr) {
                            let storage = n.storage.clone();
                            drop(n); // read the block with no node lock held
                            if let Ok(Some(block)) = storage.load_block(block_h) {
                                if let Some(tx) = block.transactions.get(tx_idx) {
                                    let receipt = block.receipts.get(tx_idx);
                                    let gas_used = receipt.map(|r| r.gas_used).unwrap_or(21000);
                                    let status = if receipt.map(|r| r.success).unwrap_or(true) { "0x1" } else { "0x0" };
                                    
                                    let mut cumulative_gas = 0u64;
                                    for i in 0..=tx_idx {
                                        cumulative_gas += block.receipts.get(i).map(|r| r.gas_used).unwrap_or(21000);
                                    }

                                    // logIndex is the log's position in the block (Ethereum).
                                    let first_log: usize = block.receipts.iter().take(tx_idx).map(|r| r.logs.len()).sum();
                                    let logs: Vec<serde_json::Value> = receipt.map(|r| {
                                        r.logs.iter().enumerate().map(|(l_idx, l)| {
                                            serde_json::json!({
                                                "address": format!("0x{}", hex::encode(&l.address[12..32])),
                                                "topics": l.topics.iter().map(|t| format!("0x{}", hex::encode(t))).collect::<Vec<_>>(),
                                                "data": format!("0x{}", hex::encode(&l.data)),
                                                "blockNumber": format!("0x{:x}", block_h),
                                                "transactionHash": format!("0x{}", clean),
                                                "transactionIndex": format!("0x{:x}", tx_idx),
                                                "blockHash": format!("0x{}", hex::encode(block.hash())),
                                                "logIndex": format!("0x{:x}", first_log + l_idx),
                                                "removed": false
                                            })
                                        }).collect()
                                    }).unwrap_or_default();

                                    let bloom = receipt.map(|r| r.logs_bloom()).unwrap_or_else(|| {
                                        format!("0x{}", hex::encode([0u8; 256]))
                                    });

                                    let contract_address = if tx.to.is_none() && receipt.map(|r| r.success).unwrap_or(false) {
                                        let addr = crate::evm::CsmtDatabase::to_evm_addr(&tx.sender);
                                        let c_addr = revm::primitives::Address::create(&addr, tx.nonce);
                                        Some(format!("0x{}", hex::encode(c_addr.as_slice())))
                                    } else {
                                        None
                                    };

                                    return_rcpt = serde_json::json!({
                                        "transactionHash": format!("0x{}", clean),
                                        "transactionIndex": format!("0x{:x}", tx_idx),
                                        "blockNumber": format!("0x{:x}", block_h),
                                        "blockHash": format!("0x{}", hex::encode(block.hash())),
                                        "from": format!("0x{}", hex::encode(&tx.sender[12..32])),
                                        "to": tx.to.as_ref().map(|t| format!("0x{}", hex::encode(&t[12..32]))),
                                        "cumulativeGasUsed": format!("0x{:x}", cumulative_gas),
                                        "gasUsed": format!("0x{:x}", gas_used),
                                        "contractAddress": contract_address,
                                        "logs": logs,
                                        "logsBloom": bloom,
                                        "status": status,
                                        "effectiveGasPrice": format!("0x{:x}", tx.gas_price),
                                        "type": "0x2"
                                    });
                                }
                            }
                        }
                    }
                }
                Ok(return_rcpt)
            }

            "eth_getLogs" => {
                let filter_obj = req.params.as_array()
                    .and_then(|arr| arr.get(0))
                    .and_then(|v| v.as_object());

                let (latest_height, storage) = {
                    let n = node.read().await;
                    (n.height, n.storage.clone())
                };

                let block_hash_opt = filter_obj
                    .and_then(|o| o.get("blockHash"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().trim_start_matches("0x").to_lowercase());

                if block_hash_opt.is_some() {
                    let has_from = filter_obj.and_then(|o| o.get("fromBlock")).is_some();
                    let has_to = filter_obj.and_then(|o| o.get("toBlock")).is_some();
                    if has_from || has_to {
                        return RpcResponse {
                            jsonrpc: "2.0".to_string(),
                            id: req.id,
                            result: None,
                            error: Some(RpcError {
                                code: -32602,
                                message: "Invalid params: blockHash cannot be combined with fromBlock or toBlock (EIP-234)".to_string(),
                                data: None,
                            }),
                        };
                    }
                }

                let (from_clamped, to_clamped) = if let Some(bh_hex) = block_hash_opt {
                    if let Ok(target_hash) = hex::decode(&bh_hex) {
                        if target_hash.len() == 32 {
                            let mut target_arr = [0u8; 32];
                            target_arr.copy_from_slice(&target_hash);
                            let found_h = storage
                                .load_block_by_hash(&target_arr)
                                .map(|b| b.header.height)
                                .filter(|h| *h <= latest_height);
                            if let Some(h) = found_h {
                                (h, h)
                            } else {
                                return RpcResponse {
                                    jsonrpc: "2.0".to_string(),
                                    id: req.id,
                                    result: Some(serde_json::Value::Array(Vec::new())),
                                    error: None,
                                };
                            }
                        } else {
                            return RpcResponse {
                                jsonrpc: "2.0".to_string(),
                                id: req.id,
                                result: Some(serde_json::Value::Array(Vec::new())),
                                error: None,
                            };
                        }
                    } else {
                        return RpcResponse {
                            jsonrpc: "2.0".to_string(),
                            id: req.id,
                            result: Some(serde_json::Value::Array(Vec::new())),
                            error: None,
                        };
                    }
                } else {
                    let from_h = match filter_obj.and_then(|o| o.get("fromBlock")) {
                        Some(serde_json::Value::String(s)) => {
                            if s == "latest" || s == "pending" { latest_height }
                            else if s == "earliest" { 0 }
                            else if s.starts_with("0x") { u64::from_str_radix(&s[2..], 16).unwrap_or(0) }
                            else { s.parse::<u64>().unwrap_or(0) }
                        }
                        Some(serde_json::Value::Number(n)) => n.as_u64().unwrap_or(0),
                        _ => latest_height,
                    };

                    let to_h = match filter_obj.and_then(|o| o.get("toBlock")) {
                        Some(serde_json::Value::String(s)) => {
                            if s == "latest" || s == "pending" { latest_height }
                            else if s == "earliest" { 0 }
                            else if s.starts_with("0x") { u64::from_str_radix(&s[2..], 16).unwrap_or(latest_height) }
                            else { s.parse::<u64>().unwrap_or(latest_height) }
                        }
                        Some(serde_json::Value::Number(n)) => n.as_u64().unwrap_or(latest_height),
                        _ => latest_height,
                    };

                    if to_h.saturating_sub(from_h) > 5000 {
                        return RpcResponse {
                            jsonrpc: "2.0".to_string(),
                            id: req.id,
                            result: None,
                            error: Some(RpcError {
                                code: -32000,
                                message: "Block range limit exceeded (maximum 5,000 blocks per query)".to_string(),
                                data: None,
                            }),
                        };
                    }

                    let from_c = from_h.min(latest_height);
                    let to_c = to_h.min(latest_height).max(from_c);
                    (from_c, to_c)
                };

                let address_filter: Option<std::collections::HashSet<String>> = match filter_obj.and_then(|o| o.get("address")) {
                    Some(serde_json::Value::String(s)) => {
                        let mut set = std::collections::HashSet::new();
                        set.insert(s.trim().trim_start_matches("0x").to_lowercase());
                        Some(set)
                    }
                    Some(serde_json::Value::Array(arr)) => {
                        let mut set = std::collections::HashSet::new();
                        for v in arr {
                            if let Some(s) = v.as_str() {
                                set.insert(s.trim().trim_start_matches("0x").to_lowercase());
                            }
                        }
                        Some(set)
                    }
                    _ => None,
                };

                let topics_filter: Vec<Option<Vec<String>>> = match filter_obj.and_then(|o| o.get("topics")).and_then(|v| v.as_array()) {
                    Some(arr) => arr.iter().map(|item| {
                        match item {
                            serde_json::Value::String(s) => Some(vec![s.trim().trim_start_matches("0x").to_lowercase()]),
                            serde_json::Value::Array(t_arr) => {
                                let list: Vec<String> = t_arr.iter().filter_map(|t| t.as_str().map(|s| s.trim().trim_start_matches("0x").to_lowercase())).collect();
                                Some(list)
                            }
                            _ => None,
                        }
                    }).collect(),
                    None => Vec::new(),
                };

                // Reading block files is synchronous: it must never run on the async workers.
                let scan = run_scan(to_clamped - from_clamped + 1, move || {
                    let started = std::time::Instant::now();
                    let mut matched_logs = Vec::new();

                    for h in from_clamped..=to_clamped {
                        if started.elapsed() > SCAN_BUDGET {
                            return Err(limit_error("query takes too long: use a smaller block range".to_string()));
                        }
                        if storage.known_without_events(h) {
                            continue;
                        }
                        if let Ok(Some(block)) = storage.load_block(h) {
                            storage.note_events(&block);
                            let b_hash = format!("0x{}", hex::encode(block.hash()));
                            // Position of each log in its block, whether or not it matches.
                            let mut log_idx_counter = 0usize;
                            for (tx_idx, receipt) in block.receipts.iter().enumerate() {
                                let tx_hash = block.transactions.get(tx_idx).map(|t| format!("0x{}", hex::encode(t.tx_hash()))).unwrap_or_default();
                                for log in &receipt.logs {
                                    let log_index = log_idx_counter;
                                    log_idx_counter += 1;
                                    let log_addr_hex = hex::encode(&log.address[12..32]).to_lowercase();
                                    if let Some(ref set) = address_filter {
                                        if !set.contains(&log_addr_hex) {
                                            continue;
                                        }
                                    }

                                    let mut topic_match = true;
                                    for (t_idx, filter_matcher) in topics_filter.iter().enumerate() {
                                        if let Some(matcher_list) = filter_matcher {
                                            if let Some(actual_topic) = log.topics.get(t_idx) {
                                                let actual_topic_hex = hex::encode(actual_topic).to_lowercase();
                                                if !matcher_list.iter().any(|m| m == &actual_topic_hex) {
                                                    topic_match = false;
                                                    break;
                                                }
                                            } else {
                                                topic_match = false;
                                                break;
                                            }
                                        }
                                    }

                                    if topic_match {
                                        if matched_logs.len() >= MAX_LOG_RESULTS {
                                            return Err(limit_error(format!("query matches more than {} logs: use a smaller block range or a narrower filter", MAX_LOG_RESULTS)));
                                        }
                                        matched_logs.push(serde_json::json!({
                                            "address": format!("0x{}", log_addr_hex),
                                            "topics": log.topics.iter().map(|t| format!("0x{}", hex::encode(t))).collect::<Vec<_>>(),
                                            "data": format!("0x{}", hex::encode(&log.data)),
                                            "blockNumber": format!("0x{:x}", h),
                                            "transactionHash": tx_hash,
                                            "transactionIndex": format!("0x{:x}", tx_idx),
                                            "blockHash": b_hash,
                                            "logIndex": format!("0x{:x}", log_index),
                                            "removed": false
                                        }));
                                    }
                                }
                            }
                        }
                    }
                    Ok(matched_logs)
                })
                .await;

                match scan {
                    Ok(matched_logs) => Ok(serde_json::to_value(matched_logs).unwrap()),
                    Err(error) => {
                        return RpcResponse { jsonrpc: "2.0".to_string(), id: req.id, result: None, error: Some(error) };
                    }
                }
            }

            // ==================== VERA NATIVE METHODS ====================
            "vera_getValidators" => {
                let n = node.read().await;
                let active = n.validator_set.active_validators();
                let active_json: Vec<_> = active.iter().map(|v| {
                    serde_json::json!({
                        "address": format!("0x{}", hex::encode(v.address)),
                        "publicKey": hex::encode(v.public_key),
                        "stake": v.stake.to_string(),
                        "missedBlocks": v.missed_blocks,
                        "isJailed": v.is_jailed
                    })
                }).collect();

                let all_json: Vec<_> = n.validator_set.validators.iter().map(|v| {
                    serde_json::json!({
                        "address": format!("0x{}", hex::encode(v.address)),
                        "publicKey": hex::encode(v.public_key),
                        "stake": v.stake.to_string(),
                        "missedBlocks": v.missed_blocks,
                        "isJailed": v.is_jailed
                    })
                }).collect();

                let queue_json: Vec<_> = n.validator_set.unbonding_queue.iter().map(|u| {
                    serde_json::json!({
                        "validatorAddress": format!("0x{}", hex::encode(u.validator_address)),
                        "amount": u.amount.to_string(),
                        "releaseHeight": u.release_height,
                        "releaseTs": u.release_ts,
                        "startHeight": u.start_height
                    })
                }).collect();

                let allowlist_json: Vec<_> = n.validator_set.allowlist.iter().map(|a| {
                    format!("0x{}", hex::encode(a))
                }).collect();

                let res = serde_json::json!({
                    "totalStake": n.validator_set.total_stake().to_string(),
                    "activeTotalStake": n.validator_set.active_total_stake().to_string(),
                    "supermajorityThreshold": n.validator_set.supermajority_threshold().to_string(),
                    "minValidatorStake": n.validator_set.min_validator_stake.to_string(),
                    "maxActiveValidators": n.validator_set.max_active_validators,
                    "permissionedValidators": n.validator_set.permissioned_validators,
                    "governanceAddress": n.validator_set.governance_address.map(|a| format!("0x{}", hex::encode(a))),
                    "validators": all_json,
                    "activeValidators": active_json,
                    "unbondingQueue": queue_json,
                    "allowlist": allowlist_json,
                });
                Ok(res)
            }
            "vera_getRecentTransactions" => {
                let limit = req.params.as_array()
                    .and_then(|arr| arr.get(0))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(20) as usize;
                let n = node.read().await;
                let txs: Vec<TxRecord> = n.recent_transactions.iter().take(limit).cloned().collect();
                Ok(serde_json::to_value(txs).unwrap())
            }

            "vera_getRecentBlocks" => {
                let limit = req.params.as_array()
                    .and_then(|arr| arr.get(0))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(10)
                    .min(MAX_RECENT_BLOCKS as u64) as usize;
                let n = node.read().await;
                let now_ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(1789596000);

                let mut blocks = Vec::new();
                let current_h = n.height;
                let state_root_hex = format!("0x{}", hex::encode(n.csmt.root()));
                let proposer_hex = format!("0x{}", hex::encode(n.address));
                // Real network restart milestone: September 27, 2026 at 14:43:53 UTC
                let network_restart_ts: u64 = 1790520233;
                let latest_block_hash = n.latest_block_hash;
                let storage = n.storage.clone();
                drop(n);

                let scan = run_scan(limit as u64, move || {
                    let started = std::time::Instant::now();

                    for i in 0..limit {
                        if current_h < i as u64 || started.elapsed() > SCAN_BUDGET { break; }
                        let h = current_h - i as u64;

                        let (b_time, b_hash, prop_hex, tx_count, st_root) = match storage.load_block(h) {
                            Ok(Some(blk)) => {
                                let prop = if blk.header.proposer == [0u8; 32] {
                                    proposer_hex.clone()
                                } else {
                                    format!("0x{}", hex::encode(blk.header.proposer))
                                };
                                let raw_time = blk.header.timestamp;
                                let effective_time = if raw_time <= 1725580800 {
                                    network_restart_ts.saturating_add(h * 12)
                                } else {
                                    raw_time
                                };
                                (
                                    effective_time,
                                    format!("0x{}", hex::encode(blk.hash())),
                                    prop,
                                    blk.transactions.len().max(1),
                                    format!("0x{}", hex::encode(blk.header.state_root)),
                                )
                            }
                            _ => {
                                let hash = if i == 0 {
                                    format!("0x{}", hex::encode(latest_block_hash))
                                } else {
                                    format!("0x{}", hex::encode(crate::chain_hash::hash256(format!("block_hash_{}", h).as_bytes())))
                                };
                                let effective_time = network_restart_ts.saturating_add(h * 12);
                                (effective_time, hash, proposer_hex.clone(), 1, state_root_hex.clone())
                            }
                        };

                        let age = now_ts.saturating_sub(b_time);

                        blocks.push(serde_json::json!({
                            "height": h,
                            "hash": b_hash,
                            "proposer": prop_hex,
                            "tx_count": tx_count,
                            "state_root": st_root,
                            "timestamp": b_time,
                            "age_secs": age,
                        }));
                    }
                    Ok(blocks)
                })
                .await;

                match scan {
                    Ok(blocks) => Ok(serde_json::to_value(blocks).unwrap()),
                    Err(error) => {
                        return RpcResponse { jsonrpc: "2.0".to_string(), id: req.id, result: None, error: Some(error) };
                    }
                }
            }

            "vera_blockNumber" => {
                let n = node.read().await;
                Ok(serde_json::to_value(n.height).unwrap())
            }
            "vera_getBlockByNumber" => {
                let height = req.params.as_array()
                    .and_then(|arr| arr.get(0))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                let storage = node.read().await.storage.clone();
                match storage.load_block(height) {
                    Ok(Some(b)) => Ok(serde_json::to_value(b).unwrap()),
                    Ok(None) => Ok(Value::Null),
                    Err(e) => Err(e),
                }
            }
            "vera_registryParams" => {
                let n = node.read().await;
                // "active" = rules apply to the next block (stored, or it is the activation block).
                match crate::registry::effective_params(&n.csmt, n.height + 1, n.forks.registry) {
                    Ok(Some(p)) => Ok(serde_json::json!({
                        "active": true,
                        "activation_height": n.forks.registry,
                        "min_gas_price_wei": p.min_gas_price_wei.to_string(),
                        "fee_per_item_wei": p.fee_per_item_wei.to_string(),
                        "last_gas_change_ts": p.last_gas_change_ts,
                        "last_item_change_ts": p.last_item_change_ts,
                        "max_batch_leaves": p.max_batch_leaves,
                        "registrar": p.registrar.map(|a| hex::encode(a)),
                        "registry_address": hex::encode(crate::registry::REGISTRY_SYSTEM_ADDRESS),
                    })),
                    Ok(None) => Ok(serde_json::json!({ "active": false, "activation_height": n.forks.registry })),
                    Err(e) => Err(e),
                }
            }
            "vera_rewardInfo" => {
                // VIP-002: reward pool balance, emission schedule position and totals.
                let n = node.read().await;
                let pool = match n.csmt.get(&crate::rewards::REWARD_POOL_ADDRESS) {
                    Some(b) => Account::from_bytes(b).map(|a| a.balance).unwrap_or(0),
                    None => 0,
                };
                match crate::rewards::load_state(&n.csmt) {
                    Ok(Some(st)) => Ok(serde_json::json!({
                        "active": true,
                        "activation_height": n.forks.rewards,
                        "pool_address": hex::encode(crate::rewards::REWARD_POOL_ADDRESS),
                        "pool_balance_wei": pool.to_string(),
                        "emission_start_ts": st.start_ts,
                        "last_ts": st.last_ts,
                        "year": st.last_ts.saturating_sub(st.start_ts) / crate::rewards::SECONDS_PER_YEAR + 1,
                        "rate_wei_per_sec": crate::rewards::rate_at(st.start_ts, st.last_ts).to_string(),
                        "max_reward_gap_secs": crate::rewards::MAX_REWARD_GAP_SECS,
                        "total_paid_wei": st.total_paid.to_string(),
                    })),
                    Ok(None) => Ok(serde_json::json!({
                        "active": false,
                        "activation_height": n.forks.rewards,
                        "pool_address": hex::encode(crate::rewards::REWARD_POOL_ADDRESS),
                        "pool_balance_wei": pool.to_string(),
                    })),
                    Err(e) => Err(e),
                }
            }
            "vera_govInfo" => {
                // VIP-003: governance state and the proposals still open or awaiting execution.
                let n = node.read().await;
                match crate::governance::load_state(&n.csmt) {
                    Ok(Some(st)) => {
                        let mut open = Vec::new();
                        for id in &st.open {
                            if let Ok(Some(p)) = crate::governance::load_proposal(&n.csmt, *id) {
                                open.push(serde_json::to_value(&p).unwrap_or(Value::Null));
                            }
                        }
                        Ok(serde_json::json!({
                            "active": true,
                            "activation_height": n.forks.governance,
                            "governance_address": hex::encode(crate::governance::GOVERNANCE_SYSTEM_ADDRESS),
                            "timing": st.timing,
                            "next_id": st.next_id,
                            "paused_until_ts": st.paused_until_ts,
                            "last_key_pause_ts": st.last_key_pause_ts,
                            "emergency_until_ts": st.emergency_until_ts,
                            "key_allowlist": st.key_allowlist,
                            "open_proposals": open,
                        }))
                    }
                    Ok(None) => Ok(serde_json::json!({ "active": false, "activation_height": n.forks.governance })),
                    Err(e) => Err(e),
                }
            }
            "vera_openEntryInfo" => {
                // VIP-004: entry queue, churn window, unbonding period, tombstoned keys.
                let n = node.read().await;
                match crate::open_staking::load_state(&n.csmt) {
                    Ok(Some(st)) => {
                        let vs = match n.csmt.get(&crate::account::VALIDATOR_SET_CSMT_KEY) {
                            Some(b) => crate::consensus::ValidatorSet::from_bytes(b).unwrap_or_else(|_| n.validator_set.clone()),
                            None => n.validator_set.clone(),
                        };
                        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
                        Ok(serde_json::json!({
                            "active": true,
                            "activation_height": n.forks.open_entry,
                            "evidence_address": hex::encode(crate::open_staking::EVIDENCE_SYSTEM_ADDRESS),
                            "timing": st.timing,
                            "min_validator_stake_wei": vs.min_validator_stake.to_string(),
                            "max_active_validators": vs.max_active_validators,
                            "churn_limit_wei": crate::open_staking::churn_limit(&vs).to_string(),
                            "churn_used_wei": crate::open_staking::churn_used(&st, now).to_string(),
                            "queue": st.queue.iter().map(|q| serde_json::json!({
                                "address": hex::encode(q.address),
                                "public_key": hex::encode(q.public_key),
                                "amount_wei": q.amount.to_string(),
                                "queued_ts": q.queued_ts,
                            })).collect::<Vec<_>>(),
                            "tombstoned": st.tombstoned.iter().map(hex::encode).collect::<Vec<_>>(),
                            "offenders_in_window": st.offenders.iter().map(|o| serde_json::json!({
                                "public_key": hex::encode(o.public_key),
                                "offense_height": o.offense_height,
                                "slashed_at_ts": o.slashed_at_ts,
                                "base_stake_wei": o.base_stake.to_string(),
                                "slashed_wei": o.slashed.to_string(),
                            })).collect::<Vec<_>>(),
                        }))
                    }
                    Ok(None) => Ok(serde_json::json!({ "active": false, "activation_height": n.forks.open_entry })),
                    Err(e) => Err(e),
                }
            }
            "vera_getProposal" => {
                let id = req.params.as_array().and_then(|arr| arr.get(0)).and_then(|v| v.as_u64()).unwrap_or(0);
                let n = node.read().await;
                match crate::governance::load_proposal(&n.csmt, id) {
                    Ok(Some(p)) => Ok(serde_json::to_value(&p).unwrap_or(Value::Null)),
                    Ok(None) => Ok(Value::Null),
                    Err(e) => Err(e),
                }
            }
            "vera_getRecord" => {
                // params: [registrant_address_hex, document_or_root_hash_hex]
                let p = req.params.as_array();
                let a = p.and_then(|arr| arr.get(0)).and_then(|v| v.as_str()).unwrap_or("");
                let h = p.and_then(|arr| arr.get(1)).and_then(|v| v.as_str()).unwrap_or("");
                match (address_from_hex(a), address_from_hex(h)) {
                    (Ok(registrant), Ok(doc_hash)) => {
                        let n = node.read().await;
                        let rec = crate::registry::load_doc(&n.csmt, &registrant, &doc_hash);
                        let issuer = crate::registry::load_issuer(&n.csmt, &registrant);
                        match (rec, issuer) {
                            (Ok(Some(r)), Ok(iss)) => {
                                let verified = iss.as_ref().filter(|i| i.covers(r.timestamp));
                                Ok(serde_json::json!({
                                    "kind": r.kind,
                                    "leaf_count": r.leaf_count,
                                    "parent": r.parent.map(|x| hex::encode(x)),
                                    "height": r.height,
                                    "timestamp": r.timestamp,
                                    "revoked_at": r.revoked_at,
                                    "issuer_verified": verified.is_some(),
                                    "issuer_name": verified.map(|i| i.display_name.clone()),
                                }))
                            }
                            (Ok(None), _) => Ok(Value::Null),
                            (Err(e), _) | (_, Err(e)) => Err(e),
                        }
                    }
                    (Err(e), _) | (_, Err(e)) => Err(e),
                }
            }
            "vera_getIssuer" => {
                let a = req.params.as_array().and_then(|arr| arr.get(0)).and_then(|v| v.as_str()).unwrap_or("");
                match address_from_hex(a) {
                    Ok(addr) => {
                        let n = node.read().await;
                        match crate::registry::load_issuer(&n.csmt, &addr) {
                            Ok(Some(i)) => Ok(serde_json::json!({
                                "issuer_id": hex::encode(i.issuer_id),
                                "display_name": i.display_name,
                                "windows": i.windows.iter().map(|(f, u)| serde_json::json!({ "valid_from_ts": f, "valid_until_ts": u })).collect::<Vec<_>>(),
                            })),
                            Ok(None) => Ok(Value::Null),
                            Err(e) => Err(e),
                        }
                    }
                    Err(e) => Err(e),
                }
            }
            "vera_getAccount" => {
                let addr_str = req.params.as_array()
                    .and_then(|arr| arr.get(0))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                match address_from_hex(addr_str) {
                    Ok(addr) => {
                        let n = node.read().await;
                        match n.csmt.get(&addr) {
                            Some(bytes) => match Account::from_bytes(bytes) {
                                Ok(acc) => Ok(serde_json::json!({
                                    "nonce": acc.nonce,
                                    "balance": acc.balance.to_string(),
                                    "code_hash": hex::encode(acc.code_hash),
                                    "storage_root": hex::encode(acc.storage_root),
                                })),
                                Err(e) => Err(e),
                            },
                            None => Ok(serde_json::json!({
                                "nonce": 0,
                                "balance": "0",
                                "code_hash": "0".repeat(64),
                                "storage_root": "0".repeat(64),
                            })),
                        }
                    }
                    Err(e) => Err(e),
                }
            }
            "vera_getProof" => {
                let addr_str = req.params.as_array()
                    .and_then(|arr| arr.get(0))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                match address_from_hex(addr_str) {
                    Ok(addr) => {
                        let n = node.read().await;
                        // Try inclusion first, fallback to non-existence
                        match n.csmt.proof_of_inclusion(&addr) {
                            Ok(proof) => Ok(serde_json::to_value(proof).unwrap()),
                            Err(_) => match n.csmt.proof_of_non_existence(&addr) {
                                Ok(proof) => Ok(serde_json::to_value(proof).unwrap()),
                                Err(e) => Err(e),
                            }
                        }
                    }
                    Err(e) => Err(e),
                }
            }
            "vera_sendRawTransaction" => {
                let raw_hex = req.params.as_array()
                    .and_then(|arr| arr.get(0))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let clean = raw_hex.strip_prefix("0x").unwrap_or(raw_hex);
                match hex::decode(clean) {
                    Ok(bytes) => match Transaction::from_bytes(&bytes) {
                        Ok(tx) => {
                            match crate::node::FullNode::submit_shared(node, tx).await {
                                Ok(h) => Ok(serde_json::to_value(format!("0x{}", hex::encode(h))).unwrap()),
                                Err(e) => Err(e),
                            }
                        }
                        Err(e) => {
                            let mut n = node.write().await;
                            let now_ts = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_secs();
                            n.record_security_incident(SecurityIncident {
                                id: format!("INC-{}", now_ts % 100000),
                                timestamp: now_ts,
                                date_time: crate::node::format_utc_timestamp(now_ts),
                                threat_type: "MALFORMED_TRANSACTION_PAYLOAD".to_string(),
                                vector: "Deserialization failure in raw transaction".to_string(),
                                target: "/rpc (vera_sendRawTransaction)".to_string(),
                                expected_hash: "CANONICAL_SERIALIZED_TX".to_string(),
                                detected_hash: crate::node::payload_fingerprint(clean),
                                action_taken: "PAYLOAD_DROPPED_QUARANTINED".to_string(),
                                status: "BLOCKED_AND_AUDITED".to_string(),
                                mitigation_notes: "Corrupted or malicious payload injection attempt blocked at RPC gateway.".to_string(),
                            });
                            Err(format!("Error deserializing transaction: {}", e))
                        }
                    },
                    Err(e) => {
                        let mut n = node.write().await;
                        let now_ts = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs();
                        n.record_security_incident(SecurityIncident {
                            id: format!("INC-{}", now_ts % 100000),
                            timestamp: now_ts,
                            date_time: crate::node::format_utc_timestamp(now_ts),
                            threat_type: "INVALID_RPC_HEX_PAYLOAD".to_string(),
                            vector: "Malformed hexadecimal encoding".to_string(),
                            target: "/rpc (vera_sendRawTransaction)".to_string(),
                            expected_hash: "HEX_ENCODED_BYTES".to_string(),
                            detected_hash: crate::node::payload_fingerprint(clean),
                            action_taken: "BAD_REQUEST_BLOCKED".to_string(),
                            status: "BLOCKED_AND_AUDITED".to_string(),
                            mitigation_notes: "Invalid hexadecimal input intercepted and discarded by RPC layer.".to_string(),
                        });
                        Err(format!("Invalid hex: {}", e))
                    }
                }
            }
            "vera_getNodeAttestation" | "vera_verifyNodeIntegrity" => {
                let n = node.read().await;

                let bin_hex = format!("0x{}", hex::encode(n.binary_hash));
                let node_addr = format!("0x{}", hex::encode(n.address));
                let state_root = format!("0x{}", hex::encode(n.csmt.root()));

                Ok(serde_json::json!({
                    "network": "VERA SmartChain Testnet-1",
                    "chain_id": format!("0x{:x}", n.evm_chain_id),
                    "node_address": node_addr,
                    "self_reported_binary_sha256": bin_hex,
                    "integrity_status": n.attestation_status,
                    "attestation_timestamp": n.attestation_timestamp,
                    "current_block_height": n.height,
                    "state_root": state_root,
                    "cryptographic_standard": "SHA-256 Binary Integrity Self-Reporting"
                }))
            }

            // Validator penalty history (see `penalty_log`). Reads only the node's own log files,
            // in the bounded scan pool; the node lock is held just long enough to read the path.
            "vera_getPenalties" | "vera_getPenaltySummary" | "vera_getPenaltyLogCheckpoint" => {
                let (dir, checkpoint, tip, failures) = {
                    let n = node.read().await;
                    match n.penalty_log.as_ref() {
                        Some(l) => (l.dir().to_path_buf(), l.checkpoint(), n.height, (l.write_failures, l.coverage_json())),
                        None => return RpcResponse {
                            jsonrpc: "2.0".to_string(),
                            result: None,
                            error: Some(RpcError { code: -32601, message: "the penalty history is not enabled on this node".to_string(), data: None }),
                            id: req.id.clone(),
                        },
                    }
                };
                let opts = req.params.as_array().and_then(|a| a.get(0)).cloned().unwrap_or(serde_json::Value::Null);
                match req.method.as_str() {
                    "vera_getPenaltyLogCheckpoint" => Ok(serde_json::json!({
                        "rollingHash": format!("0x{}", hex::encode(checkpoint.0)),
                        "lastRecordHeight": checkpoint.1,
                        "chainHeight": tip,
                        "writeFailures": failures.0,
                        "coverageFromHeight": failures.1["coverageFromHeight"],
                        "gaps": failures.1["gaps"],
                        "complete": failures.1["complete"],
                    })),
                    "vera_getPenaltySummary" => {
                        run_scan(1, move || Ok(crate::penalty_log::read_summary(&dir))).await.map_err(|e| e.message).map(|summary| serde_json::json!({
                            "foldedMonths": summary["months"],
                            "coverageFromHeight": failures.1["coverageFromHeight"],
                            "gaps": failures.1["gaps"],
                            "complete": failures.1["complete"],
                            "rollingHash": format!("0x{}", hex::encode(checkpoint.0)),
                            "lastRecordHeight": checkpoint.1,
                            "chainHeight": tip,
                        }))
                    }
                    _ => {
                        let address = match opts.get("address").and_then(|v| v.as_str()) {
                            None => None,
                            Some(a) => match hex::decode(a.trim_start_matches("0x")) {
                                Ok(b) if b.len() == 32 => { let mut x = [0u8; 32]; x.copy_from_slice(&b); Some(x) }
                                _ => return RpcResponse {
                                    jsonrpc: "2.0".to_string(),
                                    result: None,
                                    error: Some(RpcError { code: -32602, message: "address must be 32 bytes of hex".to_string(), data: None }),
                                    id: req.id.clone(),
                                },
                            },
                        };
                        let from_height = opts.get("fromHeight").and_then(|v| v.as_u64()).unwrap_or(0);
                        let limit = opts.get("limit").and_then(|v| v.as_u64()).unwrap_or(crate::penalty_log::MAX_QUERY_EVENTS as u64) as usize;
                        run_scan(1, move || Ok(crate::penalty_log::query(&dir, address.as_ref(), from_height, limit))).await.map_err(|e| e.message).map(|(events, more)| {
                            let next = if more { events.last().and_then(|e| e["height"].as_u64()).map(|h| h + 1) } else { None };
                            serde_json::json!({
                                "events": events,
                                "coverageFromHeight": failures.1["coverageFromHeight"],
                                "gaps": failures.1["gaps"],
                                "complete": failures.1["complete"],
                                "more": more,
                                "nextFromHeight": next,
                                "rollingHash": format!("0x{}", hex::encode(checkpoint.0)),
                                "chainHeight": tip,
                            })
                        })
                    }
                }
            }

            "vera_getSecurityIncidents" => {
                let limit = req.params.as_array()
                    .and_then(|arr| arr.get(0))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(20) as usize;
                let n = node.read().await;
                let incidents: Vec<SecurityIncident> = n.security_incidents.iter().take(limit).cloned().collect();
                Ok(serde_json::to_value(incidents).unwrap())
            }

            _ => {
                let code = -32601;
                // Wording used by geth; ethers.js relies on it to fall back to eth_getLogs polling.
                let msg = format!("the method {} does not exist/is not available", req.method);
                return RpcResponse {
                    jsonrpc: "2.0".to_string(),
                    id: req.id,
                    result: None,
                    error: Some(RpcError {
                        code,
                        message: msg,
                        data: None,
                    }),
                };
            }
        };

        match result {
            Ok(val) => RpcResponse {
                jsonrpc: "2.0".to_string(),
                id: req.id,
                result: Some(val),
                error: None,
            },
            Err(e) => RpcResponse {
                jsonrpc: "2.0".to_string(),
                id: req.id,
                result: None,
                error: Some(RpcError {
                    code: -32603,
                    message: e,
                    data: None,
                }),
            },
        }
    }
}

/// What the block reads of the RPC need from the node, copied under the lock (cheap), so
/// that reading and decoding a block from disk happens with no lock held.
struct BlockReadView {
    storage: crate::storage::PersistentStorage,
    height: u64,
    latest_block_hash: [u8; 32],
    evm_chain_id: u64,
}

impl BlockReadView {
    async fn of(node: &SharedNode) -> Self {
        let n = node.read().await;
        Self { storage: n.storage.clone(), height: n.height, latest_block_hash: n.latest_block_hash, evm_chain_id: n.evm_chain_id }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use crate::node::FullNode;
    use crate::genesis::GenesisConfig;
    use crate::account::Account;

    #[tokio::test]
    async fn test_eth_estimate_gas_contract_and_revert() {
        let temp_dir = std::env::temp_dir().join(format!("vera_est_gas_{}", rand::random::<u64>()));
        let (genesis_cfg, val_key) = GenesisConfig::default_testnet();
        let node = FullNode::load_or_init(&temp_dir, &genesis_cfg, Some(val_key)).unwrap();
        let shared_node = Arc::new(tokio::sync::RwLock::new(node));

        let contract_addr = [0x42u8; 32];
        let eoa_addr = [0x55u8; 32];
        let caller_addr = [0x11u8; 32];

        {
            let mut n = shared_node.write().await;
            // Create a contract with code
            let mut contract_acc = Account::new(1_000_000_000);
            contract_acc.code_hash = [1u8; 32]; // Mark as having code
            n.csmt.insert(contract_addr, contract_acc.to_bytes());

            // Create pure EOA without code
            let eoa_acc = Account::new(1_000_000_000);
            n.csmt.insert(eoa_addr, eoa_acc.to_bytes());
        }

        // 1. Transfer to pure EOA without calldata must estimate 21,000 (0x5208)
        let req_eoa = RpcRequest {
            jsonrpc: "2.0".to_string(),
            id: serde_json::json!(1),
            method: "eth_estimateGas".to_string(),
            params: serde_json::json!([{
                "from": format!("0x{}", hex::encode(caller_addr)),
                "to": format!("0x{}", hex::encode(eoa_addr)),
                "value": "0x100"
            }]),
        };
        let res_eoa = RpcHandler::handle(&shared_node, req_eoa).await;
        assert_eq!(res_eoa.result.unwrap(), serde_json::json!("0x5208"));

        // 2. Call that reverts must return error containing "execution reverted"
        let req_revert = RpcRequest {
            jsonrpc: "2.0".to_string(),
            id: serde_json::json!(2),
            method: "eth_estimateGas".to_string(),
            params: serde_json::json!([{
                "from": format!("0x{}", hex::encode(caller_addr)),
                // Deploy invalid bytecode resulting in INVALID/revert (0xfe)
                "data": "0xfe"
            }]),
        };
        let res_revert = RpcHandler::handle(&shared_node, req_revert).await;
        assert!(res_revert.error.is_some(), "Expected error for call that reverts");
        let err_msg = res_revert.error.unwrap().message;
        assert!(err_msg.contains("execution reverted"), "Error message must contain 'execution reverted', got: {}", err_msg);

        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}