//! Limits of the connection and the encoding of message bodies. Frames themselves are
//! written and read by `transport`, sealed by `link`.

use std::time::Duration;
use super::messages::*;

/// Maximum P2P network frame size (4 MB) protecting against RAM exhaustion attacks
pub const MAX_P2P_FRAME_SIZE: usize = 4 * 1024 * 1024;
/// Frames at least this large log their encode/decode time (block-sized messages).
pub(super) const TIMING_LOG_MIN_FRAME: usize = 256 * 1024;

/// Maximum timeout for receiving a full frame (10 seconds) against Slowloris
pub const P2P_SOCKET_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum timeout for transmitting a full frame (10 seconds) against dead/stalled peers
pub const P2P_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// Parses the body of a frame.
pub fn decode_p2p_payload(payload: &[u8]) -> Result<P2PPayload, String> {
    let t_dec = std::time::Instant::now();
    let message: P2PPayload = serde_json::from_slice(payload)
        .map_err(|e| format!("Failed to deserialize P2P payload: {}", e))?;
    if payload.len() >= TIMING_LOG_MIN_FRAME {
        println!("⏱️ [P2P] decode {} {} KB in {:.1} ms", message.type_name(), payload.len() / 1024, t_dec.elapsed().as_secs_f64() * 1000.0);
    }
    Ok(message)
}
