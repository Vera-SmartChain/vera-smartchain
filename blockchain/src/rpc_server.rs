//! Limits of the node's HTTP server for JSON-RPC (the connection loop is in `vera_node`).

use std::time::Duration;

/// Connections served at once; further ones are closed at once. A connection costs one
/// file descriptor and up to the maximum payload in memory.
pub const MAX_RPC_CONNECTIONS: usize = 512;
/// Calls accepted in one JSON-RPC batch.
pub const MAX_BATCH_REQUESTS: usize = 1_000;
/// Once a batch has run this long or built this much answer, its remaining calls are
/// answered with an error: one request must not hold a connection without bound.
pub const MAX_BATCH_TIME: Duration = Duration::from_secs(20);
pub const MAX_BATCH_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// Batches being parsed and answered at once, and how long one waits for a place.
pub const MAX_CONCURRENT_BATCHES: usize = 4;
pub const BATCH_PLACE_WAIT: Duration = Duration::from_secs(3);
/// Memory, in KiB, that answers above `LARGE_ANSWER_BYTES` may take while being written
/// to their clients, all together.
pub const LARGE_ANSWERS_BUDGET_KIB: usize = 256 * 1024;
pub const LARGE_ANSWER_BYTES: usize = 64 * 1024;
/// How long a client has to read an answer.
pub const RPC_WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// Finds where a JSON object or array sent without HTTP headers ends, looking at each
/// byte once however the client splits it. It only finds the end; parsing validates.
#[derive(Default)]
pub struct JsonEnd {
    depth: usize,
    in_string: bool,
    escaped: bool,
}

impl JsonEnd {
    /// Takes the next bytes; true once the outermost object or array has closed.
    pub fn feed(&mut self, bytes: &[u8]) -> bool {
        for &b in bytes {
            if self.in_string {
                if self.escaped {
                    self.escaped = false;
                } else if b == b'\\' {
                    self.escaped = true;
                } else if b == b'"' {
                    self.in_string = false;
                }
                continue;
            }
            match b {
                b'"' => self.in_string = true,
                b'{' | b'[' => self.depth += 1,
                b'}' | b']' => {
                    if self.depth <= 1 {
                        return true;
                    }
                    self.depth -= 1;
                }
                _ => {}
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::JsonEnd;

    #[test]
    fn finds_the_end_however_the_text_is_split() {
        let text = br#"[{"a":"}]\"{","b":[1,{}]},2]"#;
        for chunk in 1..text.len() {
            let mut end = JsonEnd::default();
            let parts: Vec<&[u8]> = text.chunks(chunk).collect();
            for (i, part) in parts.iter().enumerate() {
                assert_eq!(end.feed(part), i + 1 == parts.len(), "chunk size {chunk}, part {i}");
            }
        }
    }
}
