//! VERA Link over a socket: the handshake with its deadline, then the sealed reader and
//! writer of a connection.

use std::time::Duration;

use ed25519_dalek::SigningKey;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;

use super::link::{self, Initiator, LinkError, Network, Opener, Responder, Sealer, Unconfirmed};
use super::messages::P2PPayload;
use super::wire::{decode_p2p_payload, P2P_SOCKET_TIMEOUT, P2P_WRITE_TIMEOUT, TIMING_LOG_MIN_FRAME};

/// From the connection to the peer's STATUS, on either side.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// The first frame of each side.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Status {
    pub height: u64,
    pub features: u32,
}

impl Status {
    pub fn encode(&self) -> [u8; 12] {
        let mut out = [0u8; 12];
        out[..8].copy_from_slice(&self.height.to_le_bytes());
        out[8..].copy_from_slice(&self.features.to_le_bytes());
        out
    }

    /// Bytes after the known fields are ignored, so fields can be added later.
    pub fn decode(bytes: &[u8]) -> Option<Status> {
        Some(Status {
            height: u64::from_le_bytes(bytes.get(..8)?.try_into().ok()?),
            features: u32::from_le_bytes(bytes.get(8..12)?.try_into().ok()?),
        })
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum HandshakeError {
    /// The peer answered something the channel refuses.
    Link(LinkError),
    /// The connection ended or failed.
    Io(String),
    Timeout,
}

impl std::fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HandshakeError::Link(e) => write!(f, "refused: {:?}", e),
            HandshakeError::Io(e) => write!(f, "{}", e),
            HandshakeError::Timeout => write!(f, "timeout"),
        }
    }
}

impl From<LinkError> for HandshakeError {
    fn from(e: LinkError) -> Self {
        HandshakeError::Link(e)
    }
}

/// A confirmed connection.
pub struct Connected {
    pub peer: [u8; 32],
    pub status: Status,
    pub reader: LinkReader<OwnedReadHalf>,
    pub writer: LinkWriter<OwnedWriteHalf>,
}

async fn read_exact<R: AsyncRead + Unpin>(reader: &mut R, buf: &mut [u8]) -> Result<(), HandshakeError> {
    reader.read_exact(buf).await.map(|_| ()).map_err(|e| HandshakeError::Io(e.to_string()))
}

async fn write<W: AsyncWrite + Unpin>(writer: &mut W, bytes: &[u8]) -> Result<(), HandshakeError> {
    writer.write_all(bytes).await.map_err(|e| HandshakeError::Io(e.to_string()))
}

/// Reads the peer's STATUS; only then is there a session.
async fn confirm(mut socket: TcpStream, mut pending: Unconfirmed) -> Result<Connected, HandshakeError> {
    let mut prefix = [0u8; 4];
    read_exact(&mut socket, &mut prefix).await?;
    let len = pending.body_len(prefix)?;
    let mut frame = vec![0u8; 4 + len];
    frame[..4].copy_from_slice(&prefix);
    read_exact(&mut socket, &mut frame[4..]).await?;
    let (session, status) = pending.confirm(&frame)?;
    let status = Status::decode(&status).ok_or(HandshakeError::Link(LinkError::BadLength))?;
    let (reader, writer) = socket.into_split();
    Ok(Connected {
        peer: session.peer,
        status,
        reader: LinkReader { reader, opener: session.opener },
        writer: LinkWriter { writer, sealer: session.sealer },
    })
}

/// The dialing side. `expected`: the node key announced for that address.
pub async fn dial(mut socket: TcpStream, net: &Network, key: &SigningKey, expected: Option<[u8; 32]>, status: Status) -> Result<Connected, HandshakeError> {
    tokio::time::timeout(HANDSHAKE_TIMEOUT, async move {
        let (initiator, hello) = Initiator::start(net, expected)?;
        write(&mut socket, &hello).await?;
        let mut reply = [0u8; link::REPLY_LEN];
        read_exact(&mut socket, &mut reply).await?;
        let (finish, first, pending) = initiator.finish(key, &reply, &status.encode())?;
        write(&mut socket, &[&finish[..], &first].concat()).await?;
        confirm(socket, pending).await
    })
    .await
    .unwrap_or(Err(HandshakeError::Timeout))
}

/// The listening side.
pub async fn answer(mut socket: TcpStream, net: &Network, key: &SigningKey, status: Status) -> Result<Connected, HandshakeError> {
    tokio::time::timeout(HANDSHAKE_TIMEOUT, async move {
        let mut hello = [0u8; link::HELLO_LEN];
        // The first bytes alone tell another protocol apart (a frame length of the previous
        // one starts with zero), so it is not waited for.
        read_exact(&mut socket, &mut hello[..4]).await?;
        if hello[..4] != link::MAGIC[..4] {
            return Err(HandshakeError::Link(LinkError::BadMagic));
        }
        read_exact(&mut socket, &mut hello[4..]).await?;
        let (responder, reply) = Responder::accept(net, key, &hello)?;
        write(&mut socket, &reply).await?;
        let mut finish = [0u8; link::FINISH_LEN];
        read_exact(&mut socket, &mut finish).await?;
        let (first, pending) = responder.finish(&finish, &status.encode())?;
        write(&mut socket, &first).await?;
        confirm(socket, pending).await
    })
    .await
    .unwrap_or(Err(HandshakeError::Timeout))
}

pub struct LinkReader<R> {
    reader: R,
    opener: Opener,
}

impl<R: AsyncRead + Unpin> LinkReader<R> {
    /// The next message. Any error ends the connection. A STATUS after the first frame, or
    /// a type that does not match the body, is such an error.
    pub async fn recv(&mut self) -> Result<P2PPayload, String> {
        let read = async {
            let mut prefix = [0u8; 4];
            self.reader.read_exact(&mut prefix).await.map_err(|e| format!("Failed to read P2P frame length: {}", e))?;
            // Checked against the limit before anything is allocated.
            let len = self.opener.body_len(prefix).map_err(|e| format!("Refused P2P frame length: {:?}", e))?;
            let mut frame = vec![0u8; 4 + len];
            frame[..4].copy_from_slice(&prefix);
            self.reader.read_exact(&mut frame[4..]).await.map_err(|e| format!("Failed to read P2P frame: {}", e))?;
            self.opener.open(&frame).map_err(|e| format!("Refused P2P frame: {:?}", e))
        };
        let (kind, body) = tokio::time::timeout(P2P_SOCKET_TIMEOUT, read)
            .await
            .map_err(|_| "P2P frame read timeout reached (Slowloris Defense)".to_string())??;
        let message = decode_p2p_payload(&body)?;
        if kind != message.msg_type() {
            return Err(format!("P2P frame type 0x{:02x} does not match its body", kind));
        }
        Ok(message)
    }
}

pub struct LinkWriter<W> {
    writer: W,
    sealer: Sealer,
}

impl<W: AsyncWrite + Unpin> LinkWriter<W> {
    pub async fn shutdown(&mut self) {
        let _ = self.writer.shutdown().await;
    }

    /// Seals and writes one message. The counter is used only here, by the task that
    /// writes, so the order on the wire is the order of the counter. A message too large
    /// for a frame is dropped before it is sealed; any error ends the connection.
    pub async fn send(&mut self, message: &P2PPayload) -> Result<(), String> {
        let t_enc = std::time::Instant::now();
        let body = serde_json::to_vec(message).map_err(|e| format!("Failed to serialize P2P message: {}", e))?;
        if body.len() >= TIMING_LOG_MIN_FRAME {
            println!("⏱️ [P2P] encode {} {} KB in {:.1} ms", message.type_name(), body.len() / 1024, t_enc.elapsed().as_secs_f64() * 1000.0);
        }
        if body.len() > link::MAX_PAYLOAD {
            eprintln!("❌ [P2P Wire] {} message of {} bytes exceeds the frame limit; not sent.", message.type_name(), body.len());
            return Ok(());
        }
        let frame = self.sealer.seal(message.msg_type(), &body).map_err(|e| format!("Failed to seal P2P frame: {:?}", e))?;
        let write = async {
            self.writer.write_all(&frame).await?;
            self.writer.flush().await
        };
        tokio::time::timeout(P2P_WRITE_TIMEOUT, write)
            .await
            .map_err(|_| "P2P frame write timeout reached (Dead/Stalled Peer Defense)".to_string())?
            .map_err(|e| format!("Failed to write P2P frame: {}", e))
    }
}
