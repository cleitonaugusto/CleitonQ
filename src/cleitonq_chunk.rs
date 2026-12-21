// Copyright (c) 2026 Cleiton Augusto Correa Bezerra. Licensed under MIT OR Apache-2.0.

//! CLEITONQ_CHUNK — relay-transparent post-quantum authentication fragmentation.
//!
//! Carries ML-DSA-87 signed commands and ML-KEM-1024 session establishment
//! material as first-class MAVLink v2 frames (msg_id 50000) so that any relay
//! forwarding valid MAVLink frames forwards the authentication material intact,
//! unlike the naive "append-after-frame" approach which relays silently strip.
//!
//! # Wire format
//!
//! CLEITONQ_CHUNK messages (msg_id 50000, all little-endian) carry one fragment
//! of post-quantum authentication material. Any relay that forwards valid MAVLink
//! v2 frames forwards CLEITONQ_CHUNK intact — the authentication material is
//! preserved end-to-end, never outside the frame boundary.
//!
//! Each chunk is 255 bytes:
//! - target_system    : uint8   (1B) — System ID (0 for broadcast)
//! - target_component : uint8   (1B) — Component ID (0 for broadcast)
//! - session_token    : uint16  (2B) — per-payload random reassembly token
//! - frame_type       : uint8   (1B) — 0=SIGNED_CMD, 1=SESSION_INIT
//! - chunk_seq        : uint8   (1B) — 0-based fragment index
//! - chunk_count      : uint8   (1B) — total fragments for this payload
//! - data_len         : uint8   (1B) — valid bytes in data[] for this chunk
//! - data             : `uint8[245]` — fragment bytes (last chunk may be smaller)
//!
//! Total CLEITONQ_CHUNK message is always 255 bytes. Max 245 bytes of payload
//! data per chunk. A SIGNED_CMD with 40-byte payload requires 20 chunks; a
//! SESSION_INIT requires 7 chunks.
//!
//! # SIGNED_CMD payload type
//!
//! Carries a MAVLink command authenticated with ML-DSA-87 (FIPS 204).
//! Reassembled at the receiver using (session_token, frame_type, chunk_seq).
//!
//! Wire layout (all little-endian, reassembled):
//! - original_msg_id  : uint16   (2B) — MAVLink message ID being authenticated
//! - target_system    : uint8    (1B)
//! - target_component : uint8    (1B)
//! - nonce            : uint64   (8B) — monotonically increasing anti-replay counter
//! - payload_len      : uint16   (2B) — length of original MAVLink payload
//! - payload          : `uint8[]`       — original MAVLink payload bytes
//! - signature        : `uint8[4627]`      — ML-DSA-87 signature over (payload || nonce LE)
//!
//! Total: 14 + payload_len + 4627 bytes. For COMMAND_LONG (payload=40B): 4681 bytes → 20 chunks.
//!
//! # SESSION_INIT payload type
//!
//! Establishes a forward-secret session key using ML-KEM-1024 (FIPS 203).
//! Reassembled at the receiver using (session_token, frame_type, chunk_seq).
//!
//! Wire layout (all little-endian, reassembled):
//! - initiator_system : uint8       (1B)  — system_id of the initiating GCS
//! - timestamp        : uint64      (8B)  — microseconds since epoch (handshake anti-replay)
//! - kem_ciphertext   : `uint8[1568]`        — ML-KEM-1024 ciphertext
//!
//! Total: 1577 bytes → 7 chunks.
//!
//! # Chunking and reassembly
//!
//! Senders split the complete serialized payload into 245-byte chunks, each
//! packaged as a CLEITONQ_CHUNK message. Receivers index chunks by
//! (frame_type, session_token) and reassemble when all chunks are received.
//! Duplicate chunks are discarded. Incomplete assemblies are evicted after a
//! timeout (recommended: 5 seconds). A new session_token for the same
//! frame_type discards prior partial assemblies.
//!
//! # Example
//!
//! ```rust
//! use cleitonq::cleitonq_chunk::{reassemble_signed_cmd, CleitonqSignedCmdFragment};
//! use cleitonq::dsa::SIG_BYTES;
//!
//! // Ground station: sign a command, then split it into chunks.
//! let sig = [0u8; SIG_BYTES]; // ML-DSA-87 signature over (payload || nonce LE)
//! let payload = b"thrust=9.81";
//! let fragments = CleitonqSignedCmdFragment::new(
//!     1, // original_msg_id
//!     1, // target_system
//!     1, // target_component
//!     1, // nonce
//!     payload,
//!     &sig,
//! );
//!
//! // Each fragment travels as a CLEITONQ_CHUNK (msg_id 50000); relays forward
//! // them as ordinary MAVLink v2 frames.
//!
//! // Drone: reassemble, then verify the ML-DSA-87 signature before acting.
//! let cmd = reassemble_signed_cmd(&fragments).expect("all chunks received");
//! assert_eq!(cmd.payload, payload);
//! ```
//!
//! A SESSION_INIT round trip works the same way with
//! `CleitonqSessionInitFragment::new()` and `reassemble_session_init()`.
//!
//! # Safety
//!
//! - Never reuse a session_token with the same frame_type — receivers discard
//!   stale partial assemblies.
//! - Receivers must validate the ML-DSA-87 signature or ML-KEM-1024 decapsulation
//!   on the reassembled payload.
//! - Anti-replay nonces must be strictly increasing per channel.
//! - CLEITONQ_CHUNK frames are valid MAVLink v2 frames — any relay that forwards
//!   by frame validity forwards them intact, providing relay-transparency.
//!
//! # Security properties
//!
//! - **Relay transparency**: CLEITONQ_CHUNK frames are inside the MAVLink frame
//!   boundary, so relays that forward valid MAVLink frames preserve authentication.
//! - **Quantum resistance**: ML-DSA-87 and ML-KEM-1024 are NIST FIPS 203/204
//!   post-quantum secure.
//! - **Anti-replay**: Monotonic nonces prevent replay of reassembled packets.
//! - **Domain separation**: Different frame_types (SIGNED_CMD vs SESSION_INIT)
//!   use independent cryptographic material.
//! - **Forward secrecy**: ML-KEM-1024 session keys provide forward secrecy for
//!   session establishment.
//!
//! # Limitations
//!
//! - CLEITONQ_CHUNK requires MAVLink v2 with user-defined dialect message ID 50000.
//!   Message IDs 50000–50001 are in the vendor extension range, pending WG assignment.
//! - Reassembly requires all chunks to arrive within a reasonable timeout.
//! - The receiver must have the appropriate verifying key (ML-DSA-87 or ML-KEM-1024).
//! - Confidentiality is not provided — payload content is visible in clear text.
//!   Use SealedChannel for encryption if needed.

// ── Module imports ──────────────────────────────────────────────────────

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cmp::min;
use core::convert::TryInto;
use core::fmt;

use crate::dsa::SIG_BYTES;

// ── Chunk types ────────────────────────────────────────────────────────

/// Fragment carrier for post-quantum authentication material.
/// Any relay that forwards valid MAVLink v2 frames forwards CLEITONQ_CHUNK intact,
/// making the authentication relay-transparent (bytes are never outside the frame boundary).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CleitonqChunk {
    /// Carries a SIGNED_CMD fragment (ML-DSA-87 authenticated MAVLink command).
    SignedCmd(CleitonqSignedCmdFragment),
    /// Carries a SESSION_INIT fragment (ML-KEM-1024 session establishment).
    SessionInit(CleitonqSessionInitFragment),
}

/// A single fragment of a SIGNED_CMD payload, to be reassembled at the receiver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleitonqSignedCmdFragment {
    /// System ID of the intended recipient (0 for broadcast).
    pub target_system: u8,
    /// Component ID of the intended recipient (0 for broadcast).
    pub target_component: u8,
    /// Per-payload random token used for reassembly. Sender generates a fresh
    /// random u16 for each new SIGNED_CMD payload. Receivers discard stale
    /// partial assemblies when a new session_token with the same frame_type arrives.
    pub session_token: u16,
    /// Payload type being carried. 0 = SIGNED_CMD, 1 = SESSION_INIT.
    pub frame_type: u8,
    /// Zero-based sequence number of this chunk within the payload.
    pub chunk_seq: u8,
    /// Total number of chunks for this payload. Constant across all chunks of
    /// the same (session_token, frame_type).
    pub chunk_count: u8,
    /// Number of valid bytes in the data field for this chunk. All chunks except
    /// the last have data_len == 245. Receivers MUST ignore bytes beyond data_len.
    pub data_len: u8,
    /// Fragment data. Valid bytes: data[0..data_len-1]. Unused bytes at the end
    /// of the last chunk MUST be zero-padded by the sender and MUST be ignored
    /// by the receiver.
    pub data: [u8; 245],
}

/// Reassembled CLEITONQ_SIGNED_CMD payload.
/// This is the complete payload that the receiver reconstructs from chunks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleitonqSignedCmd {
    /// MAVLink message ID being authenticated.
    pub original_msg_id: u16,
    /// System ID of the intended recipient (0 for broadcast).
    pub target_system: u8,
    /// Component ID of the intended recipient (0 for broadcast).
    pub target_component: u8,
    /// Monotonically increasing anti-replay counter.
    pub nonce: u64,
    /// Length of the original MAVLink payload.
    pub payload_len: u16,
    /// Original MAVLink payload bytes.
    pub payload: Vec<u8>,
    /// ML-DSA-87 signature over (payload || nonce LE).
    pub signature: [u8; SIG_BYTES],
}

/// A single fragment of a SESSION_INIT payload, to be reassembled at the receiver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleitonqSessionInitFragment {
    /// System ID of the intended recipient (0 for broadcast).
    pub target_system: u8,
    /// Per-payload random token used for reassembly.
    pub session_token: u16,
    /// Payload type being carried. 0 = SIGNED_CMD, 1 = SESSION_INIT.
    pub frame_type: u8,
    /// Zero-based sequence number of this chunk within the payload.
    pub chunk_seq: u8,
    /// Total number of chunks for this payload.
    pub chunk_count: u8,
    /// Number of valid bytes in the data field for this chunk.
    pub data_len: u8,
    /// Fragment data.
    pub data: [u8; 245],
}

/// Reassembled CLEITONQ_SESSION_INIT payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleitonqSessionInit {
    /// System ID of the initiating GCS (0 for broadcast).
    pub initiator_system: u8,
    /// Microseconds since epoch (handshake anti-replay).
    pub timestamp: u64,
    /// ML-KEM-1024 ciphertext (1568 bytes).
    pub kem_ciphertext: [u8; 1568],
}

/// Largest payload a MAVLink v2 frame can carry.
pub const MAX_MAVLINK_PAYLOAD: usize = 255;

// ── Chunk creation ─────────────────────────────────────────────────────

impl CleitonqSignedCmdFragment {
    /// Creates a SIGNED_CMD fragment from a MAVLink signed command.
    /// The complete SIGNED_CMD is first serialized, then split into 245-byte chunks.
    ///
    /// # Arguments
    /// * `original_msg_id` - MAVLink message ID being authenticated
    /// * `target_system` - MAVLink target system ID
    /// * `target_component` - MAVLink target component ID
    /// * `nonce` - monotonically increasing anti-replay counter
    /// * `payload` - original MAVLink payload bytes
    /// * `signature` - ML-DSA-87 signature over (payload || nonce LE)
    ///
    /// # Returns
    /// A vector of fragments, one per chunk. The number of fragments is
    /// `ceil(total_length / 245)` where total_length = 14 + payload.len() + 4627.
    ///
    /// # Panics
    /// If `payload` is longer than [`MAX_MAVLINK_PAYLOAD`] (255 bytes, the
    /// MAVLink v2 limit), which would overflow the one-byte chunk counter.
    pub fn new(
        original_msg_id: u16,
        target_system: u8,
        target_component: u8,
        nonce: u64,
        payload: &[u8],
        signature: &[u8; SIG_BYTES],
    ) -> Vec<Self> {
        assert!(
            payload.len() <= MAX_MAVLINK_PAYLOAD,
            "MAVLink payload longer than 255 bytes"
        );
        // Total reassembled payload length: 14 + payload_len + 4627
        let payload_len = payload.len() as u16;
        let total_length = 14 + payload_len + SIG_BYTES as u16;

        // Serialize the complete SIGNED_CMD (reassembled wire format)
        let mut serialized = Vec::with_capacity(total_length as usize);
        serialized.extend_from_slice(&original_msg_id.to_le_bytes()); // 2B
        serialized.push(target_system); // 1B
        serialized.push(target_component); // 1B
        serialized.extend_from_slice(&nonce.to_le_bytes()); // 8B
        serialized.extend_from_slice(&payload_len.to_le_bytes()); // 2B
        serialized.extend_from_slice(payload); // variable
        serialized.extend_from_slice(signature); // 4627B

        // Split into 245-byte chunks
        const CHUNK_DATA_LIMIT: usize = 245;
        let mut fragments = Vec::new();
        for (chunk_idx, chunk_start) in (0..serialized.len()).step_by(CHUNK_DATA_LIMIT).enumerate() {
            let chunk_end = min(serialized.len(), chunk_start + CHUNK_DATA_LIMIT);
            let chunk_data = &serialized[chunk_start..chunk_end];
            let data_len = chunk_data.len() as u8;

            let mut fragment = CleitonqSignedCmdFragment {
                target_system,
                target_component,
                session_token: 0, // will be set by caller
                frame_type: 0,    // will be set by caller
                chunk_seq: chunk_idx as u8,
                chunk_count: 0, // will be set by caller
                data_len,
                data: [0u8; 245],
            };

            fragment.data[..chunk_data.len()].copy_from_slice(chunk_data);
            fragments.push(fragment);
        }

        // Set chunk_count for all fragments
        if !fragments.is_empty() {
            let count = fragments.len() as u8;
            for f in &mut fragments {
                f.chunk_count = count;
            }
        }

        fragments
    }
}

impl CleitonqSessionInitFragment {
    /// Creates a SESSION_INIT fragment from ML-KEM-1024 session establishment material.
    /// The complete SESSION_INIT is first serialized, then split into 245-byte chunks.
    ///
    /// # Arguments
    /// * `initiator_system` - system_id of the initiating GCS
    /// * `timestamp` - microseconds since epoch (handshake anti-replay)
    /// * `kem_ciphertext` - ML-KEM-1024 ciphertext (1568 bytes)
    ///
    /// # Returns
    /// A vector of fragments, one per chunk. The number of fragments is
    /// `ceil(1577 / 245) = 7`.
    pub fn new(initiator_system: u8, timestamp: u64, kem_ciphertext: &[u8; 1568]) -> Vec<Self> {
        // Serialize the complete SESSION_INIT (reassembled wire format)
        // Layout: initiator_system(1B) | timestamp(8B) | kem_ciphertext(1568B) = 1577 bytes
        let mut serialized = Vec::with_capacity(1577);
        serialized.push(initiator_system);
        serialized.extend_from_slice(&timestamp.to_le_bytes());
        serialized.extend_from_slice(kem_ciphertext);

        // Split into 245-byte chunks
        const CHUNK_DATA_LIMIT: usize = 245;
        let mut fragments = Vec::new();
        for (chunk_idx, chunk_start) in (0..serialized.len()).step_by(CHUNK_DATA_LIMIT).enumerate() {
            let chunk_end = min(serialized.len(), chunk_start + CHUNK_DATA_LIMIT);
            let chunk_data = &serialized[chunk_start..chunk_end];
            let data_len = chunk_data.len() as u8;

            let mut fragment = CleitonqSessionInitFragment {
                target_system: 0, // not used for SESSION_INIT (set to 0 or broadcast)
                session_token: 0, // will be set by caller
                frame_type: 1,    // SESSION_INIT
                chunk_seq: chunk_idx as u8,
                chunk_count: 0, // will be set by caller
                data_len,
                data: [0u8; 245],
            };

            fragment.data[..chunk_data.len()].copy_from_slice(chunk_data);
            fragments.push(fragment);
        }

        // Set chunk_count for all fragments
        if !fragments.is_empty() {
            let count = fragments.len() as u8;
            for f in &mut fragments {
                f.chunk_count = count;
            }
        }

        fragments
    }
}

// ── Reassembly ──────────────────────────────────────────────────────────

/// Reassembles a `CleitonqSignedCmd` from a list of `CleitonqSignedCmdFragment`.
///
/// # Returns
/// `Ok(signed_cmd)` on success, or `Err(...)` if the fragments are invalid
/// (missing chunks, incorrect ordering, etc.).
pub fn reassemble_signed_cmd(
    fragments: &[CleitonqSignedCmdFragment],
) -> Result<CleitonqSignedCmd, String> {
    if fragments.is_empty() {
        return Err("no fragments provided".to_string());
    }

    // Sort fragments by chunk_seq
    let mut sorted = fragments.to_vec();
    sorted.sort_by_key(|f| f.chunk_seq);

    // Verify we have all chunks: chunk_count must be consistent and we must have exactly chunk_count fragments
    let chunk_count = sorted[0].chunk_count;
    if sorted.len() != chunk_count as usize {
        return Err(format!(
            "expected {} chunks, got {}",
            chunk_count,
            sorted.len()
        ));
    }

    // Verify chunk_seq is contiguous from 0 to chunk_count-1
    for (i, frag) in sorted.iter().enumerate() {
        if frag.chunk_seq != i as u8 {
            return Err(format!(
                "chunk_seq mismatch: expected {} got {} at index {}",
                i, frag.chunk_seq, i
            ));
        }
    }

    // Reassemble the complete payload by concatenating all chunk data in order
    let mut reassembled = Vec::new();
    for frag in &sorted {
        // data_len comes off the wire: never trust it to fit the buffer.
        let len = frag.data_len as usize;
        if len > frag.data.len() {
            return Err(format!("chunk {} claims {} data bytes (max {})", frag.chunk_seq, len, frag.data.len()));
        }
        reassembled.extend_from_slice(&frag.data[..len]);
    }

    // Parse the reassembled payload
    // Layout: original_msg_id(2B) | target_system(1B) | target_component(1B) | nonce(8B) | payload_len(2B) | payload | signature(4627B)
    if reassembled.len() < 14 {
        return Err("reassembled data too short".to_string());
    }

    let original_msg_id = u16::from_le_bytes([reassembled[0], reassembled[1]]);
    let target_system = reassembled[2];
    let target_component = reassembled[3];
    let nonce = u64::from_le_bytes(reassembled[4..12].try_into().map_err(|_| "invalid nonce")?);
    let payload_len = u16::from_le_bytes([reassembled[12], reassembled[13]]);

    // Verify total length
    let expected_len = 14 + payload_len as usize + SIG_BYTES;
    if reassembled.len() != expected_len {
        return Err(format!(
            "reassembled length {} != expected {}",
            reassembled.len(),
            expected_len
        ));
    }

    // Extract payload and signature
    let payload = reassembled[14..(14 + payload_len as usize)].to_vec();
    let sig_start = 14 + payload_len as usize;
    let mut signature = [0u8; SIG_BYTES];
    signature.copy_from_slice(&reassembled[sig_start..sig_start + SIG_BYTES]);

    Ok(CleitonqSignedCmd {
        original_msg_id,
        target_system,
        target_component,
        nonce,
        payload_len,
        payload,
        signature,
    })
}

/// Reassembles a `CleitonqSessionInit` from a list of `CleitonqSessionInitFragment`.
pub fn reassemble_session_init(
    fragments: &[CleitonqSessionInitFragment],
) -> Result<CleitonqSessionInit, String> {
    if fragments.is_empty() {
        return Err("no fragments provided".to_string());
    }

    // Sort fragments by chunk_seq
    let mut sorted = fragments.to_vec();
    sorted.sort_by_key(|f| f.chunk_seq);

    // Verify we have all chunks
    let chunk_count = sorted[0].chunk_count;
    if sorted.len() != chunk_count as usize {
        return Err(format!(
            "expected {} chunks, got {}",
            chunk_count,
            sorted.len()
        ));
    }

    // Verify chunk_seq is contiguous from 0 to chunk_count-1
    for (i, frag) in sorted.iter().enumerate() {
        if frag.chunk_seq != i as u8 {
            return Err(format!(
                "chunk_seq mismatch: expected {} got {} at index {}",
                i, frag.chunk_seq, i
            ));
        }
    }

    // Reassemble the complete payload by concatenating all chunk data in order
    let mut reassembled = Vec::new();
    for frag in &sorted {
        // data_len comes off the wire: never trust it to fit the buffer.
        let len = frag.data_len as usize;
        if len > frag.data.len() {
            return Err(format!("chunk {} claims {} data bytes (max {})", frag.chunk_seq, len, frag.data.len()));
        }
        reassembled.extend_from_slice(&frag.data[..len]);
    }

    // Parse the reassembled payload
    // Layout: initiator_system(1B) | timestamp(8B) | kem_ciphertext(1568B) = 1577 bytes
    if reassembled.len() < 1 + 8 {
        return Err("reassembled data too short".to_string());
    }

    let initiator_system = reassembled[0];
    let timestamp = u64::from_le_bytes(
        reassembled[1..9]
            .try_into()
            .map_err(|_| "invalid timestamp")?,
    );

    // kem_ciphertext starts at offset 9, must be exactly 1568 bytes
    let expected_len = 9 + 1568;
    if reassembled.len() != expected_len {
        return Err(format!(
            "reassembled length {} != expected {}",
            reassembled.len(),
            expected_len
        ));
    }

    let mut kem_ciphertext = [0u8; 1568];
    kem_ciphertext.copy_from_slice(&reassembled[9..expected_len]);

    Ok(CleitonqSessionInit {
        initiator_system,
        timestamp,
        kem_ciphertext,
    })
}

// ── Chunk count helpers ─────────────────────────────────────────────────

/// Calculates the number of CLEITONQ_CHUNK fragments needed for a SIGNED_CMD.
pub fn signed_cmd_chunk_count(payload_len: usize) -> usize {
    let total_length = 14 + payload_len + SIG_BYTES;
    total_length.div_ceil(245)
}

/// Calculates the number of CLEITONQ_CHUNK fragments needed for a SESSION_INIT.
/// Fixed at 7 chunks (1577 bytes / 245 bytes per chunk, ceil).
pub fn session_init_chunk_count() -> usize {
    7
}

/// Calculates the total reassembled length of a SIGNED_CMD.
pub fn signed_cmd_total_length(payload_len: usize) -> usize {
    14 + payload_len + SIG_BYTES
}

// ── Display ─────────────────────────────────────────────────────────────

impl fmt::Display for CleitonqSignedCmdFragment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "CleitonqSignedCmdFragment{{target_system={}, target_component={}, session_token={}, frame_type={}, chunk_seq={}, chunk_count={}, data_len={}}}",
            self.target_system,
            self.target_component,
            self.session_token,
            self.frame_type,
            self.chunk_seq,
            self.chunk_count,
            self.data_len
        )
    }
}

impl fmt::Display for CleitonqSessionInitFragment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "CleitonqSessionInitFragment{{target_system={}, session_token={}, frame_type={}, chunk_seq={}, chunk_count={}, data_len={}}}",
            self.target_system,
            self.session_token,
            self.frame_type,
            self.chunk_seq,
            self.chunk_count,
            self.data_len
        )
    }
}

impl fmt::Display for CleitonqSignedCmd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "CleitonqSignedCmd{{original_msg_id={}, target_system={}, target_component={}, nonce={}, payload_len={}, signature_len={}}}",
            self.original_msg_id,
            self.target_system,
            self.target_component,
            self.nonce,
            self.payload_len,
            SIG_BYTES
        )
    }
}

impl fmt::Display for CleitonqSessionInit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "CleitonqSessionInit{{initiator_system={}, timestamp={}, kem_ciphertext_len={}}}",
            self.initiator_system,
            self.timestamp,
            self.kem_ciphertext.len()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signed_fragments(payload: &[u8]) -> Vec<CleitonqSignedCmdFragment> {
        let sig = [0xA5u8; SIG_BYTES];
        CleitonqSignedCmdFragment::new(76, 1, 1, 42, payload, &sig)
    }

    #[test]
    fn signed_cmd_roundtrip_out_of_order() {
        let payload = [7u8; 33];
        let mut frags = signed_fragments(&payload);
        assert_eq!(frags.len(), signed_cmd_chunk_count(payload.len()));
        frags.reverse();
        let cmd = reassemble_signed_cmd(&frags).unwrap();
        assert_eq!(cmd.original_msg_id, 76);
        assert_eq!(cmd.nonce, 42);
        assert_eq!(cmd.payload, payload);
        assert_eq!(cmd.signature, [0xA5u8; SIG_BYTES]);
    }

    #[test]
    fn max_payload_fits_the_chunk_counter() {
        let frags = signed_fragments(&[1u8; MAX_MAVLINK_PAYLOAD]);
        assert!(frags.len() <= u8::MAX as usize);
        assert_eq!(reassemble_signed_cmd(&frags).unwrap().payload.len(), MAX_MAVLINK_PAYLOAD);
    }

    #[test]
    #[should_panic(expected = "255 bytes")]
    fn oversized_payload_is_refused() {
        signed_fragments(&[0u8; MAX_MAVLINK_PAYLOAD + 1]);
    }

    #[test]
    fn forged_data_len_is_an_error_not_a_panic() {
        let mut frags = signed_fragments(&[0u8; 10]);
        frags[0].data_len = 255;
        assert!(reassemble_signed_cmd(&frags).is_err());

        let mut init = CleitonqSessionInitFragment::new(1, 9, &[3u8; 1568]);
        init[2].data_len = 250;
        assert!(reassemble_session_init(&init).is_err());
    }

    #[test]
    fn missing_or_duplicate_chunks_are_rejected() {
        let frags = signed_fragments(&[0u8; 10]);
        assert!(reassemble_signed_cmd(&frags[1..]).is_err());
        let mut dup = frags.clone();
        dup[1] = dup[0].clone();
        assert!(reassemble_signed_cmd(&dup).is_err());
        assert!(reassemble_signed_cmd(&[]).is_err());
    }

    #[test]
    fn session_init_roundtrip() {
        let ct = [9u8; 1568];
        let frags = CleitonqSessionInitFragment::new(3, 123_456, &ct);
        assert_eq!(frags.len(), session_init_chunk_count());
        let init = reassemble_session_init(&frags).unwrap();
        assert_eq!(init.initiator_system, 3);
        assert_eq!(init.timestamp, 123_456);
        assert_eq!(init.kem_ciphertext, ct);
    }
}
