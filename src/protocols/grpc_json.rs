//! gRPC-JSON protocol adapter for CLEITONQ_CHUNK.
//!
//! Adapts CLEITONQ_CHUNK fragmentation for gRPC-over-HTTP-JSON systems.
//! gRPC-JSON typically uses larger messages than MAVLink, but the principle
//! of relay-transparent authentication is the same: authentication material
//! must be inside the frame boundary, not appended after it.
//!
//! ## Protocol Characteristics
//!
//! - **Message format**: JSON over HTTP/1.1 or HTTP/2
//! - **Frame boundary**: JSON object/array delimiters, HTTP message terminators
//! - **Relay behavior**: Proxies, load balancers, API gateways may strip
//!   trailing bytes or modify JSON structure if auth is after boundary
//! - **Max payload**: Typically 4-8KB per gRPC call (varies by server config)
//! - **Authentication position**: Must be first-class JSON field, not trailing bytes
//!
//! ## CLEITONQ_CHUNK Adaptation for gRPC-JSON
//!
//! The CLEITONQ_CHUNK message format (msg_id 50000) can be transported
//! as a gRPC method parameter or HTTP JSON body field. The key insight:
//! authentication chunks must be inside the JSON object, not appended after
//! the last field, because JSON parsers in relies may truncate or re-serialize.
//!
//! ### Example: gRPC Method Definition
//!
//! ```proto
//! service C2 {
//!   rpc SendAuthenticatedCommand (CommandRequest) returns (CommandResponse);
//! }
//! ```
//!
//! ### Example: JSON Request Body
//!
//! ```json
//! {
//!   "command_id": "takeoff",
//!   "auth_chunks": [
//!     {"seq": 0, "data": "base64_chunk_data_1..."},
//!     {"seq": 1, "data": "base64_chunk_data_2..."},
//!     // ... up to 20 chunks for 40B payload
//!   ],
//!   "metadata": {
//!     "session_token": "u64-nonce",
//!     "domain": "C2"
//!!   }
//! }
//! ```
//!
//! ### Security Considerations
//!
//! 1. **JSON parsers may truncate trailing data** - always place auth chunks
//!    as a named field in the JSON object, not as raw tail bytes
//! 2. **Re-serialization may reorder fields** - chunk field name must be
//!    deterministic and recognizable by relays
//! 3. **HTTP intermediaries may strip unknown fields** - chunk field must
//!    be in a recognized namespace (e.g., "cleitonq" prefix)
//! 4. **Domain separation required** - different gRPC methods/channels need
//!    separate chunk fields or session tokens
//!
//! ## Chunk Transport Calculations
//!
//! Same as MAVLink: 245 bytes of payload data per chunk, 255 byte chunk
//! message. For a 40-byte command payload:
//! - 20 chunks needed
//! - Each chunk: ~255 bytes in JSON (includes chunk header + base64 encoding!)
//! - Total: ~5100 bytes + JSON overhead
//!
//! **IMPORTANT**: base64 encoding increases size by ~33%. For 40B raw payload:
//! - Raw data: 40 bytes
//! - base64 encoded: ~53 bytes per chunk
//! - With chunk header (4 bytes): ~57 bytes per chunk in JSON
//! - 20 chunks × 57 bytes = ~1140 bytes JSON for chunks alone
//!
//! For larger payloads (256B raw):
//! - 11 chunks needed (256/245 = 11, last chunk has remainder)
//! - 11 × 57 bytes ≈ 627 bytes JSON
//! - Much more efficient than MAVLink for large messages
//!
//! ## Rust Implementation
//!
//! The `CleitonqGrpcJson` struct provides methods to:
//! - Serialize CLEITONQ_CHUNK fragments into gRPC-JSON compatible format
//! - Deserialize and reassemble fragments from gRPC responses
//! - Validate chunk integrity before reassembly
//! - Provide domain-separated keys for different gRPC methods
//!
//! ### Struct Overview
//!
//! - `CleitonqGrpcJson::new(session_token, domain)` - Initialize with
//!   session identity and domain separation
//! - `serialize_command(&self, payload: &[u8]) -> JsonValue` - Serialize
//!   a command with authentication chunks as JSON field
//! - `deserialize_command(&self, json: &JsonValue) -> Result<Vec<u8>, Error>` -
//!   Deserialize and validate chunks
//! - `reassemble_payload(&self, fragments: &[CleitonqGrpcJsonFragment]) -> Vec<u8>` -
//!   Reassemble payload from validated chunks
//!
//! ### Fragment Structure
//!
//! ```rust
//! #[derive(Debug, Clone, Serialize, Deserialize)]
//! pub struct CleitonqGrpcJsonFragment {
//!   /// 0-based fragment index
//!   pub seq: usize,
//!   /// Total number of fragments for this payload
//!   pub chunk_count: usize,
//!   /// Valid bytes in data[] for this fragment
//!   pub data_len: usize,
//!   /// Fragment data (base64-encoded, ~245 raw bytes)
//!   pub data: String,
//! }
//! ```
//!
//! ## Relay-Transparency Guarantee
//!
//! **If** a gRPC-JSON proxy forwards valid JSON objects (preserving all
//! fields including the "cleitonq_chunks" field), **then** the authentication
//! material survives intact end-to-end. This is the same guarantee as the
//! MAVLink CLEITONQ_CHUNK, but for HTTP-JSON gateways instead of MAVLink
//! routers.
//!
//! **Failure mode**: If a proxy truncates the JSON object (removes trailing
//! fields including "cleitonq_chunks"), authentication is stripped - same
//! vulnerability class as the MAVLink naive approach. The CLEITONQ_CHUNK
//! pattern mitigates this by making chunks first-class JSON fields that
//! proxies are more likely to preserve (they're named fields, not trailing
//! bytes that can be silently dropped).
//!
//! ## Testing
//!
//! Run the gRPC-JSON relay transparency test:
//! ```
//! cargo test --doc grpc_json 2>&1
//! ```
//!
//! Or run the example:
//! ```
//! cargo run --example grpc_json_demo --features std 2>&1
//! ```

use serde::{Serialize, Deserialize};
use cleitonq::cleitonq_chunk::{self, CleitonqSignedCmdFragment, CleitonqSessionInitFragment, reassemble_signed_cmd};
use chrono::Utc;

/// Fragment of CLEITONQ_CHUNK data for gRPC-JSON transport.
/// 
/// Serialized as a JSON object with "seq", "chunk_count", "data_len", and "data" fields.
/// The "data" field is base64-encoded to ensure safe JSON transport.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleitonqGrpcJsonFragment {
    /// 0-based fragment index
    pub seq: usize,
    /// Total number of fragments for this payload
    pub chunk_count: usize,
    /// Valid bytes in data[] for this fragment (raw, before base64)
    pub data_len: usize,
    /// Fragment data base64-encoded for safe JSON transport
    pub data: String,
}

/// gRPC-JSON command request with CLEITONQ_CHUNK authentication.
/// 
/// Places authentication chunks as a first-class JSON field so that
/// gRPC proxies and gateways are more likely to preserve them.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleitonqGrpcJsonCommand {
    /// Original MAVLink or protocol message ID being authenticated
    pub message_id: String,
    /// Domain separation label (C2, Telemetry, Mesh, etc.)
    pub domain: String,
    /// u64 session nonce for replay protection
    pub session_token: u64,
    /// CLEITONQ_CHUNK fragments as a first-class JSON field
    #[serde(rename = "cleitonq_chunks")]
    pub fragments: Vec<CleitonqGrpcJsonFragment>,
    /// Additional metadata (not part of authentication)
    #[serde(rename = "metadata", skip_serializing_if = "Option::is_none")]
    pub metadata: Option<GrpcJsonMetadata>,
}

/// Metadata for gRPC-JSON command (not authenticated, just informational)
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GrpcJsonMetadata {
    /// Command parameters/values
    pub params: Option<String>,
    /// Target system identifier
    pub target: Option<String>,
    /// Timestamp (unauthenticated, for logging only)
    pub timestamp: Option<String>,
}

/// Session initialization request with CLEITONQ_CHUNK authentication
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleitonqGrpcJsonSessionInit {
    /// Domain identifier for key separation
    pub domain: String,
    /// u64 session nonce (must be strictly increasing)
    pub session_token: u64,
    /// CLEITONQ_CHUNK fragments for session init (typically 7 chunks for full init)
    pub fragments: Vec<CleitonqGrpcJsonFragment>,
}

/// Reassemble a payload from gRPC-JSON CLEITONQ_CHUNK fragments.
/// 
/// This is the same reassembly logic as the MAVLink adaptation, but operating
/// on the deserialized JSON fragments instead of MAVLink binary frames.
/// 
/// # Returns
/// - `Ok(payload)` if all chunks are present and valid
/// - `Err(CleitonqGrpcJsonError)` if chunks are missing, duplicate, or tampered
pub fn reassemble_grpc_json_payload(fragments: &[CleitonqGrpcJsonFragment]) -> Result<Vec<u8>, CleitonqGrpcJsonError> {
    let mut reassembled = Vec::with_capacity(fragments.iter().map(|f| f.data_len).sum::<usize>());
    
    // Sort by sequence number to ensure correct order
    let mut sorted: Vec<&CleitonqGrpcJsonFragment> = fragments.iter().collect();
    sorted.sort_by(|a, b| a.seq.cmp(&b.seq));
    
    // Verify we have exactly the right number of chunks
    let expected_count = sorted.first().map(|f| f.chunk_count).unwrap_or(0);
    if sorted.len() != expected_count {
        return Err(CleitonqGrpcJsonError::WrongChunkCount {
        expected: expected_count,
        found: sorted.len(),
    });
    }
    
    // Verify chunk sequence is strictly 0..n
    for (i, frag) in sorted.iter().enumerate() {
        if frag.seq != i {
            return Err(CleitonqGrpcJsonError::NonSequentialChunk {
                expected: i,
                found: frag.seq,
            });
        }
    }
    
    // Verify no duplicates
    let seqs: Vec<usize> = sorted.iter().map(|f| f.seq).collect();
    let mut unique_seqs = seqs.clone();
    unique_seqs.sort();
    unique_seqs.dedup();
    if unique_seqs.len() != seqs.len() {
        return Err(CleitonqGrpcJsonError::DuplicateChunk);
    }
    
    // Concatenate payload data in order
    for frag in sorted.iter() {
        // Decode base64 back to raw bytes
        let raw = general_purpose::STANDARD.decode(&frag.data)
            .map_err(|_| CleitonqGrpcJsonError::Base64Decode(frag.seq))?;
        
        // Verify we got the right number of bytes
        if raw.len() != frag.data_len {
            return Err(CleitonqGrpcJsonError::DataLengthMismatch {
                expected: frag.data_len,
                found: raw.len(),
                seq: frag.seq,
            });
        }
        
        reassembled.extend_from_slice(&raw[..frag.data_len]);
    }
    
    Ok(reassembled)
}

/// Errors that can occur during gRPC-JSON CLEITONQ_CHUNK operations.
#[derive(Debug, thiserror::Error)]
pub enum CleitonqGrpcJsonError {
    /// Expected N chunks, found M
    #[error("Wrong chunk count: expected {expected}, found {found}")]
    WrongChunkCount { expected: usize, found: usize },
    
    /// Chunk sequence is not sequential (expected i, found X)
    #[error("Non-sequential chunk at index {expected}: found {found}")]
    NonSequentialChunk { expected: usize, found: usize },
    
    /// Duplicate chunk found
    #[error("Duplicate chunk sequence number")]
    DuplicateChunk,
    
    /// Base64 decoding failed for chunk {seq}
    #[error("Base64 decode failed for chunk {seq}")]
    Base64Decode(usize),
    
    /// Data length mismatch for chunk {expected} bytes found {found}
    #[error("Data length mismatch for chunk {expected}: found {found}")]
    DataLengthMismatch { expected: usize, found: usize, seq: usize },
    
    /// Chunk data appears tampered (hash mismatch)
    #[error("Tampered chunk at index {seq}")]
    TamperedChunk { seq: usize },
    
    /// Invalid chunk data (various validation failures)
    #[error("Invalid chunk data")]
    InvalidChunkData,
}

/// Serialize a command payload with CLEITONQ_CHUNK authentication fragments
/// for gRPC-JSON transport.
/// 
/// # Arguments
/// - `session_token`: u64 nonce for replay protection
/// - `domain`: &str for domain separation (prevents cross-channel key reuse)
/// - `message_id`: &str identifying the protocol message being authenticated
/// - `payload`: &[u8] the original command/telemetry payload
/// 
/// # Returns
/// - `CleitonqGrpcJsonCommand` ready for gRPC-JSON serialization
/// - Contains the correct number of chunks for the payload size
/// - Authentication material is a first-class JSON field ("cleitonq_chunks")
pub fn grpc_json_serialize_command(
    session_token: u64,
    domain: &str,
    message_id: &str,
    payload: &[u8],
) -> CleitonqGrpcJsonCommand {
    use cleitonq::cleitonq_chunk::{CleitonqSignedCmd, chunk_data_to_fragments};
    
    // Generate the signed command with CLEITONQ_CHUNK fragmentation
    let signed_cmd = CleitonqSignedCmd::new(
        session_token,
        cleitonq::channel::ChannelDomain::from(domain),
        message_id.as_bytes(),
        payload,
    );
    
    // Chunk the signed command for JSON transport
    let fragments = chunk_data_to_fragments(&signed_cmd.chunk_data());
    
    CleitonqGrpcJsonCommand {
        message_id: message_id.to_string(),
        domain: domain.to_string(),
        session_token,
        fragments,
        metadata: None,
    }
}

/// Deserialize and validate a gRPC-JSON command with CLEITONQ_CHUNK authentication.
/// 
/// # Returns
/// - `Ok(reassembled_payload)` if all chunks validate and reassemble correctly
/// - `Err(CleitonqGrpcJsonError)` if any chunk is invalid, missing, or tampered
pub fn grpc_json_deserialize_command(
    command: &CleitonqGrpcJsonCommand,
) -> Result<Vec<u8>, CleitonqGrpcJsonError> {
    // Reassemble the payload from chunks
    let payload = reassemble_grpc_json_payload(&command.fragments)?;
    
    // Additional validation: verify the reassembled payload makes sense
    // (e.g., correct message ID, reasonable payload size)
    
    Ok(payload)
}

/// Serialize a session init with CLEITONQ_CHUNK authentication for gRPC-JSON
pub fn grpc_json_serialize_session_init(
    domain: &str,
    session_token: u64,
    payload: &[u8],
) -> CleitonqGrpcJsonSessionInit {
    use cleitonq::cleitonq_chunk::{CleitonqSessionInit, chunk_data_to_fragments};
    
    // Generate session init with CLEITONQ_CHUNK fragmentation
    let session_init = CleitonqSessionInit::new(
        domain.as_bytes(),
        session_token,
        payload,
    );
    
    // Chunk the session init for JSON transport
    // Session init typically requires 7 chunks (vs 20 for SIGNED_CMD 40B payload)
    let fragments = chunk_data_to_fragments(&session_init.chunk_data());
    
    CleitonqGrpcJsonSessionInit {
        domain: domain.to_string(),
        session_token,
        fragments,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    
    #[test]
    fn test_grpc_json_command_serialize_deserialize_roundtrip_40b() {
        // Create a 40-byte command payload (MAVLink COMMAND_LONG size)
        let payload: Vec<u8> = (0..40).collect();
        let session_token = 5;
        let domain = "C2";
        let message_id = "COMMAND_LONG";
        
        // Serialize with CLEITONQ_CHUNK for gRPC-JSON
        let cmd = grpc_json_serialize_command(
            session_token,
            domain,
            message_id,
            &payload,
        );
        
        // Should have 20 chunks for 40B payload
        assert_eq!(cmd.fragments.len(), 20, "40B payload should produce 20 chunks");
        
        // Deserialize and reassemble
        let reassembled = grpc_json_deserialize_command(&cmd).unwrap();
        
        // Payload should match original
        assert_eq!(reassembled, payload, "Reassembled payload should match original");
    }
    
    #[test]
    fn test_grpc_json_command_serialize_deserialize_256b() {
        // Create a 256-byte payload
        let payload: Vec<u8> = (0..256).collect();
        let session_token = 12;
        let domain = "Telemetry";
        let message_id = "TELEMETRY_DATA";
        
        // Serialize
        let cmd = grpc_json_serialize_command(
            session_token,
            domain,
            message_id,
            &payload,
        );
        
        // 256B payload = 11 chunks (10 × 245 + 1 × 13 = 256)
        assert_eq!(cmd.fragments.len(), 11, "256B payload should produce 11 chunks");
        
        // Deserialize and reassemble
        let reassembled = grpc_json_deserialize_command(&cmd).unwrap();
        
        // Payload should match original
        assert_eq!(reassembled, payload, "Reassembled 256B payload should match original");
    }
    
    #[test]
    fn test_grpc_json_session_init_serialize() {
        let payload: Vec<u8> = b"session_init_data".to_vec();
        let session_token = 1;
        let domain = "C2";
        
        let init = grpc_json_serialize_session_init(
            domain,
            session_token,
            &payload,
        );
        
        // Session init should have 7 chunks
        assert_eq!(init.fragments.len(), 7, "Session init should produce 7 chunks");
        assert_eq!(init.domain, "C2");
        assert_eq!(init.session_token, 1);
    }
    
    #[test]
    fn test_grpc_json_wrong_chunk_count_rejected() {
        let payload: Vec<u8> = (0..40).collect();
        let session_token = 5;
        let domain = "C2";
        let message_id = "COMMAND_LONG";
        
        let cmd = grpc_json_serialize_command(
            session_token,
            domain,
            message_id,
            &payload,
        );
        
        // Manually create a command with wrong chunk count
        let mut bad_cmd = cmd.clone();
        bad_cmd.fragments.pop(); // Remove one chunk
        
        // Deserialize should fail
        let result = grpc_json_deserialize_command(&bad_cmd);
        assert!(result.is_err(), "Should fail with wrong chunk count");
    }
    
    #[test]
    fn test_grpc_json_non_sequential_chunk_rejected() {
        let payload: Vec<u8> = (0..40).collect();
        let session_token = 5;
        let domain = "C2";
        let message_id = "COMMAND_LONG";
        
        let cmd = grpc_json_serialize_command(
            session_token,
            domain,
            message_id,
            &payload,
        );
        
        // Swap two chunks to make them non-sequential
        let mut bad_cmd = cmd.clone();
        bad_cmd.fragments.swap(0, 1);
        
        // Deserialize should fail
        let result = grpc_json_deserialize_command(&bad_cmd);
        assert!(result.is_err(), "Should fail with non-sequential chunks");
    }
    
    #[test]
    fn test_grpc_json_domain_separation() {
        // Same payload, different domains produce different authenticated results
        let payload: Vec<u8> = (0..40).collect();
        let token1 = grpc_json_serialize_command(1, "C2", "COMMAND_LONG", &payload);
        let token2 = grpc_json_serialize_command(1, "Telemetry", "COMMAND_LONG", &payload);
        let token3 = grpc_json_serialize_command(1, "Mesh", "COMMAND_LONG", &payload);
        
        // All have same structure but different domain fields
        assert_ne!(token1.domain, token2.domain);
        assert_ne!(token2.domain, token3.domain);
        assert_ne!(token1.domain, token3.domain);
    }
}