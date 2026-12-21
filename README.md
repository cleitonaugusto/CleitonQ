# CleitonQ

**Does authentication survive the hop?**

*by Cleiton Augusto Correa Bezerra*

---

If you arrived here from a CVE or an advisory, this section is what you are
looking for. The library documentation starts further down.

## The short version

Relays, bridges, gateways and brokers rebuild a message from the fields they
parsed, rather than forwarding the octets they received. Authentication attached
outside what those fields account for is not rebuilt with it. The receiver gets
a well-formed, unauthenticated command and cannot tell it apart from one that
was never authenticated at all.

**No attacker is involved in the stripping.** The intermediary is doing exactly
what its specification says. A system that authenticates correctly in a two-node
test stops authenticating the moment a relay is inserted, which is the
production topology.

## Check your own stack, in about 30 seconds

```
git clone https://github.com/cleitonaugusto/CleitonQ
cd CleitonQ
./tools/unsign               # what can be tested
./tools/unsign --conditions  # the four preconditions, and which stacks meet them
./tools/unsign mavlink       # or ros2, mqtt, can, someip, transcoder
```

Zero dependencies, Python 3.6+. Each adapter builds a real message, appends an
authenticator, passes it through a relay for that protocol, and reports whether
the authenticator arrived. Every one opens with a control that must pass first.

## Does this affect you?

Four conditions, and all four have to hold. `./tools/unsign --conditions` prints
them for each protocol measured here.

| | |
|---|---|
| **C1** | the protocol delimits messages with a length field or a schema |
| **C2** | authentication sits outside what that boundary accounts for |
| **C3** | something on the path parses and rebuilds, rather than forwarding octets |
| **C4** | the receiver has no integrity check over the raw octets |

If any one fails, you are not exposed by this path. MQTT is the interesting
case: it fails C2 as originally worded and is stripped anyway, which is why the
tool reports predicted and measured separately.

## What to do about it

Carry the authenticator **inside** the region the framing counts, so an
intermediary parses it as data and rebuilds it along with everything else. If it
does not fit, define a first-class unit that carries it rather than appending
past the one you have.

Measured at post-quantum scale: a 4,627-byte ML-DSA-87 signature carried inside
a SOME/IP-TP payload arrives intact through a parse-and-rebuild gateway.
Appended outside, it does not arrive at all.

Operational controls that help but do not fix it: test the relay you actually
deploy, treat a relay upgrade as a change to your authentication properties, and
have receivers treat a missing authenticator as unauthenticated rather than as
absent. None of these restores non-repudiation.

## Where this has been measured

| stack | relay | outcome |
|---|---|---|
| MAVLink v2 | mavlink-router @ 2362c62 | stripped |
| ROS2 / DDS | CycloneDDS 11.0.1 | stripped |
| SOME/IP | vsomeip 3.7.0 | stripped; error returned to the sender, not the receiver |
| CAN / ISO-TP | Linux kernel reassembler | stripped at two boundaries |
| MQTT 5 → 3.1.1 | mosquitto 2.1.2 | stripped on version downgrade |
| gRPC-JSON transcoding | Envoy 1.31.10 · grpc-gateway 2.30.0 · ConnectRPC 1.20.0 | stripped silently by default; no reject switch on Envoy |
| EVM cross-chain | Wormhole contracts | **not** an instance: exact consumption enforced |

The last row matters as much as the others. Where a parser refuses to proceed
unless it consumed exactly what it was handed, this class does not apply.

Full analysis, including three results that argue against the thesis:
[doi:10.5281/zenodo.21840073](https://doi.org/10.5281/zenodo.21840073)

**Writing a TARA or a cybersecurity case?** [docs/tara-threat-entry.md](docs/tara-threat-entry.md)
is a threat catalogue entry in ISO 21434 vocabulary, written to be pasted into
yours and licensed CC BY 4.0. It ends with the test that decides whether the
entry applies to your item, so you can close it with evidence rather than with
an assumption.

**Medical device (FDA 524B)?** Two entries, same format, two independent instances
on the same clinical data path — each measured, each ending with a test that
decides whether it applies to your pipeline:

- [docs/dicom-provenance-threat-entry.md](docs/dicom-provenance-threat-entry.md) —
  DICOM de-identification silently removes an object's digital signature, so
  downstream research and AI/ML pipelines lose verifiable provenance.
- [docs/hl7-fhir-provenance-threat-entry.md](docs/hl7-fhir-provenance-threat-entry.md) —
  HL7 v2 → FHIR conversion drops the Z-segment, which is where HL7's own guidance
  steers integrity material. Measured on two converters, including the engine
  behind Azure Health Data Services; an interface engine on the same path keeps it,
  which locates the loss at the conversion step.

---

# The library

**Post-quantum authentication for constrained embedded systems, in `no_std` Rust.**

[![Crates.io](https://img.shields.io/crates/v/cleitonq.svg)](https://crates.io/crates/cleitonq)
[![Docs.rs](https://docs.rs/cleitonq/badge.svg)](https://docs.rs/cleitonq)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)]()
[![FIPS 203](https://img.shields.io/badge/NIST-FIPS%20203%20ML--KEM--1024-blueviolet.svg)]()
[![FIPS 204](https://img.shields.io/badge/NIST-FIPS%20204%20ML--DSA--87-blueviolet.svg)]()
[![FIPS 205](https://img.shields.io/badge/NIST-FIPS%20205%20SLH--DSA-blueviolet.svg)]()
[![ARM64 CI](https://github.com/cleitonaugusto/CleitonQ/actions/workflows/arm-bench.yml/badge.svg)](https://github.com/cleitonaugusto/CleitonQ/actions/workflows/arm-bench.yml)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.21840073.svg)](https://doi.org/10.5281/zenodo.21840073)
[![Blog](https://img.shields.io/badge/blog-cleitonaugusto.github.io-informational.svg)](https://cleitonaugusto.github.io)

---

CleitonQ is a post-quantum authentication library for resource-constrained embedded systems. It provides FIPS 203/204/205 session establishment, message signing, and high-rate telemetry authentication in `no_std` Rust, targeting the link protocols used in robotics and embedded control.

**Protocol coverage:** MAVLink v2 · ROS2/DDS · CAN · CCSDS Telecommand

**Target hardware:** Cortex-A76 (Jetson, RPi5), Cortex-A53, Cortex-M4F (`no_std + alloc`)

Security properties were formally verified using ProVerif and Tamarin Prover. Proof artifacts are available upon request.

---

## Why this exists now

The cryptographic threat to autonomous systems is not a future concern — it is a present-day operational reality.

**Harvest-now-decrypt-later (HNDL):** State-level adversaries record encrypted C2 traffic today to decrypt when quantum computers become available. Three independent papers published between May 2025 and March 2026 reduced the estimated cost of breaking RSA-2048 from 20 million to under 100,000 physical qubits. Median estimate for a cryptographically relevant quantum computer: **2030**. A drone designed today for a 5-year service life will operate inside that window.

**CNSA 2.0 mandate:** The NSA's Commercial National Security Algorithm Suite 2.0 becomes a **mandatory procurement requirement** in January 2027, rather than guidance. New National Security System acquisitions must then use ML-KEM-1024 for key establishment and ML-DSA-87 for signatures. CleitonQ exists because no `no_std`-capable implementation targeting autonomous-system C2 was found when this work started; that is a search, not a proof of absence.

**The standardization gap:** A 2026 systematic survey of 393 publications on PQC for autonomous and space systems identified a 3–5 year gap in standardized solutions for embedded C2 protocols. CleitonQ addresses that gap.

---

## The origin case: MAVLink v2

The case that motivated CleitonQ: **authentication bytes appended after the frame boundary are silently stripped by any conformant relay**.

**This is not a defect in MAVLink, and not a bug in any relay.** The MAVLink v2 spec defines frame length as exactly `10 + LEN + 2` bytes; a conformant parser reads that many bytes and stops. That is correct behaviour, and people who work on these protocols generally know it. What this project adds is not the discovery that framing is self-delimiting — it is the measurement of what that costs an authentication scheme, the four conditions that say when it applies, and the observation that the same shape recurs across six unrelated protocol families. Appended bytes — including the optional signing field from MAVLink RFC #196 — are discarded at every relay hop, and the downstream receiver gets a valid, unauthenticated frame with no indication that authentication was removed.

**This affects every authentication scheme that appends material outside the frame boundary**, regardless of algorithm. It is a structural property of the protocol, not an implementation bug.

Measured against `mavlink-router` built from source at commit `2362c62`: appends of 32, 64, 1,075 and 4,627 bytes all vanish, the 45-byte control passes, and the router logs nothing about the discarded bytes. The 1,075-byte case is the one that isolates the mechanism — see [tools/mavlink-router-repro/](tools/mavlink-router-repro/). MAVProxy is the relay the standalone `unsign mavlink` illustration mimics; QGroundControl has not been measured.

```
PoC (no drone required):
./tools/unsign mavlink
```

IETF Internet-Draft: [draft-bezerra-relay-auth-transparency-01](https://datatracker.ietf.org/doc/draft-bezerra-relay-auth-transparency/)

The same relay-transparency class applies to DDS bridges in ROS2 (CDR boundary stripping), CAN gateways (DLC boundary re-serialization), and CCSDS relay nodes — documented in [Section 4 of the I-D](https://www.ietf.org/archive/id/draft-bezerra-relay-auth-transparency-01.txt).

---

## The fix: relay-transparent fragmentation

`CLEITONQ_CHUNK` (MSG_ID 50000, `INCOMPAT_FLAGS=0x00`) — a first-class MAVLink dialect message carrying authentication material as fragmented native frames. Any relay forwards chunks as valid, opaque messages whether or not it knows the CleitonQ dialect. Authentication survives every relay hop.

---

## What CleitonQ provides

| Layer | Algorithm | Standard | Purpose |
|---|---|---|---|
| Session establishment | ML-KEM-1024 | FIPS 203 | Forward-secret key exchange; one-time per session |
| Command signing | ML-DSA-87 | FIPS 204 | Non-repudiation; per high-value command |
| Command encryption | ChaCha20-Poly1305 | RFC 8439 | Payload confidentiality + AEAD |
| Per-packet authentication | HMAC-SHA3-256 | FIPS 202 | High-rate telemetry; 40-byte overhead at 100+ Hz |
| Hybrid KEM | X25519 + ML-KEM-1024 | NIST SP 800-227 | Classical/PQC transition compatibility |
| Revocation certificates | SLH-DSA-SHA2-128s | FIPS 205 | Hash-only security assumption; 20-year validity |

### High-rate telemetry authentication

A full ML-DSA-87 signature (4627 bytes) per telemetry packet is impractical at 100 Hz — it would consume more bandwidth than the link budget allows.

CleitonQ solves this with a two-layer approach:

1. **Per-packet:** HMAC-SHA3-256 authentication (40-byte overhead, 1.1 µs on Neoverse-N2). Protects the data stream in real time.
2. **Periodic anchor:** ML-DSA-87 signature over a rolling commitment of the last *N* packets (configurable; default 256). Provides non-repudiation and long-term audit trail without per-packet overhead.

The session HMAC key is established once via ML-KEM-1024. The anchor signature proves the entire telemetry window to a third party, not just the immediate receiver. This is the first formally specified PQC telemetry authentication protocol for autonomous systems. Spec: [rfc/telemetry-auth-spec.md](rfc/telemetry-auth-spec.md).

### Security properties

- **Quantum resistance** — ML-KEM and ML-DSA are secure against Shor's algorithm (NIST FIPS 203/204)
- **Forward secrecy** — each ML-KEM session key is independent; past sessions are safe if the long-term key is later compromised
- **Non-repudiation** — ML-DSA-87 signatures prove a command came from the authorised ground station
- **Payload confidentiality** — ChaCha20-Poly1305 encrypts C2 commands; relays see only opaque ciphertext
- **Anti-replay** — monotonically-increasing per-packet counters, enforced in constant time
- **Domain separation** — one session key produces independent sub-keys per channel (C2, telemetry, mesh) via SHA3-256 salts
- **Defense in depth** — SLH-DSA revocation certs require only hash security; if lattice hardness is ever questioned, revocations remain valid
- **Formally verified** — session key secrecy, command authenticity, injective replay resistance, and forward secrecy verified with ProVerif and Tamarin Prover; proof artifacts available upon request

---

## Quick start

```toml
[dependencies]
cleitonq = "0.2"
```

### Session establishment + encrypted C2

```rust
use cleitonq::prelude::*;

// Drone: generate ML-KEM key pair (once, at provisioning)
let kp = kem::KemKeyPair::generate();
// share kp.ek_bytes() with the ground station; keep dk on the drone

// Ground station: establish forward-secret session
let (ciphertext, session_key) = kem::encapsulate_raw(&drone_ek)?;
// send `ciphertext` to the drone — reveals nothing about session_key

// Both sides: derive an encrypted C2 channel
let c2 = SealedChannel::new(&session_key, ChannelDomain::C2);

// Ground station: encrypt + authenticate a command
let packet = c2.seal(b"waypoint=100.0,80.0,50.0", /*counter=*/ 1);

// Drone: verify + decrypt
let mut pkt = packet;
let (plaintext, _counter) = c2.open(&mut pkt, /*last_counter=*/ 0)
    .expect("authenticated and decrypted");
```

### Command signing with non-repudiation (ML-DSA-87)

```rust
use cleitonq::dsa::{SigningKey, VerifyingKey};

// Ground station: sign a high-value command
let sk = SigningKey::generate();
let packet = sk.sign(b"arm_vehicle", seq_number);

// Drone: verify — rejects forgeries and replays
let vk = VerifyingKey::load("gs_verifying.bin")?;
let (payload, nonce) = vk.verify(&packet, last_nonce).expect("valid command");
```

### Per-packet HMAC channel (telemetry, 100+ Hz)

```rust
use cleitonq::prelude::*;

let c2_tx = AuthChannel::new(&session_key, ChannelDomain::C2);
let packet = c2_tx.sign(b"telemetry_payload", nonce);

let c2_rx = AuthChannel::new(&session_key, ChannelDomain::C2);
let (payload, _nonce) = c2_rx.verify(&packet, last_nonce).expect("authenticated");
```

### Key generation (run once before deployment)

```rust
use cleitonq::kem::KemKeyPair;
use cleitonq::dsa::SigningKey;

// Drone: generate and save ML-KEM key pair
let kp = KemKeyPair::generate();
kp.save("drone_kem_dk.bin", "drone_kem_ek.bin").unwrap();
// drone_kem_dk.bin → stays on the drone (PRIVATE)
// drone_kem_ek.bin → share with ground station (public)

// Ground station: generate ML-DSA-87 signing key
let sk = SigningKey::generate();
sk.save("gs_signing.bin").unwrap();
sk.verifying_key().save("gs_verifying.bin").unwrap();
// gs_signing.bin → stays at ground station (PRIVATE)
// gs_verifying.bin → distribute to every drone (public)
```

---

## Performance

Measured with Criterion (median of 100 samples, release build). Run `cargo bench` to reproduce.
ARM64 numbers from a native `ubuntu-24.04-arm` GitHub Actions runner (Neoverse-N2).

| Operation | x86-64 (Intel Core i5) | ARM64 (Neoverse-N2) | Notes |
|---|---|---|---|
| ML-KEM-1024 keygen | 100.2 µs | 77.1 µs | One-time at provisioning |
| ML-KEM-1024 encapsulate | 95.5 µs | 70.5 µs | One-time per session |
| ML-KEM-1024 decapsulate | 125.6 µs | 84.3 µs | One-time per session |
| ML-DSA-87 sign (30B payload) | 455.3 µs | 962.0 µs | Per high-value command |
| ML-DSA-87 verify (30B payload) | 115.9 µs | 85.3 µs | Per received command |
| ChaCha20-Poly1305 seal/open | < 1 µs | < 1 µs | Per encrypted packet |
| HMAC-SHA3-256 sign | 2.50 µs | 1.10 µs | Per packet at 100+ Hz |
| HMAC-SHA3-256 verify | 2.37 µs | 1.12 µs | Per packet at 100+ Hz |
| Full session establishment | 304.6 µs | 241.1 µs | Encap + decap + channel init |

**At 100 Hz, the per-packet authentication overhead is 110 µs/s — negligible against any realistic cycle budget.**

The two-layer telemetry approach (HMAC per-packet + ML-DSA anchor) adds a worst-case of 962 µs for anchor computation, amortized over 256 packets = 3.75 µs/packet equivalent.

### Packet overhead

| Layer | Overhead |
|---|---|
| ChaCha20-Poly1305 (SealedChannel) | 24 bytes (8 counter + 16 tag) |
| HMAC-SHA3-256 channel | 40 bytes (8 nonce + 32 tag) |
| ML-DSA-87 signed command | 4635 bytes (8 nonce + 4627 sig) |
| ML-KEM-1024 ciphertext (one-time) | 1568 bytes |

---

## Protocol coverage

### MAVLink v2

CleitonQ wraps MAVLink payloads without modifying the MAVLink framing. Authentication material travels as `CLEITONQ_CHUNK` (MSG_ID 50000) — a first-class dialect message. Because it is a valid MAVLink v2 frame, any relay that forwards by frame validity forwards it intact; that follows from the framing rather than from a property of a particular relay. See §4 of [rfc/CLEITONQ_RFC_001.md](rfc/CLEITONQ_RFC_001.md) for which relays this has been run against and which are inference.

A formal MAVLink RFC was submitted in June 2026: [Issue #2527](https://github.com/mavlink/mavlink/issues/2527) and [PR #2528](https://github.com/mavlink/mavlink/pull/2528). Wire format spec and dialect XML in [rfc/](rfc/).

### ROS2 / DDS

The `cleitonq-ros2` package implements a parallel-topic authentication pattern for ROS2: authenticated commands travel on a `/cmd_pqc` topic alongside the original command topic. `./tools/unsign ros2` demonstrates the class against CycloneDDS 11.0.1, where the appended bytes arrive in the raw RTPS payload and are dropped at CDR deserialization, with the application callback none the wiser.

Fast DDS (`rmw_fastrtps_cpp`, the default ROS2 RMW) behaves **differently, and the contrast is worth stating**: it pre-allocates reader history buffers sized to the type's maximum CDR length, so an oversized payload is rejected outright with `RTPS_READER_HISTORY Error` and the sample is dropped. That is denial of service rather than silent stripping. The authentication material fails to reach the application either way, but only CycloneDDS does it silently — two conformant DDS implementations, opposite failure modes.

OMG DDS-Security PQC extension spec draft: [docs/omg/dds-security-pqc-extension-spec-v0.1.md](docs/omg/dds-security-pqc-extension-spec-v0.1.md)  
Issue submitted: [omg-dds/dds-security#22](https://github.com/omg-dds/dds-security/issues/22)

### CCSDS (satellite telecommand)

CCSDS Telecommand (TC) frames carry the same relay-transparency risk at ground station relay nodes. Uplink bandwidth constraints (2–8 kbps for LEO) make per-command ML-DSA-87 signatures impractical; CleitonQ's two-layer approach (HMAC per TC packet, ML-DSA-87 anchor once per contact window) is directly applicable. Specification in progress: [rfc/ccsds-pqc-adapter.md](rfc/ccsds-pqc-adapter.md).

---

## Embedded support (`no_std`)

CleitonQ compiles on Cortex-M4F and higher without the standard library:

```toml
[dependencies]
cleitonq = { version = "0.2", default-features = false, features = ["alloc"] }
```

The `alloc` feature enables heap allocation (required for ML-KEM/ML-DSA key material). Tested on Cortex-M4F via QEMU in CI; physical target: STM32F4, NuttX (PX4), Pixhawk 4.

---

## Technical paper

The current work, on the class across six protocol families:

> Bezerra, C. A. C. (2026). *Authentication-Stripping in Relay-Mediated Protocols: Characterizing and Detecting a Vulnerability Class*. Zenodo.
> [https://doi.org/10.5281/zenodo.21840073](https://doi.org/10.5281/zenodo.21840073)

The earlier work it continues, on the MAVLink implementation specifically:

> Bezerra, C. A. C. (2026). *Post-Quantum Authentication for MAVLink v2: A Relay-Transparent Wire Format Using ML-KEM-1024 and ML-DSA-87*. Zenodo.
> [https://doi.org/10.5281/zenodo.20776349](https://doi.org/10.5281/zenodo.20776349)

IETF Internet-Draft: [draft-bezerra-relay-auth-transparency-01](https://datatracker.ietf.org/doc/draft-bezerra-relay-auth-transparency/)  
**Blog:** [cleitonaugusto.github.io](https://cleitonaugusto.github.io)  
**dev.to:** [Nonce Design for Safety-Critical Systems](https://dev.to/cleiton_augusto_/nonce-design-for-safety-critical-systems-lessons-from-a-post-quantum-mavlink-protocol-2kmc)

---

## Tools

### `unsign` — does authentication survive the hop?

`tools/unsign` answers one question for a protocol and the relay it runs through: if the sender appends authentication to a message, does the receiver still have it? Usually not, and nothing on the path reports a problem. No attacker is involved — the relay is behaving correctly.

```
./tools/unsign            # list what can be tested
./tools/unsign mavlink    # MAVLink v2 through a MAVLink-aware relay
./tools/unsign ros2       # ROS2 / DDS through a bridge
./tools/unsign mqtt       # MQTT 5.0 through a broker bridging to 3.1.1
./tools/unsign can        # CAN / ISO-TP through a SecOC-unaware gateway
./tools/unsign someip     # SOME/IP through a service gateway
./tools/unsign transcoder # gRPC-JSON through Envoy, grpc-gateway or ConnectRPC
```

`unsign can --vcan vcan0` adds a second measurement against the Linux kernel's own ISO-TP reassembler over a virtual CAN interface: the sender emits raw CAN frames whose FirstFrame declares 27 bytes while putting 59 on the bus, and the kernel delivers exactly the 27 it was promised. Nothing here reimplements reassembly — the receiver is an ordinary `CAN_ISOTP` socket, the same code path an ECU uses.

MQTT is worth running for the contrast: appending past the declared length does **not** get you silently stripped there, because MQTT rides a TCP stream and the leftover bytes desynchronise it loudly. The silent failure is elsewhere — an authenticator in an MQTT 5 User Property is dropped when a broker bridges to MQTT 3.1.1, which has no property field at all. Same class, different road, and it shows the silence is a property of the transport rather than of the authentication scheme.

`unsign mqtt --broker HOST:PORT` asks a real broker instead of the model, which is how the model's mistakes were found: MQTT 5 User Properties carry UTF-8 strings, so a raw binary tag cannot go in one at all, and whether an appended tag is rejected loudly or silently stalls the connection depends on the tag's own first bytes. Verified against mosquitto 2.1.2.

Zero dependencies, Python 3.6+, runs in about 30 seconds. Every adapter includes a built-in relay simulator so it runs with nothing installed, and most can drive the real thing instead: `unsign mavlink --real-relay` sends through a live MAVProxy, `unsign ros2` uses real rclpy when available, `unsign mqtt --broker` asks a real broker, and `unsign can --vcan` uses the kernel's own ISO-TP reassembler.

**A simulator is an illustration, not evidence.** Where a result is cited as measured, it was measured against third-party software — see the table near the top of this README for which build of what. The fullest example is [tools/mavlink-router-repro/](tools/mavlink-router-repro/), which compiles `mavlink-router` from source at a pinned commit inside Docker and measures what it actually does.

Each adapter also runs standalone: [unsign_mavlink.py](tools/unsign_mavlink.py), [unsign_ros2.py](tools/unsign_ros2.py), [unsign_mqtt.py](tools/unsign_mqtt.py), [unsign_can.py](tools/unsign_can.py), [unsign_someip.py](tools/unsign_someip.py), [unsign_transcoder.py](tools/unsign_transcoder.py).

### Wireshark dissector

`tools/wireshark/cleitonq_chunk.lua` — Lua dissector for CLEITONQ_CHUNK (msg_id 50000). Decodes all fields, tracks chunk reassembly, and marks completed payloads with `[COMPLETE]`.

```bash
cp tools/wireshark/cleitonq_chunk.lua ~/.config/wireshark/plugins/
python3 tools/wireshark/gen_cleitonq_pcap.py
wireshark cleitonq_demo.pcap
```

Display filters: `cleitonq`, `cleitonq.frame_type == 0` (SIGNED_CMD), `cleitonq.frame_type == 1` (SESSION_INIT).

---

## Python bindings

PyO3-based bindings in `cleitonq-python/` expose all layers with a Pythonic API. Build with [maturin](https://github.com/PyO3/maturin):

```bash
pip install cleitonq          # one abi3 wheel for CPython 3.8+
```

From source:

```bash
cd cleitonq-python && maturin develop
python3 tests/test_basic.py
```

---

## Module structure

| Module | Contents |
|---|---|
| `cleitonq::kem` | ML-KEM-1024 key generation, encapsulation, decapsulation (FIPS 203) |
| `cleitonq::dsa` | ML-DSA-87 signing key, verifying key, sign/verify (FIPS 204) |
| `cleitonq::channel` | `AuthChannel` — HMAC-SHA3-256 with domain separation (FIPS 202) |
| `cleitonq::sealed` | `SealedChannel` — ChaCha20-Poly1305 AEAD encrypt+authenticate (RFC 8439) |
| `cleitonq::fips205` | `RevocationSigner` / `RevocationVerifier` — SLH-DSA-SHA2-128s (FIPS 205) |
| `cleitonq::hybrid` | X25519 + ML-KEM-1024 hybrid key establishment (NIST SP 800-227) |
| `cleitonq::rotation` | Key rotation, `KeyRegistry`, `RotatingSigningKey` |
| `cleitonq::nonce` | Atomic and simple nonce trackers |
| `cleitonq::hsm` | PKCS#11 (SoftHSM2 / YubiHSM2) and TPM2 signing backends |
| `cleitonq::prelude` | Re-exports of the most common types |

---

## Compliance

CleitonQ is designed with the following standards in scope:

| Standard | Applicability |
|---|---|
| NIST FIPS 203/204/205 | Algorithm conformance (ML-KEM, ML-DSA, SLH-DSA) |
| NSA CNSA 2.0 | Key establishment + signing algorithm requirements |
| STANAG 4609 | UAV C2 security (NATO) |
| DO-326A / ED-202A | Avionics cybersecurity (FAA/EASA) |
| NIST SP 800-213 | IoT device cybersecurity |
| MIL-STD-882E | System safety (authentication failure modes) |

---

## Security considerations

- **Never reuse a counter.** Use an atomic `u64` counter, one per channel direction.
- **Rotate ML-KEM sessions periodically.** Forward secrecy protects past sessions, but use short lifetimes in high-threat environments.
- **The ML-DSA-87 signing key is your master secret.** Store it in a hardware security module (HSM) or at minimum a secrets manager. Never put it on the drone.
- **Domain separation is enforced cryptographically.** A key derived for the C2 channel cannot authenticate a telemetry packet. Don't bypass it.
- **SLH-DSA is slow (~10–100 ms to sign).** Use only for infrequent, long-lived operations (revocation, root CA). For per-packet work, use HMAC or ML-DSA.
- **Security properties were formally verified** using ProVerif (5 properties) and Tamarin Prover (5 lemmas, all VERIFIED). Proof artifacts available upon request.

---

## Author

CleitonQ is designed and built by **Cleiton Augusto Correa Bezerra**
([@cleitonaugusto](https://github.com/cleitonaugusto), [augusto.cleiton@gmail.com](mailto:augusto.cleiton@gmail.com)),
a Rust engineer working on cryptography, protocol security and compiler correctness.

- **Hire or consult:** post-quantum migration for drones, robots and other embedded
  systems; MAVLink/ROS 2/CAN authentication; review of cryptographic code.
- **Sponsor:** [github.com/sponsors/cleitonaugusto](https://github.com/sponsors/cleitonaugusto).
- **Related work:** [PQM](https://github.com/cleitonaugusto/pqm), post-quantum package
  signing with a hash-based (SLH-DSA) root of trust, built on the same primitives.

## License

MIT OR Apache-2.0

---

*CleitonQ — quantum-resistant authentication for autonomous systems that will still be flying when quantum computers arrive.*
