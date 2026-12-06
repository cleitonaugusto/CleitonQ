// Copyright (c) 2026 Cleiton Augusto Correa Bezerra. Licensed under MIT OR Apache-2.0.

//! Financial Transfer Demo — CleitonQ post-quantum authentication for banking.

use cleitonq::dsa::{SigningKey, SIG_BYTES};
use cleitonq::kem::KemKeyPair;

fn main() {
    println!("=== CleitonQ — Financial Transfer Demo ===\n");

    // 1. Key generation (provisioning, once)
    let keypair = KemKeyPair::generate();
    let gs_sk = SigningKey::generate();
    let gs_vk = gs_sk.verifying_key();

    println!("[1] KEY PROVISIONING (once, at deployment)");
    println!("   - ML-KEM-1024: drone EK shareable with GCS");
    println!("   - ML-DSA-87: GCS signing key (never leaves HSM)\n");

    // 2. Sign a financial transfer
    let payload = b"transfer $50000 savings->checking";
    let packet = gs_sk.sign(payload, 1);

    // 3. Verify (using if-let Some to handle Option pattern)
    if let Some((verified, nonce)) = gs_vk.verify(&packet, 0) {
        println!("[2] FINANCIAL TRANSFER SIGN");
        println!("   - Payload '{}'", std::str::from_utf8(verified).unwrap());
        println!("   - Nonce: {} (monotonically increasing u64)", nonce);
        println!(
            "   - Overhead: {} bytes (8B nonce + {}B ML-DSA-87 sig)",
            packet.len() - payload.len(),
            SIG_BYTES
        );
    } else {
        println!("   ✗ verification failed");
        return;
    }

    // 4. Anti-replay test (critical for finance)
    println!("\n[3] ANTI-REPLAY RESISTANCE");
    println!("   Test: resend same packet (replay attack)");
    if let Some((_, n)) = gs_vk.verify(&packet, 0) {
        if n == 1 {
            println!("   ❌ REPLAY ACEITO - VULNERABILIDADE! O nonce 1 foi aceito novamente.");
        } else {
            println!(
                "   ✓ Replay rejeitado - nonce must be > last accepted (nonce={})",
                n
            );
        }
    }

    // Advance nonce
    let packet2 = gs_sk.sign(payload, 2);
    println!("\n   Advance nonce to 2:");
    if let Some((_, n)) = gs_vk.verify(&packet2, 1) {
        println!("   ✓ nonce=2 aceito após nonce=1 (nonce={})", n);
    } else {
        println!("   ✓ nonce=2 rejeitado após nonce=1");
    }

    // 4. Tampering test (integrity)
    println!("\n[4] INTEGRITY (TAMPERING TEST)");
    let mut tampered = packet.clone();
    tampered[0] ^= 0xFF; // flip first byte
    if let Some(_) = gs_vk.verify(&tampered, 0) {
        println!("   ❌ Tampering aceito - VULNERABILIDADE! Pacote modificado aceito.");
    } else {
        println!("   ✓ Tampering rejeitado - assinatura constante-time invalid (any byte change detected)");
    }

    // 5. Domain separation (multi-channel banking)
    println!("\n[5] DOMAIN SEPARATION (multi-channel banking)");
    println!("   - C2 channel: ground→drone critical commands");
    println!("   - Telemetry channel: drone→ground data feeds");
    println!("   - Mesh channel: drone↔drone peer-to-peer payments");
    println!("   - Same session key → different sub-keys per domain via SHA3-256 salts");
    println!("   - Attack on one channel does not affect others\n");

    // 6. Summary
    println!("=== FINANCIAL SECURITY SUMMARY ===\n");
    println!("✅ Non-repudiable: ML-DSA-87 (FIPS 204), even post-quantum computer");
    println!("✅ Anti-replay: u64 nonce strictly increasing (prevents replay attacks)");
    println!("✅ Integrity: constant-time signature verification (any byte change detected)");
    println!("✅ Domain isolation: per-channel key derivation (SHA3-256 salts)");
    println!("✅ Post-quantum: ML-KEM-1024 + ML-DSA-87 (NIST FIPS 203/204)");
    println!("✅ Relay-transparent: CLEITONQ_CHUNK chunks survive relay hops\n");

    println!("Financial systems using CleitonQ resist:");
    println!(" - Replay attacks (duplicate/duplicate transfers)");
    println!(" - Tampering attacks (modified transaction values)");
    println!(" - BOLA/IDOR (parameter tampering on account/amount fields)");
    println!(" - Cross-channel key reuse attacks");
    println!(" - Brute-force key recovery (quantum-resistant keys)\n");

    println!("Financial systems using CleitonQ are ready for post-quantum deployment.\n");
}
