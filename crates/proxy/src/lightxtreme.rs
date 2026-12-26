//! LightXtreme AnyTLS private authentication. Framing, padding, multiplexing and
//! session lifecycle remain in the AnyTLS client; only the 32-byte password hash
//! of the session's first block is replaced with the vendor AUTH block.
//!
//! `AUTH = p[16] || (p XOR stamp)`, `stamp = BE64(t0*10 + marker) || BE64(t1)`,
//! where `t0` is the process's first timestamp (milliseconds).

use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

const DEFAULT_PLATFORM_MARKER: u8 = 3;

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default()
}

/// Evaluated once per outbound construction, never once per connection.
pub(crate) fn auth(password: &str, marker: u8) -> [u8; 32] {
    let fallback = || -> [u8; 32] { Sha256::digest(password.as_bytes()).into() };
    if password.len() != 32 {
        return fallback();
    }
    let Ok(decoded) = hex::decode(password) else {
        return fallback();
    };
    if decoded.len() != 16 {
        return fallback();
    }
    let marker = if marker == 0 {
        DEFAULT_PLATFORM_MARKER
    } else {
        marker
    };
    let t1 = now_millis();
    let t0 = *FIRST.get_or_init(|| t1);
    auth_at(password, marker, t0, t1)
}

fn auth_at(password: &str, marker: u8, t0: u64, t1: u64) -> [u8; 32] {
    let fallback = || -> [u8; 32] { Sha256::digest(password.as_bytes()).into() };
    let Ok(decoded) = hex::decode(password) else {
        return fallback();
    };
    if decoded.len() != 16 || marker == 0 {
        return fallback();
    }
    let mut stamp = [0u8; 16];
    stamp[..8]
        .copy_from_slice(&(t0.wrapping_mul(10).wrapping_add(u64::from(marker))).to_be_bytes());
    stamp[8..].copy_from_slice(&t1.to_be_bytes());
    let mut auth = [0u8; 32];
    auth[..16].copy_from_slice(&decoded);
    for (i, byte) in decoded.iter().enumerate() {
        if let (Some(dst), Some(mask)) = (auth.get_mut(16 + i), stamp.get(i)) {
            *dst = byte ^ mask;
        }
    }
    auth
}

static FIRST: OnceLock<u64> = OnceLock::new();

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]

    use super::*;

    #[test]
    fn auth_vectors() {
        for (marker, second, expected) in [
            (
                3u8,
                1791000755843u64,
                "00112233445566778899aabbccddeeff0011327abbf617568899ab1b332b507c",
            ),
            (
                3,
                1791000757155,
                "00112233445566778899aabbccddeeff0011327abbf617568899ab1b332b2d5c",
            ),
            (
                1,
                1791000755843,
                "00112233445566778899aabbccddeeff0011327abbf617688899ab1b332b507c",
            ),
        ] {
            let got = auth_at(
                "00112233445566778899AABBCCDDEEFF",
                marker,
                1791000755843,
                second,
            );
            assert_eq!(hex::encode(got), expected);
        }
    }

    #[test]
    fn fallback_uses_sha256() {
        for password in [
            "dummy-password",
            "zz112233445566778899aabbccddeeff",
            "00112233445566778899aabbccddee",
            "",
        ] {
            let expected: [u8; 32] = Sha256::digest(password.as_bytes()).into();
            assert_eq!(auth(password, 3), expected);
        }
    }
}
