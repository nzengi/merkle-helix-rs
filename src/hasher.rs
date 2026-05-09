//! Pluggable hasher trait and built-in implementations.
//!
//! # Implementing a custom hasher
//!
//! ```rust
//! use merkle_helix_rs::Hasher;
//!
//! #[derive(Clone)]
//! struct MyHasher;
//!
//! impl Hasher for MyHasher {
//!     fn hash_leaf(data: &[u8]) -> [u8; 32] {
//!         // your leaf hashing logic
//!         let mut out = [0u8; 32];
//!         out[..data.len().min(32)].copy_from_slice(&data[..data.len().min(32)]);
//!         out
//!     }
//!
//!     fn hash_nodes(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
//!         // your node hashing logic
//!         let mut out = [0u8; 32];
//!         for i in 0..32 {
//!             out[i] = left[i] ^ right[i];
//!         }
//!         out
//!     }
//! }
//! ```

/// A hash function used by the Merkle tree.
///
/// Implementors must be `Clone + Send + Sync + 'static` so that the tree can
/// be used across threads (e.g. with Rayon).
pub trait Hasher: Clone + Send + Sync + 'static {
    /// Hash a raw leaf value.
    ///
    /// This is called once per leaf on insertion. The result is stored as the
    /// leaf node hash.
    fn hash_leaf(data: &[u8]) -> [u8; 32];

    /// Combine two child hashes to produce a parent hash.
    ///
    /// The convention is `hash_nodes(left_child, right_child)`.
    fn hash_nodes(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32];
}

// ─── SHA-256 ──────────────────────────────────────────────────────────────────

/// SHA-256 hasher (enabled by the `sha2` feature, on by default).
///
/// Compatible with the original TypeScript implementation:
/// - `hash_leaf(v)` = SHA-256(v)
/// - `hash_nodes(l, r)` = SHA-256(l ‖ r)
/// - Empty-tree root at depth 32 = `c6f67e02…`
#[cfg(feature = "sha2")]
#[derive(Clone, Debug, Default)]
pub struct Sha256Hasher;

#[cfg(feature = "sha2")]
impl Hasher for Sha256Hasher {
    #[inline]
    fn hash_leaf(data: &[u8]) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        Sha256::digest(data).into()
    }

    #[inline]
    fn hash_nodes(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(left);
        h.update(right);
        h.finalize().into()
    }
}

// ─── Blake3 ───────────────────────────────────────────────────────────────────

/// Blake3 hasher (enabled by the `blake3-hasher` feature).
///
/// Significantly faster than SHA-256 on modern hardware while providing
/// equivalent security. Recommended for performance-critical applications
/// that do not require Ethereum/EVM compatibility.
#[cfg(feature = "blake3-hasher")]
#[derive(Clone, Debug, Default)]
pub struct Blake3Hasher;

#[cfg(feature = "blake3-hasher")]
impl Hasher for Blake3Hasher {
    #[inline]
    fn hash_leaf(data: &[u8]) -> [u8; 32] {
        blake3::hash(data).into()
    }

    #[inline]
    fn hash_nodes(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(left);
        h.update(right);
        h.finalize().into()
    }
}

// ─── Keccak-256 ───────────────────────────────────────────────────────────────

/// Keccak-256 hasher (enabled by the `keccak-hasher` feature).
///
/// Produces roots that are directly verifiable by Ethereum smart contracts
/// using `keccak256`. Ideal for EVM-compatible rollup state trees.
#[cfg(feature = "keccak-hasher")]
#[derive(Clone, Debug, Default)]
pub struct KeccakHasher;

#[cfg(feature = "keccak-hasher")]
impl Hasher for KeccakHasher {
    #[inline]
    fn hash_leaf(data: &[u8]) -> [u8; 32] {
        use sha3::{Digest, Keccak256};
        Keccak256::digest(data).into()
    }

    #[inline]
    fn hash_nodes(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
        use sha3::{Digest, Keccak256};
        let mut h = Keccak256::new();
        h.update(left);
        h.update(right);
        h.finalize().into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "sha2")]
    #[test]
    fn sha256_leaf_is_deterministic() {
        let a = Sha256Hasher::hash_leaf(b"hello");
        let b = Sha256Hasher::hash_leaf(b"hello");
        assert_eq!(a, b);
    }

    #[cfg(feature = "sha2")]
    #[test]
    fn sha256_nodes_order_matters() {
        let l = [1u8; 32];
        let r = [2u8; 32];
        assert_ne!(
            Sha256Hasher::hash_nodes(&l, &r),
            Sha256Hasher::hash_nodes(&r, &l)
        );
    }

    #[cfg(feature = "blake3-hasher")]
    #[test]
    fn blake3_leaf_is_deterministic() {
        let a = Blake3Hasher::hash_leaf(b"hello");
        let b = Blake3Hasher::hash_leaf(b"hello");
        assert_eq!(a, b);
    }

    #[cfg(feature = "keccak-hasher")]
    #[test]
    fn keccak_leaf_is_deterministic() {
        let a = KeccakHasher::hash_leaf(b"hello");
        let b = KeccakHasher::hash_leaf(b"hello");
        assert_eq!(a, b);
    }
}