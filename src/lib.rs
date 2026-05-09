//! Compact Sparse Merkle Tree library.
//!
//! Fixed-depth binary tree where empty subtrees are replaced by precomputed
//! zero hashes, so you only store what you actually insert.
//!
//! ```rust
//! use merkle_helix_rs::{MerkleTree, Sha256Hasher};
//!
//! let mut tree = MerkleTree::<Sha256Hasher>::new(32).unwrap();
//! let leaves: Vec<Vec<u8>> = (0u32..8).map(|i| i.to_le_bytes().to_vec()).collect();
//! tree.insert_batch(&leaves).unwrap();
//!
//! let proof = tree.get_proof(3).unwrap();
//! assert!(proof.verify::<Sha256Hasher>(tree.root()));
//! ```

#![warn(missing_docs)]
#![warn(clippy::all)]
#![deny(unsafe_code)]

pub mod error;
pub mod hasher;
pub mod proof;
pub mod storage;
pub mod tree;

#[cfg(feature = "wasm")]
pub mod wasm;

pub use error::{Error, Result};
pub use hasher::Hasher;
pub use proof::{HashPath, InclusionProof, MultiNonMembershipProof, MultiProof, NonMembershipProof};
pub use storage::{LeafStore, StoreError, VecStore};
pub use tree::MerkleTree;

#[cfg(feature = "sha2")]
pub use hasher::Sha256Hasher;

#[cfg(feature = "blake3-hasher")]
pub use hasher::Blake3Hasher;

#[cfg(feature = "keccak-hasher")]
pub use hasher::KeccakHasher;