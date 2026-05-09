//! Error types for `merkle-helix-rs`.

use thiserror::Error;

/// All errors that can be returned by this library.
#[derive(Debug, Error, PartialEq, Eq, Clone)]
pub enum Error {
    /// The tree is full and cannot accept more leaves.
    #[error("tree is full: depth {depth} supports at most 2^{depth} leaves")]
    TreeFull {
        /// The depth of the tree that is full.
        depth: usize,
    },

    /// A leaf index is out of bounds.
    #[error("leaf index {index} is out of bounds (tree has {count} leaves)")]
    IndexOutOfBounds {
        /// The requested index.
        index: u64,
        /// The current number of leaves in the tree.
        count: u64,
    },

    /// A proof has the wrong number of siblings for this tree depth.
    #[error("invalid proof length: expected {expected} siblings, got {got}")]
    InvalidProofLength {
        /// Expected number of siblings (= tree depth).
        expected: usize,
        /// Actual number of siblings found in the proof.
        got: usize,
    },

    /// An empty batch was passed to `insert_batch`.
    #[error("batch must contain at least one leaf")]
    EmptyBatch,

    /// Tree depth must be between 1 and 63.
    #[error("tree depth must be between 1 and 63, got {0}")]
    InvalidDepth(usize),

    /// The requested leaf has been deleted (its slot is empty).
    #[error("leaf at index {0} has been deleted")]
    LeafDeleted(u64),

    /// A non-membership proof was requested for a leaf that is present.
    #[error("leaf at index {0} exists; use get_proof() for inclusion proofs")]
    LeafExists(u64),
}

/// Convenience alias.
pub type Result<T, E = Error> = std::result::Result<T, E>;