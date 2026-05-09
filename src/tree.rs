//! Core [`MerkleTree`] implementation.
//!
//! # Algorithm
//!
//! The tree is a **Compact Sparse Merkle Tree** (CSMT): a fixed-depth binary
//! Merkle tree where empty subtrees are represented by precomputed *zero
//! hashes* rather than materialised nodes.
//!
//! ## Zero hashes
//!
//! ```text
//! z[0] = H([0u8;32], [0u8;32])          // empty subtree of height 1
//! z[1] = H(z[0], z[0])                  // empty subtree of height 2
//! z[i] = H(z[i-1], z[i-1])
//! ```
//!
//! An empty tree of depth `d` has root `z[d-1]`.
//!
//! ## Node computation
//!
//! A node at `(level, index)` covers leaf positions
//! `[index * 2^level, (index+1) * 2^level)`.
//!
//! - If the entire range is beyond the current leaf count -> return `z[level-1]`
//! - Otherwise -> `H(node(level-1, 2*index), node(level-1, 2*index+1))`
//!
//! Results are cached in a `HashMap` so that subsequent insertions only
//! recompute the O(log n) path from the new leaves to the root.

use std::collections::HashMap;
use std::marker::PhantomData;

use crate::error::{Error, Result};
use crate::hasher::Hasher;
use crate::proof::{HashPath, InclusionProof, MultiNonMembershipProof, MultiProof, NonMembershipProof};

/// A Compact Sparse Merkle Tree generic over a [`Hasher`].
///
/// # Example
///
/// ```rust
/// use merkle_helix_rs::{MerkleTree, Sha256Hasher};
///
/// let mut tree = MerkleTree::<Sha256Hasher>::new(32).unwrap();
/// let leaves: Vec<Vec<u8>> = (0u32..1024).map(|i| i.to_le_bytes().to_vec()).collect();
/// tree.insert_batch(&leaves).unwrap();
///
/// let proof = tree.get_proof(100).unwrap();
/// assert!(proof.verify::<Sha256Hasher>(tree.root()));
/// ```
pub struct MerkleTree<H: Hasher> {
    /// Number of levels (excluding the leaf level).
    depth: usize,
    /// `zero_hashes[i]` = hash of an empty subtree of height `i+1`.
    zero_hashes: Vec<[u8; 32]>,
    /// Leaf hashes stored sequentially (index 0 = first inserted leaf).
    leaves: Vec<[u8; 32]>,
    /// Original leaf values; `None` for deleted slots.
    values: Vec<Option<Vec<u8>>>,
    /// Cached internal node hashes keyed by `(level, index)`.
    node_cache: HashMap<(usize, u64), [u8; 32]>,
    /// Current root hash.
    root: [u8; 32],
    _hasher: PhantomData<H>,
}

impl<H: Hasher> MerkleTree<H> {
    // ── Construction ──────────────────────────────────────────────────────────

    /// Create a new empty tree with the given depth.
    ///
    /// `depth` must be in `1..=63`.
    pub fn new(depth: usize) -> Result<Self> {
        if depth == 0 || depth > 63 {
            return Err(Error::InvalidDepth(depth));
        }
        let zero_hashes = Self::compute_zero_hashes(depth);
        let root = zero_hashes[depth - 1];
        Ok(Self {
            depth,
            zero_hashes,
            leaves: Vec::new(),
            values: Vec::new(),
            node_cache: HashMap::new(),
            root,
            _hasher: PhantomData,
        })
    }

    /// Precompute zero hashes for all levels.
    ///
    /// Matches the TypeScript constructor behaviour exactly:
    /// `z[0] = H([0u8;32], [0u8;32])`, `z[i] = H(z[i-1], z[i-1])`.
    fn compute_zero_hashes(depth: usize) -> Vec<[u8; 32]> {
        let mut v = Vec::with_capacity(depth);
        let mut cur = [0u8; 32];
        for _ in 0..depth {
            cur = H::hash_nodes(&cur, &cur);
            v.push(cur);
        }
        v
    }

    // ── Accessors ─────────────────────────────────────────────────────────────

    /// Current root hash.
    #[inline]
    pub fn root(&self) -> &[u8; 32] {
        &self.root
    }

    /// Number of leaves currently in the tree.
    #[inline]
    pub fn leaf_count(&self) -> u64 {
        self.leaves.len() as u64
    }

    /// Tree depth.
    #[inline]
    pub fn depth(&self) -> usize {
        self.depth
    }

    /// Maximum number of leaves this tree can hold (`2^depth`).
    #[inline]
    pub fn capacity(&self) -> u64 {
        1u64 << self.depth
    }

    /// Return the hash of the leaf at `index`, or `None` if out of bounds.
    pub fn get_leaf_hash(&self, index: u64) -> Option<&[u8; 32]> {
        self.leaves.get(index as usize)
    }

    // ── Insertion ─────────────────────────────────────────────────────────────

    /// Append a batch of leaves to the tree (sequential).
    ///
    /// Each element is hashed with `H::hash_leaf` and appended in order.
    /// The root is recomputed after all leaves are stored.
    pub fn insert_batch(&mut self, leaves: &[impl AsRef<[u8]>]) -> Result<[u8; 32]> {
        if leaves.is_empty() {
            return Err(Error::EmptyBatch);
        }
        let new_count = leaves.len() as u64;
        if self.leaf_count() + new_count > self.capacity() {
            return Err(Error::TreeFull { depth: self.depth });
        }
        let hashes: Vec<[u8; 32]> = leaves.iter().map(|l| H::hash_leaf(l.as_ref())).collect();
        let vals: Vec<Vec<u8>> = leaves.iter().map(|l| l.as_ref().to_vec()).collect();
        self.apply_leaf_hashes(hashes, vals);
        Ok(self.root)
    }

    /// Insert a single leaf into the tree and return the new root.
    ///
    /// Equivalent to `insert_batch(&[value])` but avoids a `Vec` allocation
    /// and is more ergonomic for streaming / one-at-a-time use cases.
    ///
    /// The root is valid immediately after each call, so callers can snapshot
    /// it between inserts.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TreeFull`] if the tree has no remaining capacity.
    pub fn insert_one(&mut self, value: impl AsRef<[u8]>) -> Result<[u8; 32]> {
        if self.leaf_count() >= self.capacity() {
            return Err(Error::TreeFull { depth: self.depth });
        }
        let hash = H::hash_leaf(value.as_ref());
        let idx = self.leaves.len() as u64;
        self.invalidate_path(idx);
        self.leaves.push(hash);
        self.values.push(Some(value.as_ref().to_vec()));
        self.root = self.compute_node(self.depth, 0);
        Ok(self.root)
    }

    /// Insert all items from an iterator, returning the final root.
    ///
    /// Each item is inserted one at a time (O(log n) root update per item).
    /// This is useful when leaves arrive from a stream and the full batch is
    /// not known upfront.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TreeFull`] if the tree runs out of capacity mid-stream.
    /// Leaves inserted before the error are retained.
    pub fn insert_iter<I, V>(&mut self, iter: I) -> Result<[u8; 32]>
    where
        I: IntoIterator<Item = V>,
        V: AsRef<[u8]>,
    {
        for value in iter {
            self.insert_one(value)?;
        }
        Ok(self.root)
    }

    /// Parallel variant of [`insert_batch`](Self::insert_batch).
    ///
    /// Leaf hashing is distributed across Rayon's thread pool. For small
    /// batches (fewer than ~256 leaves) the sequential version is faster due
    /// to thread-pool overhead.
    ///
    /// Requires the `parallel` feature (enabled by default).
    #[cfg(feature = "parallel")]
    pub fn insert_batch_parallel(&mut self, leaves: &[impl AsRef<[u8]> + Sync]) -> Result<[u8; 32]> {
        use rayon::prelude::*;
        if leaves.is_empty() {
            return Err(Error::EmptyBatch);
        }
        let new_count = leaves.len() as u64;
        if self.leaf_count() + new_count > self.capacity() {
            return Err(Error::TreeFull { depth: self.depth });
        }
        let hashes: Vec<[u8; 32]> = leaves
            .par_iter()
            .map(|l| H::hash_leaf(l.as_ref()))
            .collect();
        let vals: Vec<Vec<u8>> = leaves.iter().map(|l| l.as_ref().to_vec()).collect();
        self.apply_leaf_hashes(hashes, vals);
        Ok(self.root)
    }

    /// Common path: store hashes + values, invalidate cache, recompute root.
    fn apply_leaf_hashes(&mut self, hashes: Vec<[u8; 32]>, vals: Vec<Vec<u8>>) {
        let start = self.leaves.len() as u64;
        let count = hashes.len() as u64;
        for i in 0..count {
            self.invalidate_path(start + i);
        }
        self.leaves.extend(hashes);
        self.values.extend(vals.into_iter().map(Some));
        self.root = self.compute_node(self.depth, 0);
    }

    // ── Update ────────────────────────────────────────────────────────────────

    /// Update the value of an existing leaf and recompute the root.
    ///
    /// Unlike the original TypeScript implementation (which only updated the
    /// stored value without recomputing hashes), this method correctly
    /// propagates the change all the way to the root.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IndexOutOfBounds`] if `index >= leaf_count`.
    pub fn update(&mut self, index: u64, value: impl AsRef<[u8]>) -> Result<[u8; 32]> {
        let count = self.leaf_count();
        if index >= count {
            return Err(Error::IndexOutOfBounds { index, count });
        }
        let new_hash = H::hash_leaf(value.as_ref());
        self.leaves[index as usize] = new_hash;
        self.values[index as usize] = Some(value.as_ref().to_vec());
        self.invalidate_path(index);
        self.root = self.compute_node(self.depth, 0);
        Ok(self.root)
    }

    // ── Delete ────────────────────────────────────────────────────────────────

    /// Delete the leaf at `index` by zeroing its hash.
    ///
    /// After deletion the slot contains the empty-leaf sentinel `[0u8;32]`,
    /// which is indistinguishable from a slot that was never inserted. A
    /// [`NonMembershipProof`] can be generated for the slot afterwards.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IndexOutOfBounds`] if `index >= leaf_count`.
    pub fn delete(&mut self, index: u64) -> Result<[u8; 32]> {
        let count = self.leaf_count();
        if index >= count {
            return Err(Error::IndexOutOfBounds { index, count });
        }
        self.leaves[index as usize] = [0u8; 32];
        self.values[index as usize] = None;
        self.invalidate_path(index);
        self.root = self.compute_node(self.depth, 0);
        Ok(self.root)
    }

    // ── Value retrieval ───────────────────────────────────────────────────────

    /// Return the original value stored at `index`.
    ///
    /// # Errors
    ///
    /// - [`Error::IndexOutOfBounds`] if `index >= leaf_count`.
    /// - [`Error::LeafDeleted`] if the leaf was deleted.
    pub fn get_value(&self, index: u64) -> Result<&[u8]> {
        let count = self.leaf_count();
        if index >= count {
            return Err(Error::IndexOutOfBounds { index, count });
        }
        self.values[index as usize]
            .as_deref()
            .ok_or(Error::LeafDeleted(index))
    }

    /// Return `true` if the leaf at `index` has been deleted.
    ///
    /// Returns `false` for indices that were never inserted.
    pub fn is_deleted(&self, index: u64) -> bool {
        index < self.leaf_count() && self.values[index as usize].is_none()
    }

    // ── Proofs ────────────────────────────────────────────────────────────────

    /// Generate a [`MultiProof`] for a batch of leaf indices.
    ///
    /// Deduplicates shared sibling nodes so the proof is smaller than N
    /// individual [`InclusionProof`]s when leaves share subtrees.
    ///
    /// Duplicate indices in `indices` are silently deduplicated.
    ///
    /// # Errors
    ///
    /// Returns [`Error::EmptyBatch`] if `indices` is empty, or
    /// [`Error::IndexOutOfBounds`] if any index is out of range.
    pub fn get_multi_proof(&self, indices: &[u64]) -> Result<MultiProof> {
        if indices.is_empty() {
            return Err(Error::EmptyBatch);
        }
        let count = self.leaf_count();
        for &idx in indices {
            if idx >= count {
                return Err(Error::IndexOutOfBounds { index: idx, count });
            }
        }
        let mut sorted: Vec<u64> = indices.to_vec();
        sorted.sort_unstable();
        sorted.dedup();

        let leaf_hashes: Vec<[u8; 32]> = sorted.iter()
            .map(|&i| self.leaves[i as usize])
            .collect();
        let proof_hashes = self.compute_multi_proof_hashes(&sorted, &leaf_hashes);

        Ok(MultiProof { leaf_indices: sorted, leaf_hashes, proof_hashes, depth: self.depth })
    }

    /// Generate a [`MultiNonMembershipProof`] for a batch of empty/deleted slots.
    ///
    /// # Errors
    ///
    /// Returns [`Error::EmptyBatch`] if `indices` is empty, or
    /// [`Error::LeafExists`] if any index points to a present leaf.
    pub fn get_multi_non_membership_proof(&self, indices: &[u64]) -> Result<MultiNonMembershipProof> {
        if indices.is_empty() {
            return Err(Error::EmptyBatch);
        }
        let count = self.leaf_count();
        let mut sorted: Vec<u64> = indices.to_vec();
        sorted.sort_unstable();
        sorted.dedup();

        for &idx in &sorted {
            if idx < count && self.values[idx as usize].is_some() {
                return Err(Error::LeafExists(idx));
            }
        }

        let leaf_hashes: Vec<[u8; 32]> = vec![[0u8; 32]; sorted.len()];
        let proof_hashes = self.compute_multi_proof_hashes(&sorted, &leaf_hashes);

        Ok(MultiNonMembershipProof { indices: sorted, proof_hashes, depth: self.depth })
    }

    /// Core bottom-up algorithm: given sorted+deduped leaf indices and their
    /// hashes, collect the minimal set of sibling hashes needed to reconstruct
    /// the root.
    fn compute_multi_proof_hashes(
        &self,
        sorted_indices: &[u64],
        leaf_hashes: &[[u8; 32]],
    ) -> Vec<[u8; 32]> {
        use std::collections::BTreeMap;

        let mut known: BTreeMap<u64, [u8; 32]> = sorted_indices
            .iter()
            .zip(leaf_hashes.iter())
            .map(|(&i, &h)| (i, h))
            .collect();

        let mut proof_hashes = Vec::new();

        for level in 0..self.depth {
            let mut next_known: BTreeMap<u64, [u8; 32]> = BTreeMap::new();
            let indices: Vec<u64> = known.keys().copied().collect();
            let mut i = 0;
            while i < indices.len() {
                let idx = indices[i];
                let sibling = idx ^ 1;
                let parent = idx >> 1;

                if i + 1 < indices.len() && indices[i + 1] == sibling {
                    // Both siblings known — no proof hash needed.
                    let left = known[&(idx & !1)];
                    let right = known[&(idx | 1)];
                    next_known.insert(parent, H::hash_nodes(&left, &right));
                    i += 2;
                } else {
                    // One sibling unknown — fetch from tree.
                    let sibling_hash = self.get_node_hash(level, sibling);
                    proof_hashes.push(sibling_hash);
                    let (left, right) = if idx & 1 == 0 {
                        (known[&idx], sibling_hash)
                    } else {
                        (sibling_hash, known[&idx])
                    };
                    next_known.insert(parent, H::hash_nodes(&left, &right));
                    i += 1;
                }
            }
            known = next_known;
        }

        proof_hashes
    }

    /// Generate a [`NonMembershipProof`] for an empty or deleted slot.
    ///
    /// Valid for:
    /// - `index >= leaf_count` — slot was never inserted.
    /// - `index < leaf_count` AND the leaf was deleted — slot is zeroed.
    ///
    /// # Errors
    ///
    /// Returns [`Error::LeafExists`] if the leaf at `index` is present.
    pub fn get_non_membership_proof(&self, index: u64) -> Result<NonMembershipProof> {
        let count = self.leaf_count();
        // Leaf is present (not deleted) → cannot generate non-membership proof.
        if index < count && self.values[index as usize].is_some() {
            return Err(Error::LeafExists(index));
        }
        let mut siblings = Vec::with_capacity(self.depth);
        let mut idx = index;
        for level in 0..self.depth {
            let sibling_idx = idx ^ 1;
            siblings.push(self.get_node_hash(level, sibling_idx));
            idx >>= 1;
        }
        Ok(NonMembershipProof { index, siblings })
    }

    /// Generate an [`InclusionProof`] for the leaf at `index`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IndexOutOfBounds`] if `index >= leaf_count`.
    pub fn get_proof(&self, index: u64) -> Result<InclusionProof> {
        let count = self.leaf_count();
        if index >= count {
            return Err(Error::IndexOutOfBounds { index, count });
        }
        let leaf_hash = self.leaves[index as usize];
        let mut siblings = Vec::with_capacity(self.depth);
        let mut idx = index;
        for level in 0..self.depth {
            let sibling_idx = idx ^ 1;
            siblings.push(self.get_node_hash(level, sibling_idx));
            idx >>= 1;
        }
        Ok(InclusionProof {
            leaf_index: index,
            leaf_hash,
            siblings,
        })
    }

    /// Verify an [`InclusionProof`] against the current root.
    pub fn verify_proof(&self, proof: &InclusionProof) -> bool {
        if proof.siblings.len() != self.depth {
            return false;
        }
        proof.verify::<H>(&self.root)
    }

    /// Generate a [`HashPath`] for the leaf at `index`.
    ///
    /// Each entry is `[left_hash, right_hash]` at that level, starting from
    /// the leaf level and going up to the level just below the root.
    ///
    /// # Errors
    ///
    /// Returns [`Error::IndexOutOfBounds`] if `index >= leaf_count`.
    pub fn get_hash_path(&self, index: u64) -> Result<HashPath> {
        let count = self.leaf_count();
        if index >= count {
            return Err(Error::IndexOutOfBounds { index, count });
        }
        let mut path = Vec::with_capacity(self.depth);
        let mut idx = index;
        for level in 0..self.depth {
            let left_idx = idx & !1;
            let right_idx = left_idx + 1;
            let left = self.get_node_hash(level, left_idx);
            let right = self.get_node_hash(level, right_idx);
            path.push([left, right]);
            idx >>= 1;
        }
        Ok(HashPath::new(path))
    }

    // ── Internal node computation ─────────────────────────────────────────────

    /// Compute (and cache) the hash of the node at `(level, index)`.
    ///
    /// This is the mutable variant used during insertions/updates.
    fn compute_node(&mut self, level: usize, index: u64) -> [u8; 32] {
        if level == 0 {
            return self.leaf_hash_at(index);
        }
        if let Some(&h) = self.node_cache.get(&(level, index)) {
            return h;
        }
        // Entire subtree is empty -> return precomputed zero hash.
        let subtree_start = index << level;
        if subtree_start >= self.leaves.len() as u64 {
            return self.zero_hashes[level - 1];
        }
        let left = self.compute_node(level - 1, 2 * index);
        let right = self.compute_node(level - 1, 2 * index + 1);
        let hash = H::hash_nodes(&left, &right);
        self.node_cache.insert((level, index), hash);
        hash
    }

    /// Read-only node hash lookup (uses cache but does not write to it).
    ///
    /// Used during proof generation where `&self` is required.
    fn get_node_hash(&self, level: usize, index: u64) -> [u8; 32] {
        if level == 0 {
            return self.leaf_hash_at(index);
        }
        if let Some(&h) = self.node_cache.get(&(level, index)) {
            return h;
        }
        let subtree_start = index << level;
        if subtree_start >= self.leaves.len() as u64 {
            return self.zero_hashes[level - 1];
        }
        let left = self.get_node_hash(level - 1, 2 * index);
        let right = self.get_node_hash(level - 1, 2 * index + 1);
        H::hash_nodes(&left, &right)
    }

    /// Return the hash of a leaf, or the empty-leaf sentinel `[0u8;32]`.
    #[inline]
    fn leaf_hash_at(&self, index: u64) -> [u8; 32] {
        self.leaves.get(index as usize).copied().unwrap_or([0u8; 32])
    }

    /// Invalidate all cached ancestors of the leaf at `leaf_index`.
    fn invalidate_path(&mut self, leaf_index: u64) {
        let mut idx = leaf_index;
        for level in 1..=self.depth {
            idx >>= 1;
            self.node_cache.remove(&(level, idx));
        }
    }
}

impl<H: Hasher> std::fmt::Debug for MerkleTree<H> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MerkleTree")
            .field("depth", &self.depth)
            .field("leaf_count", &self.leaf_count())
            .field("root", &hex::encode(self.root))
            .finish()
    }
}

// ─── Unit tests ───────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "sha2")]
    use crate::hasher::Sha256Hasher;

    // Build a 64-byte leaf value matching the TypeScript test fixture.
    // values[i] = 64-byte buffer with i written as little-endian u32 at offset 0.
    #[cfg(feature = "sha2")]
    fn ts_value(i: u32) -> Vec<u8> {
        let mut v = vec![0u8; 64];
        v[0..4].copy_from_slice(&i.to_le_bytes());
        v
    }

    #[cfg(feature = "sha2")]
    fn ts_values(n: usize) -> Vec<Vec<u8>> {
        (0..n as u32).map(ts_value).collect()
    }

    // ── Empty tree ────────────────────────────────────────────────────────────

    #[cfg(feature = "sha2")]
    #[test]
    fn empty_tree_depth_32_root() {
        let tree = MerkleTree::<Sha256Hasher>::new(32).unwrap();
        assert_eq!(
            hex::encode(tree.root()),
            "c6f67e02e6e4e1bdefb994c6098953f34636ba2b6ca20a4721d2b26a886722ff"
        );
    }

    #[cfg(feature = "sha2")]
    #[test]
    fn invalid_depth_zero() {
        assert!(MerkleTree::<Sha256Hasher>::new(0).is_err());
    }

    #[cfg(feature = "sha2")]
    #[test]
    fn invalid_depth_64() {
        assert!(MerkleTree::<Sha256Hasher>::new(64).is_err());
    }

    // ── Single batch ──────────────────────────────────────────────────────────

    #[cfg(feature = "sha2")]
    #[test]
    fn single_batch_4_leaves_depth_2() {
        let vals = ts_values(4);
        let hn = |l: &[u8; 32], r: &[u8; 32]| Sha256Hasher::hash_nodes(l, r);
        let e00 = Sha256Hasher::hash_leaf(&vals[0]);
        let e01 = Sha256Hasher::hash_leaf(&vals[1]);
        let e02 = Sha256Hasher::hash_leaf(&vals[2]);
        let e03 = Sha256Hasher::hash_leaf(&vals[3]);
        let e10 = hn(&e00, &e01);
        let e11 = hn(&e02, &e03);
        let expected_root = hn(&e10, &e11);

        let mut tree = MerkleTree::<Sha256Hasher>::new(2).unwrap();
        tree.insert_batch(&vals).unwrap();
        assert_eq!(tree.root(), &expected_root);
        assert_eq!(
            hex::encode(tree.root()),
            "e645e6b5445483a358c4d15c1923c616a0e6884906b05c196d341ece93b2de42"
        );
    }

    // ── Multiple batches ──────────────────────────────────────────────────────

    #[cfg(feature = "sha2")]
    #[test]
    fn two_balanced_batches_depth_4() {
        let vals = ts_values(8);
        let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
        tree.insert_batch(&vals[..4]).unwrap();
        tree.insert_batch(&vals[4..]).unwrap();
        assert_eq!(
            hex::encode(tree.root()),
            "d71958f5851bcb38668a15d4c2c60b82b2cbb4947e1550317a2ea25f7dc968e1"
        );
    }

    #[cfg(feature = "sha2")]
    #[test]
    fn two_imbalanced_batches_depth_4() {
        let vals = ts_values(4);
        let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
        tree.insert_batch(&vals[..2]).unwrap();
        tree.insert_batch(&vals[2..]).unwrap();
        assert_eq!(
            hex::encode(tree.root()),
            "b05876ac4e57afc5fa58e8501cadc8b51a5922778efb2d3dd4b8736e56f62218"
        );
    }

    #[cfg(feature = "sha2")]
    #[test]
    fn three_imbalanced_batches_depth_4() {
        let vals = ts_values(6);
        let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
        tree.insert_batch(&vals[..2]).unwrap();
        tree.insert_batch(&vals[2..4]).unwrap();
        tree.insert_batch(&vals[4..]).unwrap();
        assert_eq!(
            hex::encode(tree.root()),
            "ed5c17fb47c2abb58740b57c30de2c6140ae0b9e6cc943e653a649d2d46f08a4"
        );
    }

    #[cfg(feature = "sha2")]
    #[test]
    fn four_imbalanced_batches_depth_4() {
        let vals = ts_values(8);
        let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
        tree.insert_batch(&vals[..2]).unwrap();
        tree.insert_batch(&vals[2..4]).unwrap();
        tree.insert_batch(&vals[4..6]).unwrap();
        tree.insert_batch(&vals[6..]).unwrap();
        assert_eq!(
            hex::encode(tree.root()),
            "d71958f5851bcb38668a15d4c2c60b82b2cbb4947e1550317a2ea25f7dc968e1"
        );
    }

    // ── Large tree ────────────────────────────────────────────────────────────

    #[cfg(feature = "sha2")]
    #[test]
    fn insert_1024_into_depth_32() {
        let vals = ts_values(1024);
        let mut tree = MerkleTree::<Sha256Hasher>::new(32).unwrap();
        tree.insert_batch(&vals).unwrap();
        assert_eq!(
            hex::encode(tree.root()),
            "070d11b7c784d261fab0e549df494c44dab766e998973a90bf1c2faafa36445b"
        );
    }

    // ── Proof generation & verification ───────────────────────────────────────

    #[cfg(feature = "sha2")]
    #[test]
    fn proof_verify_full_subtree() {
        let vals = ts_values(16);
        let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
        tree.insert_batch(&vals).unwrap();
        let proof = tree.get_proof(4).unwrap();
        assert!(tree.verify_proof(&proof));
    }

    #[cfg(feature = "sha2")]
    #[test]
    fn proof_verify_large_tree() {
        let vals = ts_values(2048);
        let mut tree = MerkleTree::<Sha256Hasher>::new(32).unwrap();
        tree.insert_batch(&vals).unwrap();
        let proof = tree.get_proof(100).unwrap();
        assert!(tree.verify_proof(&proof));
    }

    #[cfg(feature = "sha2")]
    #[test]
    fn proof_verify_after_multiple_batches() {
        let vals = ts_values(2048);
        let mut tree = MerkleTree::<Sha256Hasher>::new(32).unwrap();
        tree.insert_batch(&vals[..1024]).unwrap();
        tree.insert_batch(&vals[1024..]).unwrap();
        let proof = tree.get_proof(100).unwrap();
        assert!(tree.verify_proof(&proof));
    }

    // ── Update ────────────────────────────────────────────────────────────────

    #[cfg(feature = "sha2")]
    #[test]
    fn update_changes_root() {
        let vals = ts_values(4);
        let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
        tree.insert_batch(&vals).unwrap();
        let root_before = *tree.root();
        tree.update(0, &vals[1]).unwrap();
        assert_ne!(tree.root(), &root_before);
    }

    #[cfg(feature = "sha2")]
    #[test]
    fn update_proof_still_valid() {
        let vals = ts_values(4);
        let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
        tree.insert_batch(&vals).unwrap();
        tree.update(0, &vals[3]).unwrap();
        let proof = tree.get_proof(0).unwrap();
        assert!(tree.verify_proof(&proof));
    }

    #[cfg(feature = "sha2")]
    #[test]
    fn update_out_of_bounds_returns_error() {
        let vals = ts_values(4);
        let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
        tree.insert_batch(&vals).unwrap();
        assert!(tree.update(4, b"x").is_err());
    }

    // ── Hash path ─────────────────────────────────────────────────────────────

    #[cfg(feature = "sha2")]
    #[test]
    fn hash_path_depth_2() {
        let vals = ts_values(4);
        let hn = |l: &[u8; 32], r: &[u8; 32]| Sha256Hasher::hash_nodes(l, r);
        let e00 = Sha256Hasher::hash_leaf(&vals[0]);
        let e01 = Sha256Hasher::hash_leaf(&vals[1]);
        let e02 = Sha256Hasher::hash_leaf(&vals[2]);
        let e03 = Sha256Hasher::hash_leaf(&vals[3]);
        let e10 = hn(&e00, &e01);
        let e11 = hn(&e02, &e03);

        let mut tree = MerkleTree::<Sha256Hasher>::new(2).unwrap();
        tree.insert_batch(&vals).unwrap();

        let path0 = tree.get_hash_path(0).unwrap();
        assert_eq!(path0.data[0], [e00, e01]);
        assert_eq!(path0.data[1], [e10, e11]);

        let path2 = tree.get_hash_path(2).unwrap();
        assert_eq!(path2.data[0], [e02, e03]);
        assert_eq!(path2.data[1], [e10, e11]);
    }

    // ── Error cases ───────────────────────────────────────────────────────────

    #[cfg(feature = "sha2")]
    #[test]
    fn empty_batch_returns_error() {
        let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
        let empty: &[&[u8]] = &[];
        assert!(tree.insert_batch(empty).is_err());
    }

    #[cfg(feature = "sha2")]
    #[test]
    fn tree_full_returns_error() {
        let mut tree = MerkleTree::<Sha256Hasher>::new(2).unwrap();
        let vals = ts_values(4);
        tree.insert_batch(&vals).unwrap();
        assert!(tree.insert_batch(&[b"one_more"]).is_err());
    }

    #[cfg(feature = "sha2")]
    #[test]
    fn proof_out_of_bounds_returns_error() {
        let vals = ts_values(4);
        let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
        tree.insert_batch(&vals).unwrap();
        assert!(tree.get_proof(4).is_err());
    }

    // ── Parallel ──────────────────────────────────────────────────────────────

    #[cfg(all(feature = "sha2", feature = "parallel"))]
    #[test]
    fn parallel_insert_matches_sequential() {
        let vals = ts_values(1024);
        let mut seq = MerkleTree::<Sha256Hasher>::new(32).unwrap();
        seq.insert_batch(&vals).unwrap();
        let mut par = MerkleTree::<Sha256Hasher>::new(32).unwrap();
        par.insert_batch_parallel(&vals).unwrap();
        assert_eq!(seq.root(), par.root());
    }
}