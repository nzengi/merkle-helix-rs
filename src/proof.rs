//! Merkle proof types: inclusion proofs, hash paths, and multi-proofs.
//!
//! # Inclusion proof
//!
//! An [`InclusionProof`] proves that a specific leaf exists at a given index
//! in the tree. Verification reconstructs the root from the leaf hash and the
//! sibling hashes, then compares against the known root.
//!
//! # Hash path
//!
//! A [`HashPath`] is a richer representation that stores both siblings at each
//! level (left and right), useful for light-client implementations that need
//! to display the full path.

use std::collections::BTreeMap;

use crate::hasher::Hasher;

// ─── InclusionProof ───────────────────────────────────────────────────────────

/// A Merkle inclusion proof for a single leaf.
///
/// # Verification
///
/// ```rust
/// use merkle_helix_rs::{MerkleTree, Sha256Hasher};
///
/// let leaves: Vec<Vec<u8>> = vec![
///     b"leaf0".to_vec(), b"leaf1".to_vec(),
///     b"leaf2".to_vec(), b"leaf3".to_vec(),
/// ];
/// let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
/// tree.insert_batch(&leaves).unwrap();
///
/// let proof = tree.get_proof(2).unwrap();
/// assert!(proof.verify::<Sha256Hasher>(tree.root()));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct InclusionProof {
    /// Index of the proven leaf (0-based).
    pub leaf_index: u64,
    /// SHA-256 (or hasher-specific) hash of the leaf data.
    pub leaf_hash: [u8; 32],
    /// Sibling hashes from leaf level up to (but not including) the root.
    ///
    /// `siblings[0]` is the sibling of the leaf itself;
    /// `siblings[depth-1]` is the sibling just below the root.
    pub siblings: Vec<[u8; 32]>,
}

impl InclusionProof {
    /// Verify this proof against `root`.
    ///
    /// Returns `true` iff the proof is valid for the given root.
    pub fn verify<H: Hasher>(&self, root: &[u8; 32]) -> bool {
        let mut current = self.leaf_hash;
        let mut index = self.leaf_index;

        for sibling in &self.siblings {
            current = if index & 1 == 0 {
                // current node is the left child
                H::hash_nodes(&current, sibling)
            } else {
                // current node is the right child
                H::hash_nodes(sibling, &current)
            };
            index >>= 1;
        }

        &current == root
    }

    /// Serialize the proof to a compact byte representation.
    ///
    /// Layout: `[leaf_index: 8 bytes LE] [leaf_hash: 32 bytes] [siblings: N×32 bytes]`
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + 32 + self.siblings.len() * 32);
        out.extend_from_slice(&self.leaf_index.to_le_bytes());
        out.extend_from_slice(&self.leaf_hash);
        for s in &self.siblings {
            out.extend_from_slice(s);
        }
        out
    }

    /// Deserialize a proof from bytes produced by [`to_bytes`](Self::to_bytes).
    ///
    /// Returns `None` if the byte slice is malformed.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 40 {
            return None;
        }
        let leaf_index = u64::from_le_bytes(bytes[0..8].try_into().ok()?);
        let leaf_hash: [u8; 32] = bytes[8..40].try_into().ok()?;
        let rest = &bytes[40..];
        if rest.len() % 32 != 0 {
            return None;
        }
        let siblings = rest
            .chunks_exact(32)
            .map(|c| c.try_into().unwrap())
            .collect();
        Some(Self {
            leaf_index,
            leaf_hash,
            siblings,
        })
    }

    /// Return the hex-encoded root that this proof reconstructs.
    ///
    /// Useful for debugging without a known root.
    pub fn reconstruct_root<H: Hasher>(&self) -> [u8; 32] {
        let mut current = self.leaf_hash;
        let mut index = self.leaf_index;
        for sibling in &self.siblings {
            current = if index & 1 == 0 {
                H::hash_nodes(&current, sibling)
            } else {
                H::hash_nodes(sibling, &current)
            };
            index >>= 1;
        }
        current
    }
}

// ─── HashPath ─────────────────────────────────────────────────────────────────

/// A full hash path from a leaf to the root.
///
/// Each entry is `[left_hash, right_hash]` at that level, starting from the
/// leaf level and going up to the level just below the root.
///
/// This is the richer sibling of [`InclusionProof`]: it carries both children
/// at every level, which is useful for light-client UIs and debugging.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct HashPath {
    /// `data[i]` = `[left_child_hash, right_child_hash]` at level `i`.
    pub data: Vec<[[u8; 32]; 2]>,
}

impl HashPath {
    /// Construct a `HashPath` from a vector of `[left, right]` pairs.
    pub fn new(data: Vec<[[u8; 32]; 2]>) -> Self {
        Self { data }
    }

    /// Serialize to a flat byte buffer (compatible with the TypeScript
    /// `HashPath.toBuffer()` format).
    ///
    /// Layout: `[left0: 32][right0: 32][left1: 32][right1: 32]…`
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.data.len() * 64);
        for [l, r] in &self.data {
            out.extend_from_slice(l);
            out.extend_from_slice(r);
        }
        out
    }

    /// Deserialize from a flat byte buffer produced by [`to_bytes`](Self::to_bytes).
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() % 64 != 0 {
            return None;
        }
        let data = bytes
            .chunks_exact(64)
            .map(|chunk| {
                let l: [u8; 32] = chunk[..32].try_into().unwrap();
                let r: [u8; 32] = chunk[32..].try_into().unwrap();
                [l, r]
            })
            .collect();
        Some(Self { data })
    }

    /// Number of levels in this path.
    pub fn depth(&self) -> usize {
        self.data.len()
    }
}

// ─── NonMembershipProof ───────────────────────────────────────────────────────

/// A Merkle non-membership proof: proves that a slot is **empty** (never
/// inserted or previously deleted).
///
/// Verification reconstructs the root assuming the leaf hash at `index` is
/// `[0u8; 32]` (the empty-leaf sentinel) and checks it against the known root.
///
/// # Example
///
/// ```rust
/// use merkle_helix_rs::{MerkleTree, Sha256Hasher};
///
/// let leaves: Vec<Vec<u8>> = vec![b"a".to_vec(), b"b".to_vec()];
/// let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
/// tree.insert_batch(&leaves).unwrap();
///
/// // Index 5 was never inserted — prove it is absent.
/// let proof = tree.get_non_membership_proof(5).unwrap();
/// assert!(proof.verify::<Sha256Hasher>(tree.root()));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct NonMembershipProof {
    /// The index claimed to be absent / empty.
    pub index: u64,
    /// Sibling hashes from leaf level up to (but not including) the root.
    pub siblings: Vec<[u8; 32]>,
}

impl NonMembershipProof {
    /// Verify this non-membership proof against `root`.
    ///
    /// Returns `true` iff the slot at `self.index` is provably empty in the
    /// tree with the given root.
    pub fn verify<H: Hasher>(&self, root: &[u8; 32]) -> bool {
        // An empty slot has the sentinel leaf hash [0u8;32].
        let mut current = [0u8; 32];
        let mut index = self.index;
        for sibling in &self.siblings {
            current = if index & 1 == 0 {
                H::hash_nodes(&current, sibling)
            } else {
                H::hash_nodes(sibling, &current)
            };
            index >>= 1;
        }
        &current == root
    }

    /// Serialize to a compact byte buffer.
    ///
    /// Layout: `[index: 8 bytes LE] [siblings: N×32 bytes]`
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + self.siblings.len() * 32);
        out.extend_from_slice(&self.index.to_le_bytes());
        for s in &self.siblings {
            out.extend_from_slice(s);
        }
        out
    }

    /// Deserialize from bytes produced by [`to_bytes`](Self::to_bytes).
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 8 {
            return None;
        }
        let index = u64::from_le_bytes(bytes[0..8].try_into().ok()?);
        let rest = &bytes[8..];
        if rest.len() % 32 != 0 {
            return None;
        }
        let siblings = rest
            .chunks_exact(32)
            .map(|c| c.try_into().unwrap())
            .collect();
        Some(Self { index, siblings })
    }
}

// ─── Multi-proof shared core ──────────────────────────────────────────────────

/// Shared bottom-up reconstruction used by both [`MultiProof`] and
/// [`MultiNonMembershipProof`].
///
/// `leaf_indices` must be **sorted and deduplicated** before calling.
fn verify_multi_inner<H: Hasher>(
    leaf_indices: &[u64],
    leaf_hashes: &[[u8; 32]],
    proof_hashes: &[[u8; 32]],
    depth: usize,
    root: &[u8; 32],
) -> bool {
    if leaf_indices.len() != leaf_hashes.len() {
        return false;
    }
    let mut known: BTreeMap<u64, [u8; 32]> = leaf_indices
        .iter()
        .zip(leaf_hashes.iter())
        .map(|(&i, &h)| (i, h))
        .collect();

    let mut proof_iter = proof_hashes.iter();

    for _level in 0..depth {
        let mut next_known: BTreeMap<u64, [u8; 32]> = BTreeMap::new();
        let indices: Vec<u64> = known.keys().copied().collect();
        let mut i = 0;
        while i < indices.len() {
            let idx = indices[i];
            let sibling = idx ^ 1;
            let parent = idx >> 1;

            if i + 1 < indices.len() && indices[i + 1] == sibling {
                // Both siblings are known — no proof hash needed.
                let left = known[&(idx & !1)];
                let right = known[&(idx | 1)];
                next_known.insert(parent, H::hash_nodes(&left, &right));
                i += 2;
            } else {
                // One sibling unknown — consume next proof hash.
                let sibling_hash = match proof_iter.next() {
                    Some(h) => *h,
                    None => return false,
                };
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

    // All proof hashes must have been consumed and the reconstructed root must match.
    proof_iter.next().is_none() && known.get(&0) == Some(root)
}

// ─── MultiProof ───────────────────────────────────────────────────────────────

/// A batch Merkle inclusion proof for **multiple leaves** in a single tree.
///
/// Compared to generating N individual [`InclusionProof`]s, a `MultiProof`
/// deduplicates shared sibling nodes, producing a smaller proof when the
/// queried leaves share subtrees.
///
/// # Example
///
/// ```rust
/// use merkle_helix_rs::{MerkleTree, Sha256Hasher};
///
/// let leaves: Vec<Vec<u8>> = (0u32..16).map(|i| i.to_le_bytes().to_vec()).collect();
/// let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
/// tree.insert_batch(&leaves).unwrap();
///
/// let proof = tree.get_multi_proof(&[0, 3, 7]).unwrap();
/// assert!(proof.verify::<Sha256Hasher>(tree.root()));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct MultiProof {
    /// Sorted, deduplicated leaf indices covered by this proof.
    pub leaf_indices: Vec<u64>,
    /// Leaf hashes in the same order as `leaf_indices`.
    pub leaf_hashes: Vec<[u8; 32]>,
    /// Minimal set of sibling hashes needed to reconstruct the root.
    pub proof_hashes: Vec<[u8; 32]>,
    /// Depth of the tree this proof was generated from.
    pub depth: usize,
}

impl MultiProof {
    /// Verify this multi-proof against `root`.
    ///
    /// Returns `true` iff all leaves are present at their claimed indices in
    /// the tree with the given root.
    pub fn verify<H: Hasher>(&self, root: &[u8; 32]) -> bool {
        verify_multi_inner::<H>(
            &self.leaf_indices,
            &self.leaf_hashes,
            &self.proof_hashes,
            self.depth,
            root,
        )
    }

    /// Serialize to bytes.
    ///
    /// Layout: `[depth: 8 LE][n: 8 LE][indices: n×8][leaf_hashes: n×32][m: 8 LE][proof_hashes: m×32]`
    pub fn to_bytes(&self) -> Vec<u8> {
        let n = self.leaf_indices.len();
        let m = self.proof_hashes.len();
        let mut out = Vec::with_capacity(8 + 8 + n * 8 + n * 32 + 8 + m * 32);
        out.extend_from_slice(&(self.depth as u64).to_le_bytes());
        out.extend_from_slice(&(n as u64).to_le_bytes());
        for &i in &self.leaf_indices {
            out.extend_from_slice(&i.to_le_bytes());
        }
        for h in &self.leaf_hashes {
            out.extend_from_slice(h);
        }
        out.extend_from_slice(&(m as u64).to_le_bytes());
        for h in &self.proof_hashes {
            out.extend_from_slice(h);
        }
        out
    }

    /// Deserialize from bytes produced by [`to_bytes`](Self::to_bytes).
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 16 {
            return None;
        }
        let depth = u64::from_le_bytes(bytes[0..8].try_into().ok()?) as usize;
        let n = u64::from_le_bytes(bytes[8..16].try_into().ok()?) as usize;
        let needed = 16 + n * 8 + n * 32 + 8;
        if bytes.len() < needed {
            return None;
        }
        let mut off = 16usize;
        let leaf_indices: Vec<u64> = (0..n)
            .map(|_| {
                let v = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
                off += 8;
                v
            })
            .collect();
        let leaf_hashes: Vec<[u8; 32]> = (0..n)
            .map(|_| {
                let h: [u8; 32] = bytes[off..off + 32].try_into().unwrap();
                off += 32;
                h
            })
            .collect();
        if bytes.len() < off + 8 {
            return None;
        }
        let m = u64::from_le_bytes(bytes[off..off + 8].try_into().ok()?) as usize;
        off += 8;
        if bytes.len() < off + m * 32 {
            return None;
        }
        let proof_hashes: Vec<[u8; 32]> = (0..m)
            .map(|_| {
                let h: [u8; 32] = bytes[off..off + 32].try_into().unwrap();
                off += 32;
                h
            })
            .collect();
        Some(Self { leaf_indices, leaf_hashes, proof_hashes, depth })
    }
}

// ─── MultiNonMembershipProof ──────────────────────────────────────────────────

/// A batch non-membership proof for **multiple empty/deleted slots**.
///
/// Proves that all slots at `indices` are empty (never inserted or deleted)
/// in the tree with the given root.
///
/// # Example
///
/// ```rust
/// use merkle_helix_rs::{MerkleTree, Sha256Hasher};
///
/// let leaves: Vec<Vec<u8>> = (0u32..4).map(|i| i.to_le_bytes().to_vec()).collect();
/// let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
/// tree.insert_batch(&leaves).unwrap();
///
/// // Indices 5, 8, 12 were never inserted.
/// let proof = tree.get_multi_non_membership_proof(&[5, 8, 12]).unwrap();
/// assert!(proof.verify::<Sha256Hasher>(tree.root()));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct MultiNonMembershipProof {
    /// Sorted, deduplicated indices claimed to be absent / empty.
    pub indices: Vec<u64>,
    /// Minimal set of sibling hashes needed to reconstruct the root.
    pub proof_hashes: Vec<[u8; 32]>,
    /// Depth of the tree this proof was generated from.
    pub depth: usize,
}

impl MultiNonMembershipProof {
    /// Verify this multi non-membership proof against `root`.
    ///
    /// Returns `true` iff all slots at `self.indices` are provably empty in
    /// the tree with the given root.
    pub fn verify<H: Hasher>(&self, root: &[u8; 32]) -> bool {
        let leaf_hashes: Vec<[u8; 32]> = vec![[0u8; 32]; self.indices.len()];
        verify_multi_inner::<H>(
            &self.indices,
            &leaf_hashes,
            &self.proof_hashes,
            self.depth,
            root,
        )
    }

    /// Serialize to bytes.
    ///
    /// Layout: `[depth: 8 LE][n: 8 LE][indices: n×8][m: 8 LE][proof_hashes: m×32]`
    pub fn to_bytes(&self) -> Vec<u8> {
        let n = self.indices.len();
        let m = self.proof_hashes.len();
        let mut out = Vec::with_capacity(8 + 8 + n * 8 + 8 + m * 32);
        out.extend_from_slice(&(self.depth as u64).to_le_bytes());
        out.extend_from_slice(&(n as u64).to_le_bytes());
        for &i in &self.indices {
            out.extend_from_slice(&i.to_le_bytes());
        }
        out.extend_from_slice(&(m as u64).to_le_bytes());
        for h in &self.proof_hashes {
            out.extend_from_slice(h);
        }
        out
    }

    /// Deserialize from bytes produced by [`to_bytes`](Self::to_bytes).
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 16 {
            return None;
        }
        let depth = u64::from_le_bytes(bytes[0..8].try_into().ok()?) as usize;
        let n = u64::from_le_bytes(bytes[8..16].try_into().ok()?) as usize;
        let needed = 16 + n * 8 + 8;
        if bytes.len() < needed {
            return None;
        }
        let mut off = 16usize;
        let indices: Vec<u64> = (0..n)
            .map(|_| {
                let v = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
                off += 8;
                v
            })
            .collect();
        let m = u64::from_le_bytes(bytes[off..off + 8].try_into().ok()?) as usize;
        off += 8;
        if bytes.len() < off + m * 32 {
            return None;
        }
        let proof_hashes: Vec<[u8; 32]> = (0..m)
            .map(|_| {
                let h: [u8; 32] = bytes[off..off + 32].try_into().unwrap();
                off += 32;
                h
            })
            .collect();
        Some(Self { indices, proof_hashes, depth })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inclusion_proof_roundtrip() {
        let proof = InclusionProof {
            leaf_index: 42,
            leaf_hash: [0xab; 32],
            siblings: vec![[0x01; 32], [0x02; 32], [0x03; 32]],
        };
        let bytes = proof.to_bytes();
        let decoded = InclusionProof::from_bytes(&bytes).unwrap();
        assert_eq!(proof, decoded);
    }

    #[test]
    fn hash_path_roundtrip() {
        let path = HashPath::new(vec![
            [[0x01; 32], [0x02; 32]],
            [[0x03; 32], [0x04; 32]],
        ]);
        let bytes = path.to_bytes();
        let decoded = HashPath::from_bytes(&bytes).unwrap();
        assert_eq!(path, decoded);
    }

    #[test]
    fn hash_path_from_bytes_rejects_bad_length() {
        assert!(HashPath::from_bytes(&[0u8; 63]).is_none());
        assert!(HashPath::from_bytes(&[0u8; 65]).is_none());
    }

    #[test]
    fn inclusion_proof_from_bytes_rejects_bad_length() {
        assert!(InclusionProof::from_bytes(&[0u8; 39]).is_none());
        assert!(InclusionProof::from_bytes(&[0u8; 41]).is_none()); // 40 + 1 → not multiple of 32
    }
}