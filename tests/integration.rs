//! Integration tests for merkle-helix-rs.

use merkle_helix_rs::{
    InclusionProof, MerkleTree, MultiNonMembershipProof, MultiProof, NonMembershipProof,
    Sha256Hasher,
};

fn ts_value(i: u32) -> Vec<u8> {
    let mut v = vec![0u8; 64];
    v[0..4].copy_from_slice(&i.to_le_bytes());
    v
}

fn ts_values(n: usize) -> Vec<Vec<u8>> {
    (0..n as u32).map(ts_value).collect()
}

// ── Root correctness ──────────────────────────────────────────────────────────

#[test]
fn empty_tree_root_depth_32() {
    let tree = MerkleTree::<Sha256Hasher>::new(32).unwrap();
    assert_eq!(
        hex::encode(tree.root()),
        "c6f67e02e6e4e1bdefb994c6098953f34636ba2b6ca20a4721d2b26a886722ff"
    );
}

#[test]
fn single_batch_4_leaves_depth_2() {
    let vals = ts_values(4);
    let mut tree = MerkleTree::<Sha256Hasher>::new(2).unwrap();
    tree.insert_batch(&vals).unwrap();
    assert_eq!(
        hex::encode(tree.root()),
        "e645e6b5445483a358c4d15c1923c616a0e6884906b05c196d341ece93b2de42"
    );
}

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

// ── Proof verification ────────────────────────────────────────────────────────

#[test]
fn proof_verify_every_leaf_depth_4() {
    let vals = ts_values(16);
    let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
    tree.insert_batch(&vals).unwrap();
    for i in 0..16u64 {
        let proof = tree.get_proof(i).unwrap();
        assert!(tree.verify_proof(&proof), "proof failed for leaf {i}");
    }
}

#[test]
fn proof_roundtrip_bytes() {
    let vals = ts_values(16);
    let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
    tree.insert_batch(&vals).unwrap();
    let proof = tree.get_proof(7).unwrap();
    let bytes = proof.to_bytes();
    let decoded = InclusionProof::from_bytes(&bytes).unwrap();
    assert_eq!(proof, decoded);
    assert!(decoded.verify::<Sha256Hasher>(tree.root()));
}

#[test]
fn tampered_proof_fails_verification() {
    let vals = ts_values(16);
    let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
    tree.insert_batch(&vals).unwrap();
    let mut proof = tree.get_proof(3).unwrap();
    // Flip a byte in the first sibling.
    proof.siblings[0][0] ^= 0xff;
    assert!(!tree.verify_proof(&proof));
}

// ── Update ────────────────────────────────────────────────────────────────────

#[test]
fn update_and_verify_all_proofs() {
    let vals = ts_values(8);
    let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
    tree.insert_batch(&vals).unwrap();
    tree.update(3, b"new_value").unwrap();
    for i in 0..8u64 {
        let proof = tree.get_proof(i).unwrap();
        assert!(tree.verify_proof(&proof), "proof failed for leaf {i} after update");
    }
}

// ── Hash path ─────────────────────────────────────────────────────────────────

#[test]
fn hash_path_roundtrip_bytes() {
    let vals = ts_values(4);
    let mut tree = MerkleTree::<Sha256Hasher>::new(2).unwrap();
    tree.insert_batch(&vals).unwrap();
    let path = tree.get_hash_path(1).unwrap();
    let bytes = path.to_bytes();
    let decoded = merkle_helix_rs::HashPath::from_bytes(&bytes).unwrap();
    assert_eq!(path, decoded);
}

// ── Error cases ───────────────────────────────────────────────────────────────

#[test]
fn empty_batch_error() {
    let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
    let empty: &[&[u8]] = &[];
    assert!(tree.insert_batch(empty).is_err());
}

#[test]
fn tree_full_error() {
    let mut tree = MerkleTree::<Sha256Hasher>::new(2).unwrap();
    let vals = ts_values(4);
    tree.insert_batch(&vals).unwrap();
    assert!(tree.insert_batch(&[b"overflow"]).is_err());
}

#[test]
fn proof_out_of_bounds_error() {
    let vals = ts_values(4);
    let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
    tree.insert_batch(&vals).unwrap();
    assert!(tree.get_proof(4).is_err());
}

#[test]
fn update_out_of_bounds_error() {
    let vals = ts_values(4);
    let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
    tree.insert_batch(&vals).unwrap();
    assert!(tree.update(99, b"x").is_err());
}

#[test]
fn invalid_depth_zero_error() {
    assert!(MerkleTree::<Sha256Hasher>::new(0).is_err());
}

#[test]
fn invalid_depth_64_error() {
    assert!(MerkleTree::<Sha256Hasher>::new(64).is_err());
}

// ── Delete ────────────────────────────────────────────────────────────────────

#[test]
fn delete_changes_root() {
    let vals = ts_values(4);
    let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
    tree.insert_batch(&vals).unwrap();
    let root_before = *tree.root();
    tree.delete(2).unwrap();
    assert_ne!(tree.root(), &root_before);
}

#[test]
fn delete_out_of_bounds_error() {
    let vals = ts_values(4);
    let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
    tree.insert_batch(&vals).unwrap();
    assert!(tree.delete(4).is_err());
}

#[test]
fn delete_marks_leaf_as_deleted() {
    let vals = ts_values(4);
    let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
    tree.insert_batch(&vals).unwrap();
    assert!(!tree.is_deleted(2));
    tree.delete(2).unwrap();
    assert!(tree.is_deleted(2));
}

#[test]
fn delete_then_inclusion_proof_still_valid_for_other_leaves() {
    let vals = ts_values(4);
    let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
    tree.insert_batch(&vals).unwrap();
    tree.delete(1).unwrap();
    // Leaves 0, 2, 3 are still present and their proofs must verify.
    for i in [0u64, 2, 3] {
        let proof = tree.get_proof(i).unwrap();
        assert!(tree.verify_proof(&proof), "proof failed for leaf {i}");
    }
}

// ── get_value ─────────────────────────────────────────────────────────────────

#[test]
fn get_value_returns_original_data() {
    let vals = ts_values(4);
    let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
    tree.insert_batch(&vals).unwrap();
    assert_eq!(tree.get_value(0).unwrap(), vals[0].as_slice());
    assert_eq!(tree.get_value(3).unwrap(), vals[3].as_slice());
}

#[test]
fn get_value_after_update_returns_new_data() {
    let vals = ts_values(4);
    let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
    tree.insert_batch(&vals).unwrap();
    tree.update(1, b"updated").unwrap();
    assert_eq!(tree.get_value(1).unwrap(), b"updated");
}

#[test]
fn get_value_after_delete_returns_error() {
    let vals = ts_values(4);
    let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
    tree.insert_batch(&vals).unwrap();
    tree.delete(2).unwrap();
    assert!(tree.get_value(2).is_err());
}

#[test]
fn get_value_out_of_bounds_returns_error() {
    let vals = ts_values(4);
    let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
    tree.insert_batch(&vals).unwrap();
    assert!(tree.get_value(99).is_err());
}

// ── Non-membership proof ──────────────────────────────────────────────────────

#[test]
fn non_membership_proof_for_absent_index() {
    let vals = ts_values(4);
    let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
    tree.insert_batch(&vals).unwrap();
    // Index 10 was never inserted.
    let proof = tree.get_non_membership_proof(10).unwrap();
    assert!(proof.verify::<Sha256Hasher>(tree.root()));
}

#[test]
fn non_membership_proof_for_deleted_leaf() {
    let vals = ts_values(4);
    let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
    tree.insert_batch(&vals).unwrap();
    tree.delete(1).unwrap();
    let proof = tree.get_non_membership_proof(1).unwrap();
    assert!(proof.verify::<Sha256Hasher>(tree.root()));
}

#[test]
fn non_membership_proof_for_present_leaf_returns_error() {
    let vals = ts_values(4);
    let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
    tree.insert_batch(&vals).unwrap();
    assert!(tree.get_non_membership_proof(0).is_err());
}

#[test]
fn non_membership_proof_roundtrip_bytes() {
    let vals = ts_values(4);
    let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
    tree.insert_batch(&vals).unwrap();
    let proof = tree.get_non_membership_proof(7).unwrap();
    let bytes = proof.to_bytes();
    let decoded = NonMembershipProof::from_bytes(&bytes).unwrap();
    assert_eq!(proof, decoded);
    assert!(decoded.verify::<Sha256Hasher>(tree.root()));
}

#[test]
fn non_membership_proof_fails_for_wrong_root() {
    let vals = ts_values(4);
    let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
    tree.insert_batch(&vals).unwrap();
    let proof = tree.get_non_membership_proof(7).unwrap();
    // Insert more leaves to change the root.
    tree.insert_batch(&ts_values(4)).unwrap();
    // Proof was generated against the old root — must fail against new root.
    assert!(!proof.verify::<Sha256Hasher>(tree.root()));
}

// ── Multi-proof ───────────────────────────────────────────────────────────────

#[test]
fn multi_proof_all_leaves_depth_4() {
    let vals = ts_values(16);
    let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
    tree.insert_batch(&vals).unwrap();
    let proof = tree.get_multi_proof(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]).unwrap();
    assert!(proof.verify::<Sha256Hasher>(tree.root()));
}

#[test]
fn multi_proof_single_leaf_matches_inclusion_proof() {
    let vals = ts_values(16);
    let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
    tree.insert_batch(&vals).unwrap();
    // A multi-proof for one leaf must produce the same root as a single InclusionProof.
    let mp = tree.get_multi_proof(&[5]).unwrap();
    assert!(mp.verify::<Sha256Hasher>(tree.root()));
    let sp = tree.get_proof(5).unwrap();
    assert!(sp.verify::<Sha256Hasher>(tree.root()));
}

#[test]
fn multi_proof_shared_subtree_has_fewer_hashes() {
    // Leaves 0 and 1 share a parent — their multi-proof needs fewer siblings
    // than two independent single proofs.
    let vals = ts_values(16);
    let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
    tree.insert_batch(&vals).unwrap();
    let mp = tree.get_multi_proof(&[0, 1]).unwrap();
    let sp0 = tree.get_proof(0).unwrap();
    // Single proof has `depth` siblings; multi-proof for siblings has depth-1.
    assert!(mp.proof_hashes.len() < sp0.siblings.len() * 2);
    assert!(mp.verify::<Sha256Hasher>(tree.root()));
}

#[test]
fn multi_proof_duplicate_indices_deduplicated() {
    let vals = ts_values(8);
    let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
    tree.insert_batch(&vals).unwrap();
    let mp = tree.get_multi_proof(&[3, 3, 3]).unwrap();
    assert_eq!(mp.leaf_indices, vec![3]);
    assert!(mp.verify::<Sha256Hasher>(tree.root()));
}

#[test]
fn multi_proof_tampered_leaf_hash_fails() {
    let vals = ts_values(8);
    let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
    tree.insert_batch(&vals).unwrap();
    let mut mp = tree.get_multi_proof(&[2, 5]).unwrap();
    mp.leaf_hashes[0][0] ^= 0xff;
    assert!(!mp.verify::<Sha256Hasher>(tree.root()));
}

#[test]
fn multi_proof_tampered_proof_hash_fails() {
    let vals = ts_values(8);
    let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
    tree.insert_batch(&vals).unwrap();
    let mut mp = tree.get_multi_proof(&[2, 5]).unwrap();
    mp.proof_hashes[0][0] ^= 0xff;
    assert!(!mp.verify::<Sha256Hasher>(tree.root()));
}

#[test]
fn multi_proof_roundtrip_bytes() {
    let vals = ts_values(16);
    let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
    tree.insert_batch(&vals).unwrap();
    let mp = tree.get_multi_proof(&[1, 4, 9, 14]).unwrap();
    let bytes = mp.to_bytes();
    let decoded = MultiProof::from_bytes(&bytes).unwrap();
    assert_eq!(mp, decoded);
    assert!(decoded.verify::<Sha256Hasher>(tree.root()));
}

#[test]
fn multi_proof_out_of_bounds_error() {
    let vals = ts_values(4);
    let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
    tree.insert_batch(&vals).unwrap();
    assert!(tree.get_multi_proof(&[0, 99]).is_err());
}

#[test]
fn multi_proof_empty_indices_error() {
    let vals = ts_values(4);
    let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
    tree.insert_batch(&vals).unwrap();
    assert!(tree.get_multi_proof(&[]).is_err());
}

// ── Multi non-membership proof ────────────────────────────────────────────────

#[test]
fn multi_non_membership_proof_absent_indices() {
    let vals = ts_values(4);
    let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
    tree.insert_batch(&vals).unwrap();
    let proof = tree.get_multi_non_membership_proof(&[5, 8, 12]).unwrap();
    assert!(proof.verify::<Sha256Hasher>(tree.root()));
}

#[test]
fn multi_non_membership_proof_deleted_leaves() {
    let vals = ts_values(8);
    let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
    tree.insert_batch(&vals).unwrap();
    tree.delete(2).unwrap();
    tree.delete(5).unwrap();
    let proof = tree.get_multi_non_membership_proof(&[2, 5]).unwrap();
    assert!(proof.verify::<Sha256Hasher>(tree.root()));
}

#[test]
fn multi_non_membership_proof_present_leaf_returns_error() {
    let vals = ts_values(4);
    let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
    tree.insert_batch(&vals).unwrap();
    assert!(tree.get_multi_non_membership_proof(&[0, 8]).is_err());
}

#[test]
fn multi_non_membership_proof_roundtrip_bytes() {
    let vals = ts_values(4);
    let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
    tree.insert_batch(&vals).unwrap();
    let proof = tree.get_multi_non_membership_proof(&[5, 9, 13]).unwrap();
    let bytes = proof.to_bytes();
    let decoded = MultiNonMembershipProof::from_bytes(&bytes).unwrap();
    assert_eq!(proof, decoded);
    assert!(decoded.verify::<Sha256Hasher>(tree.root()));
}

#[test]
fn multi_non_membership_proof_fails_for_wrong_root() {
    let vals = ts_values(4);
    let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
    tree.insert_batch(&vals).unwrap();
    let proof = tree.get_multi_non_membership_proof(&[5, 9]).unwrap();
    tree.insert_batch(&ts_values(4)).unwrap();
    assert!(!proof.verify::<Sha256Hasher>(tree.root()));
}

// ── Parallel ──────────────────────────────────────────────────────────────────

#[cfg(feature = "parallel")]
#[test]
fn parallel_matches_sequential_1024() {
    let vals = ts_values(1024);
    let mut seq = MerkleTree::<Sha256Hasher>::new(32).unwrap();
    seq.insert_batch(&vals).unwrap();
    let mut par = MerkleTree::<Sha256Hasher>::new(32).unwrap();
    par.insert_batch_parallel(&vals).unwrap();
    assert_eq!(seq.root(), par.root());
}

// ── Property-based tests (proptest) ──────────────────────────────────────────

#[cfg(test)]
mod property_tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        /// For any batch of 1–16 leaves, every leaf's inclusion proof must verify.
        #[test]
        fn prop_all_inclusion_proofs_valid(
            raw_leaves in prop::collection::vec(
                prop::collection::vec(any::<u8>(), 1..64usize),
                1usize..=16,
            )
        ) {
            let mut tree = MerkleTree::<Sha256Hasher>::new(8).unwrap();
            tree.insert_batch(&raw_leaves).unwrap();
            for i in 0..raw_leaves.len() as u64 {
                let proof = tree.get_proof(i).unwrap();
                prop_assert!(proof.verify::<Sha256Hasher>(tree.root()));
            }
        }

        /// After updating a leaf, its new proof must verify and the old proof must not.
        #[test]
        fn prop_update_invalidates_old_proof(
            raw_leaves in prop::collection::vec(
                prop::collection::vec(any::<u8>(), 1..32usize),
                2usize..=8,
            ),
            new_val in prop::collection::vec(any::<u8>(), 1..32usize),
        ) {
            let mut tree = MerkleTree::<Sha256Hasher>::new(8).unwrap();
            tree.insert_batch(&raw_leaves).unwrap();
            let old_proof = tree.get_proof(0).unwrap();
            tree.update(0, &new_val).unwrap();
            let new_proof = tree.get_proof(0).unwrap();
            // New proof must verify.
            prop_assert!(new_proof.verify::<Sha256Hasher>(tree.root()));
            // Old proof must NOT verify against the new root (unless value unchanged).
            if new_val != raw_leaves[0] {
                prop_assert!(!old_proof.verify::<Sha256Hasher>(tree.root()));
            }
        }

        /// After deleting a leaf, its non-membership proof must verify.
        #[test]
        fn prop_delete_non_membership_proof_valid(
            raw_leaves in prop::collection::vec(
                prop::collection::vec(any::<u8>(), 1..32usize),
                2usize..=8,
            ),
        ) {
            let mut tree = MerkleTree::<Sha256Hasher>::new(8).unwrap();
            tree.insert_batch(&raw_leaves).unwrap();
            tree.delete(0).unwrap();
            let proof = tree.get_non_membership_proof(0).unwrap();
            prop_assert!(proof.verify::<Sha256Hasher>(tree.root()));
        }

        /// get_value must return the original inserted data.
        #[test]
        fn prop_get_value_matches_inserted(
            raw_leaves in prop::collection::vec(
                prop::collection::vec(any::<u8>(), 1..32usize),
                1usize..=8,
            ),
        ) {
            let mut tree = MerkleTree::<Sha256Hasher>::new(8).unwrap();
            tree.insert_batch(&raw_leaves).unwrap();
            for (i, leaf) in raw_leaves.iter().enumerate() {
                prop_assert_eq!(tree.get_value(i as u64).unwrap(), leaf.as_slice());
            }
        }
    }
}

// streaming insert

#[cfg(feature = "sha2")]
#[test]
fn insert_one_matches_batch() {
    let vals: Vec<Vec<u8>> = (0u32..8).map(|i| i.to_le_bytes().to_vec()).collect();

    let mut batch_tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
    batch_tree.insert_batch(&vals).unwrap();

    let mut stream_tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
    for v in &vals {
        stream_tree.insert_one(v).unwrap();
    }

    assert_eq!(batch_tree.root(), stream_tree.root());
}

#[cfg(feature = "sha2")]
#[test]
fn insert_one_root_valid_after_each_insert() {
    let mut tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
    for i in 0u32..8 {
        let v = i.to_le_bytes().to_vec();
        let root = tree.insert_one(&v).unwrap();
        // Root returned by insert_one must match tree.root()
        assert_eq!(&root, tree.root());
        // Every previously inserted leaf must have a valid proof
        for j in 0..=i {
            let proof = tree.get_proof(j as u64).unwrap();
            assert!(proof.verify::<Sha256Hasher>(tree.root()), "proof failed after insert {i}, checking leaf {j}");
        }
    }
}

#[cfg(feature = "sha2")]
#[test]
fn insert_one_tree_full_error() {
    let mut tree = MerkleTree::<Sha256Hasher>::new(2).unwrap(); // capacity = 4
    for i in 0u32..4 {
        tree.insert_one(i.to_le_bytes()).unwrap();
    }
    assert!(tree.insert_one(b"overflow").is_err());
}

#[cfg(feature = "sha2")]
#[test]
fn insert_iter_matches_batch() {
    let vals: Vec<Vec<u8>> = (0u32..16).map(|i| i.to_le_bytes().to_vec()).collect();

    let mut batch_tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
    batch_tree.insert_batch(&vals).unwrap();

    let mut iter_tree = MerkleTree::<Sha256Hasher>::new(4).unwrap();
    iter_tree.insert_iter(vals.iter()).unwrap();

    assert_eq!(batch_tree.root(), iter_tree.root());
}

#[cfg(feature = "sha2")]
#[test]
fn insert_iter_stops_on_full() {
    let mut tree = MerkleTree::<Sha256Hasher>::new(2).unwrap(); // capacity = 4
    let vals: Vec<Vec<u8>> = (0u32..10).map(|i| i.to_le_bytes().to_vec()).collect();
    let result = tree.insert_iter(vals.iter());
    assert!(result.is_err());
    // 4 leaves were inserted before the error
    assert_eq!(tree.leaf_count(), 4);
}

// storage backend

#[cfg(feature = "sha2")]
mod storage_tests {
    use merkle_helix_rs::storage::{LeafStore, StoreError};

    /// A minimal custom store that caps at `cap` leaves.
    struct BoundedStore {
        hashes: Vec<[u8; 32]>,
        values: Vec<Option<Vec<u8>>>,
        cap: usize,
    }

    impl BoundedStore {
        fn new(cap: usize) -> Self {
            Self { hashes: Vec::new(), values: Vec::new(), cap }
        }
    }

    impl LeafStore for BoundedStore {
        fn len(&self) -> u64 { self.hashes.len() as u64 }
        fn get_hash(&self, i: u64) -> Option<[u8; 32]> { self.hashes.get(i as usize).copied() }
        fn get_value(&self, i: u64) -> Option<Option<Vec<u8>>> { self.values.get(i as usize).cloned() }
        fn push(&mut self, hash: [u8; 32], value: Option<Vec<u8>>) -> Result<(), StoreError> {
            if self.hashes.len() >= self.cap { return Err(StoreError::Full); }
            self.hashes.push(hash);
            self.values.push(value);
            Ok(())
        }
        fn set_hash(&mut self, i: u64, hash: [u8; 32]) -> Result<(), StoreError> {
            *self.hashes.get_mut(i as usize).ok_or(StoreError::OutOfBounds(i))? = hash;
            Ok(())
        }
        fn set_value(&mut self, i: u64, v: Option<Vec<u8>>) -> Result<(), StoreError> {
            *self.values.get_mut(i as usize).ok_or(StoreError::OutOfBounds(i))? = v;
            Ok(())
        }
    }

    #[test]
    fn vec_store_len_and_get() {
        use merkle_helix_rs::storage::VecStore;
        let mut s = VecStore::default();
        assert_eq!(s.len(), 0);
        assert!(s.is_empty());
        s.push([1u8; 32], Some(b"hello".to_vec())).unwrap();
        assert_eq!(s.len(), 1);
        assert_eq!(s.get_hash(0), Some([1u8; 32]));
        assert_eq!(s.get_value(0), Some(Some(b"hello".to_vec())));
        assert_eq!(s.get_hash(1), None);
        assert_eq!(s.get_value(1), None);
    }

    #[test]
    fn vec_store_set_hash_and_value() {
        use merkle_helix_rs::storage::VecStore;
        let mut s = VecStore::default();
        s.push([0u8; 32], Some(b"a".to_vec())).unwrap();
        s.set_hash(0, [2u8; 32]).unwrap();
        s.set_value(0, None).unwrap();
        assert_eq!(s.get_hash(0), Some([2u8; 32]));
        assert_eq!(s.get_value(0), Some(None));
    }

    #[test]
    fn vec_store_out_of_bounds_errors() {
        use merkle_helix_rs::storage::{StoreError, VecStore};
        let mut s = VecStore::default();
        assert_eq!(s.set_hash(0, [0u8; 32]), Err(StoreError::OutOfBounds(0)));
        assert_eq!(s.set_value(0, None), Err(StoreError::OutOfBounds(0)));
    }

    #[test]
    fn bounded_store_enforces_cap() {
        let mut s = BoundedStore::new(2);
        s.push([0u8; 32], None).unwrap();
        s.push([1u8; 32], None).unwrap();
        assert_eq!(s.push([2u8; 32], None), Err(StoreError::Full));
        assert_eq!(s.len(), 2);
    }

    #[test]
    fn store_error_display() {
        assert_eq!(StoreError::Full.to_string(), "store is full");
        assert_eq!(StoreError::OutOfBounds(7).to_string(), "index 7 out of bounds");
        assert_eq!(StoreError::Backend("io error".into()).to_string(), "backend: io error");
    }
}
