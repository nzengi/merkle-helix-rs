//! # Batch insertion, update, and delete
//!
//! Demonstrates:
//! - Inserting leaves in multiple batches
//! - Updating an existing leaf (root changes)
//! - Deleting a leaf (root changes, proof still valid for other leaves)
//! - Retrieving the stored value with `get_value`
//!
//! Run with:
//! ```bash
//! cargo run --example batch_and_update
//! ```

use merkle_helix_rs::{MerkleTree, Sha256Hasher};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut tree = MerkleTree::<Sha256Hasher>::new(16)?;

    // ── Batch 1 ──────────────────────────────────────────────────────────────
    let batch1: Vec<&[u8]> = vec![b"tx:0001", b"tx:0002", b"tx:0003", b"tx:0004"];
    let root1 = tree.insert_batch(&batch1)?;
    println!("After batch 1 ({} leaves)", batch1.len());
    println!("  root : {}", hex::encode(root1));

    // ── Batch 2 ──────────────────────────────────────────────────────────────
    let batch2: Vec<&[u8]> = vec![b"tx:0005", b"tx:0006", b"tx:0007", b"tx:0008"];
    let root2 = tree.insert_batch(&batch2)?;
    println!("\nAfter batch 2 ({} leaves total)", tree.leaf_count());
    println!("  root : {}", hex::encode(root2));
    assert_ne!(root1, root2, "root must change after new leaves");

    // ── Verify all proofs ─────────────────────────────────────────────────────
    for i in 0..tree.leaf_count() {
        let proof = tree.get_proof(i)?;
        assert!(proof.verify::<Sha256Hasher>(tree.root()), "proof {i} invalid");
    }
    println!("\nAll {} inclusion proofs valid.", tree.leaf_count());

    // ── Update leaf 0 ─────────────────────────────────────────────────────────
    let root_before_update = *tree.root();
    let new_value = b"tx:0001-revised";
    tree.update(0, new_value)?;
    println!("\nUpdated leaf 0 to {:?}", std::str::from_utf8(new_value).unwrap());
    println!("  root before : {}", hex::encode(root_before_update));
    println!("  root after  : {}", hex::encode(tree.root()));
    assert_ne!(tree.root(), &root_before_update, "root must change after update");

    // Proof for the updated leaf must still be valid
    let updated_proof = tree.get_proof(0)?;
    assert!(updated_proof.verify::<Sha256Hasher>(tree.root()));
    println!("  proof for updated leaf: valid");

    // get_value returns the new data
    let stored = tree.get_value(0)?;
    assert_eq!(stored, new_value);
    println!("  get_value(0) = {:?}", std::str::from_utf8(stored).unwrap());

    // ── Delete leaf 3 ─────────────────────────────────────────────────────────
    let root_before_delete = *tree.root();
    tree.delete(3)?;
    println!("\nDeleted leaf 3");
    println!("  root before : {}", hex::encode(root_before_delete));
    println!("  root after  : {}", hex::encode(tree.root()));
    assert_ne!(tree.root(), &root_before_delete, "root must change after delete");
    assert!(tree.is_deleted(3), "leaf 3 should be marked deleted");

    // Proofs for remaining leaves are still valid
    for i in [0u64, 1, 2, 4, 5, 6, 7] {
        let proof = tree.get_proof(i)?;
        assert!(proof.verify::<Sha256Hasher>(tree.root()), "proof {i} invalid after delete");
    }
    println!("  proofs for remaining leaves: all valid");

    println!("\nAll checks passed.");
    Ok(())
}