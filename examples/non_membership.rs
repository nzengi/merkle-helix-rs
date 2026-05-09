//! # Non-membership proofs
//!
//! Demonstrates how to prove that a slot is *empty* — either because it was
//! never inserted, or because it was deleted.
//!
//! Use cases:
//! - Prove a key is absent from a state trie
//! - Prove a transaction slot was revoked
//! - Batch non-membership proofs for multiple absent indices
//!
//! Run with:
//! ```bash
//! cargo run --example non_membership
//! ```

use merkle_helix_rs::{MerkleTree, Sha256Hasher};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut tree = MerkleTree::<Sha256Hasher>::new(8)?;

    // Insert 4 leaves into a tree that can hold 256.
    let leaves: Vec<&[u8]> = vec![b"account:alice", b"account:bob", b"account:carol", b"account:dave"];
    tree.insert_batch(&leaves)?;

    println!("Tree: {} leaves inserted, {} slots empty", tree.leaf_count(), tree.capacity() - tree.leaf_count());
    println!("Root: {}", hex::encode(tree.root()));

    // ── 1. Non-membership proof for a slot that was never inserted ────────────
    let absent_index = 99u64; // well beyond leaf_count
    let nm_proof = tree.get_non_membership_proof(absent_index)?;
    let valid = nm_proof.verify::<Sha256Hasher>(tree.root());
    println!("\nNon-membership proof for index {absent_index} (never inserted)");
    println!("  valid : {valid}");
    assert!(valid);

    // Serialise and round-trip the proof
    let bytes = nm_proof.to_bytes();
    let decoded = merkle_helix_rs::NonMembershipProof::from_bytes(&bytes)
        .ok_or("failed to decode NonMembershipProof")?;
    assert!(decoded.verify::<Sha256Hasher>(tree.root()));
    println!("  round-trip ({} bytes): ok", bytes.len());

    // ── 2. Delete a leaf, then prove non-membership ───────────────────────────
    let deleted_index = 1u64; // "account:bob"
    tree.delete(deleted_index)?;
    println!("\nDeleted leaf {deleted_index} (account:bob)");
    println!("Root after delete: {}", hex::encode(tree.root()));

    let nm_after_delete = tree.get_non_membership_proof(deleted_index)?;
    let valid2 = nm_after_delete.verify::<Sha256Hasher>(tree.root());
    println!("Non-membership proof for deleted index {deleted_index}");
    println!("  valid : {valid2}");
    assert!(valid2);

    // ── 3. Inclusion proof for a present leaf is still valid ──────────────────
    let present_proof = tree.get_proof(0)?;
    assert!(present_proof.verify::<Sha256Hasher>(tree.root()));
    println!("\nInclusion proof for index 0 (still present): valid");

    // ── 4. Batch non-membership proof ─────────────────────────────────────────
    // Indices 1 (deleted), 10, 20, 50 are all absent.
    let absent_indices = vec![1u64, 10, 20, 50];
    let multi_nm = tree.get_multi_non_membership_proof(&absent_indices)?;
    let valid3 = multi_nm.verify::<Sha256Hasher>(tree.root());
    println!("\nBatch non-membership proof for indices {:?}", absent_indices);
    println!("  valid : {valid3}");
    assert!(valid3);

    let multi_bytes = multi_nm.to_bytes();
    let decoded_multi = merkle_helix_rs::MultiNonMembershipProof::from_bytes(&multi_bytes)
        .ok_or("failed to decode MultiNonMembershipProof")?;
    assert!(decoded_multi.verify::<Sha256Hasher>(tree.root()));
    println!("  round-trip ({} bytes): ok", multi_bytes.len());

    println!("\nAll checks passed.");
    Ok(())
}