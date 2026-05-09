//! # Basic usage
//!
//! This example shows the minimal workflow:
//!
//! 1. Create a tree
//! 2. Insert a batch of leaves
//! 3. Generate an inclusion proof
//! 4. Verify the proof
//! 5. Inspect the root hash and hash path
//!
//! Run with:
//! ```bash
//! cargo run --example basic
//! ```

use merkle_helix_rs::{MerkleTree, Sha256Hasher};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // ── 1. Create a tree of depth 8 (holds up to 2^8 = 256 leaves) ──────────
    let mut tree = MerkleTree::<Sha256Hasher>::new(8)?;

    println!("Empty tree");
    println!("  depth    : {}", tree.depth());
    println!("  capacity : {}", tree.capacity());
    println!("  root     : {}", hex::encode(tree.root()));

    // ── 2. Insert a batch of leaves ──────────────────────────────────────────
    let leaves: Vec<&[u8]> = vec![
        b"alice",
        b"bob",
        b"carol",
        b"dave",
        b"eve",
        b"frank",
        b"grace",
        b"heidi",
    ];

    let root = tree.insert_batch(&leaves)?;
    println!("\nAfter inserting {} leaves", leaves.len());
    println!("  leaf count : {}", tree.leaf_count());
    println!("  root       : {}", hex::encode(root));

    // ── 3. Generate an inclusion proof for leaf 2 ("carol") ─────────────────
    let index = 2u64;
    let proof = tree.get_proof(index)?;

    println!("\nInclusion proof for index {index} ({:?})", leaves[index as usize]);
    println!("  leaf hash  : {}", hex::encode(proof.leaf_hash));
    println!("  siblings   : {} hashes", proof.siblings.len());

    // ── 4. Verify the proof ──────────────────────────────────────────────────
    let valid = proof.verify::<Sha256Hasher>(tree.root());
    println!("  valid      : {valid}");
    assert!(valid, "proof must be valid");

    // Tamper with the proof to show it fails
    let mut bad_proof = proof.clone();
    bad_proof.leaf_hash[0] ^= 0xff;
    assert!(!bad_proof.verify::<Sha256Hasher>(tree.root()), "tampered proof must fail");
    println!("  tampered   : correctly rejected");

    // ── 5. Hash path ─────────────────────────────────────────────────────────
    let path = tree.get_hash_path(index)?;
    println!("\nHash path for index {index}");
    println!("  depth      : {}", path.depth());
    for (i, pair) in path.data.iter().enumerate() {
        println!("  level {:2}   : left={} right={}", i, &hex::encode(pair[0])[..8], &hex::encode(pair[1])[..8]);
    }

    println!("\nAll checks passed.");
    Ok(())
}