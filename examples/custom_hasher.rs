//! # Custom hasher
//!
//! Shows how to implement the [`Hasher`] trait with your own hash function.
//!
//! This example uses a simple XOR-based hasher (not cryptographically secure —
//! for illustration only). In production you would plug in any hash function
//! that fits your protocol (e.g. Poseidon, Pedersen, BLAKE2b, …).
//!
//! Run with:
//! ```bash
//! cargo run --example custom_hasher
//! ```

use merkle_helix_rs::{Hasher, MerkleTree};

// ── Custom hasher definition ──────────────────────────────────────────────────

/// A toy hasher that XORs the two 32-byte inputs together.
///
/// **Not cryptographically secure.** Use only for testing or demonstration.
#[derive(Clone)]
struct XorHasher;

impl Hasher for XorHasher {
    fn hash_leaf(data: &[u8]) -> [u8; 32] {
        // Fill a 32-byte buffer with the data, wrapping around if needed.
        let mut out = [0u8; 32];
        for (i, &b) in data.iter().enumerate() {
            out[i % 32] ^= b;
        }
        out
    }

    fn hash_nodes(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = left[i] ^ right[i];
        }
        out
    }
}

// ── Main ──────────────────────────────────────────────────────────────────────

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Build a tree using the custom hasher — the API is identical.
    let mut tree = MerkleTree::<XorHasher>::new(8)?;

    let leaves: Vec<&[u8]> = vec![
        b"leaf-A",
        b"leaf-B",
        b"leaf-C",
        b"leaf-D",
    ];

    let root = tree.insert_batch(&leaves)?;
    println!("Custom XorHasher tree");
    println!("  leaves : {}", tree.leaf_count());
    println!("  root   : {}", hex::encode(root));

    // Inclusion proof works the same way.
    for i in 0..tree.leaf_count() {
        let proof = tree.get_proof(i)?;
        assert!(
            proof.verify::<XorHasher>(tree.root()),
            "proof {i} failed with XorHasher"
        );
    }
    println!("  all {} inclusion proofs valid", tree.leaf_count());

    // Non-membership proof for an absent slot.
    let nm = tree.get_non_membership_proof(200)?;
    assert!(nm.verify::<XorHasher>(tree.root()));
    println!("  non-membership proof for index 200: valid");

    // Update a leaf.
    tree.update(0, b"leaf-A-updated")?;
    let proof_after = tree.get_proof(0)?;
    assert!(proof_after.verify::<XorHasher>(tree.root()));
    println!("  proof after update: valid");

    println!("\nAll checks passed.");
    Ok(())
}