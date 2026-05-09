//! # Parallel batch insertion
//!
//! Demonstrates `insert_batch_parallel` which distributes leaf hashing across
//! Rayon's thread pool. Useful for batches of 256+ leaves where the
//! parallelism overhead pays off.
//!
//! The example also verifies that the parallel root matches the sequential
//! root exactly, and measures wall-clock time for both approaches.
//!
//! Requires the `parallel` feature (enabled by default).
//!
//! Run with:
//! ```bash
//! cargo run --example parallel --release
//! ```

use merkle_helix_rs::{MerkleTree, Sha256Hasher};
use std::time::Instant;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    const N: usize = 8_192;
    const DEPTH: usize = 32;

    // Build the leaf data: each leaf is a 4-byte little-endian index.
    let leaves: Vec<Vec<u8>> = (0u32..N as u32)
        .map(|i| i.to_le_bytes().to_vec())
        .collect();

    // ── Sequential ────────────────────────────────────────────────────────────
    let t0 = Instant::now();
    let mut seq_tree = MerkleTree::<Sha256Hasher>::new(DEPTH)?;
    seq_tree.insert_batch(&leaves)?;
    let seq_elapsed = t0.elapsed();
    let seq_root = *seq_tree.root();

    println!("Sequential  ({N} leaves, depth {DEPTH})");
    println!("  root    : {}", hex::encode(seq_root));
    println!("  elapsed : {:.2?}", seq_elapsed);

    // ── Parallel ──────────────────────────────────────────────────────────────
    let t1 = Instant::now();
    let mut par_tree = MerkleTree::<Sha256Hasher>::new(DEPTH)?;
    par_tree.insert_batch_parallel(&leaves)?;
    let par_elapsed = t1.elapsed();
    let par_root = *par_tree.root();

    println!("\nParallel    ({N} leaves, depth {DEPTH})");
    println!("  root    : {}", hex::encode(par_root));
    println!("  elapsed : {:.2?}", par_elapsed);

    // ── Correctness check ─────────────────────────────────────────────────────
    assert_eq!(seq_root, par_root, "parallel root must match sequential root");
    println!("\nRoots match: sequential == parallel ✓");

    // Spot-check a few proofs on the parallel tree.
    for &idx in &[0u64, 1, 100, 1000, (N as u64) - 1] {
        let proof = par_tree.get_proof(idx)?;
        assert!(
            proof.verify::<Sha256Hasher>(par_tree.root()),
            "proof {idx} invalid on parallel tree"
        );
    }
    println!("Spot-checked 5 inclusion proofs: all valid ✓");

    Ok(())
}