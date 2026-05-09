# merkle-helix-rs

A high-performance, parallel, pluggable-hasher **Compact Sparse Merkle Tree** (CSMT) library for Rust.

---

## Features

| Feature | Default | Description |
|---|---|---|
| `sha2` | ✓ | SHA-256 hasher — compatible with the TypeScript implementation |
| `parallel` | ✓ | Rayon-based parallel leaf hashing |
| `blake3-hasher` | | Blake3 hasher — faster on modern hardware |
| `keccak-hasher` | | Keccak-256 hasher — EVM-compatible roots |
| `serde` | | Serde serialisation for `InclusionProof` and `HashPath` |

---

## Quick start

```toml
# Cargo.toml
[dependencies]
merkle-helix-rs = "0.1"
```

```rust
use merkle_helix_rs::{MerkleTree, Sha256Hasher};

// Create a tree of depth 32 (supports up to 2^32 leaves).
let mut tree = MerkleTree::<Sha256Hasher>::new(32)?;

// Batch-insert leaves.
let leaves: Vec<Vec<u8>> = (0u32..1024).map(|i| i.to_le_bytes().to_vec()).collect();
tree.insert_batch(&leaves)?;

// Generate and verify an inclusion proof.
let proof = tree.get_proof(42)?;
assert!(proof.verify::<Sha256Hasher>(tree.root()));

// Update a leaf.
tree.update(42, b"new_value")?;

// Get a full hash path (both siblings at every level).
let path = tree.get_hash_path(42)?;
println!("depth: {}", path.depth());
```

---

## Algorithm

The tree is a fixed-depth binary Merkle tree. Empty subtrees are represented by precomputed *zero hashes* rather than materialised nodes, making the structure memory-efficient even for very large depths.

### Zero hashes

```
z[0] = H([0u8;32], [0u8;32])
z[1] = H(z[0], z[0])
z[i] = H(z[i-1], z[i-1])
```

An empty tree of depth `d` has root `z[d-1]`.

### Node computation

A node at `(level, index)` covers leaf positions `[index * 2^level, (index+1) * 2^level)`.

- If the entire range is beyond the current leaf count → return `z[level-1]`
- Otherwise → `H(node(level-1, 2*index), node(level-1, 2*index+1))`

Results are cached in a `HashMap` so that subsequent insertions only recompute the O(log n) path from the new leaves to the root.

---

## Custom hasher

Implement the `Hasher` trait to plug in any hash function:

```rust
use merkle_helix_rs::{Hasher, MerkleTree};

#[derive(Clone)]
struct MyHasher;

impl Hasher for MyHasher {
    fn hash_leaf(data: &[u8]) -> [u8; 32] {
        // your leaf hashing logic
        todo!()
    }

    fn hash_nodes(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
        // your node hashing logic
        todo!()
    }
}

let mut tree = MerkleTree::<MyHasher>::new(32).unwrap();
```

---

## Parallel insertion

When the `parallel` feature is enabled (default), leaf hashing can be parallelised across Rayon's thread pool:

```rust
use merkle_helix_rs::{MerkleTree, Sha256Hasher};

let mut tree = MerkleTree::<Sha256Hasher>::new(32).unwrap();
let leaves: Vec<Vec<u8>> = (0u32..16384).map(|i| i.to_le_bytes().to_vec()).collect();

// Parallel hashing — recommended for batches of 256+ leaves.
tree.insert_batch_parallel(&leaves).unwrap();
```

---

## Proof serialisation

`InclusionProof` and `HashPath` can be serialised to compact byte buffers:

```rust
// Compact binary format
let bytes = proof.to_bytes();
let decoded = merkle_helix_rs::InclusionProof::from_bytes(&bytes).unwrap();
assert!(decoded.verify::<Sha256Hasher>(tree.root()));

// JSON (requires the `serde` feature)
// let json = serde_json::to_string(&proof).unwrap();
```

---

## TypeScript compatibility

Root hashes produced by this library match the TypeScript reference implementation exactly when using `Sha256Hasher` and the same leaf data.

| Scenario | Expected root |
|---|---|
| Empty tree, depth 32 | `c6f67e02…886722ff` |
| 4 leaves (64-byte, LE u32), depth 2 | `e645e6b5…b2de42` |
| 8 leaves, depth 4 (two balanced batches) | `06866916…d5b3a` |
| 1024 leaves, depth 32 | `26996bfc…238db0` |

---

## Running tests

```bash
cd merkle-helix-rs
cargo test
```

## Running benchmarks

```bash
cd merkle-helix-rs
cargo bench
# HTML report: target/criterion/report/index.html
```

---

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.