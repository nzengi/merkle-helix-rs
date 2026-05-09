# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2024-05-09

### Added

- `MerkleTree<H>` — fixed-depth Compact Sparse Merkle Tree generic over a pluggable `Hasher`
- `insert_batch` — sequential batch leaf insertion
- `insert_one` — single-leaf insertion with O(log n) root update
- `insert_iter` — streaming insertion from any iterator
- `insert_batch_parallel` — Rayon-based parallel leaf hashing (`parallel` feature)
- `update` — in-place leaf update with root recomputation
- `delete` — zero-out a leaf slot; enables non-membership proofs
- `get_value` / `is_deleted` — value retrieval and deletion status
- `get_proof` — inclusion proof generation
- `get_non_membership_proof` — proof for absent or deleted slots
- `get_multi_proof` — batch inclusion proof with shared-subtree deduplication
- `get_multi_non_membership_proof` — batch non-membership proof
- `get_hash_path` — full sibling-pair path from leaf to root
- `InclusionProof`, `NonMembershipProof`, `MultiProof`, `MultiNonMembershipProof`, `HashPath` — serialisable proof types with `to_bytes` / `from_bytes`
- Built-in hashers: `Sha256Hasher` (`sha2` feature), `Blake3Hasher` (`blake3-hasher` feature), `KeccakHasher` (`keccak-hasher` feature)
- Custom `Hasher` trait — implement your own hash function with two methods
- WASM bindings (`wasm` feature)
- 5 runnable examples: `basic`, `batch_and_update`, `non_membership`, `custom_hasher`, `parallel`
- 93 tests (26 unit + 60 integration + 7 doc-tests)
