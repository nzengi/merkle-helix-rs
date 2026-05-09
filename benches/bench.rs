//! Criterion benchmarks for merkle-helix-rs.
//!
//! Run with:
//!   cargo bench --manifest-path merkle-helix-rs/Cargo.toml

use criterion::{black_box, criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use merkle_helix_rs::{MerkleTree, Sha256Hasher};

fn make_leaves(n: usize) -> Vec<Vec<u8>> {
    (0..n as u32)
        .map(|i| {
            let mut v = vec![0u8; 64];
            v[0..4].copy_from_slice(&i.to_le_bytes());
            v
        })
        .collect()
}

// ── insert_batch ──────────────────────────────────────────────────────────────

fn bench_insert_batch(c: &mut Criterion) {
    let mut group = c.benchmark_group("insert_batch");
    for n in [64usize, 256, 1024, 4096] {
        let leaves = make_leaves(n);
        group.throughput(Throughput::Elements(n as u64));
        group.bench_with_input(BenchmarkId::from_parameter(n), &leaves, |b, leaves| {
            b.iter(|| {
                let mut tree = MerkleTree::<Sha256Hasher>::new(32).unwrap();
                tree.insert_batch(black_box(leaves)).unwrap();
                black_box(tree.root());
            });
        });
    }
    group.finish();
}

// ── insert_batch_parallel ─────────────────────────────────────────────────────

#[cfg(feature = "parallel")]
fn bench_insert_batch_parallel(c: &mut Criterion) {
    let mut group = c.benchmark_group("insert_batch_parallel");
    for n in [256usize, 1024, 4096, 16384] {
        let leaves = make_leaves(n);
        group.throughput(Throughput::Elements(n as u64));
        group.bench_with_input(BenchmarkId::from_parameter(n), &leaves, |b, leaves| {
            b.iter(|| {
                let mut tree = MerkleTree::<Sha256Hasher>::new(32).unwrap();
                tree.insert_batch_parallel(black_box(leaves)).unwrap();
                black_box(tree.root());
            });
        });
    }
    group.finish();
}

// ── get_proof ─────────────────────────────────────────────────────────────────

fn bench_get_proof(c: &mut Criterion) {
    let mut group = c.benchmark_group("get_proof");
    for n in [64usize, 1024, 4096] {
        let leaves = make_leaves(n);
        let mut tree = MerkleTree::<Sha256Hasher>::new(32).unwrap();
        tree.insert_batch(&leaves).unwrap();
        group.throughput(Throughput::Elements(1));
        group.bench_with_input(BenchmarkId::from_parameter(n), &n, |b, &n| {
            b.iter(|| {
                let proof = tree.get_proof(black_box((n / 2) as u64)).unwrap();
                black_box(proof);
            });
        });
    }
    group.finish();
}

// ── verify_proof ──────────────────────────────────────────────────────────────

fn bench_verify_proof(c: &mut Criterion) {
    let leaves = make_leaves(1024);
    let mut tree = MerkleTree::<Sha256Hasher>::new(32).unwrap();
    tree.insert_batch(&leaves).unwrap();
    let proof = tree.get_proof(512).unwrap();

    c.bench_function("verify_proof/depth32", |b| {
        b.iter(|| {
            let ok = proof.verify::<Sha256Hasher>(black_box(tree.root()));
            black_box(ok);
        });
    });
}

// ── update ────────────────────────────────────────────────────────────────────

fn bench_update(c: &mut Criterion) {
    let leaves = make_leaves(1024);
    let mut tree = MerkleTree::<Sha256Hasher>::new(32).unwrap();
    tree.insert_batch(&leaves).unwrap();

    c.bench_function("update/depth32/1024_leaves", |b| {
        b.iter(|| {
            tree.update(black_box(512u64), black_box(b"updated_value"))
                .unwrap();
            black_box(tree.root());
        });
    });
}

// ── criterion groups ──────────────────────────────────────────────────────────

#[cfg(feature = "parallel")]
criterion_group!(
    benches,
    bench_insert_batch,
    bench_insert_batch_parallel,
    bench_get_proof,
    bench_verify_proof,
    bench_update,
);

#[cfg(not(feature = "parallel"))]
criterion_group!(
    benches,
    bench_insert_batch,
    bench_get_proof,
    bench_verify_proof,
    bench_update,
);

criterion_main!(benches);