//! WASM bindings. Build with:
//!   wasm-pack build --target web --no-default-features --features wasm

use wasm_bindgen::prelude::*;

use crate::hasher::Sha256Hasher;
use crate::proof::InclusionProof;
use crate::tree::MerkleTree;

fn js_err(e: impl std::fmt::Display) -> JsValue {
    JsValue::from_str(&e.to_string())
}

/// SHA-256 Merkle tree for JS/TS. Depth 1–63, capacity = 2^depth.
#[wasm_bindgen]
pub struct WasmMerkleTree {
    inner: MerkleTree<Sha256Hasher>,
}

#[wasm_bindgen]
impl WasmMerkleTree {
    #[wasm_bindgen(constructor)]
    pub fn new(depth: usize) -> Result<WasmMerkleTree, JsValue> {
        MerkleTree::<Sha256Hasher>::new(depth)
            .map(|inner| WasmMerkleTree { inner })
            .map_err(js_err)
    }

    pub fn root(&self) -> Vec<u8> {
        self.inner.root().to_vec()
    }

    pub fn root_hex(&self) -> String {
        hex::encode(self.inner.root())
    }

    pub fn leaf_count(&self) -> u32 {
        self.inner.leaf_count() as u32
    }

    pub fn depth(&self) -> usize {
        self.inner.depth()
    }

    pub fn capacity(&self) -> u32 {
        self.inner.capacity().min(u32::MAX as u64) as u32
    }

    /// Insert a batch of leaves. `leaves` is a flat Uint8Array; each leaf is
    /// `leaf_size` bytes. Returns the new root as hex.
    pub fn insert_batch(&mut self, leaves: &[u8], leaf_size: usize) -> Result<String, JsValue> {
        if leaf_size == 0 {
            return Err(JsValue::from_str("leaf_size must be > 0"));
        }
        if leaves.len() % leaf_size != 0 {
            return Err(JsValue::from_str("leaves.length must be a multiple of leaf_size"));
        }
        let chunks: Vec<&[u8]> = leaves.chunks(leaf_size).collect();
        self.inner.insert_batch(&chunks).map_err(js_err)?;
        Ok(hex::encode(self.inner.root()))
    }

    pub fn insert_one(&mut self, leaf: &[u8]) -> Result<String, JsValue> {
        self.inner.insert_one(leaf).map_err(js_err)?;
        Ok(hex::encode(self.inner.root()))
    }

    pub fn update(&mut self, index: u32, value: &[u8]) -> Result<String, JsValue> {
        self.inner.update(index as u64, value).map_err(js_err)?;
        Ok(hex::encode(self.inner.root()))
    }

    pub fn delete(&mut self, index: u32) -> Result<String, JsValue> {
        self.inner.delete(index as u64).map_err(js_err)?;
        Ok(hex::encode(self.inner.root()))
    }

    pub fn get_value(&self, index: u32) -> Result<Vec<u8>, JsValue> {
        self.inner.get_value(index as u64)
            .map(|v| v.to_vec())
            .map_err(js_err)
    }

    /// Returns the proof serialised as bytes. Pass to `verify_proof` to check.
    pub fn get_proof(&self, index: u32) -> Result<Vec<u8>, JsValue> {
        self.inner.get_proof(index as u64)
            .map(|p| p.to_bytes())
            .map_err(js_err)
    }

    pub fn verify_proof(&self, proof_bytes: &[u8]) -> Result<bool, JsValue> {
        let proof = InclusionProof::from_bytes(proof_bytes)
            .ok_or_else(|| JsValue::from_str("invalid proof bytes"))?;
        Ok(self.inner.verify_proof(&proof))
    }

    /// Returns empty string if index is out of range.
    pub fn get_leaf_hash_hex(&self, index: u32) -> String {
        self.inner.get_leaf_hash(index as u64)
            .map(hex::encode)
            .unwrap_or_default()
    }
}