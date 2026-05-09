//! Pluggable leaf storage. The default is `VecStore` (two Vecs in memory).
//! Swap it out by implementing `LeafStore` — e.g. for RocksDB or SQLite.

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    Full,
    OutOfBounds(u64),
    Backend(String),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StoreError::Full => write!(f, "store is full"),
            StoreError::OutOfBounds(i) => write!(f, "index {i} out of bounds"),
            StoreError::Backend(msg) => write!(f, "backend: {msg}"),
        }
    }
}

impl std::error::Error for StoreError {}

/// Trait backends must implement. Reads are infallible (return Option),
/// writes return StoreError so backends can propagate I/O failures.
pub trait LeafStore {
    fn len(&self) -> u64;

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    // None means index is out of range
    fn get_hash(&self, index: u64) -> Option<[u8; 32]>;

    // None outer = OOB, Some(None) = deleted slot, Some(Some(_)) = live leaf
    fn get_value(&self, index: u64) -> Option<Option<Vec<u8>>>;

    fn push(&mut self, hash: [u8; 32], value: Option<Vec<u8>>) -> Result<(), StoreError>;
    fn set_hash(&mut self, index: u64, hash: [u8; 32]) -> Result<(), StoreError>;
    fn set_value(&mut self, index: u64, value: Option<Vec<u8>>) -> Result<(), StoreError>;
}

/// Default in-memory backend. Nothing fancy, just two Vecs.
#[derive(Debug, Default, Clone)]
pub struct VecStore {
    pub(crate) hashes: Vec<[u8; 32]>,
    pub(crate) values: Vec<Option<Vec<u8>>>,
}

impl VecStore {
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            hashes: Vec::with_capacity(cap),
            values: Vec::with_capacity(cap),
        }
    }
}

impl LeafStore for VecStore {
    #[inline]
    fn len(&self) -> u64 {
        self.hashes.len() as u64
    }

    #[inline]
    fn get_hash(&self, index: u64) -> Option<[u8; 32]> {
        self.hashes.get(index as usize).copied()
    }

    #[inline]
    fn get_value(&self, index: u64) -> Option<Option<Vec<u8>>> {
        self.values.get(index as usize).cloned()
    }

    fn push(&mut self, hash: [u8; 32], value: Option<Vec<u8>>) -> Result<(), StoreError> {
        self.hashes.push(hash);
        self.values.push(value);
        Ok(())
    }

    fn set_hash(&mut self, index: u64, hash: [u8; 32]) -> Result<(), StoreError> {
        let slot = self.hashes.get_mut(index as usize)
            .ok_or(StoreError::OutOfBounds(index))?;
        *slot = hash;
        Ok(())
    }

    fn set_value(&mut self, index: u64, value: Option<Vec<u8>>) -> Result<(), StoreError> {
        let slot = self.values.get_mut(index as usize)
            .ok_or(StoreError::OutOfBounds(index))?;
        *slot = value;
        Ok(())
    }
}