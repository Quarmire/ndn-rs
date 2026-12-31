use std::any::{Any, TypeId};
use std::collections::HashMap;

/// A type-erased map keyed by `TypeId`.
///
/// Each concrete type can appear at most once (like a typed slot).
/// Used by `PacketContext::tags` for inter-stage communication and by
/// `StrategyContext::extensions` for cross-layer enrichment data.
pub struct AnyMap(HashMap<TypeId, Box<dyn Any + Send + Sync>>);

impl AnyMap {
    pub fn new() -> Self {
        Self(HashMap::new())
    }

    pub fn insert<T: Any + Send + Sync>(&mut self, val: T) {
        self.0.insert(TypeId::of::<T>(), Box::new(val));
    }

    pub fn get<T: Any + Send + Sync>(&self) -> Option<&T> {
        self.0.get(&TypeId::of::<T>())?.downcast_ref()
    }

    pub fn remove<T: Any + Send + Sync>(&mut self) -> Option<T> {
        self.0
            .remove(&TypeId::of::<T>())
            .and_then(|b| b.downcast().ok())
            .map(|b| *b)
    }
}

impl Default for AnyMap {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_insert_overwrite_coexist_and_remove() {
        let mut m = AnyMap::default();
        assert!(m.get::<u32>().is_none());
        m.insert(1u32);
        m.insert("hello");
        m.insert(2u32);
        assert_eq!(m.get::<u32>(), Some(&2u32));
        assert_eq!(m.get::<&str>(), Some(&"hello"));
        assert!(m.get::<u64>().is_none());
        assert_eq!(m.remove::<u32>(), Some(2u32));
        assert!(m.get::<u32>().is_none());
        assert_eq!(m.get::<&str>(), Some(&"hello"));
    }
}
