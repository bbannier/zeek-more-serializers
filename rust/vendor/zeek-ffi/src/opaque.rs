use std::{
    any::Any,
    ops::{Deref, DerefMut},
    sync::{Arc, LazyLock, Mutex, MutexGuard},
};

use cxx::UniquePtr;
use slotmap::{DefaultKey, Key, KeyData, SlotMap};

use crate::{Error, ffi};

static VALUES: LazyLock<Mutex<SlotMap<DefaultKey, Arc<dyn Any + Send + Sync>>>> =
    LazyLock::new(|| Mutex::new(SlotMap::default()));

pub struct Opaque<T: Send + Sync + 'static> {
    id: u64,
    val: Arc<T>,
}

impl<T: Send + Sync + 'static> Opaque<T> {
    /// # Errors
    /// Returns [`Error::OpaqueStoragePoisoned`] if the global store mutex is poisoned.
    pub fn new(data: T) -> Result<Self, Error> {
        let mut values = values()?;
        let (id, val) = values.insert(data);
        Ok(Opaque { id, val })
    }

    #[must_use]
    pub fn into_valptr(self) -> Option<UniquePtr<ffi::ValPtr>> {
        Some(ffi::make_opaque(Self::name(), self.id))
    }

    #[must_use]
    fn from_id(id: u64) -> Option<Self> {
        let values = values().ok()?;
        let val = values.get::<T>(id)?;
        Some(Opaque { id, val })
    }

    #[must_use]
    pub fn id(&self) -> u64 {
        self.id
    }

    #[must_use]
    pub fn name() -> &'static str {
        let full = std::any::type_name::<T>();
        let without_generics = full.split('<').next().unwrap_or(full);
        without_generics
            .rsplit("::")
            .next()
            .unwrap_or(without_generics)
    }
}

impl<T: Send + Sync + 'static> Deref for Opaque<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.val
    }
}

// Mutating an `Opaque` detaches it from the store. Changes are written back on
// drop. If multiple `Opaque` handles to the same id coexist and more than one
// is mutated, the last one dropped wins and earlier mutations are lost.
impl<T: Send + Sync + Clone + 'static> DerefMut for Opaque<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // Clones `T` only if the `Arc` is shared (refcount > 1), making
        // `self.val` the sole owner. Subsequent calls are free.
        Arc::make_mut(&mut self.val)
    }
}

impl<T: Send + Sync + 'static> Drop for Opaque<T> {
    fn drop(&mut self) {
        // If `deref_mut` was called, `self.val` was detached from the store's
        // `Arc` (`make_mut` cloned into a new allocation). Write the modified
        // value back. We compare raw data pointers to detect whether the store
        // and local `Arc` still share the same allocation. If they do, nothing
        // was mutated and there is nothing to write back.
        let Ok(mut values) = values() else { return };
        let Some(entry) = values.0.get_mut(id_to_key(self.id)) else {
            return;
        };
        let store_ptr = Arc::as_ptr(entry).cast::<u8>();
        let local_ptr = Arc::as_ptr(&self.val).cast::<u8>();
        if store_ptr != local_ptr {
            *entry = Arc::<T>::clone(&self.val);
        }
    }
}

impl<T: Send + Sync + 'static> TryFrom<&ffi::Val> for Opaque<T> {
    type Error = ();

    fn try_from(value: &ffi::Val) -> Result<Self, Self::Error> {
        Self::from_id(ffi::opaque_id(value)).ok_or(())
    }
}

struct Values<'a>(MutexGuard<'a, SlotMap<DefaultKey, Arc<dyn Any + Send + Sync>>>);

impl Values<'_> {
    fn get<T: Send + Sync + 'static>(&self, id: u64) -> Option<Arc<T>> {
        Arc::clone(self.0.get(id_to_key(id))?).downcast().ok()
    }

    fn insert<T: Send + Sync + 'static>(&mut self, data: T) -> (u64, Arc<T>) {
        let val = Arc::new(data);
        let id = self.0.insert(Arc::clone(&val) as _).data().as_ffi();
        (id, val)
    }

    fn remove(&mut self, id: u64) {
        self.0.remove(id_to_key(id));
    }
}

fn values() -> Result<Values<'static>, Error> {
    VALUES
        .lock()
        .map(Values)
        .map_err(|_| Error::OpaqueStoragePoisoned)
}

pub(crate) fn release_handle(id: u64) {
    if let Ok(mut guard) = values() {
        guard.remove(id);
    }
}

fn id_to_key(id: u64) -> DefaultKey {
    KeyData::from_ffi(id).into()
}
