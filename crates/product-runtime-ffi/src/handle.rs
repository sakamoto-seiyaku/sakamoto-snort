use product_core::{ErrorCode, ProductBytes, ProductCore, ProductError};
use std::sync::{Arc, Mutex, MutexGuard};

/// Opaque owner exposed by the Product Core C facade.
///
/// The pointer is deliberately the only thing crossing the native boundary;
/// ProductCore and its generated-VAPI session remain Rust-owned behind
/// `Arc<Mutex<ProductCore>>` so the Android control server can share access
/// through its lock-protected active session slot with zero raw-pointer sharing.
#[repr(C)]
pub struct ProductCoreHandle {
    pub(super) core: Arc<Mutex<ProductCore>>,
    pub(super) generation: u64,
}

impl ProductCoreHandle {
    pub(super) fn lock_for_generation(
        &self,
        generation: u64,
    ) -> Result<MutexGuard<'_, ProductCore>, ErrorCode> {
        if self.generation != generation {
            return Err(ErrorCode::StaleHandle);
        }
        let guard = self.core.lock().map_err(|_| ErrorCode::InternalError)?;
        if guard.generation() != generation {
            return Err(ErrorCode::StaleHandle);
        }
        Ok(guard)
    }
}

pub(super) fn socket_path(bytes: ProductBytes) -> Result<String, ProductError> {
    if bytes.data.is_null() || bytes.length == 0 {
        return Err(ProductError::PathContainsNul);
    }
    let bytes = unsafe { std::slice::from_raw_parts(bytes.data, bytes.length as usize) };
    if bytes.contains(&0) {
        return Err(ProductError::PathContainsNul);
    }
    let value = std::str::from_utf8(bytes).map_err(|_| ProductError::PathContainsNul)?;
    Ok(value.to_owned())
}
