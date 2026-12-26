//! Serialized Product Core sessions and generation lifetime.

use crate::vapi::{
    sakamoto_product_session_connect, sakamoto_product_session_destroy,
    sakamoto_product_session_disconnect, sakamoto_product_session_query,
    sakamoto_product_session_query_diagnostics, ProductSession,
};
use crate::{
    abi_version, api_version, validate_diagnostics_identity, validate_status_identity, Diagnostics,
    ErrorCode, ProductBytes, ProductDiagnostics, ProductError, ProductStatus, Status, ABI_VERSION,
    API_VERSION,
};
use std::collections::BTreeSet;
use std::ffi::CString;
use std::marker::PhantomData;
use std::path::Path;
use std::ptr::NonNull;
use std::sync::{Mutex, OnceLock};

#[derive(Default)]
struct GenerationLedger {
    active: Option<u64>,
    pending: Option<u64>,
    retired: BTreeSet<u64>,
}

impl GenerationLedger {
    fn ensure_available(&self, generation: u64) -> Result<(), ProductError> {
        if let Some(active) = self.active {
            return Err(ProductError::GenerationActive { generation: active });
        }
        if let Some(pending) = self.pending {
            return Err(ProductError::GenerationActive {
                generation: pending,
            });
        }
        if self.retired.contains(&generation) {
            return Err(ProductError::GenerationRetired { generation });
        }
        Ok(())
    }

    fn reserve(&mut self, generation: u64) -> Result<(), ProductError> {
        self.ensure_available(generation)?;
        self.pending = Some(generation);
        Ok(())
    }

    fn commit(&mut self, generation: u64) {
        debug_assert_eq!(self.pending, Some(generation));
        self.pending = None;
        self.active = Some(generation);
    }

    fn release(&mut self, generation: u64) {
        if self.pending == Some(generation) {
            self.pending = None;
        }
    }

    fn retire(&mut self, generation: u64) {
        if self.active == Some(generation) {
            self.active = None;
        }
        self.retired.insert(generation);
    }
}

static GENERATION_LEDGER: OnceLock<Mutex<GenerationLedger>> = OnceLock::new();

fn generation_ledger() -> &'static Mutex<GenerationLedger> {
    GENERATION_LEDGER.get_or_init(|| Mutex::new(GenerationLedger::default()))
}

fn lock_generation_ledger() -> std::sync::MutexGuard<'static, GenerationLedger> {
    generation_ledger()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[derive(Debug)]
pub struct ProductCore {
    pub(super) session: Option<NonNull<ProductSession>>,
    pub(super) generation: u64,
    pub(super) api_path: std::path::PathBuf,
    pub(super) observation: Option<crate::observation_service::ObservationService>,
    pub(super) pending_observation_subjects: std::sync::Mutex<Vec<(u64, String)>>,
    pub(super) pending_observation_uids: std::sync::Mutex<Vec<(u32, String)>>,
    pub(super) last_subject_map_digest: Option<u64>,
    _not_sync: PhantomData<std::cell::Cell<()>>,
}

// SAFETY: ProductCore owns a unique sakamoto_product_session handle whose C
// implementation serializes every VAPI call under an internal pthread_mutex_t
// and enters/leaves its client heap per call without thread-local affinity.
// ObservationService is Send. Keeping ProductCore !Sync requires cross-thread
// sharing to go through Mutex<ProductCore> (e.g. Arc<Mutex<ProductCore>> in
// ProductCoreHandle and ActiveSessionSlot).
unsafe impl Send for ProductCore {}

impl ProductCore {
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-session", feature = "test-fault-hooks"))]
    pub fn disconnected_for_test(generation: u64) -> Self {
        Self {
            session: None,
            generation,
            api_path: std::path::PathBuf::new(),
            observation: None,
            pending_observation_subjects: std::sync::Mutex::new(Vec::new()),
            pending_observation_uids: std::sync::Mutex::new(Vec::new()),
            last_subject_map_digest: None,
            _not_sync: PhantomData,
        }
    }

    pub fn connect(path: &Path, generation: u64) -> Result<(Self, Status), ProductError> {
        let api_path = path.to_path_buf();
        let actual_abi = abi_version();
        if actual_abi != ABI_VERSION {
            return Err(ProductError::AbiVersion {
                expected: ABI_VERSION,
                actual: actual_abi,
            });
        }
        let actual_api = api_version();
        if actual_api != API_VERSION {
            return Err(ProductError::ApiVersion {
                expected: API_VERSION,
                actual: actual_api,
            });
        }
        {
            let mut ledger = lock_generation_ledger();
            ledger.reserve(generation)?;
        }
        let path = match path.to_str() {
            Some(path) => path,
            None => {
                lock_generation_ledger().release(generation);
                return Err(ProductError::PathContainsNul);
            }
        };
        let path = match CString::new(path) {
            Ok(path) => path,
            Err(_) => {
                lock_generation_ledger().release(generation);
                return Err(ProductError::PathContainsNul);
            }
        };
        let bytes = ProductBytes {
            data: path.as_ptr().cast(),
            length: path.as_bytes().len().try_into().unwrap_or(u32::MAX),
        };
        let mut session = std::ptr::null_mut();
        let mut status = ProductStatus::zeroed();
        let code = unsafe {
            sakamoto_product_session_connect(bytes, generation, &mut session, &mut status)
        };
        let status = Status::from_ffi(status);
        if code != 0 {
            lock_generation_ledger().release(generation);
            return Err(ProductError::Native {
                code: ErrorCode::from_raw(code),
                status,
            });
        }
        let session = match NonNull::new(session) {
            Some(session) => session,
            None => {
                lock_generation_ledger().release(generation);
                return Err(ProductError::Native {
                    code: ErrorCode::AllocationFailed,
                    status: status.clone(),
                });
            }
        };
        if let Err(error) = validate_status_identity(&status) {
            unsafe {
                let _ = sakamoto_product_session_disconnect(session.as_ptr());
                let _ = sakamoto_product_session_destroy(session.as_ptr());
            }
            lock_generation_ledger().release(generation);
            return Err(error);
        }
        let mut ledger = lock_generation_ledger();
        if ledger.pending != Some(generation) {
            unsafe {
                let _ = sakamoto_product_session_disconnect(session.as_ptr());
                let _ = sakamoto_product_session_destroy(session.as_ptr());
            }
            return Err(ProductError::GenerationActive { generation });
        }
        ledger.commit(generation);
        drop(ledger);
        Ok((
            Self {
                session: Some(session),
                generation,
                api_path,
                observation: None,
                pending_observation_subjects: std::sync::Mutex::new(Vec::new()),
                pending_observation_uids: std::sync::Mutex::new(Vec::new()),
                last_subject_map_digest: None,
                _not_sync: PhantomData,
            },
            status,
        ))
    }

    pub fn query(&mut self) -> Result<Status, ProductError> {
        let session = self.session.ok_or(ProductError::Native {
            code: ErrorCode::Disconnected,
            status: Status::empty(self.generation),
        })?;
        let mut raw = ProductStatus::zeroed();
        let code =
            unsafe { sakamoto_product_session_query(session.as_ptr(), self.generation, &mut raw) };
        let status = Status::from_ffi(raw);
        if code != 0 {
            if matches!(ErrorCode::from_raw(code), ErrorCode::StaleHandle) {
                self.retire_generation();
            }
            return Err(ProductError::Native {
                code: ErrorCode::from_raw(code),
                status,
            });
        }
        validate_status_identity(&status)?;
        Ok(status)
    }

    pub fn query_diagnostics(&mut self) -> Result<Diagnostics, ProductError> {
        let session = self.session.ok_or(ProductError::Native {
            code: ErrorCode::Disconnected,
            status: Status::empty(self.generation),
        })?;
        let mut raw = ProductDiagnostics::zeroed();
        let code = unsafe {
            sakamoto_product_session_query_diagnostics(
                session.as_ptr(),
                self.generation,
                &mut raw,
            )
        };
        let diagnostics = Diagnostics::from_ffi(raw);
        if code != 0 {
            if matches!(ErrorCode::from_raw(code), ErrorCode::StaleHandle) {
                self.retire_generation();
            }
            let mut status = Status::empty(diagnostics.generation);
            status.abi_version = diagnostics.abi_version;
            status.api_version = diagnostics.api_version;
            status.code = ErrorCode::from_raw(code);
            status.error_detail = diagnostics.error_detail;
            return Err(ProductError::Native {
                code: ErrorCode::from_raw(code),
                status,
            });
        }
        validate_diagnostics_identity(&diagnostics)?;
        Ok(diagnostics)
    }

    pub fn disconnect(&mut self) -> Result<(), ProductError> {
        self.observation.take();
        let Some(session) = self.session else {
            return Ok(());
        };
        let code = unsafe { sakamoto_product_session_disconnect(session.as_ptr()) };
        if code != 0 {
            return Err(ProductError::Native {
                code: ErrorCode::from_raw(code),
                status: Status::empty(self.generation),
            });
        }
        self.retire_generation();
        Ok(())
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    fn retire_generation(&self) {
        let mut ledger = lock_generation_ledger();
        ledger.retire(self.generation);
    }
}

impl Drop for ProductCore {
    fn drop(&mut self) {
        self.observation.take();
        if let Some(session) = self.session.take() {
            let _ = unsafe { sakamoto_product_session_disconnect(session.as_ptr()) };
            let _ = unsafe { sakamoto_product_session_destroy(session.as_ptr()) };
            self.retire_generation();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn product_core_requires_a_generation() {
        let error = ProductCore::connect(Path::new("/does/not/exist"), 0).unwrap_err();
        assert!(matches!(
            error,
            ProductError::Native {
                code: ErrorCode::InvalidArgument,
                ..
            }
        ));
    }

    #[test]
    fn generation_ledger_allows_only_one_active_generation() {
        let mut ledger = GenerationLedger::default();
        assert!(ledger.reserve(7).is_ok());
        ledger.commit(7);
        assert!(matches!(
            ledger.reserve(8),
            Err(ProductError::GenerationActive { generation: 7 })
        ));
        ledger.retire(7);
        assert!(matches!(
            ledger.reserve(7),
            Err(ProductError::GenerationRetired { generation: 7 })
        ));
        assert!(ledger.reserve(8).is_ok());
    }
}
