use super::handle::{ProductCoreHandle, socket_path};
use super::status::*;
use product_core::{
    Diagnostics, ErrorCode, ProductBytes, ProductCore, ProductDiagnostics, ProductError,
    ProductNetworkSnapshot, ProductStatus, Status,
};
use std::os::raw::c_uint;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::sync::{Arc, Mutex};

/// Publish control-plane platform facts on the existing serialized session.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sakamoto_product_core_publish_network(
    handle: *mut ProductCoreHandle,
    generation: u64,
    snapshot: *const ProductNetworkSnapshot,
) -> c_uint {
    if handle.is_null() || snapshot.is_null() || generation == 0 {
        return ErrorCode::InvalidArgument.raw();
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let mut core = match unsafe { (*handle).lock_for_generation(generation) } {
            Ok(core) => core,
            Err(code) => return code.raw(),
        };
        core.publish_network(unsafe { &*snapshot })
    })) {
        Ok(code) => code,
        Err(_) => ErrorCode::InternalError.raw(),
    }
}
/// One supervisor-owned Root stop step; no packet or buffer crosses this FFI.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sakamoto_product_core_stop_root(
    handle: *mut ProductCoreHandle,
    generation: u64,
    out_stopped: *mut u32,
) -> c_uint {
    if !out_stopped.is_null() {
        unsafe { *out_stopped = 0 };
    }
    if handle.is_null() || out_stopped.is_null() || generation == 0 {
        return ErrorCode::InvalidArgument.raw();
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let mut core = match unsafe { (*handle).lock_for_generation(generation) } {
            Ok(core) => core,
            Err(code) => return code.raw(),
        };
        core.stop_root(unsafe { &mut *out_stopped })
    })) {
        Ok(code) => code,
        Err(_) => ErrorCode::InternalError.raw(),
    }
}

/// Connect a Rust-owned ProductCore and return its first status.
///
/// The function catches Rust panics so no unwinding crosses JNI/C. The caller
/// must pass valid writable output pointers and must later destroy a returned
/// handle exactly once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sakamoto_product_core_connect(
    api_socket: ProductBytes,
    generation: u64,
    out_handle: *mut *mut ProductCoreHandle,
    out_status: *mut ProductStatus,
) -> c_uint {
    if out_handle.is_null() || out_status.is_null() {
        return ErrorCode::InvalidArgument.raw();
    }
    unsafe {
        *out_handle = std::ptr::null_mut();
        *out_status = invalid_status(generation, "invalid Product Core connect arguments");
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let path = match socket_path(api_socket) {
            Ok(path) => path,
            Err(error) => {
                let status = error_status(&error, generation);
                unsafe { *out_status = status };
                return Err(error);
            }
        };
        match ProductCore::connect(Path::new(&path), generation) {
            Ok((core, status)) => {
                let handle = ProductCoreHandle {
                    generation: core.generation(),
                    core: Arc::new(Mutex::new(core)),
                };
                unsafe {
                    *out_status = status_to_ffi(&status);
                    *out_handle = Box::into_raw(Box::new(handle));
                }
                Ok(())
            }
            Err(error) => {
                unsafe { *out_status = error_status(&error, generation) };
                Err(error)
            }
        }
    }));
    match result {
        Ok(Ok(())) => ErrorCode::Ok.raw(),
        Ok(Err(error)) => error_status(&error, generation).status_code,
        Err(_) => {
            unsafe { *out_status = panic_status(generation) };
            ErrorCode::InternalError.raw()
        }
    }
}

/// Query the same Rust-owned ProductCore session for a generation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sakamoto_product_core_query(
    handle: *mut ProductCoreHandle,
    generation: u64,
    out_status: *mut ProductStatus,
) -> c_uint {
    if out_status.is_null() {
        return ErrorCode::InvalidArgument.raw();
    }
    unsafe { *out_status = invalid_status(generation, "invalid Product Core query arguments") };
    if handle.is_null() {
        return ErrorCode::InvalidArgument.raw();
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let handle = unsafe { &*handle };
        let mut core = match handle.lock_for_generation(generation) {
            Ok(core) => core,
            Err(code) => {
                let mut status = Status::empty(generation);
                status.code = code;
                status.error_detail = if code == ErrorCode::StaleHandle {
                    "Product Core generation does not match the handle".to_owned()
                } else {
                    "Product Core session lock poisoned".to_owned()
                };
                unsafe { *out_status = status_to_ffi(&status) };
                return Err(code);
            }
        };
        match core.query() {
            Ok(status) => {
                unsafe { *out_status = status_to_ffi(&status) };
                Ok(())
            }
            Err(error) => {
                unsafe { *out_status = error_status(&error, generation) };
                Err(error.code())
            }
        }
    }));
    match result {
        Ok(Ok(())) => ErrorCode::Ok.raw(),
        Ok(Err(code)) => code.raw(),
        Err(_) => {
            unsafe { *out_status = panic_status(generation) };
            ErrorCode::InternalError.raw()
        }
    }
}

/// Query on-demand Packet Diagnostics for a generation (excluded from Android hot path).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sakamoto_product_core_query_diagnostics(
    handle: *mut ProductCoreHandle,
    generation: u64,
    out_diagnostics: *mut ProductDiagnostics,
) -> c_uint {
    if out_diagnostics.is_null() {
        return ErrorCode::InvalidArgument.raw();
    }
    unsafe {
        *out_diagnostics =
            invalid_diagnostics(generation, "invalid Product Core diagnostics arguments");
    }
    if handle.is_null() {
        return ErrorCode::InvalidArgument.raw();
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let handle = unsafe { &*handle };
        let mut core = match handle.lock_for_generation(generation) {
            Ok(core) => core,
            Err(code) => {
                let mut diag = Diagnostics::empty(generation);
                diag.code = code;
                diag.error_detail = if code == ErrorCode::StaleHandle {
                    "Product Core generation does not match the handle".to_owned()
                } else {
                    "Product Core session lock poisoned".to_owned()
                };
                unsafe { *out_diagnostics = diagnostics_to_ffi(&diag) };
                return Err(code);
            }
        };
        match core.query_diagnostics() {
            Ok(diagnostics) => {
                unsafe { *out_diagnostics = diagnostics_to_ffi(&diagnostics) };
                Ok(())
            }
            Err(error) => {
                unsafe { *out_diagnostics = error_diagnostics(&error, generation) };
                Err(error.code())
            }
        }
    }));
    match result {
        Ok(Ok(())) => ErrorCode::Ok.raw(),
        Ok(Err(code)) => code.raw(),
        Err(_) => {
            unsafe { *out_diagnostics = panic_diagnostics(generation) };
            ErrorCode::InternalError.raw()
        }
    }
}

/// Disconnect a ProductCore session while retaining its tombstone handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sakamoto_product_core_disconnect(
    handle: *mut ProductCoreHandle,
) -> c_uint {
    if handle.is_null() {
        return ErrorCode::InvalidArgument.raw();
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let handle = unsafe { &*handle };
        let mut core = handle.core.lock().unwrap_or_else(|e| e.into_inner());
        core.disconnect().map_err(|error| error.code())
    }));
    match result {
        Ok(Ok(())) => ErrorCode::Ok.raw(),
        Ok(Err(code)) => code.raw(),
        Err(_) => ErrorCode::InternalError.raw(),
    }
}

/// Destroy a handle after disconnecting it. Drop remains the final safety net.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sakamoto_product_core_destroy(handle: *mut ProductCoreHandle) -> c_uint {
    if handle.is_null() {
        return ErrorCode::InvalidArgument.raw();
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let handle = unsafe { Box::from_raw(handle) };
        let code = {
            let mut core = handle.core.lock().unwrap_or_else(|e| e.into_inner());
            core.disconnect().map_err(|error| error.code())
        };
        drop(handle);
        code
    }));
    match result {
        Ok(Ok(())) => ErrorCode::Ok.raw(),
        Ok(Err(code)) => code.raw(),
        Err(_) => ErrorCode::InternalError.raw(),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sakamoto_product_core_sni_query(
    handle: *mut ProductCoreHandle,
    generation: u64,
    worker: u32,
    slot: u32,
    incarnation: u64,
    out: *mut product_core::SniStatus,
) -> c_uint {
    if handle.is_null() || out.is_null() || generation == 0 || incarnation == 0 {
        return ErrorCode::InvalidArgument.raw();
    }
    unsafe {
        *out = product_core::SniStatus::default();
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let mut core = match unsafe { (*handle).lock_for_generation(generation) } {
            Ok(core) => core,
            Err(code) => return code.raw(),
        };
        match core.query_sni(worker, slot, incarnation) {
            Ok(status) => {
                unsafe { *out = status };
                0
            }
            Err(ProductError::Native { code, .. }) => code.raw(),
            Err(_) => ErrorCode::InternalError.raw(),
        }
    })) {
        Ok(code) => code,
        Err(_) => ErrorCode::InternalError.raw(),
    }
}
