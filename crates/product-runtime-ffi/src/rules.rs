use super::ProductCoreHandle;
use product_core::{ErrorCode, ProductBytes, ProductError};
use std::os::raw::c_uint;
use std::panic::{AssertUnwindSafe, catch_unwind};

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sakamoto_product_core_rule_import(
    handle: *mut ProductCoreHandle,
    generation: u64,
    operation: u32,
    expected_revision: u64,
    input: ProductBytes,
    reply: *mut u8,
    reply_capacity: u32,
    out_length: *mut u32,
) -> c_uint {
    if handle.is_null()
        || generation == 0
        || operation > 1
        || reply.is_null()
        || out_length.is_null()
        || reply_capacity < product_core::MAX_IMPORT_REPLY_BYTES as u32
        || (input.length != 0 && input.data.is_null())
        || (operation == 0 && input.length != 0)
    {
        return ErrorCode::InvalidArgument.raw();
    }
    unsafe {
        *out_length = 0;
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let mut core = match unsafe { (*handle).lock_for_generation(generation) } {
            Ok(core) => core,
            Err(code) => return code.raw(),
        };
        let bytes = if input.length == 0 {
            &[][..]
        } else if input.length as usize > product_core::MAX_IMPORT_BYTES {
            &[][..]
        } else {
            unsafe { std::slice::from_raw_parts(input.data, input.length as usize) }
        };
        let response = if input.length as usize > product_core::MAX_IMPORT_BYTES {
            serde_json::json!({"stage":"prepare","error":"input exceeds 1 MiB"}).to_string()
        } else {
            match std::str::from_utf8(bytes) {
                Ok(text) => core.rule_import_json(
                    if operation == 1 { Some(text) } else { None },
                    expected_revision,
                ),
                Err(_) => {
                    serde_json::json!({"stage":"prepare","error":"input is not UTF-8"}).to_string()
                }
            }
        };
        if response.len() > reply_capacity as usize {
            return ErrorCode::InternalError.raw();
        }
        unsafe {
            std::ptr::copy_nonoverlapping(response.as_ptr(), reply, response.len());
            *out_length = response.len() as u32;
        }
        0
    })) {
        Ok(code) => code,
        Err(_) => ErrorCode::InternalError.raw(),
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ProductPolicyStartupState {
    pub generation: u64,
    pub active_revision: u64,
    pub save_error: u32,
    pub compile_error: u32,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sakamoto_product_core_policy_startup_state(
    handle: *mut ProductCoreHandle,
    generation: u64,
    out_state: *mut ProductPolicyStartupState,
) -> c_uint {
    if out_state.is_null() {
        return ErrorCode::InvalidArgument.raw();
    }
    unsafe {
        *out_state = ProductPolicyStartupState::default();
    }
    if handle.is_null() || generation == 0 {
        return ErrorCode::InvalidArgument.raw();
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let mut core = match unsafe { (*handle).lock_for_generation(generation) } {
            Ok(core) => core,
            Err(code) => return code.raw(),
        };
        match core.query_rule_config() {
            Ok(status) => {
                unsafe {
                    *out_state = ProductPolicyStartupState {
                        generation: status.generation,
                        active_revision: status.active_revision,
                        save_error: status.save_error,
                        compile_error: status.compile_error,
                    };
                }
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

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sakamoto_product_core_rule_config(
    handle: *mut ProductCoreHandle,
    generation: u64,
    request: *const product_core::RuleConfigRequest,
    out_status: *mut product_core::RuleConfigStatus,
) -> c_uint {
    if handle.is_null() || request.is_null() || out_status.is_null() || generation == 0 {
        return ErrorCode::InvalidArgument.raw();
    }
    unsafe {
        out_status.write_bytes(0, 1);
        (*out_status).error_index = u32::MAX;
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let mut core = match unsafe { (*handle).lock_for_generation(generation) } {
            Ok(core) => core,
            Err(code) => return code.raw(),
        };
        match core.rule_config_boxed(unsafe { &*request }) {
            Ok(status) => {
                unsafe { out_status.copy_from_nonoverlapping(&*status, 1) };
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
