/* SPDX-License-Identifier: AGPL-3.0-only */
use super::ProductCoreHandle;
use product_core::{ErrorCode, ProductError};
use std::os::raw::c_uint;
use std::panic::{AssertUnwindSafe, catch_unwind};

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
        match core.query() {
            Ok(status) => {
                let compile_error = if status.policy_active_revision == 0
                    && status.policy_last_apply_status_code != 0
                {
                    status.policy_last_apply_status_code
                } else {
                    0
                };
                unsafe {
                    *out_state = ProductPolicyStartupState {
                        generation: status.generation,
                        active_revision: status.policy_active_revision,
                        save_error: 0,
                        compile_error,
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
