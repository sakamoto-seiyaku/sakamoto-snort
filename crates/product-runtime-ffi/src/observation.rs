use super::handle::socket_path;
use super::{ErrorCode, ProductBytes, ProductCoreHandle};
use std::os::raw::c_uint;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sakamoto_product_core_observation_start(
    handle: *mut ProductCoreHandle,
    generation: u64,
) -> c_uint {
    if handle.is_null() || generation == 0 {
        return ErrorCode::InvalidArgument.raw();
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let mut core = match unsafe { (*handle).lock_for_generation(generation) } {
            Ok(core) => core,
            Err(code) => return code.raw(),
        };
        match core.start_observation() {
            Ok(()) => 0,
            Err(_) => ErrorCode::ApiUnavailable.raw(),
        }
    })) {
        Ok(code) => code,
        Err(_) => ErrorCode::InternalError.raw(),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sakamoto_product_core_observation_start_at(
    handle: *mut ProductCoreHandle,
    generation: u64,
    store_path: ProductBytes,
) -> c_uint {
    unsafe { sakamoto_product_core_observation_start_at_boot(handle, generation, store_path, -1) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sakamoto_product_core_observation_start_at_boot(
    handle: *mut ProductCoreHandle,
    generation: u64,
    store_path: ProductBytes,
    boot_count: i64,
) -> c_uint {
    if handle.is_null() || generation == 0 || !(-1..=i32::MAX as i64).contains(&boot_count) {
        return ErrorCode::InvalidArgument.raw();
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let path = match socket_path(store_path) {
            Ok(path) => path,
            Err(_) => return ErrorCode::InvalidArgument.raw(),
        };
        let mut core = match unsafe { (*handle).lock_for_generation(generation) } {
            Ok(core) => core,
            Err(code) => return code.raw(),
        };
        match core.start_observation_at_with_boot_count(
            std::path::Path::new(&path),
            (boot_count >= 0).then_some(boot_count as u32),
        ) {
            Ok(()) => 0,
            Err(_) => ErrorCode::ApiUnavailable.raw(),
        }
    })) {
        Ok(code) => code,
        Err(_) => ErrorCode::InternalError.raw(),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sakamoto_product_core_observation_query(
    handle: *mut ProductCoreHandle,
    generation: u64,
    operation: u32,
    reply: *mut u8,
    reply_capacity: u32,
    out_length: *mut u32,
) -> c_uint {
    if handle.is_null()
        || generation == 0
        || operation > 2
        || reply.is_null()
        || out_length.is_null()
        || reply_capacity == 0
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
        if operation != 0 && core.pause_observation(operation == 1).is_err() {
            return ErrorCode::ApiUnavailable.raw();
        }
        let response = core.observation_json();
        if response.len() > reply_capacity as usize {
            return ErrorCode::AllocationFailed.raw();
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

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sakamoto_product_core_observation_saved_query(
    store_path: ProductBytes,
    reply: *mut u8,
    reply_capacity: u32,
    out_length: *mut u32,
) -> c_uint {
    if reply.is_null() || out_length.is_null() || reply_capacity == 0 {
        return ErrorCode::InvalidArgument.raw();
    }
    unsafe {
        *out_length = 0;
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let path = match socket_path(store_path) {
            Ok(path) => path,
            Err(_) => return ErrorCode::InvalidArgument.raw(),
        };
        let response = product_core::observation::saved_observation_page_json(Path::new(&path));
        if response.len() > reply_capacity as usize {
            return ErrorCode::AllocationFailed.raw();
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

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sakamoto_product_core_observation_page_query(
    handle: *mut ProductCoreHandle,
    generation: u64,
    operation: u32,
    cursor: u32,
    reply: *mut u8,
    reply_capacity: u32,
    out_length: *mut u32,
) -> c_uint {
    if handle.is_null()
        || generation == 0
        || operation > 2
        || reply.is_null()
        || out_length.is_null()
        || reply_capacity == 0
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
        if operation != 0 && core.pause_observation(operation == 1).is_err() {
            return ErrorCode::ApiUnavailable.raw();
        }
        let response = core.observation_page_json(cursor);
        if response.len() > reply_capacity as usize {
            return ErrorCode::AllocationFailed.raw();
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
