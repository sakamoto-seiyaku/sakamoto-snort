// SPDX-License-Identifier: AGPL-3.0-only
#![cfg_attr(all(not(test), panic = "abort"), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]

//! The plugin uses tools/product/build-svi-ffi.sh for its fat-LTO archive.
//! For the separate panic=unwind audit, emit one object without bundling
//! the toolchain's core and compiler_builtins:
//!
//! ```sh
//! CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 CARGO_PROFILE_RELEASE_PANIC=unwind \
//!   cargo rustc -p svi-ffi --offline --locked --release --target "$target" \
//!     --crate-type rlib -- --emit=obj="$out/svi.o"
//! llvm-ar rcs "$out/libsvi_ffi.a" "$out/svi.o"
//! llvm-nm -Cu "$out/libsvi_ffi.a"
//! ```
//! Use a fresh output directory per target/profile. No Rust runtime symbol
//! should be needed by the resulting object.

use core::mem::{offset_of, size_of, MaybeUninit};
use core::slice;
pub use svi_core::SkVerifyResult;

#[cfg(all(not(test), panic = "abort"))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[repr(C)]
pub struct SkVerifyJob {
    pub payload: *const u8,
    pub payload_len: u16,
    pub candidate_id: u16,
    pub sport: u16,
    pub dport: u16,
}

const _: () = {
    assert!(size_of::<SkVerifyJob>() == 16);
    assert!(offset_of!(SkVerifyJob, payload_len) == 8);
    assert!(offset_of!(SkVerifyJob, candidate_id) == 10);
    assert!(offset_of!(SkVerifyJob, sport) == 12);
    assert!(offset_of!(SkVerifyJob, dport) == 14);
    assert!(size_of::<SkVerifyResult>() == 8);
    assert!(offset_of!(SkVerifyResult, evidence_tier) == 2);
    assert!(offset_of!(SkVerifyResult, status) == 3);
    assert!(offset_of!(SkVerifyResult, detail_flags) == 4);
};

#[no_mangle]
pub extern "C" fn svi_abi_version() -> u32 {
    1
}
#[no_mangle]
pub extern "C" fn svi_protocol_count() -> u32 {
    svi_core::PROTOCOL_COUNT
}

/// # Safety
/// All non-null payloads are immutable, contiguous, initialized and live
/// for the call. Lengths are u16 and the ABI requires a 64-bit target.
unsafe fn verify(job: &SkVerifyJob) -> SkVerifyResult {
    if job.payload_len == 0 || job.payload.is_null() {
        return SkVerifyResult::default();
    }
    // SAFETY: the caller lends exactly payload_len readable bytes.
    let b = unsafe { slice::from_raw_parts(job.payload, job.payload_len as usize) };
    svi_core::verify(b, job.candidate_id, job.sport, job.dport)
}

/// # Safety
/// A non-null job and its payload must be aligned, initialized and
/// readable for the call. A null job or payload gives a miss.
#[no_mangle]
pub unsafe extern "C" fn svi_verify_one(job: *const SkVerifyJob) -> SkVerifyResult {
    // SAFETY: validity of non-null job and payload is the caller's contract.
    match unsafe { job.as_ref() } {
        Some(j) => unsafe { verify(j) },
        None => SkVerifyResult::default(),
    }
}

/// # Safety
/// Both arrays have count aligned, contiguous elements, each inside one
/// allocation. Jobs and payloads stay readable; results are exclusively
/// writable and must overlap neither input. No pointers are retained.
#[no_mangle]
pub unsafe extern "C" fn svi_verify_batch(
    jobs: *const SkVerifyJob,
    results: *mut SkVerifyResult,
    count: u32,
) {
    if count == 0 || jobs.is_null() || results.is_null() {
        return;
    }
    if count == 1 {
        // SAFETY: the two non-null arrays each contain one disjoint element.
        unsafe { results.write(verify(&*jobs)) };
        return;
    }
    // SAFETY: u32 counts fit isize byte limits on 64-bit. MaybeUninit
    // permits an uninitialized C output buffer. See caller contract above.
    let jobs = unsafe { slice::from_raw_parts(jobs, count as usize) };
    let out = unsafe {
        slice::from_raw_parts_mut(
            results.cast::<MaybeUninit<SkVerifyResult>>(),
            count as usize,
        )
    };
    for (job, dst) in jobs.iter().zip(out) {
        // SAFETY: same payload lifetime as svi_verify_one.
        dst.write(unsafe { verify(job) });
    }
}

#[test]
fn batch_matches_one_and_writes_only_count_results() {
    let payload = b"SSH-2.0-test\r\n";
    let job = |id, len| SkVerifyJob {
        payload: payload.as_ptr(),
        payload_len: len,
        candidate_id: id,
        sport: 1234,
        dport: 22,
    };
    let len = payload.len() as u16;
    let jobs = [
        job(1005, len),
        job(1009, 0),
        job(1002, len),
        job(1005, len),
        SkVerifyJob {
            payload: core::ptr::null(),
            ..job(1005, len)
        },
    ];
    let sentinel = SkVerifyResult {
        status: 255,
        ..Default::default()
    };
    for count in 0..=jobs.len() {
        let mut results = [sentinel; 6];
        // SAFETY: disjoint arrays; every non-null payload borrows the literal.
        unsafe { svi_verify_batch(jobs.as_ptr(), results.as_mut_ptr(), count as u32) };
        for (i, job) in jobs.iter().take(count).enumerate() {
            assert_eq!(results[i], unsafe { svi_verify_one(job) });
        }
        assert!(results[count..].iter().all(|r| *r == sentinel));
    }
}
