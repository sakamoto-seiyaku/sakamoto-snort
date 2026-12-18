//! Generation-owned observation transport.
use sakamoto_product_observation::ObservationHealth;
use std::ffi::{c_char, c_int, c_void};

unsafe extern "C" {
    pub fn product_observation_connect_for_owners(
        path: *const c_char,
        generation: u64,
        owner_count: u32,
    ) -> *mut c_void;
    pub fn product_observation_transport_destroy(handle: *mut c_void);
    pub fn product_observation_transport_status(handle: *mut c_void, out: *mut ObservationHealth);
    pub fn product_observation_receive(
        handle: *mut c_void,
        channel: u32,
        out: *mut RawRecord,
        capacity: u32,
    ) -> c_int;
    pub fn product_observation_wait(handle: *mut c_void, timeout_ms: c_int) -> c_int;
    pub fn product_observation_interrupt_fd(handle: *mut c_void) -> c_int;
    pub fn product_observation_interrupt(fd: c_int);
    pub fn product_observation_close_fd(fd: c_int);
}
#[repr(C, align(8))]
pub struct RawRecord(pub [u8; 1688]);
