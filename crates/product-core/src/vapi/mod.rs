//! Native operations on a serialized session. No session pointer escapes Core.
mod sni;

use crate::{ErrorCode, ProductCore};
pub(crate) use sakamoto_product_native_sys::*;

impl ProductCore {
    pub fn publish_network(&mut self, snapshot: &ProductNetworkSnapshot) -> u32 {
        let Some(session) = self.session else {
            return ErrorCode::StaleHandle.raw();
        };
        unsafe {
            sakamoto_product_session_publish_network(session.as_ptr(), self.generation, snapshot)
        }
    }

    pub fn stop_root(&mut self, stopped: &mut u32) -> u32 {
        let Some(session) = self.session else {
            return ErrorCode::StaleHandle.raw();
        };
        unsafe { sakamoto_product_session_stop_root(session.as_ptr(), self.generation, stopped) }
    }

    pub fn ct_fastpath_config(
        &mut self,
        enable: bool,
        flush_slot_mask: u32,
    ) -> Result<(bool, u32), ErrorCode> {
        let Some(session) = self.session else {
            return Err(ErrorCode::StaleHandle);
        };
        let mut active_enabled: u8 = 0;
        let mut flushed_entries: u32 = 0;
        let code = unsafe {
            sakamoto_product_session_ct_fastpath_config(
                session.as_ptr(),
                self.generation,
                u8::from(enable),
                flush_slot_mask,
                &mut active_enabled,
                &mut flushed_entries,
            )
        };
        let err = ErrorCode::from_raw(code);
        if err == ErrorCode::Ok {
            Ok((active_enabled != 0, flushed_entries))
        } else {
            Err(err)
        }
    }
}
