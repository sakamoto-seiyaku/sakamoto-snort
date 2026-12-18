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
}
