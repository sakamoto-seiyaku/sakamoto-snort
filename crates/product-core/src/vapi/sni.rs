//! Identity-fenced, read-only SNI facts owned by VPP.
use crate::{ErrorCode, ProductCore, ProductError, SniStatus, Status};
impl ProductCore {
    pub fn query_sni(
        &mut self,
        worker: u32,
        slot: u32,
        incarnation: u64,
    ) -> Result<SniStatus, ProductError> {
        let session = self.session.ok_or(ProductError::Native {
            code: ErrorCode::Disconnected,
            status: Status::empty(self.generation),
        })?;
        let mut result = SniStatus::default();
        let code = unsafe {
            super::sakamoto_product_session_sni_query(
                session.as_ptr(),
                self.generation,
                worker,
                slot,
                incarnation,
                &mut result,
            )
        };
        if code != 0 {
            return Err(ProductError::Native {
                code: ErrorCode::from_raw(code),
                status: Status::empty(self.generation),
            });
        }
        Ok(result)
    }
}
