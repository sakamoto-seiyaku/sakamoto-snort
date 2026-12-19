// SPDX-License-Identifier: AGPL-3.0-only
//! Lightweight VAPI operations on `ProductCore` for SKIMG002 policy image
//! publication and independent DNS route configuration (ADR-0011).

use crate::{vapi as ffi, ErrorCode, ProductCore, ProductError, Status};
pub use sakamoto_product_native_sys::rules::*;
use std::ffi::CString;

const _: () = {
    assert!(sakamoto_control_ipc::DNS_MAX_ENDPOINTS == DNS_MAX_ENDPOINTS);
    assert!(sakamoto_control_ipc::DNS_MAX_EXCEPTIONS == DNS_MAX_EXCEPTIONS);
    assert!(sakamoto_control_ipc::DNS_MAX_ROUTES == DNS_MAX_ROUTES);
    assert!(sakamoto_control_ipc::DOMAIN_NAME_BYTES == DOMAIN_NAME_BYTES);
};

impl ProductCore {
    /// Publish a read-only `SKIMG002` file (path relative to VPP's
    /// `SAKAMOTO_PRODUCT_SKIMG2_DIR` or absolute inside it) into the active VPP
    /// generation.
    pub fn skimg2_publish(
        &mut self,
        path: &str,
        max_bytes: u64,
    ) -> Result<Skimg2PublishResult, ProductError> {
        let session = self.session.ok_or(ProductError::Native {
            code: ErrorCode::Disconnected,
            status: Status::empty(self.generation),
        })?;
        let c_path = CString::new(path).map_err(|_| ProductError::Native {
            code: ErrorCode::InvalidArgument,
            status: Status {
                code: ErrorCode::InvalidArgument,
                error_detail: "skimg2 path contains interior NUL".into(),
                ..Status::empty(self.generation)
            },
        })?;
        let mut result = Skimg2PublishResult::default();
        let code = unsafe {
            ffi::sakamoto_product_session_skimg2_publish(
                session.as_ptr(),
                self.generation,
                c_path.as_ptr(),
                max_bytes,
                &mut result,
            )
        };
        if code != 0 {
            return Err(ProductError::Native {
                code: ErrorCode::from_raw(code),
                status: Status {
                    code: ErrorCode::from_raw(code),
                    error_detail: format!(
                        "SKIMG002 publish failed (native code {code}, skimg_err {})",
                        result.error_code
                    ),
                    ..Status::empty(self.generation)
                },
            });
        }
        Ok(result)
    }

    /// Clear the active `SKIMG002` slot in the running VPP generation.
    pub fn skimg2_clear(&mut self) -> Result<(), ProductError> {
        let session = self.session.ok_or(ProductError::Native {
            code: ErrorCode::Disconnected,
            status: Status::empty(self.generation),
        })?;
        let mut epoch: u64 = 0;
        let code = unsafe {
            ffi::sakamoto_product_session_skimg2_clear(
                session.as_ptr(),
                self.generation,
                &mut epoch,
            )
        };
        if code != 0 {
            return Err(ProductError::Native {
                code: ErrorCode::from_raw(code),
                status: Status {
                    code: ErrorCode::from_raw(code),
                    error_detail: format!("SKIMG002 clear failed (native code {code})"),
                    ..Status::empty(self.generation)
                },
            });
        }
        Ok(())
    }

    /// Query or apply the independent DNS route configuration in VPP.
    pub fn dns_config(
        &mut self,
        request: &DnsConfigRequest,
    ) -> Result<DnsConfigStatus, ProductError> {
        let session = self.session.ok_or(ProductError::Native {
            code: ErrorCode::Disconnected,
            status: Status::empty(self.generation),
        })?;
        let mut status = DnsConfigStatus::default();
        let code = unsafe {
            ffi::sakamoto_product_session_dns_config(
                session.as_ptr(),
                self.generation,
                request,
                &mut status,
            )
        };
        if code != 0 {
            return Err(ProductError::Native {
                code: ErrorCode::from_raw(code),
                status: Status {
                    code: ErrorCode::from_raw(code),
                    error_detail: format!("VPP DNS configuration RPC failed (native code {code})"),
                    ..Status::empty(self.generation)
                },
            });
        }
        Ok(status)
    }

    pub fn query_dns_config(&mut self) -> Result<DnsConfigStatus, ProductError> {
        let req = DnsConfigRequest {
            generation: self.generation,
            revision: 0,
            op: DNS_CONFIG_OP_QUERY,
            reserved: 0,
            dns: DnsConfig::default(),
        };
        self.dns_config(&req)
    }

    pub fn apply_dns_config(
        &mut self,
        revision: u64,
        dns: &DnsConfig,
    ) -> Result<DnsConfigStatus, ProductError> {
        let req = DnsConfigRequest {
            generation: self.generation,
            revision,
            op: DNS_CONFIG_OP_APPLY,
            reserved: 0,
            dns: *dns,
        };
        self.dns_config(&req)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_and_skimg2_wire_layout_parity() {
        assert_eq!(std::mem::size_of::<DnsEndpoint>(), 288);
        assert_eq!(std::mem::size_of::<DnsRoute>(), 40);
        assert_eq!(std::mem::size_of::<DnsException>(), 272);
        assert_eq!(std::mem::size_of::<DnsConfig>(), 11376);
        assert_eq!(std::mem::size_of::<Skimg2PublishResult>(), 48);
    }
}
