//! Non-unwinding Product Core C ABI.
#![deny(unsafe_op_in_unsafe_fn)]

mod active_session;
mod control;
mod handle;
mod observation;
mod rules;
mod session;
mod status;

pub use control::*;
pub use handle::ProductCoreHandle;
pub use observation::*;
pub use product_core::{
    ErrorCode, ProductBytes, ProductCore, ProductDiagnostics, ProductError, ProductNetworkSnapshot,
    ProductStatus, RuleConfigRequest, RuleConfigStatus, SniStatus,
};
pub use rules::*;
pub use session::*;
