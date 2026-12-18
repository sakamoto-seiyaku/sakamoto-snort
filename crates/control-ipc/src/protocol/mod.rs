//! Versioned control messages and bounded, LF-delimited JSON framing.
mod activity;
mod error;
mod frame;
mod request;
mod response;
mod status;

pub use activity::*;
pub use error::*;
pub use frame::*;
pub use request::*;
pub use response::*;
pub use status::*;

pub const PROTOCOL_VERSION: u32 = 1;
