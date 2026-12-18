//! Versioned local control protocol, rule model and synchronous client.
#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(all(unix, any(target_os = "linux", target_os = "android")))]
pub mod cli;
mod client;
pub mod protocol;
pub mod rule_model;
pub mod transport;

pub use client::ControlClient;
pub use protocol::*;
pub use rule_model::*;
#[cfg(all(unix, any(target_os = "linux", target_os = "android")))]
pub use transport::unix::{
    connect_socket, write_socket_frame, SocketFrameReader, UnixControlTransport,
};
pub use transport::{ClientError, ControlTransport, Timeouts};
