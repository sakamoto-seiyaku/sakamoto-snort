//! Dispatch is synchronous on the session owner, independent of transport.
use crate::control::{ControlBackend, status_value};
use sakamoto_control_ipc::{ControlError, ControlRequest};
use serde_json::Value;

pub type ControlResult = Result<Value, ControlError>;

pub trait RequestDispatcher {
    fn dispatch(&mut self, request: ControlRequest) -> ControlResult;
}

impl<T: ControlBackend> RequestDispatcher for T {
    fn dispatch(&mut self, request: ControlRequest) -> ControlResult {
        match request {
            ControlRequest::Status => status_value(self.status()?),
            ControlRequest::Start(params) => status_value(self.start(params.profile)?),
            ControlRequest::Stop => status_value(self.stop()?),
            ControlRequest::Pause => status_value(self.pause()?),
            ControlRequest::Resume => status_value(self.resume()?),
            ControlRequest::AppsCatalog(params) => serde_json::to_value(self.app_catalog(&params)?)
                .map_err(|error| ControlError::new("internal_error", error.to_string())),
            request => self.management(request),
        }
    }
}
