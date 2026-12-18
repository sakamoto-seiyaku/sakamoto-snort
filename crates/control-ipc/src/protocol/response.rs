use super::ControlError;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ControlResponse {
    Ok { result: Value },
    Error { error: ControlError },
}

impl From<Result<Value, ControlError>> for ControlResponse {
    fn from(result: Result<Value, ControlError>) -> Self {
        match result {
            Ok(result) => Self::Ok { result },
            Err(error) => Self::Error { error },
        }
    }
}
