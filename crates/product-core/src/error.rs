//! Typed errors and the stable native status codes.
use crate::Status;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErrorCode {
    Ok,
    InvalidArgument,
    AllocationFailed,
    ConnectFailed,
    Disconnected,
    StaleHandle,
    ApiUnavailable,
    QueryFailed,
    ProtocolMismatch,
    InternalError,
    UnknownTag,
    DisconnectFailed,
    PolicyStoreFailed,
    PolicyApplyFailed,
    PolicyOutcomeUnknown,
    PolicyMutationFenced,
    Unknown(u32),
}

impl ErrorCode {
    pub fn from_raw(raw: u32) -> Self {
        match raw {
            0 => Self::Ok,
            1 => Self::InvalidArgument,
            2 => Self::AllocationFailed,
            3 => Self::ConnectFailed,
            4 => Self::Disconnected,
            5 => Self::StaleHandle,
            6 => Self::ApiUnavailable,
            7 => Self::QueryFailed,
            8 => Self::ProtocolMismatch,
            9 => Self::InternalError,
            10 => Self::UnknownTag,
            11 => Self::DisconnectFailed,
            12 => Self::PolicyStoreFailed,
            13 => Self::PolicyApplyFailed,
            14 => Self::PolicyOutcomeUnknown,
            15 => Self::PolicyMutationFenced,
            value => Self::Unknown(value),
        }
    }

    pub fn raw(self) -> u32 {
        match self {
            Self::Ok => 0,
            Self::InvalidArgument => 1,
            Self::AllocationFailed => 2,
            Self::ConnectFailed => 3,
            Self::Disconnected => 4,
            Self::StaleHandle => 5,
            Self::ApiUnavailable => 6,
            Self::QueryFailed => 7,
            Self::ProtocolMismatch => 8,
            Self::InternalError => 9,
            Self::UnknownTag => 10,
            Self::DisconnectFailed => 11,
            Self::PolicyStoreFailed => 12,
            Self::PolicyApplyFailed => 13,
            Self::PolicyOutcomeUnknown => 14,
            Self::PolicyMutationFenced => 15,
            Self::Unknown(value) => value,
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum ProductError {
    AbiVersion { expected: u32, actual: u32 },
    ApiVersion { expected: u32, actual: u32 },
    Native { code: ErrorCode, status: Status },
    PathContainsNul,
    GenerationActive { generation: u64 },
    GenerationRetired { generation: u64 },
}

impl ProductError {
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::AbiVersion { .. } | Self::ApiVersion { .. } => ErrorCode::ProtocolMismatch,
            Self::Native { code, .. } => *code,
            Self::PathContainsNul => ErrorCode::InvalidArgument,
            Self::GenerationActive { .. } | Self::GenerationRetired { .. } => {
                ErrorCode::StaleHandle
            }
        }
    }
}
