/*
 * Copyright 2026 Antonio Cantallops Alba
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
use crate::types::ControlApiError;
use ::http::StatusCode;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CtrlError {
    #[error("unauthorized")]
    Unauthorized,
    #[error("forbidden")]
    Forbidden,
    #[error("duplicate vhost")]
    DuplicateVhost,
    #[error("precondition failed")]
    PreconditionFailed,
    #[error("explicit configuration revision required")]
    PreconditionRequired,
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("job not found")]
    JobNotFound,
    #[error("operation cancelled")]
    Cancelled,
    #[error("health gate failed: {message}")]
    HealthGateFailed { message: String, rolled_back: bool },
    #[error("request body too large")]
    BodyTooLarge,
    #[error("request timed out")]
    RequestTimeout,
    #[error("control api route not found")]
    RouteNotFound,
    #[error("method not allowed")]
    MethodNotAllowed(&'static str),
    #[error("{0}")]
    BadRequest(String),
    #[error("vhost not found")]
    NotFound,
    #[error("reload rejected")]
    ReloadRejected {
        code: Option<String>,
        message: String,
    },
    #[error("service unavailable")]
    ServiceUnavailable(String),
    /// FIX-07: durable state failure. Never mapped to a success status.
    #[error("state error: {0}")]
    State(String),
    /// FIX-07: the on-disk transaction cannot proceed without losing data.
    #[error("state conflict: {0}")]
    StateConflict(String),
    /// FIX-07: another process holds the control-API state lock.
    #[error("state busy")]
    StateBusy,
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("toml deserialize error: {0}")]
    TomlDe(#[from] toml::de::Error),
    #[error("toml serialize error: {0}")]
    TomlSer(#[from] toml::ser::Error),
}

impl CtrlError {
    pub fn status(&self) -> StatusCode {
        match self {
            Self::Unauthorized => StatusCode::UNAUTHORIZED,
            Self::Forbidden => StatusCode::FORBIDDEN,
            Self::DuplicateVhost
            | Self::ReloadRejected { .. }
            | Self::Conflict(_)
            | Self::Cancelled => StatusCode::CONFLICT,
            Self::PreconditionFailed => StatusCode::PRECONDITION_FAILED,
            Self::PreconditionRequired => StatusCode::PRECONDITION_REQUIRED,
            Self::BodyTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::RequestTimeout => StatusCode::REQUEST_TIMEOUT,
            Self::RouteNotFound => StatusCode::NOT_FOUND,
            Self::MethodNotAllowed(_) => StatusCode::METHOD_NOT_ALLOWED,
            Self::BadRequest(_) | Self::Json(_) => StatusCode::BAD_REQUEST,
            Self::NotFound | Self::JobNotFound => StatusCode::NOT_FOUND,
            Self::ServiceUnavailable(_) | Self::HealthGateFailed { .. } => {
                StatusCode::SERVICE_UNAVAILABLE
            }
            Self::StateConflict(_) | Self::StateBusy => StatusCode::CONFLICT,
            Self::Io(_) | Self::TomlDe(_) | Self::TomlSer(_) | Self::State(_) => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
        }
    }

    pub fn code(&self) -> String {
        match self {
            Self::DuplicateVhost => "EXY-CTRL-0001".to_owned(),
            Self::BadRequest(_) | Self::NotFound | Self::Json(_) | Self::RouteNotFound => {
                "EXY-CTRL-0002".to_owned()
            }
            Self::RequestTimeout => "EXY-CTRL-0007".to_owned(),
            Self::MethodNotAllowed(_) => "EXY-CTRL-0008".to_owned(),
            Self::PreconditionFailed => "EXY-CTRL-0003".to_owned(),
            Self::PreconditionRequired => "EXY-CTRL-0013".to_owned(),
            Self::Conflict(_) | Self::Cancelled => "EXY-CTRL-0010".to_owned(),
            Self::JobNotFound => "EXY-CTRL-0011".to_owned(),
            Self::HealthGateFailed { .. } => "EXY-CTRL-0012".to_owned(),
            Self::StateConflict(_) | Self::StateBusy => "EXY-CTRL-0009".to_owned(),
            Self::Unauthorized => "EXY-CTRL-0004".to_owned(),
            Self::Forbidden => "EXY-CTRL-0006".to_owned(),
            Self::BodyTooLarge
            | Self::ServiceUnavailable(_)
            | Self::Io(_)
            | Self::TomlDe(_)
            | Self::TomlSer(_)
            | Self::State(_) => "EXY-CTRL-0005".to_owned(),
            Self::ReloadRejected { code, .. } => {
                code.clone().unwrap_or_else(|| "EXY-CTRL-0005".to_owned())
            }
        }
    }

    pub fn api_error(&self) -> ControlApiError {
        ControlApiError {
            code: self.code(),
            message: self.safe_message(),
            details: None,
        }
    }

    fn safe_message(&self) -> String {
        match self {
            Self::Unauthorized => "missing, malformed, or invalid server token".to_owned(),
            Self::Forbidden => "server token lacks the required scope".to_owned(),
            Self::DuplicateVhost => "vhost already exists".to_owned(),
            Self::PreconditionFailed => "missing, stale, weak or non-matching If-Match revision".to_owned(),
            Self::PreconditionRequired => {
                "If-Match: * satisfies the HTTP condition but this operation requires an explicit configuration revision from /api/v1/config/revision".to_owned()
            }
            Self::BodyTooLarge => "request body exceeds 1048576 bytes".to_owned(),
            Self::RequestTimeout => "request exceeded the control api deadline".to_owned(),
            Self::RouteNotFound => "control api route not found".to_owned(),
            Self::MethodNotAllowed(_) => "method not allowed for this control api route".to_owned(),
            Self::BadRequest(message) => message.clone(),
            Self::Json(_) => "malformed JSON request body".to_owned(),
            Self::NotFound => "vhost not found".to_owned(),
            Self::Conflict(message) => message.clone(),
            Self::JobNotFound => "job not found".to_owned(),
            Self::Cancelled => "operation cancelled".to_owned(),
            Self::HealthGateFailed { message, .. } => message.clone(),
            Self::ReloadRejected { message, .. } => message.clone(),
            Self::ServiceUnavailable(message) => message.clone(),
            Self::State(message) | Self::StateConflict(message) => message.clone(),
            Self::StateBusy => "another process holds the control api state lock".to_owned(),
            Self::Io(_) | Self::TomlDe(_) | Self::TomlSer(_) => {
                "control api internal error".to_owned()
            }
        }
    }
}
