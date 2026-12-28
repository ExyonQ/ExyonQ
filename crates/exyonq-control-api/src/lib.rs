#![forbid(unsafe_code)]
#![recursion_limit = "512"]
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
//! ExyonQ HTTP Control API leaf crate.

pub mod audit;
pub mod auth;
pub mod backup;
pub mod error;
pub mod events;
pub mod http;
pub mod logs;
pub mod mutate;
pub mod openapi;
pub mod revision;
pub mod service;
pub mod state;
mod tls;
pub mod tokens;
pub mod types;
pub mod webhooks;

use crate::auth::validate_configured_token;
use crate::error::CtrlError;
use crate::http::{ControlApiBindConfig, ControlApiHandle, ControlAuth};
use crate::service::ControlService;
use exyonq_module_api::kernel_control::KernelControlPort;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

pub use types::{
    AuditRecord, BuildInfo, CachePurgeRequest, CachePurgeView, Capabilities, CapabilitySet,
    CapabilityStatus, ControlApiError, ControlLimits, Health, Revision, RuntimeConfig, Stats,
    TokenCreate, TokenSecret, TokenView, UpstreamMember, UpstreamMemberPatch, Vhost, VhostCreate,
    VhostPatch,
};

/// Alias used by the core composition root.
pub type CapabilityReport = Capabilities;

#[derive(Clone)]
pub struct ControlApiSpawnConfig {
    pub config_path: PathBuf,
    pub unix_socket: Option<PathBuf>,
    pub tcp_addr: Option<SocketAddr>,
    pub token: String,
    pub read_token: Option<String>,
    pub write_token: Option<String>,
    pub token_file: Option<PathBuf>,
    /// FIX-07: explicit effective state directory. `None` resolves
    /// `STATE_DIRECTORY`, then `/var/lib/exyonq` (when usable), then the
    /// canonical config directory.
    pub state_dir: Option<PathBuf>,
    /// Concurrent connections per listener; `None` uses the 64 default.
    pub max_connections: Option<usize>,
    /// ADM-01: per-request deadline. `None` keeps the 10 s historical default.
    pub request_timeout_ms: Option<u64>,
    /// ADM-09: capabilities derived by the server composition root.
    pub capabilities: CapabilityReport,
    pub http2_max_concurrent_streams: Option<u32>,
    pub http2_max_header_list_size: Option<u32>,
    /// Real cache purge capability from the kernel composition.
    pub cache_admin: Option<Arc<dyn exyonq_module_api::CacheAdminPort>>,
}

pub async fn spawn_control_api(
    port: Arc<dyn KernelControlPort>,
    config: ControlApiSpawnConfig,
) -> Result<ControlApiHandle, CtrlError> {
    if config.unix_socket.is_none() && config.tcp_addr.is_none() {
        return Err(CtrlError::BadRequest(
            "control api requires at least one bind".to_owned(),
        ));
    }
    let token = Arc::<[u8]>::from(validate_configured_token(config.token.as_bytes())?);
    let read_only = config
        .read_token
        .map(|token| validate_configured_token(token.as_bytes()).map(Arc::<[u8]>::from))
        .transpose()?;
    let write_only = config
        .write_token
        .map(|token| validate_configured_token(token.as_bytes()).map(Arc::<[u8]>::from))
        .transpose()?;
    if let Some(path) = &config.token_file {
        // Fail closed at startup; per-request reads enforce rotation and mode.
        auth::read_token_file(path)?;
    }
    let service = ControlService::start_with_cache(
        port,
        config.config_path,
        config.state_dir,
        config.capabilities,
        config.request_timeout_ms,
        config.cache_admin,
    )?;
    // FIX-07 restart recovery: committed API state is reloaded into the live
    // generation before the first request is served. A failure here is fatal
    // for the control API rather than exposing a disk/active mismatch.
    service.restore_active().await?;
    http::spawn_http(
        service,
        ControlApiBindConfig {
            unix_socket: config.unix_socket,
            tcp_addr: config.tcp_addr,
            auth: ControlAuth {
                full: token,
                read_only,
                write_only,
                token_file: config.token_file,
            },
            max_connections: config.max_connections,
            request_timeout_ms: config.request_timeout_ms,
            http2_max_concurrent_streams: config.http2_max_concurrent_streams,
            http2_max_header_list_size: config.http2_max_header_list_size,
        },
    )
    .await
}
