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
//! Composition seam: register the std accept-thread-pool starter from
//! `exyonq-platform-linux` (D1-safe).
//!
//! This path never used io_uring: the workers loop on `TcpListener::accept()`
//! on N OS threads. The 0.9.3 name (`io_uring_*`, `EXYONQ_IO_URING`) claimed a
//! mechanism that was not implemented; 0.9.4 renames it and keeps the old env
//! name as a deprecated alias for existing deployments.
//!
//! **INTERNAL WORKSPACE CONTRACT — NOT STABLE PUBLIC API**

/// Env gate for the std accept-thread-pool path (mechanism flag only).
///
/// `EXYONQ_ACCEPT_POOL=1` enables it. `EXYONQ_IO_URING=1` is still honored as a
/// deprecated alias so existing service units keep working; both are documented
/// in `docs/architecture/089-accept-pool-naming.md`.
pub fn accept_pool_env_enabled(tls_on_listen: bool) -> bool {
    if tls_on_listen {
        return false;
    }
    let enabled = |name: &str| std::env::var(name).ok().as_deref() == Some("1");
    enabled("EXYONQ_ACCEPT_POOL") || enabled("EXYONQ_IO_URING")
}

#[cfg(target_os = "linux")]
mod linux {
    use crate::kernel::PlatformConnectionEntry;
    use crate::server::os_worker_guard::OsWorkerGuard;
    use std::io;
    use std::net::SocketAddr;
    use std::sync::{Arc, OnceLock};

    pub type AcceptPoolStartFn =
        fn(SocketAddr, usize, Arc<PlatformConnectionEntry>) -> io::Result<OsWorkerGuard>;

    static ACCEPT_POOL_START: OnceLock<AcceptPoolStartFn> = OnceLock::new();

    pub fn register_accept_pool_start(start: AcceptPoolStartFn) {
        let _ = ACCEPT_POOL_START.set(start);
    }

    pub(crate) fn start_registered_accept_pool(
        listen: SocketAddr,
        workers: usize,
        entry: Arc<PlatformConnectionEntry>,
    ) -> io::Result<OsWorkerGuard> {
        let start = ACCEPT_POOL_START.get().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "accept-pool starter not registered (link exyonq-platform-linux at composition root)",
            )
        })?;
        start(listen, workers, entry)
    }
}

#[cfg(target_os = "linux")]
pub use linux::register_accept_pool_start;
#[cfg(target_os = "linux")]
pub(crate) use linux::start_registered_accept_pool;
