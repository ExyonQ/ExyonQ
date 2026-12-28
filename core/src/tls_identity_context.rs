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
//! FIX-10: connection-scoped verified mTLS identity.
//!
//! The identity is captured once, after the rustls handshake completes, and is
//! scoped to that connection's task. The HTTP dispatcher, WAF gates, ACL
//! evaluation and the access log read it from here instead of re-reading TLS
//! state per request, which is what makes the value stable for every request of
//! a keep-alive connection, for every HTTP/2 stream of one connection, and
//! across configuration reloads (a reload swaps the config; it does not touch
//! the identity already pinned to the live connection).
//!
//! Isolation rules (also documented in `docs/security/tls-hardening.md`):
//!
//! - One scope per accepted connection task. Tokio task-locals are not
//!   inherited by spawned tasks, so a connection cannot observe another
//!   connection's identity.
//! - Plain HTTP connections never set the scope: [`current`] is `None`.
//! - HTTP/3 has no client-certificate surface (`client_auth` is rejected for
//!   `http3_listen`), so the accessor is `None` there as well.
//! - The value is server-derived; no HTTP header can populate or override it.

use exyonq_module_api::tls_identity::TlsPeerIdentity;
use std::sync::Arc;

tokio::task_local! {
    /// `None` is never stored: the scope is only entered with a verified
    /// identity. An absent scope means "no verified client certificate".
    static TLS_PEER_IDENTITY: Arc<TlsPeerIdentity>;
}

/// Run one connection's future with its verified client identity in scope.
///
/// Must wrap the whole per-connection future (accept → handshake → dispatch),
/// so keep-alive requests and HTTP/2 streams inherit the same value.
pub async fn with_connection_identity<F, T>(identity: Arc<TlsPeerIdentity>, future: F) -> T
where
    F: std::future::Future<Output = T>,
{
    TLS_PEER_IDENTITY.scope(identity, future).await
}

/// Verified client identity of the connection this task is serving.
///
/// Returns `None` for plain HTTP, for HTTP/3, for mTLS listeners whose client
/// presented no certificate, and inside a task spawned from a connection (task
/// locals are not inherited). It cannot be influenced by request headers.
pub fn current() -> Option<Arc<TlsPeerIdentity>> {
    TLS_PEER_IDENTITY.try_with(Arc::clone).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity(cn: &str) -> Arc<TlsPeerIdentity> {
        Arc::new(TlsPeerIdentity {
            common_name: Some(cn.to_string()),
            ..TlsPeerIdentity::default()
        })
    }

    #[tokio::test]
    async fn identity_is_visible_inside_the_connection_scope_only() {
        assert!(current().is_none());
        let inside = with_connection_identity(identity("client.test"), async {
            current().and_then(|id| id.common_name.clone())
        })
        .await;
        assert_eq!(inside.as_deref(), Some("client.test"));
        assert!(current().is_none());
    }

    #[tokio::test]
    async fn spawned_tasks_do_not_inherit_the_identity() {
        let leaked = with_connection_identity(identity("client.test"), async {
            tokio::spawn(async { current().is_some() }).await.unwrap()
        })
        .await;
        assert!(
            !leaked,
            "a spawned task must not inherit connection identity"
        );
    }

    #[tokio::test]
    async fn concurrent_scopes_stay_isolated() {
        let (a, b) = tokio::join!(
            with_connection_identity(identity("a.test"), async {
                tokio::task::yield_now().await;
                current().and_then(|id| id.common_name.clone())
            }),
            with_connection_identity(identity("b.test"), async {
                tokio::task::yield_now().await;
                current().and_then(|id| id.common_name.clone())
            })
        );
        assert_eq!(a.as_deref(), Some("a.test"));
        assert_eq!(b.as_deref(), Some("b.test"));
    }
}
