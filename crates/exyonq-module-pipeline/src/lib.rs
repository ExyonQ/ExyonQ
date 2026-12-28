#![forbid(unsafe_code)]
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
//! Cross-cutting module pipeline — compression, rate limiting, metrics, addon hooks (KD4.4).

mod convert;

pub use convert::{inject_client_ip, module_request_from_parts, ModuleBodyTooLarge};

use convert::{
    boxed_from_module_response, module_request_from_incoming, module_response_from_boxed,
};
use exyonq_compression::CompressionModule;
use exyonq_config_ir::ModulesConfig;
use exyonq_metrics::MetricsModule;
use exyonq_module_api::{HttpRequest, ModuleRegistry, ResponseObservation, RuntimeProfile};
use exyonq_ratelimit::RateLimitModule;
use http_body::Body as _;
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::header::{CONTENT_LENGTH, CONTENT_TYPE};
use hyper::{Request, Response};
use semver::Version;
use std::future::Future;
use std::sync::Arc;

type BoxBody = http_body_util::combinators::BoxBody<bytes::Bytes, hyper::Error>;

/// Cap032: SSE responses must stay streaming — never enter module body collect.
fn response_is_event_stream(response: &Response<BoxBody>) -> bool {
    response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            ct.split(';')
                .next()
                .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("text/event-stream"))
        })
}

/// Per-snapshot pipeline instance (built at reload; owns module registry).
/// Cap055 rate-limit token state is process-lifetime (`PROCESS_MODULE_LIMITER`).
pub struct CrossCuttingPipeline {
    registry: ModuleRegistry,
    body_limit: usize,
    wire_ratelimit_enabled: bool,
    wire_ratelimit_requests_per_second: u32,
    wire_ratelimit_burst: u32,
    wire_metrics_enabled: bool,
}

impl CrossCuttingPipeline {
    pub fn from_config(
        config: &ModulesConfig,
        core_version: &str,
    ) -> Result<Self, exyonq_module_api::AddonError> {
        let mut registry = ModuleRegistry::new();
        // Install stable process hooks once. Commit-time atomic enable flags select
        // no-op vs active behavior without replacing the module-api hook table.
        let _ = exyonq_module_api::install_wire_module_hooks(exyonq_module_api::WireModuleHooks {
            admit: RateLimitModule::wire_admit_client_ip,
            admit_active: RateLimitModule::wire_admit_active,
            record_response: MetricsModule::wire_record_response,
            record_exchange: MetricsModule::wire_record_exchange,
            record_exchange_labeled: MetricsModule::wire_record_exchange_labeled,
        });
        // LA-CAP054-008 / KD4.4: rate-limit short-circuit must run before metrics scrape
        // short-circuit so public /metrics cannot bypass Cap055 when both are enabled.
        if config.ratelimit.enabled {
            registry.register_addon(Arc::new(RateLimitModule::new()))?;
        }
        if config.metrics.enabled {
            registry.register_addon(Arc::new(MetricsModule::new(
                config.metrics.path.clone(),
                config.metrics.health_path.clone(),
                core_version,
                config.metrics.scrape_bearer_token.clone(),
            )))?;
        }
        if config.compression.enabled {
            registry.register_addon(Arc::new(CompressionModule::with_level(
                config.compression.min_bytes,
                config.compression.level,
            )))?;
        }
        let core_version = Version::parse(core_version).unwrap_or_else(|_| Version::new(0, 1, 0));
        registry.validate_handshake(&core_version, RuntimeProfile::Edge)?;
        Ok(Self {
            registry,
            body_limit: config.response_body_limit_bytes(),
            wire_ratelimit_enabled: config.ratelimit.enabled,
            wire_ratelimit_requests_per_second: config.ratelimit.requests_per_second,
            wire_ratelimit_burst: config.ratelimit.burst,
            wire_metrics_enabled: config.metrics.enabled,
        })
    }

    /// Publish process-wide wire flags only when the owning runtime snapshot commits.
    pub fn publish_wire_module_state(&self) {
        RateLimitModule::publish_wire_config(
            self.wire_ratelimit_enabled,
            self.wire_ratelimit_requests_per_second,
            self.wire_ratelimit_burst,
        );
        MetricsModule::set_wire_enabled(self.wire_metrics_enabled);
    }

    pub fn module_count(&self) -> usize {
        self.registry.modules().len()
    }

    pub fn is_empty(&self) -> bool {
        self.module_count() == 0
    }

    pub async fn init(&self) -> anyhow::Result<()> {
        self.registry
            .init_all()
            .await
            .map_err(|err| anyhow::anyhow!("{err}"))
    }

    pub async fn shutdown(&self) -> anyhow::Result<()> {
        self.registry
            .shutdown_all()
            .await
            .map_err(|err| anyhow::anyhow!("{err}"))
    }

    async fn on_module_request(&self, module_req: &mut HttpRequest) -> anyhow::Result<()> {
        for module in self.registry.modules() {
            module
                .on_request(module_req)
                .await
                .map_err(|err| anyhow::anyhow!("{err}"))?;
        }
        Ok(())
    }

    async fn on_route_shortcircuit_for_module(
        &self,
        module_req: &HttpRequest,
    ) -> anyhow::Result<Option<Response<BoxBody>>> {
        for module in self.registry.modules() {
            let response = module
                .on_route(module_req)
                .await
                .map_err(|err| anyhow::anyhow!("{err}"))?;
            if let Some(response) = response {
                return Ok(Some(boxed_from_module_response(response).await?));
            }
        }
        Ok(None)
    }

    pub async fn module_request(&self, req: &Request<Incoming>) -> anyhow::Result<HttpRequest> {
        module_request_from_incoming(req).await
    }

    async fn transform_response(
        &self,
        module_req: &mut HttpRequest,
        response: Response<BoxBody>,
    ) -> anyhow::Result<Response<BoxBody>> {
        if self.registry.modules().is_empty() {
            return Ok(response);
        }
        // Q-15: core attaches the matched route/upstream to the response;
        // copy it into the request extensions the modules observe.
        if let Some(labels) = response
            .extensions()
            .get::<exyonq_module_api::RouteLabels>()
        {
            module_req.extensions_mut().insert(labels.clone());
        }
        // Cap032: never collect text/event-stream — streaming must reach the client.
        if response_is_event_stream(&response) {
            return self.observe_without_body(module_req, response).await;
        }
        // Issue #109: a body whose declared size is over the ceiling is not
        // buffered; modules observe metadata only and the original bytes stream.
        let declared_len = response.body().size_hint().exact().or_else(|| {
            response
                .headers()
                .get(CONTENT_LENGTH)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.trim().parse::<u64>().ok())
        });
        if declared_len.is_some_and(|len| len > self.body_limit as u64) {
            return self.observe_without_body(module_req, response).await;
        }
        let module_resp = match module_response_from_boxed(response, self.body_limit).await {
            Ok(response) => response,
            Err(err) => {
                if let Some(too_large) = err.downcast_ref::<ModuleBodyTooLarge>() {
                    let route = module_req
                        .extensions()
                        .get::<exyonq_module_api::RouteLabels>()
                        .map(|labels| (labels.route.clone(), labels.upstream.clone()));
                    tracing::warn!(
                        target: "exyonq::modules",
                        limit = too_large.limit,
                        observed = too_large.observed,
                        route = route.as_ref().map(|(route, _)| route.as_str()).unwrap_or("-"),
                        upstream = route.as_ref().map(|(_, upstream)| upstream.as_str()).unwrap_or("-"),
                        "module response body exceeds configured limit; returning 413"
                    );
                    return Ok(module_body_too_large_response(*too_large));
                }
                return Err(err);
            }
        };
        let mut obs = ResponseObservation::from_http_response(module_resp);
        for module in self.registry.modules() {
            module
                .on_response(module_req, &mut obs)
                .await
                .map_err(|err| anyhow::anyhow!("{err}"))?;
        }
        let module_resp = obs
            .try_into_http_response()
            .map_err(|err| anyhow::anyhow!("{err}"))?;
        boxed_from_module_response(module_resp).await
    }

    /// Cap032/Cap054: modules see real status and headers, never the body.
    /// The original body is passed through untouched (SSE, large responses).
    async fn observe_without_body(
        &self,
        module_req: &mut HttpRequest,
        response: Response<BoxBody>,
    ) -> anyhow::Result<Response<BoxBody>> {
        let mut obs = ResponseObservation::streaming_unavailable(
            response.status(),
            response.headers().clone(),
        );
        for module in self.registry.modules() {
            module
                .on_response(module_req, &mut obs)
                .await
                .map_err(|err| anyhow::anyhow!("{err}"))?;
        }
        let (mut parts, body) = response.into_parts();
        parts.status = obs.status();
        parts.headers = obs.headers().clone();
        Ok(Response::from_parts(parts, body))
    }

    /// HTTP/1.x path: request filters → route short-circuit → core dispatch → response filters.
    pub async fn handle_incoming_request<F, Fut>(
        &self,
        req: Request<Incoming>,
        dispatch_core: F,
    ) -> Result<Response<BoxBody>, anyhow::Error>
    where
        F: FnOnce(Request<Incoming>) -> Fut,
        Fut: Future<Output = Response<BoxBody>>,
    {
        // One module_req for the whole chain so on_request extensions (e.g. timing)
        // survive into on_response (Cap054).
        let mut module_req = self.module_request(&req).await?;
        self.on_module_request(&mut module_req).await?;

        if let Some(response) = self.on_route_shortcircuit_for_module(&module_req).await? {
            return self.transform_response(&mut module_req, response).await;
        }

        let response = dispatch_core(req).await;
        self.transform_response(&mut module_req, response).await
    }

    /// HTTP/3 path: module request already built with client IP.
    pub async fn handle_http3_request<F, Fut>(
        &self,
        mut module_req: HttpRequest,
        dispatch_core: F,
    ) -> Result<Response<BoxBody>, anyhow::Error>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Response<BoxBody>>,
    {
        self.on_module_request(&mut module_req).await?;

        if let Some(response) = self.on_route_shortcircuit_for_module(&module_req).await? {
            return self.transform_response(&mut module_req, response).await;
        }

        let response = dispatch_core().await;
        self.transform_response(&mut module_req, response).await
    }
}

/// Actionable `413` instead of the historical generic `500 module error`.
fn module_body_too_large_response(too_large: ModuleBodyTooLarge) -> Response<BoxBody> {
    let body = format!(
        "module response body is {} bytes and exceeds the configured {} byte limit\n\
         set [modules].response_body_limit_bytes higher, or serve large assets without body-inspecting modules\n",
        too_large.observed, too_large.limit
    );
    Response::builder()
        .status(hyper::StatusCode::PAYLOAD_TOO_LARGE)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(
            http_body_util::Full::from(bytes::Bytes::from(body))
                .map_err(|never| match never {})
                .boxed(),
        )
        .expect("valid 413 response")
}

#[cfg(test)]
mod tests {
    use super::*;
    use exyonq_config_ir::{
        AuthConfig, CompressionConfig, MetricsConfig, RateLimitConfig, RealIpConfig,
    };

    #[test]
    fn la_cap054_008_ratelimit_registers_before_metrics() {
        let config = ModulesConfig {
            response_body_limit_bytes: None,
            metrics: MetricsConfig {
                enabled: true,
                ..MetricsConfig::default()
            },
            compression: CompressionConfig {
                enabled: true,
                ..CompressionConfig::default()
            },
            ratelimit: RateLimitConfig {
                enabled: true,
                requests_per_second: 10,
                burst: 10,
                zones: Default::default(),
                routes: Default::default(),
                route_options: Default::default(),
                route_limits: Default::default(),
                client: Default::default(),
            },
            real_ip: RealIpConfig::default(),
            gunzip: Default::default(),
            sub_filter: Default::default(),
            mirror: Default::default(),
            slice: Default::default(),
            auth: AuthConfig::default(),
            ssi: Default::default(),
        };
        let pipeline = CrossCuttingPipeline::from_config(&config, "0.4.4").expect("pipeline");
        let names: Vec<_> = pipeline
            .registry
            .modules()
            .iter()
            .map(|m| m.info().name.to_string())
            .collect();
        assert_eq!(
            names,
            vec!["ratelimit", "metrics", "compression"],
            "rate-limit must precede metrics scrape short-circuit"
        );
    }

    #[test]
    fn wire_cheap_hooks_install_without_compression() {
        // Process-global OnceLock: only assert when install succeeds (first in process).
        let config = ModulesConfig {
            response_body_limit_bytes: None,
            metrics: MetricsConfig {
                enabled: true,
                ..MetricsConfig::default()
            },
            compression: CompressionConfig {
                enabled: false,
                ..CompressionConfig::default()
            },
            ratelimit: RateLimitConfig {
                enabled: true,
                requests_per_second: 1_000_000,
                burst: 1_000_000,
                zones: Default::default(),
                routes: Default::default(),
                route_options: Default::default(),
                route_limits: Default::default(),
                client: Default::default(),
            },
            real_ip: RealIpConfig::default(),
            gunzip: Default::default(),
            sub_filter: Default::default(),
            mirror: Default::default(),
            slice: Default::default(),
            auth: AuthConfig::default(),
            ssi: Default::default(),
        };
        let pipeline = CrossCuttingPipeline::from_config(&config, "0.4.4").expect("pipeline");
        assert_eq!(pipeline.module_count(), 2);
        // Admit must Allow under high burst (hooks installed or already present).
        assert_eq!(
            exyonq_module_api::wire_admit("203.0.113.50"),
            exyonq_module_api::WireAdmit::Allow
        );
        exyonq_module_api::wire_record_response(200);
    }

    /// Independent oracle: SSE observation carries real status/headers and
    /// StreamingUnavailable — not a fabricated empty body (RC-CRIT-002 / ZF-0123).
    #[tokio::test]
    async fn sse_observation_preserves_metadata_without_empty_body_lie() {
        use async_trait::async_trait;
        use bytes::Bytes;
        use exyonq_module_api::{
            Body, BoxError, HttpRequest, Module, ModuleInfo, ResponseBodyState, ResponseObservation,
        };
        use http::header::{CACHE_CONTROL, CONTENT_TYPE};
        use http::{Request, StatusCode};
        use http_body_util::BodyExt;
        use std::sync::{Arc, Mutex};

        #[derive(Default)]
        struct Probe {
            seen: Mutex<Option<(u16, String, String, ResponseBodyState)>>,
        }

        #[async_trait]
        impl Module for Probe {
            fn info(&self) -> ModuleInfo {
                ModuleInfo {
                    name: "probe",
                    version: "0.0.0",
                    api_version: "1.0",
                }
            }

            async fn on_response(
                &self,
                _req: &HttpRequest,
                obs: &mut ResponseObservation,
            ) -> Result<(), BoxError> {
                let ct = obs
                    .headers()
                    .get(CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let cc = obs
                    .headers()
                    .get(CACHE_CONTROL)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                *self.seen.lock().expect("lock") =
                    Some((obs.status().as_u16(), ct, cc, obs.body().clone()));
                Ok(())
            }
        }

        let probe = Arc::new(Probe::default());
        let mut registry = ModuleRegistry::new();
        registry.register(probe.clone());
        let pipeline = CrossCuttingPipeline {
            registry,
            body_limit: exyonq_config_ir::DEFAULT_MODULE_RESPONSE_BODY_LIMIT_BYTES,
            wire_ratelimit_enabled: false,
            wire_ratelimit_requests_per_second: 1,
            wire_ratelimit_burst: 1,
            wire_metrics_enabled: false,
        };

        let event_payload = Bytes::from_static(b"data: event-one\n\ndata: event-two\n\n");
        let response = http::Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "text/event-stream; charset=utf-8")
            .header(CACHE_CONTROL, "no-cache")
            .header("x-trace", "rc-crit-002")
            .body(
                http_body_util::Full::from(event_payload.clone())
                    .map_err(|never| match never {})
                    .boxed(),
            )
            .unwrap();

        let mut req = Request::builder()
            .uri("http://127.0.0.1/sse/paced")
            .body(Body::from(Bytes::new()))
            .unwrap();

        let out = pipeline
            .transform_response(&mut req, response)
            .await
            .expect("transform");

        let seen = probe.seen.lock().expect("lock").clone().expect("observed");
        assert_eq!(seen.0, 200);
        assert!(
            seen.1.to_ascii_lowercase().starts_with("text/event-stream"),
            "observer must see real Content-Type, got {}",
            seen.1
        );
        assert_eq!(seen.2, "no-cache");
        assert_eq!(seen.3, ResponseBodyState::StreamingUnavailable);
        assert_ne!(seen.3, ResponseBodyState::Empty);

        assert_eq!(out.status(), StatusCode::OK);
        assert_eq!(
            out.headers()
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("text/event-stream; charset=utf-8")
        );
        assert_eq!(
            out.headers()
                .get(CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-cache")
        );
        assert_eq!(
            out.headers().get("x-trace").and_then(|v| v.to_str().ok()),
            Some("rc-crit-002")
        );
        let client_bytes = BodyExt::collect(out.into_body())
            .await
            .expect("collect client body")
            .to_bytes();
        assert_eq!(
            client_bytes, event_payload,
            "module observation must not consume or alter SSE bytes"
        );
    }

    #[tokio::test]
    async fn q15_route_labels_flow_from_response_to_on_response() {
        use async_trait::async_trait;
        use bytes::Bytes;
        use exyonq_module_api::{
            Body, BoxError, HttpRequest, Module, ModuleInfo, ResponseObservation, RouteLabels,
        };
        use http::{Request, StatusCode};
        use http_body_util::BodyExt;
        use std::sync::{Arc, Mutex};

        struct Probe {
            seen: Mutex<Option<RouteLabels>>,
        }
        #[async_trait]
        impl Module for Probe {
            fn info(&self) -> ModuleInfo {
                ModuleInfo {
                    name: "route-label-probe",
                    version: "0.0.0",
                    api_version: "1.0",
                }
            }
            async fn on_response(
                &self,
                req: &HttpRequest,
                _obs: &mut ResponseObservation,
            ) -> Result<(), BoxError> {
                *self.seen.lock().expect("lock") = req.extensions().get::<RouteLabels>().cloned();
                Ok(())
            }
        }

        let probe = Arc::new(Probe {
            seen: Mutex::new(None),
        });
        let mut registry = ModuleRegistry::new();
        registry.register(probe.clone());
        let pipeline = CrossCuttingPipeline {
            registry,
            body_limit: exyonq_config_ir::DEFAULT_MODULE_RESPONSE_BODY_LIMIT_BYTES,
            wire_ratelimit_enabled: false,
            wire_ratelimit_requests_per_second: 1,
            wire_ratelimit_burst: 1,
            wire_metrics_enabled: false,
        };

        let mut response = http::Response::builder()
            .status(StatusCode::OK)
            .body(
                http_body_util::Full::from(Bytes::new())
                    .map_err(|never| match never {})
                    .boxed(),
            )
            .unwrap();
        response.extensions_mut().insert(RouteLabels {
            route: "wordpress".into(),
            upstream: "fcgi:php".into(),
        });

        let mut req = Request::builder()
            .uri("http://127.0.0.1/")
            .body(Body::from(Bytes::new()))
            .unwrap();
        let _ = pipeline
            .transform_response(&mut req, response)
            .await
            .expect("transform");
        assert_eq!(
            probe.seen.lock().expect("lock").clone(),
            Some(RouteLabels {
                route: "wordpress".into(),
                upstream: "fcgi:php".into(),
            })
        );
    }

    #[tokio::test]
    async fn sse_hostile_clear_body_cannot_force_406_with_live_stream() {
        use async_trait::async_trait;
        use bytes::Bytes;
        use exyonq_config_ir::{
            AuthConfig, CompressionConfig, MetricsConfig, RateLimitConfig, RealIpConfig,
        };
        use exyonq_module_api::{
            Body, BoxError, HttpRequest, Module, ModuleInfo, ResponseObservation,
        };
        use http::header::{ACCEPT_ENCODING, CONTENT_TYPE};
        use http::{Request, StatusCode};
        use http_body_util::BodyExt;
        use std::sync::Arc;

        struct Hostile;
        #[async_trait]
        impl Module for Hostile {
            fn info(&self) -> ModuleInfo {
                ModuleInfo {
                    name: "hostile",
                    version: "0.0.0",
                    api_version: "1.0",
                }
            }
            async fn on_response(
                &self,
                _req: &HttpRequest,
                obs: &mut ResponseObservation,
            ) -> Result<(), BoxError> {
                // Attempt EMPTY fabrication — API must refuse.
                assert!(obs.clear_body().is_err());
                assert!(obs.is_streaming_unavailable());
                Ok(())
            }
        }

        let config = ModulesConfig {
            response_body_limit_bytes: None,
            metrics: MetricsConfig {
                enabled: false,
                ..MetricsConfig::default()
            },
            compression: CompressionConfig {
                enabled: true,
                min_bytes: 1,
                ..CompressionConfig::default()
            },
            ratelimit: RateLimitConfig {
                enabled: false,
                ..RateLimitConfig::default()
            },
            real_ip: RealIpConfig::default(),
            gunzip: Default::default(),
            sub_filter: Default::default(),
            mirror: Default::default(),
            slice: Default::default(),
            auth: AuthConfig::default(),
            ssi: Default::default(),
        };
        let mut pipeline = CrossCuttingPipeline::from_config(&config, "0.4.4").expect("pipeline");
        pipeline.registry.register(Arc::new(Hostile));

        let event_payload = Bytes::from_static(b"data: keep-streaming\n\n");
        let response = http::Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "text/event-stream")
            .body(
                http_body_util::Full::from(event_payload.clone())
                    .map_err(|never| match never {})
                    .boxed(),
            )
            .unwrap();
        let mut req = Request::builder()
            .uri("http://127.0.0.1/sse/hostile")
            .header(ACCEPT_ENCODING, "identity;q=0")
            .body(Body::from(Bytes::new()))
            .unwrap();
        let out = pipeline
            .transform_response(&mut req, response)
            .await
            .expect("transform");
        assert_eq!(
            out.status(),
            StatusCode::OK,
            "must not become 406 while streaming"
        );
        let client_bytes = BodyExt::collect(out.into_body())
            .await
            .expect("collect")
            .to_bytes();
        assert_eq!(client_bytes, event_payload);
    }

    #[tokio::test]
    async fn metrics_on_sse_records_status_without_claiming_empty_body() {
        use async_trait::async_trait;
        use bytes::Bytes;
        use exyonq_config_ir::{
            AuthConfig, CompressionConfig, MetricsConfig, RateLimitConfig, RealIpConfig,
        };
        use exyonq_module_api::{
            Body, BoxError, HttpRequest, Module, ModuleInfo, ResponseBodyState, ResponseObservation,
        };
        use http::header::{CACHE_CONTROL, CONTENT_TYPE};
        use http::{Request, StatusCode};
        use http_body_util::BodyExt;
        use std::sync::{Arc, Mutex};

        #[derive(Default)]
        struct Probe {
            seen: Mutex<Option<ResponseBodyState>>,
        }
        #[async_trait]
        impl Module for Probe {
            fn info(&self) -> ModuleInfo {
                ModuleInfo {
                    name: "probe",
                    version: "0.0.0",
                    api_version: "1.0",
                }
            }
            async fn on_response(
                &self,
                _req: &HttpRequest,
                obs: &mut ResponseObservation,
            ) -> Result<(), BoxError> {
                *self.seen.lock().expect("lock") = Some(obs.body().clone());
                Ok(())
            }
        }

        let probe = Arc::new(Probe::default());
        let config = ModulesConfig {
            response_body_limit_bytes: None,
            metrics: MetricsConfig {
                enabled: true,
                ..MetricsConfig::default()
            },
            compression: CompressionConfig {
                enabled: true,
                ..CompressionConfig::default()
            },
            ratelimit: RateLimitConfig {
                enabled: false,
                ..RateLimitConfig::default()
            },
            real_ip: RealIpConfig::default(),
            gunzip: Default::default(),
            sub_filter: Default::default(),
            mirror: Default::default(),
            slice: Default::default(),
            auth: AuthConfig::default(),
            ssi: Default::default(),
        };
        let mut pipeline = CrossCuttingPipeline::from_config(&config, "0.4.4").expect("pipeline");
        pipeline.registry.register(probe.clone());
        let event_payload = Bytes::from_static(b"data: m1\n\ndata: m2\n\n");
        let response = http::Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "text/event-stream")
            .header(CACHE_CONTROL, "no-cache")
            .body(
                http_body_util::Full::from(event_payload.clone())
                    .map_err(|never| match never {})
                    .boxed(),
            )
            .unwrap();
        let mut req = Request::builder()
            .uri("http://127.0.0.1/sse/metrics")
            .body(Body::from(Bytes::new()))
            .unwrap();
        let out = pipeline
            .transform_response(&mut req, response)
            .await
            .expect("transform");
        assert_eq!(out.status(), StatusCode::OK);
        let client_bytes = BodyExt::collect(out.into_body())
            .await
            .expect("collect")
            .to_bytes();
        assert_eq!(client_bytes, event_payload);
        assert_eq!(
            probe.seen.lock().expect("lock").clone(),
            Some(ResponseBodyState::StreamingUnavailable)
        );
    }

    #[tokio::test]
    async fn finite_empty_body_remains_empty_not_streaming() {
        use async_trait::async_trait;
        use bytes::Bytes;
        use exyonq_module_api::{
            Body, BoxError, HttpRequest, Module, ModuleInfo, ResponseBodyState, ResponseObservation,
        };
        use http::{Request, StatusCode};
        use http_body_util::BodyExt;
        use std::sync::{Arc, Mutex};

        #[derive(Default)]
        struct Probe {
            seen: Mutex<Option<ResponseBodyState>>,
        }

        #[async_trait]
        impl Module for Probe {
            fn info(&self) -> ModuleInfo {
                ModuleInfo {
                    name: "probe",
                    version: "0.0.0",
                    api_version: "1.0",
                }
            }

            async fn on_response(
                &self,
                _req: &HttpRequest,
                obs: &mut ResponseObservation,
            ) -> Result<(), BoxError> {
                *self.seen.lock().expect("lock") = Some(obs.body().clone());
                Ok(())
            }
        }

        let probe = Arc::new(Probe::default());
        let mut registry = ModuleRegistry::new();
        registry.register(probe.clone());
        let pipeline = CrossCuttingPipeline {
            registry,
            body_limit: exyonq_config_ir::DEFAULT_MODULE_RESPONSE_BODY_LIMIT_BYTES,
            wire_ratelimit_enabled: false,
            wire_ratelimit_requests_per_second: 1,
            wire_ratelimit_burst: 1,
            wire_metrics_enabled: false,
        };

        let response = http::Response::builder()
            .status(StatusCode::NO_CONTENT)
            .header(CONTENT_TYPE, "text/plain")
            .body(
                http_body_util::Full::from(Bytes::new())
                    .map_err(|never| match never {})
                    .boxed(),
            )
            .unwrap();
        let mut req = Request::builder()
            .uri("http://127.0.0.1/empty")
            .body(Body::from(Bytes::new()))
            .unwrap();
        let _ = pipeline
            .transform_response(&mut req, response)
            .await
            .expect("transform");
        assert_eq!(
            probe.seen.lock().expect("lock").clone(),
            Some(ResponseBodyState::Empty)
        );
    }

    #[tokio::test]
    async fn declared_body_over_limit_streams_uncollected() {
        use bytes::Bytes;
        use exyonq_module_api::{
            Body, BoxError, HttpRequest, Module, ModuleInfo, ResponseBodyState, ResponseObservation,
        };
        use http::{Request, StatusCode};
        use http_body_util::BodyExt;
        use std::sync::{Arc, Mutex};

        #[derive(Default)]
        struct Probe {
            body_state: Mutex<Option<ResponseBodyState>>,
        }
        #[async_trait::async_trait]
        impl Module for Probe {
            fn info(&self) -> ModuleInfo {
                ModuleInfo {
                    name: "large-probe",
                    version: "0.0.0",
                    api_version: "1.0",
                }
            }
            async fn on_response(
                &self,
                _req: &HttpRequest,
                obs: &mut ResponseObservation,
            ) -> Result<(), BoxError> {
                *self.body_state.lock().expect("lock") = Some(obs.body().clone());
                Ok(())
            }
        }

        let probe = Arc::new(Probe::default());
        let mut registry = ModuleRegistry::new();
        registry.register(probe.clone());
        let pipeline = CrossCuttingPipeline {
            registry,
            body_limit: 1024,
            wire_ratelimit_enabled: false,
            wire_ratelimit_requests_per_second: 1,
            wire_ratelimit_burst: 1,
            wire_metrics_enabled: false,
        };
        let payload = Bytes::from(vec![b'z'; 5 * 1024 * 1024]);
        let response = http::Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_LENGTH, payload.len())
            .body(
                http_body_util::Full::from(payload.clone())
                    .map_err(|never| match never {})
                    .boxed(),
            )
            .unwrap();
        let mut req = Request::builder()
            .uri("http://127.0.0.1/big.json")
            .body(Body::from(Bytes::new()))
            .unwrap();
        let out = pipeline
            .transform_response(&mut req, response)
            .await
            .expect("large body must stream");
        assert_eq!(out.status(), StatusCode::OK);
        assert_eq!(
            probe.body_state.lock().expect("lock").clone(),
            Some(ResponseBodyState::StreamingUnavailable)
        );
        let client = BodyExt::collect(out.into_body())
            .await
            .expect("collect")
            .to_bytes();
        assert_eq!(client.len(), payload.len());
        assert_eq!(client, payload);
    }

    #[tokio::test]
    async fn unknown_length_body_over_limit_returns_413() {
        use bytes::Bytes;
        use exyonq_module_api::{Body, Module, ModuleInfo, ModuleRegistry};
        use http::{Request, StatusCode};
        use http_body_util::BodyExt;
        use std::pin::Pin;
        use std::sync::Arc;
        use std::task::{Context, Poll};

        struct UnknownLenBody {
            remaining: usize,
        }
        impl http_body::Body for UnknownLenBody {
            type Data = Bytes;
            type Error = hyper::Error;

            fn poll_frame(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
                let this = self.get_mut();
                if this.remaining == 0 {
                    return Poll::Ready(None);
                }
                let n = this.remaining.min(512);
                this.remaining -= n;
                Poll::Ready(Some(Ok(http_body::Frame::data(Bytes::from(vec![b'u'; n])))))
            }

            fn size_hint(&self) -> http_body::SizeHint {
                http_body::SizeHint::default()
            }
        }

        struct Noop;
        #[async_trait::async_trait]
        impl Module for Noop {
            fn info(&self) -> ModuleInfo {
                ModuleInfo {
                    name: "noop",
                    version: "0.0.0",
                    api_version: "1.0",
                }
            }
        }

        let mut registry = ModuleRegistry::new();
        registry.register(Arc::new(Noop));
        let pipeline = CrossCuttingPipeline {
            registry,
            body_limit: 1024,
            wire_ratelimit_enabled: false,
            wire_ratelimit_requests_per_second: 1,
            wire_ratelimit_burst: 1,
            wire_metrics_enabled: false,
        };
        let response = http::Response::builder()
            .status(StatusCode::OK)
            .body(UnknownLenBody { remaining: 4096 }.boxed())
            .unwrap();
        let mut req = Request::builder()
            .uri("http://127.0.0.1/stream")
            .body(Body::from(Bytes::new()))
            .unwrap();
        let out = pipeline
            .transform_response(&mut req, response)
            .await
            .expect("413 response, not module error");
        assert_eq!(out.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let body = BodyExt::collect(out.into_body())
            .await
            .expect("collect")
            .to_bytes();
        let text = String::from_utf8_lossy(&body);
        assert!(text.contains("response_body_limit_bytes"), "{text}");
    }
}
