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
//! FastCGI cache hooks registered at composition root (CLI) — no `exyonq-mod-fastcgi` prod dep in core.

use bytes::Bytes;
use exyonq_cache::{CacheKey, CacheLoadOutcome, CacheServeOutcome, ResponseCache, Singleflight};
use exyonq_module_api::{assess_cacheability, CacheRejection, CompiledCachePolicy};
use http::Method;
use std::future::Future;
use std::pin::Pin;
use std::sync::OnceLock;

type BoxBody = http_body_util::combinators::BoxBody<Bytes, hyper::Error>;

pub fn prepare_fcgi_cache_load(
    status: u16,
    headers: Vec<(String, String)>,
    body: Bytes,
    max_object_bytes: usize,
    request_headers: &[(String, String)],
) -> CacheLoadOutcome {
    if body.len() > max_object_bytes {
        return CacheLoadOutcome {
            status,
            headers,
            body,
            store: false,
            rejection: Some(CacheRejection::BodyTooLarge),
            static_identity: None,
            invalidation_tags: std::sync::Arc::from([]),
        };
    }
    let assessment = assess_cacheability(
        "GET",
        request_headers,
        status,
        &headers,
        body.len(),
        max_object_bytes,
    );
    CacheLoadOutcome {
        status,
        headers,
        body,
        store: assessment.is_ok(),
        rejection: assessment.err(),
        static_identity: None,
        invalidation_tags: std::sync::Arc::from([]),
    }
}

type ServeFuture<'a> =
    Pin<Box<dyn Future<Output = (hyper::Response<BoxBody>, CacheServeOutcome)> + Send + 'a>>;

pub type ServeFn = for<'a> fn(
    &'a ResponseCache,
    &'a Singleflight,
    CacheKey,
    usize,
    u64,
    &'a Method,
    &'a CompiledCachePolicy,
    u64,
    std::sync::Arc<[String]>,
    Option<u64>,
    Box<dyn FnOnce() -> Pin<Box<dyn Future<Output = CacheLoadOutcome> + Send>> + Send + 'a>,
) -> ServeFuture<'a>;

#[derive(Clone, Copy)]
pub struct FcgiCacheMetricsFns {
    pub hits: fn() -> u64,
    pub misses: fn() -> u64,
    pub insertions: fn() -> u64,
    pub rejections: fn() -> u64,
    pub reset: fn(),
}

pub struct FcgiCacheHooks {
    pub serve: ServeFn,
    pub metrics: FcgiCacheMetricsFns,
}

static HOOKS: OnceLock<FcgiCacheHooks> = OnceLock::new();

pub fn register_fcgi_cache_hooks(hooks: FcgiCacheHooks) -> Result<(), FcgiCacheHooks> {
    HOOKS.set(hooks)
}

fn hooks() -> &'static FcgiCacheHooks {
    HOOKS
        .get()
        .expect("register_fcgi_cache_hooks must run at CLI startup before serving FastCGI cache")
}

#[allow(clippy::too_many_arguments)]
pub async fn serve_fastcgi_with_cache<F, Fut>(
    cache: &ResponseCache,
    singleflight: &Singleflight,
    key: CacheKey,
    route_idx: usize,
    runtime_generation: u64,
    client_method: &Method,
    policy: &CompiledCachePolicy,
    site_id: u64,
    route_tags: std::sync::Arc<[String]>,
    url_group: Option<u64>,
    load: F,
) -> (hyper::Response<BoxBody>, CacheServeOutcome)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = CacheLoadOutcome> + Send + 'static,
{
    let load_box = Box::new(move || {
        let fut = load();
        Box::pin(fut) as Pin<Box<dyn Future<Output = CacheLoadOutcome> + Send>>
    });
    (hooks().serve)(
        cache,
        singleflight,
        key,
        route_idx,
        runtime_generation,
        client_method,
        policy,
        site_id,
        route_tags,
        url_group,
        load_box,
    )
    .await
}

/// Build hooks from module function pointers (CLI / integration tests).
pub fn fcgi_cache_hooks_from_module(
    serve: ServeFn,
    metrics: FcgiCacheMetricsFns,
) -> FcgiCacheHooks {
    FcgiCacheHooks { serve, metrics }
}
