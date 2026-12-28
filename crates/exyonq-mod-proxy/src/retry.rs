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
//! FIX-11 — bounded upstream retry/failover policy (extends Cap021).

use exyonq_module_api::proxy_dispatch::{ProxyMethod, ProxyRetryPolicy};
use std::time::{Duration, Instant};

/// Cap021 v1 hard ceiling (config rejects higher).
pub const CAP021_MAX_CONNECT_RETRIES_V1: u8 = 1;

/// FIX-11: why an attempt may be retried. `Status` covers 502/503/504 only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryClass {
    Connect,
    Timeout,
    Status(u16),
}

impl RetryClass {
    pub fn label(self) -> &'static str {
        match self {
            Self::Connect => "connect",
            Self::Timeout => "timeout",
            Self::Status(502) => "status_502",
            Self::Status(503) => "status_503",
            Self::Status(504) => "status_504",
            Self::Status(_) => "status",
        }
    }
}

/// RFC 9110 idempotent methods. A `POST`/`PATCH` body is never replayed after it
/// may have reached the upstream; connect-class failures remain safe for every
/// method because the dial itself failed.
pub fn is_idempotent_method(method: ProxyMethod) -> bool {
    matches!(
        method,
        ProxyMethod::Get
            | ProxyMethod::Head
            | ProxyMethod::Put
            | ProxyMethod::Delete
            | ProxyMethod::Options
    )
}

/// FIX-11: whether this class/method/attempt may be retried under `policy`.
///
/// `remaining` is the wall budget left before the upstream deadline. A zero
/// budget never retries; a `Status` retry additionally requires an idempotent
/// method (the response body was received but the client has not seen it).
pub fn may_retry(
    policy: &ProxyRetryPolicy,
    method: ProxyMethod,
    class: RetryClass,
    attempts_used: u8,
    remaining: Duration,
) -> bool {
    if attempts_used >= policy.max_attempts.saturating_sub(1) || remaining.is_zero() {
        return false;
    }
    match class {
        RetryClass::Connect => policy.retry_connect,
        RetryClass::Timeout => policy.retry_timeout && is_idempotent_method(method),
        RetryClass::Status(status) => policy.retries_status(status) && is_idempotent_method(method),
    }
}

/// Per-attempt budget: the remaining wall budget capped by the configured
/// attempt timeout. `Duration::ZERO` means "no per-attempt cap" (legacy slots
/// and tests build targets without an explicit attempt deadline).
pub fn attempt_budget(policy: &ProxyRetryPolicy, remaining: Duration) -> Duration {
    if policy.attempt_timeout.is_zero() {
        remaining
    } else {
        remaining.min(policy.attempt_timeout)
    }
}

/// Exponential backoff bounded by the remaining wall budget.
///
/// `attempts_used` is the number of retries already issued (0 for the first
/// retry). `backoff = 0` means "retry immediately".
pub fn retry_backoff(
    policy: &ProxyRetryPolicy,
    attempts_used: u8,
    remaining: Duration,
) -> Duration {
    if policy.backoff.is_zero() {
        return Duration::ZERO;
    }
    let factor = 1u32
        .checked_shl(u32::from(attempts_used))
        .unwrap_or(u32::MAX);
    let delay = policy
        .backoff
        .checked_mul(factor)
        .unwrap_or(Duration::MAX)
        .min(policy.budget);
    delay.min(remaining)
}

/// Default when `max_connect_retries` omitted from config.
pub const CAP021_DEFAULT_MAX_CONNECT_RETRIES: u8 = 1;

/// Result of one upstream Hyper attempt before status mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamAttemptClass {
    /// `hyper_util` Connect kind — proven no request bytes sent.
    ConnectFailed,
    /// Whole-attempt wall timeout (ambiguous) — do not retry.
    TimedOut,
    /// Send/protocol/other Hyper error — may have sent bytes — do not retry.
    UnretryableError,
}

/// True only for Hyper legacy client connect-class errors.
pub fn is_connect_error(err: &hyper_util::client::legacy::Error) -> bool {
    err.is_connect()
}

pub fn classify_hyper_error(err: &hyper_util::client::legacy::Error) -> UpstreamAttemptClass {
    if is_connect_error(err) {
        UpstreamAttemptClass::ConnectFailed
    } else {
        UpstreamAttemptClass::UnretryableError
    }
}

/// Remaining budget from a shared deadline. Zero ⇒ no further attempt.
pub fn remaining_budget(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

/// Cap037: build a shared wall deadline without panicking on Duration overflow.
/// Overflow ⇒ deadline already elapsed (immediate TimedOut path).
pub fn shared_deadline(timeout: Duration) -> Instant {
    Instant::now().checked_add(timeout).unwrap_or_else(|| {
        Instant::now()
            .checked_sub(Duration::from_secs(1))
            .unwrap_or_else(Instant::now)
    })
}

/// Whether another connect-only attempt is allowed.
pub fn may_retry_connect(
    max_connect_retries: u8,
    retries_used: u8,
    class: UpstreamAttemptClass,
    remaining: Duration,
) -> bool {
    class == UpstreamAttemptClass::ConnectFailed
        && retries_used < max_connect_retries
        && !remaining.is_zero()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_connect_class_retries_within_budget() {
        assert!(may_retry_connect(
            1,
            0,
            UpstreamAttemptClass::ConnectFailed,
            Duration::from_millis(10)
        ));
        assert!(!may_retry_connect(
            1,
            1,
            UpstreamAttemptClass::ConnectFailed,
            Duration::from_millis(10)
        ));
        assert!(!may_retry_connect(
            1,
            0,
            UpstreamAttemptClass::TimedOut,
            Duration::from_millis(10)
        ));
        assert!(!may_retry_connect(
            1,
            0,
            UpstreamAttemptClass::UnretryableError,
            Duration::from_millis(10)
        ));
        assert!(!may_retry_connect(
            1,
            0,
            UpstreamAttemptClass::ConnectFailed,
            Duration::ZERO
        ));
        assert!(!may_retry_connect(
            0,
            0,
            UpstreamAttemptClass::ConnectFailed,
            Duration::from_millis(10)
        ));
    }

    #[test]
    fn shared_deadline_overflow_is_elapsed_not_panic() {
        let d = shared_deadline(Duration::MAX);
        assert!(remaining_budget(d).is_zero());
    }

    fn f11_policy() -> ProxyRetryPolicy {
        ProxyRetryPolicy {
            max_attempts: 3,
            retry_connect: true,
            retry_timeout: true,
            retry_status_502: true,
            retry_status_503: false,
            retry_status_504: true,
            backoff: Duration::from_millis(10),
            budget: Duration::from_secs(1),
            attempt_timeout: Duration::from_millis(200),
        }
    }

    #[test]
    fn f11_timeout_and_5xx_retry_only_idempotent_methods() {
        let policy = f11_policy();
        let left = Duration::from_millis(500);
        assert!(may_retry(
            &policy,
            ProxyMethod::Get,
            RetryClass::Timeout,
            0,
            left
        ));
        assert!(!may_retry(
            &policy,
            ProxyMethod::Post,
            RetryClass::Timeout,
            0,
            left
        ));
        assert!(may_retry(
            &policy,
            ProxyMethod::Get,
            RetryClass::Status(502),
            0,
            left
        ));
        assert!(!may_retry(
            &policy,
            ProxyMethod::Post,
            RetryClass::Status(502),
            0,
            left
        ));
        assert!(!may_retry(
            &policy,
            ProxyMethod::Get,
            RetryClass::Status(503),
            0,
            left
        ));
        assert!(!may_retry(
            &policy,
            ProxyMethod::Get,
            RetryClass::Status(500),
            0,
            left
        ));
    }

    #[test]
    fn f11_connect_retries_every_method_but_never_past_budget_or_attempts() {
        let policy = f11_policy();
        let left = Duration::from_millis(500);
        assert!(may_retry(
            &policy,
            ProxyMethod::Post,
            RetryClass::Connect,
            0,
            left
        ));
        // max_attempts = 3 → at most two retries (attempts_used 0 and 1).
        assert!(may_retry(
            &policy,
            ProxyMethod::Get,
            RetryClass::Connect,
            1,
            left
        ));
        assert!(!may_retry(
            &policy,
            ProxyMethod::Get,
            RetryClass::Connect,
            2,
            left
        ));
        assert!(!may_retry(
            &policy,
            ProxyMethod::Get,
            RetryClass::Connect,
            0,
            Duration::ZERO
        ));
    }

    #[test]
    fn f11_backoff_is_exponential_and_bounded() {
        let mut policy = f11_policy();
        policy.backoff = Duration::from_millis(10);
        assert_eq!(
            retry_backoff(&policy, 0, Duration::from_millis(500)),
            Duration::from_millis(10)
        );
        assert_eq!(
            retry_backoff(&policy, 2, Duration::from_millis(500)),
            Duration::from_millis(40)
        );
        assert_eq!(
            retry_backoff(&policy, 2, Duration::from_millis(5)),
            Duration::from_millis(5)
        );
        policy.backoff = Duration::ZERO;
        assert_eq!(
            retry_backoff(&policy, 3, Duration::from_secs(1)),
            Duration::ZERO
        );
    }
    #[test]
    fn f11_attempt_budget_caps_and_zero_means_uncapped() {
        let mut policy = f11_policy();
        assert_eq!(
            attempt_budget(&policy, Duration::from_secs(3)),
            Duration::from_millis(200)
        );
        policy.attempt_timeout = Duration::ZERO;
        assert_eq!(
            attempt_budget(&policy, Duration::from_secs(3)),
            Duration::from_secs(3)
        );
    }
}
