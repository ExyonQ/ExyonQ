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
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct RevisionState {
    pub revision: u64,
}

impl RevisionState {
    /// Strong validator for the configuration-revision resource. It is not
    /// attached to the permission-filtered `/config` representation, whose
    /// bytes differ per token; that representation carries its own strong
    /// content hash.
    pub fn etag(self) -> String {
        format!("\"rev-{}\"", self.revision)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IfMatchOutcome {
    /// A strong member matched the current revision.
    StrongMatch,
    /// The HTTP condition is true via `*` (the target representation exists),
    /// but no explicit revision was supplied.
    Wildcard,
    /// No strong member matched (weak-only, stale or empty after weak members).
    NoMatch,
    Missing,
    /// Invalid syntax, including `*` mixed with entity-tags.
    Malformed,
}

/// Evaluate If-Match with RFC 9110 strong comparison. Weak members are ignored
/// for matching but do not invalidate a strong member that matches. `*` is a
/// syntactically valid wildcard and is kept distinct from a strong match so
/// the caller can apply its additional explicit-revision policy without
/// pretending the HTTP comparison was false.
pub fn evaluate_if_match(value: Option<&str>, current: RevisionState) -> IfMatchOutcome {
    let Some(raw) = value else {
        return IfMatchOutcome::Missing;
    };
    let raw = raw.trim();
    if raw.is_empty() {
        return IfMatchOutcome::Malformed;
    }
    if raw == "*" {
        return IfMatchOutcome::Wildcard;
    }
    let mut strong_members = 0usize;
    for part in raw.split(',') {
        let part = part.trim();
        if part.is_empty() || part == "*" {
            return IfMatchOutcome::Malformed;
        }
        if let Some(tag) = part.strip_prefix("W/") {
            if strong_tag_value(tag).is_none() {
                return IfMatchOutcome::Malformed;
            }
            continue;
        }
        let Some(rev) = strong_tag_value(part) else {
            return IfMatchOutcome::Malformed;
        };
        strong_members += 1;
        if rev == current.revision {
            return IfMatchOutcome::StrongMatch;
        }
    }
    let _ = strong_members;
    IfMatchOutcome::NoMatch
}

fn strong_tag_value(tag: &str) -> Option<u64> {
    let inner = tag.strip_prefix("\"rev-")?.strip_suffix('"')?;
    inner.parse::<u64>().ok()
}

/// Backwards-compatible boolean helper. It deliberately treats `*` as false
/// because callers that use it require an explicit revision; HTTP-level
/// callers should use [`evaluate_if_match`] to return 428 rather than 412.
pub fn matches_current(if_match: Option<&str>, current: RevisionState, required: bool) -> bool {
    check_if_match(if_match, current, required).is_ok()
}

/// Map the HTTP comparison to the API error contract. A wildcard satisfies the
/// HTTP condition but this write policy additionally requires an explicit
/// revision, so it is 428 Precondition Required, not 412. Missing/stale/weak
/// tags are 412; malformed syntax is 400.
pub fn check_if_match(
    if_match: Option<&str>,
    current: RevisionState,
    required: bool,
) -> Result<(), crate::error::CtrlError> {
    match evaluate_if_match(if_match, current) {
        IfMatchOutcome::StrongMatch => Ok(()),
        IfMatchOutcome::Missing if !required => Ok(()),
        IfMatchOutcome::Wildcard => Err(crate::error::CtrlError::PreconditionRequired),
        IfMatchOutcome::Malformed => Err(crate::error::CtrlError::BadRequest(
            "malformed If-Match header".to_owned(),
        )),
        IfMatchOutcome::Missing | IfMatchOutcome::NoMatch => {
            Err(crate::error::CtrlError::PreconditionFailed)
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    fn state(rev: u64) -> RevisionState {
        RevisionState { revision: rev }
    }

    #[test]
    fn strong_exact_and_lists_with_a_strong_match_pass() {
        assert_eq!(
            evaluate_if_match(Some("\"rev-42\""), state(42)),
            IfMatchOutcome::StrongMatch
        );
        assert_eq!(
            evaluate_if_match(Some("\"rev-41\", W/\"rev-42\", \"rev-42\""), state(42)),
            IfMatchOutcome::StrongMatch
        );
    }

    #[test]
    fn weak_only_and_stale_are_false() {
        assert_eq!(
            evaluate_if_match(Some("W/\"rev-42\""), state(42)),
            IfMatchOutcome::NoMatch
        );
        assert_eq!(
            evaluate_if_match(Some("\"rev-41\""), state(42)),
            IfMatchOutcome::NoMatch
        );
        assert_eq!(evaluate_if_match(None, state(42)), IfMatchOutcome::Missing);
    }

    #[test]
    fn wildcard_is_kept_separate_and_mixed_wildcard_is_malformed() {
        assert_eq!(
            evaluate_if_match(Some("*"), state(42)),
            IfMatchOutcome::Wildcard
        );
        assert_eq!(
            evaluate_if_match(Some("* , \"rev-42\""), state(42)),
            IfMatchOutcome::Malformed
        );
        assert_eq!(
            evaluate_if_match(Some(""), state(42)),
            IfMatchOutcome::Malformed
        );
        assert_eq!(
            evaluate_if_match(Some("garbage"), state(42)),
            IfMatchOutcome::Malformed
        );
    }

    #[test]
    fn strong_comparison_is_not_weakened_by_a_weak_member() {
        assert_eq!(
            evaluate_if_match(Some("W/\"rev-42\""), state(42)),
            IfMatchOutcome::NoMatch
        );
        assert_eq!(
            evaluate_if_match(Some("W/\"rev-42\", \"rev-42\""), state(42)),
            IfMatchOutcome::StrongMatch
        );
    }
}
