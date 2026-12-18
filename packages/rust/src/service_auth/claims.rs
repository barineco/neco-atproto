// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

use super::failure::{ClaimName, ClaimViolation, LifetimeViolation, ServiceAuthFailure};
use neco_atproto_core::{Did, Nsid};
use necoherence::exact_json::JsonValue;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceAuthClaims {
    pub iss: Did,
    pub aud: Did,
    pub exp: i64,
    pub iat: Option<i64>,
    pub lxm: Option<Nsid>,
    pub jti: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceAuthPolicy {
    pub expected_aud: Did,
    pub expected_lxm: Option<Nsid>,
    pub now_seconds: i64,
    pub clock_skew_seconds: u64,
    pub max_lifetime_seconds: Option<u64>,
}

fn find_member<'a>(members: &'a [(String, JsonValue)], key: &str) -> Option<&'a JsonValue> {
    members
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value)
}

fn claim_error(claim: ClaimName, violation: ClaimViolation) -> ServiceAuthFailure {
    ServiceAuthFailure::Claim { claim, violation }
}

fn parse_required_did(
    members: &[(String, JsonValue)],
    claim: ClaimName,
) -> Result<Did, ServiceAuthFailure> {
    match find_member(members, claim.as_str()) {
        None => Err(claim_error(claim, ClaimViolation::Missing)),
        Some(JsonValue::Null) => Err(claim_error(claim, ClaimViolation::NullNotAllowed)),
        Some(JsonValue::Str(text)) => Did::new(text.as_str())
            .map_err(|source| claim_error(claim, ClaimViolation::InvalidDid { source })),
        Some(_) => Err(claim_error(claim, ClaimViolation::NotString)),
    }
}

fn parse_i64_value(value: &JsonValue, claim: ClaimName) -> Result<i64, ServiceAuthFailure> {
    match value {
        JsonValue::Null => Err(claim_error(claim, ClaimViolation::NullNotAllowed)),
        JsonValue::Int(integer) => match integer.to_string().parse::<i64>() {
            Ok(parsed) => Ok(parsed),
            Err(err) => {
                let _err = err;
                Err(claim_error(claim, ClaimViolation::NotInteger))
            }
        },
        _ => Err(claim_error(claim, ClaimViolation::NotInteger)),
    }
}

pub(super) fn parse_claims(value: &JsonValue) -> Result<ServiceAuthClaims, ServiceAuthFailure> {
    let JsonValue::Obj(members) = value else {
        return Err(claim_error(ClaimName::Claims, ClaimViolation::NotObject));
    };

    let iss = parse_required_did(members, ClaimName::Iss)?;
    let aud = parse_required_did(members, ClaimName::Aud)?;

    let exp = match find_member(members, "exp") {
        None => return Err(claim_error(ClaimName::Exp, ClaimViolation::Missing)),
        Some(val) => parse_i64_value(val, ClaimName::Exp)?,
    };

    let iat = match find_member(members, "iat") {
        None => None,
        Some(val) => Some(parse_i64_value(val, ClaimName::Iat)?),
    };

    let lxm = match find_member(members, "lxm") {
        None => None,
        Some(JsonValue::Null) => {
            return Err(claim_error(ClaimName::Lxm, ClaimViolation::NullNotAllowed))
        }
        Some(JsonValue::Str(text)) => Some(Nsid::new(text.as_str()).map_err(|source| {
            claim_error(ClaimName::Lxm, ClaimViolation::InvalidNsid { source })
        })?),
        Some(_) => return Err(claim_error(ClaimName::Lxm, ClaimViolation::NotString)),
    };

    let jti = match find_member(members, "jti") {
        None => None,
        Some(JsonValue::Null) => {
            return Err(claim_error(ClaimName::Jti, ClaimViolation::NullNotAllowed))
        }
        Some(JsonValue::Str(text)) => {
            if text.is_empty() {
                return Err(claim_error(ClaimName::Jti, ClaimViolation::EmptyString));
            }
            Some(text.clone())
        }
        Some(_) => return Err(claim_error(ClaimName::Jti, ClaimViolation::NotString)),
    };

    Ok(ServiceAuthClaims {
        iss,
        aud,
        exp,
        iat,
        lxm,
        jti,
    })
}

pub(super) fn validate_policy(
    claims: &ServiceAuthClaims,
    policy: &ServiceAuthPolicy,
) -> Result<(), ServiceAuthFailure> {
    if claims.aud != policy.expected_aud {
        return Err(ServiceAuthFailure::AudienceMismatch {
            expected: policy.expected_aud.clone(),
            actual: claims.aud.clone(),
        });
    }

    if let Some(expected_lxm) = &policy.expected_lxm {
        if claims.lxm.as_ref() != Some(expected_lxm) {
            return Err(ServiceAuthFailure::LexiconMethodMismatch {
                expected: expected_lxm.clone(),
                actual: claims.lxm.clone(),
            });
        }
    }

    let exp = i128::from(claims.exp);
    let now = i128::from(policy.now_seconds);
    let skew = i128::from(policy.clock_skew_seconds);

    if exp <= now - skew {
        return Err(ServiceAuthFailure::TokenExpired {
            exp: claims.exp,
            now_seconds: policy.now_seconds,
            clock_skew_seconds: policy.clock_skew_seconds,
        });
    }

    if let Some(iat_value) = claims.iat {
        let iat = i128::from(iat_value);
        if iat > now + skew {
            return Err(ServiceAuthFailure::IssuedInFuture {
                iat: iat_value,
                now_seconds: policy.now_seconds,
                clock_skew_seconds: policy.clock_skew_seconds,
            });
        }
        if exp < iat {
            return Err(ServiceAuthFailure::Lifetime(
                LifetimeViolation::ExpBeforeIat {
                    exp: claims.exp,
                    iat: iat_value,
                },
            ));
        }
        if let Some(max_lifetime) = policy.max_lifetime_seconds {
            if exp - iat > i128::from(max_lifetime) {
                return Err(ServiceAuthFailure::Lifetime(
                    LifetimeViolation::ExceedsMaxWithIat {
                        exp: claims.exp,
                        iat: iat_value,
                        max_lifetime_seconds: max_lifetime,
                    },
                ));
            }
        }
    } else if let Some(max_lifetime) = policy.max_lifetime_seconds {
        if exp > now + skew + i128::from(max_lifetime) {
            return Err(ServiceAuthFailure::Lifetime(
                LifetimeViolation::ExceedsMaxWithoutIat {
                    exp: claims.exp,
                    now_seconds: policy.now_seconds,
                    clock_skew_seconds: policy.clock_skew_seconds,
                    max_lifetime_seconds: max_lifetime,
                },
            ));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use necoherence::exact_json::parse_json_text;
    use std::error::Error;

    fn base_claims() -> ServiceAuthClaims {
        ServiceAuthClaims {
            iss: Did::new("did:plc:z72i7hdynmk6r22z27h6tvur").unwrap(),
            aud: Did::new("did:web:feedgen.example").unwrap(),
            exp: 1_700_000_120,
            iat: Some(1_700_000_000),
            lxm: Some(Nsid::new("app.bsky.feed.getFeedSkeleton").unwrap()),
            jti: Some("nonce-1".into()),
        }
    }

    fn base_policy() -> ServiceAuthPolicy {
        ServiceAuthPolicy {
            expected_aud: Did::new("did:web:feedgen.example").unwrap(),
            expected_lxm: Some(Nsid::new("app.bsky.feed.getFeedSkeleton").unwrap()),
            now_seconds: 1_700_000_000,
            clock_skew_seconds: 30,
            max_lifetime_seconds: Some(300),
        }
    }

    #[test]
    fn parse_claims_classifies_missing_null_type_and_format_failures() {
        let non_obj = parse_json_text(r#"["array"]"#).unwrap();
        assert!(matches!(
            parse_claims(&non_obj).unwrap_err(),
            ServiceAuthFailure::Claim {
                claim: ClaimName::Claims,
                violation: ClaimViolation::NotObject
            }
        ));

        for (json, expected_claim) in [
            (
                r#"{"aud":"did:web:feedgen.example","exp":1}"#,
                ClaimName::Iss,
            ),
            (
                r#"{"iss":"did:plc:z72i7hdynmk6r22z27h6tvur","exp":1}"#,
                ClaimName::Aud,
            ),
            (
                r#"{"iss":"did:plc:z72i7hdynmk6r22z27h6tvur","aud":"did:web:feedgen.example"}"#,
                ClaimName::Exp,
            ),
        ] {
            let val = parse_json_text(json).unwrap();
            assert!(matches!(
                parse_claims(&val).unwrap_err(),
                ServiceAuthFailure::Claim { claim, violation: ClaimViolation::Missing } if claim == expected_claim
            ));
        }

        for (json, expected_claim) in [
            (
                r#"{"iss":null,"aud":"did:web:feedgen.example","exp":1}"#,
                ClaimName::Iss,
            ),
            (
                r#"{"iss":"did:plc:z72i7hdynmk6r22z27h6tvur","aud":null,"exp":1}"#,
                ClaimName::Aud,
            ),
            (
                r#"{"iss":"did:plc:z72i7hdynmk6r22z27h6tvur","aud":"did:web:feedgen.example","exp":null}"#,
                ClaimName::Exp,
            ),
            (
                r#"{"iss":"did:plc:z72i7hdynmk6r22z27h6tvur","aud":"did:web:feedgen.example","exp":1,"iat":null}"#,
                ClaimName::Iat,
            ),
            (
                r#"{"iss":"did:plc:z72i7hdynmk6r22z27h6tvur","aud":"did:web:feedgen.example","exp":1,"lxm":null}"#,
                ClaimName::Lxm,
            ),
            (
                r#"{"iss":"did:plc:z72i7hdynmk6r22z27h6tvur","aud":"did:web:feedgen.example","exp":1,"jti":null}"#,
                ClaimName::Jti,
            ),
        ] {
            let val = parse_json_text(json).unwrap();
            assert!(matches!(
                parse_claims(&val).unwrap_err(),
                ServiceAuthFailure::Claim { claim, violation: ClaimViolation::NullNotAllowed } if claim == expected_claim
            ));
        }

        let bad_did =
            parse_json_text(r#"{"iss":"not-a-did","aud":"did:web:feedgen.example","exp":1}"#)
                .unwrap();
        let err = parse_claims(&bad_did).unwrap_err();
        assert!(matches!(
            err,
            ServiceAuthFailure::Claim {
                claim: ClaimName::Iss,
                violation: ClaimViolation::InvalidDid { .. }
            }
        ));
        assert!(err.source().is_some());

        let bad_nsid = parse_json_text(
            r#"{"iss":"did:plc:z72i7hdynmk6r22z27h6tvur","aud":"did:web:feedgen.example","exp":1,"lxm":"bad_nsid"}"#,
        )
        .unwrap();
        let err = parse_claims(&bad_nsid).unwrap_err();
        assert!(matches!(
            err,
            ServiceAuthFailure::Claim {
                claim: ClaimName::Lxm,
                violation: ClaimViolation::InvalidNsid { .. }
            }
        ));
        assert!(err.source().is_some());

        let empty_jti = parse_json_text(
            r#"{"iss":"did:plc:z72i7hdynmk6r22z27h6tvur","aud":"did:web:feedgen.example","exp":1,"jti":""}"#,
        )
        .unwrap();
        assert!(matches!(
            parse_claims(&empty_jti).unwrap_err(),
            ServiceAuthFailure::Claim {
                claim: ClaimName::Jti,
                violation: ClaimViolation::EmptyString
            }
        ));

        let non_int_exp = parse_json_text(
            r#"{"iss":"did:plc:z72i7hdynmk6r22z27h6tvur","aud":"did:web:feedgen.example","exp":1.5}"#,
        )
        .unwrap();
        assert!(matches!(
            parse_claims(&non_int_exp).unwrap_err(),
            ServiceAuthFailure::Claim {
                claim: ClaimName::Exp,
                violation: ClaimViolation::NotInteger
            }
        ));
    }

    #[test]
    fn validate_policy_checks_boundaries_and_none_branches() {
        let mut claims = base_claims();
        let mut policy = base_policy();

        claims.iat = None;
        claims.exp = policy.now_seconds - policy.clock_skew_seconds as i64;
        assert!(matches!(
            validate_policy(&claims, &policy).unwrap_err(),
            ServiceAuthFailure::TokenExpired { .. }
        ));

        claims.exp = policy.now_seconds - policy.clock_skew_seconds as i64 + 1;
        assert!(validate_policy(&claims, &policy).is_ok());

        claims.exp = policy.now_seconds + 200;
        claims.iat = Some(policy.now_seconds + policy.clock_skew_seconds as i64);
        assert!(validate_policy(&claims, &policy).is_ok());

        claims.iat = Some(policy.now_seconds + policy.clock_skew_seconds as i64 + 1);
        assert!(matches!(
            validate_policy(&claims, &policy).unwrap_err(),
            ServiceAuthFailure::IssuedInFuture { .. }
        ));

        claims.iat = Some(policy.now_seconds);
        claims.exp = policy.now_seconds + 300;
        assert!(validate_policy(&claims, &policy).is_ok());

        claims.exp = policy.now_seconds + 301;
        assert!(matches!(
            validate_policy(&claims, &policy).unwrap_err(),
            ServiceAuthFailure::Lifetime(LifetimeViolation::ExceedsMaxWithIat { .. })
        ));

        claims.iat = None;
        claims.exp = policy.now_seconds + policy.clock_skew_seconds as i64 + 301;
        assert!(matches!(
            validate_policy(&claims, &policy).unwrap_err(),
            ServiceAuthFailure::Lifetime(LifetimeViolation::ExceedsMaxWithoutIat { .. })
        ));

        claims.exp = policy.now_seconds + policy.clock_skew_seconds as i64 + 300;
        assert!(validate_policy(&claims, &policy).is_ok());

        claims.exp = 10_000_000_000;
        claims.lxm = None;
        policy.max_lifetime_seconds = None;
        policy.expected_lxm = None;
        assert!(validate_policy(&claims, &policy).is_ok());
    }
}
