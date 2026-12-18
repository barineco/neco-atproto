// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

use super::{
    dpop,
    http::{OAuthExecuteError, OAuthResponse, Request},
    metadata::ServerOrigin,
    nonce::NonceAccess,
    protocol::{auth_header_has_dpop_nonce_challenge, fail, field},
    runtime::Scope,
    store::NonceKey,
    values::{DpopNonce, DpopNonceNamespace, PrivateKey},
    OAuthFailure, OAuthFailureKind, OAuthHttpClient, OAuthOperation, OAuthPredicate, OAuthStage,
};
use crate::refresh_exchange::{
    extract_json_error_name, ChallengeObservation, ExchangeOperation, ExchangeReport, NotSentCause,
    NotSentFailure, OAuthErrorName, RefreshExchange, Rejection, UnknownCause, UnknownFailure,
};
use reqwest::Method;
use serde_json::Value;
use url::Url;

pub(super) struct NonceExchangeResult {
    pub(super) report: ExchangeReport<OAuthResponse>,
    pub(super) raw: Result<OAuthResponse, OAuthFailure>,
    pub(super) observed_nonce: Option<DpopNonce>,
}

struct CoreOutcome {
    outcome: NonceExchangeOutcome,
    observed_nonce: Option<DpopNonce>,
}

enum NonceExchangeOutcome {
    Accepted {
        retried: bool,
        response: OAuthResponse,
    },
    ChallengedAgain {
        observation: ChallengeObservation,
        response: OAuthResponse,
    },
    NotSent {
        retried: bool,
        cause: NotSentCause,
        failure: OAuthFailure,
    },
    Rejected {
        retried: bool,
        rejection: Rejection,
        raw: Result<OAuthResponse, OAuthFailure>,
    },
    Unknown {
        retried: bool,
        cause: UnknownCause,
        raw: Result<OAuthResponse, OAuthFailure>,
    },
}

impl NonceExchangeOutcome {
    fn into_raw(self) -> Result<OAuthResponse, OAuthFailure> {
        match self {
            Self::Accepted { response, .. } | Self::ChallengedAgain { response, .. } => {
                Ok(response)
            }
            Self::NotSent { failure, .. } => Err(failure),
            Self::Rejected { raw, .. } | Self::Unknown { raw, .. } => raw,
        }
    }

    fn into_report_and_raw(
        self,
        operation: ExchangeOperation,
        observed_nonce: Option<DpopNonce>,
    ) -> NonceExchangeResult {
        match self {
            Self::Accepted { retried, response } => NonceExchangeResult {
                report: wrap_report(retried, RefreshExchange::Accepted(response.clone())),
                raw: Ok(response),
                observed_nonce,
            },
            Self::ChallengedAgain {
                observation,
                response,
            } => NonceExchangeResult {
                report: ExchangeReport::ChallengedAgain(observation),
                raw: Ok(response),
                observed_nonce,
            },
            Self::NotSent {
                retried,
                cause,
                failure,
            } => NonceExchangeResult {
                report: wrap_report(
                    retried,
                    RefreshExchange::NotSent(NotSentFailure { operation, cause }),
                ),
                raw: Err(failure),
                observed_nonce,
            },
            Self::Rejected {
                retried,
                rejection,
                raw,
            } => NonceExchangeResult {
                report: wrap_report(retried, RefreshExchange::Rejected(rejection)),
                raw,
                observed_nonce,
            },
            Self::Unknown {
                retried,
                cause,
                raw,
            } => NonceExchangeResult {
                report: wrap_report(
                    retried,
                    RefreshExchange::Unknown(UnknownFailure { operation, cause }),
                ),
                raw,
                observed_nonce,
            },
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn send_with_dpop_nonce(
    http: &mut OAuthHttpClient,
    scope: &Scope,
    stage: OAuthStage,
    target: Url,
    method: Method,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    key: &PrivateKey,
    origin: &ServerOrigin,
    namespace: DpopNonceNamespace,
    nonces: &mut dyn NonceAccess,
    access: Option<&str>,
    prepared_proof: Option<String>,
) -> (Result<OAuthResponse, OAuthFailure>, Option<DpopNonce>) {
    let core = send_with_dpop_nonce_core(
        http,
        scope,
        stage,
        target,
        method,
        headers,
        body,
        key,
        origin,
        namespace,
        nonces,
        access,
        prepared_proof,
    );
    (core.outcome.into_raw(), core.observed_nonce)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn send_with_dpop_nonce_report(
    http: &mut OAuthHttpClient,
    scope: &Scope,
    stage: OAuthStage,
    target: Url,
    method: Method,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    key: &PrivateKey,
    origin: &ServerOrigin,
    namespace: DpopNonceNamespace,
    nonces: &mut dyn NonceAccess,
    access: Option<&str>,
    prepared_proof: Option<String>,
    exchange_operation: ExchangeOperation,
) -> NonceExchangeResult {
    let core = send_with_dpop_nonce_core(
        http,
        scope,
        stage,
        target,
        method,
        headers,
        body,
        key,
        origin,
        namespace,
        nonces,
        access,
        prepared_proof,
    );
    core.outcome
        .into_report_and_raw(exchange_operation, core.observed_nonce)
}

#[allow(clippy::too_many_arguments)]
fn send_with_dpop_nonce_core(
    http: &mut OAuthHttpClient,
    scope: &Scope,
    stage: OAuthStage,
    target: Url,
    method: Method,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    key: &PrivateKey,
    origin: &ServerOrigin,
    namespace: DpopNonceNamespace,
    nonces: &mut dyn NonceAccess,
    access: Option<&str>,
    mut prepared_proof: Option<String>,
) -> CoreOutcome {
    let nonce_key = NonceKey::new(origin, namespace);
    let mut local_nonce = if prepared_proof.is_some() {
        None
    } else {
        match nonces.get(&nonce_key) {
            Ok(existing) => existing,
            Err(store_err) => {
                let failure = OAuthFailure::store(scope.operation, OAuthStage::Active, store_err);
                return CoreOutcome {
                    outcome: NonceExchangeOutcome::NotSent {
                        retried: false,
                        cause: NotSentCause::InvalidRequest,
                        failure,
                    },
                    observed_nonce: None,
                };
            }
        }
    };
    let mut observed_nonce: Option<DpopNonce> = None;

    for retry in 0..=1 {
        let retried = retry > 0;
        let proof = match prepared_proof.take() {
            Some(proof) => proof,
            None => match dpop::proof(
                &mut http.runtime,
                key,
                method.as_str(),
                &target,
                local_nonce.as_ref().map(DpopNonce::text),
                access,
            ) {
                Ok(proof) => proof,
                Err(failure) => {
                    let failure = failure.at(scope.operation, stage);
                    let cause = match failure.kind {
                        OAuthFailureKind::Deadline => NotSentCause::DeadlineBeforeSend,
                        OAuthFailureKind::Cancelled => NotSentCause::CancelledBeforeSend,
                        _ => NotSentCause::InvalidRequest,
                    };
                    return CoreOutcome {
                        outcome: NonceExchangeOutcome::NotSent {
                            retried,
                            cause,
                            failure,
                        },
                        observed_nonce,
                    };
                }
            },
        };
        let mut request_headers = headers.clone();
        request_headers.push(("dpop".into(), proof));
        if let Some(token) = access {
            request_headers.push(("authorization".into(), format!("DPoP {token}")));
        }
        let response = match http.execute_exchange(
            scope,
            stage,
            Request {
                method: method.clone(),
                target: target.clone(),
                headers: request_headers,
                body: body.clone(),
            },
        ) {
            Ok(response) => response,
            Err(exec_error) => {
                return CoreOutcome {
                    outcome: map_execute_error(retried, exec_error),
                    observed_nonce,
                };
            }
        };
        if challenge(&response, namespace) {
            match nonce(&response, scope.operation, stage) {
                Ok(fresh_nonce) => {
                    local_nonce = Some(fresh_nonce.clone());
                    observed_nonce = Some(fresh_nonce);
                    if retry == 0 {
                        continue;
                    }
                    let observation = ChallengeObservation {
                        status: response.status,
                        error: response_oauth_error(&response, namespace),
                    };
                    return CoreOutcome {
                        outcome: NonceExchangeOutcome::ChallengedAgain {
                            observation,
                            response,
                        },
                        observed_nonce,
                    };
                }
                Err(nonce_failure) => {
                    let rejection = Rejection {
                        status: response.status,
                        error: response_oauth_error(&response, namespace),
                    };
                    return CoreOutcome {
                        outcome: NonceExchangeOutcome::Rejected {
                            retried,
                            rejection,
                            raw: Err(nonce_failure),
                        },
                        observed_nonce,
                    };
                }
            }
        }
        if (200..300).contains(&response.status) {
            match nonce(&response, scope.operation, stage) {
                Ok(fresh_nonce) => {
                    observed_nonce = Some(fresh_nonce);
                    return CoreOutcome {
                        outcome: NonceExchangeOutcome::Accepted { retried, response },
                        observed_nonce,
                    };
                }
                Err(nonce_failure) => {
                    return CoreOutcome {
                        outcome: NonceExchangeOutcome::Unknown {
                            retried,
                            cause: UnknownCause::MissingDpopNonce,
                            raw: Err(nonce_failure),
                        },
                        observed_nonce,
                    };
                }
            }
        }
        if (400..500).contains(&response.status) {
            let rejection = Rejection {
                status: response.status,
                error: response_oauth_error(&response, namespace),
            };
            return CoreOutcome {
                outcome: NonceExchangeOutcome::Rejected {
                    retried,
                    rejection,
                    raw: Ok(response),
                },
                observed_nonce,
            };
        }
        let cause = if (500..600).contains(&response.status) {
            UnknownCause::ServerErrorStatus(response.status)
        } else {
            UnknownCause::UnexpectedStatus(response.status)
        };
        return CoreOutcome {
            outcome: NonceExchangeOutcome::Unknown {
                retried,
                cause,
                raw: Ok(response),
            },
            observed_nonce,
        };
    }
    CoreOutcome {
        outcome: NonceExchangeOutcome::Unknown {
            retried: false,
            cause: UnknownCause::TransportFailed,
            raw: Err(fail(scope.operation, stage, OAuthPredicate::Nonce)),
        },
        observed_nonce,
    }
}

pub(super) fn wrap_report<T>(retried: bool, exchange: RefreshExchange<T>) -> ExchangeReport<T> {
    if retried {
        ExchangeReport::Retried(exchange)
    } else {
        ExchangeReport::NotChallenged(exchange)
    }
}

fn map_execute_error(retried: bool, error: OAuthExecuteError) -> NonceExchangeOutcome {
    match error {
        OAuthExecuteError::Connect(_) => NonceExchangeOutcome::NotSent {
            retried,
            cause: NotSentCause::ConnectFailed,
            failure: error.into_oauth_failure(),
        },
        OAuthExecuteError::BeforeDispatch { cause, .. } => NonceExchangeOutcome::NotSent {
            retried,
            cause,
            failure: error.into_oauth_failure(),
        },
        OAuthExecuteError::AfterDispatch { cause, .. } => NonceExchangeOutcome::Unknown {
            retried,
            cause,
            raw: Err(error.into_oauth_failure()),
        },
    }
}

fn response_oauth_error(
    response: &OAuthResponse,
    namespace: DpopNonceNamespace,
) -> Option<OAuthErrorName> {
    if let Some(error) = response.server_error() {
        return OAuthErrorName::from_wire(error.as_str());
    }
    if let Some(error) = extract_json_error_name(&response.body) {
        return Some(error);
    }
    if namespace == DpopNonceNamespace::Resource {
        return bearer_or_dpop_auth_error(response);
    }
    None
}

fn bearer_or_dpop_auth_error(response: &OAuthResponse) -> Option<OAuthErrorName> {
    for (name, value) in &response.headers {
        if name.eq_ignore_ascii_case("www-authenticate") {
            let text = String::from_utf8_lossy(value);
            if let Some(rest) = text.split("error=\"").nth(1) {
                if let Some(code) = rest.split('"').next() {
                    return OAuthErrorName::from_wire(code);
                }
            }
        }
    }
    None
}

pub(super) fn challenge(response: &OAuthResponse, namespace: DpopNonceNamespace) -> bool {
    let expected_status = match namespace {
        DpopNonceNamespace::Authorization => 400,
        DpopNonceNamespace::Resource => 401,
    };
    if response.status != expected_status {
        return false;
    }
    match namespace {
        DpopNonceNamespace::Authorization => {
            serde_json::from_slice::<Value>(&response.body)
                .ok()
                .and_then(|v| field(&v, "error").map(str::to_owned))
                .as_deref()
                == Some("use_dpop_nonce")
        }
        DpopNonceNamespace::Resource => response.headers.iter().any(|(n, v)| {
            n.eq_ignore_ascii_case("www-authenticate") && auth_header_has_dpop_nonce_challenge(v)
        }),
    }
}

pub(super) fn nonce(
    response: &OAuthResponse,
    op: OAuthOperation,
    stage: OAuthStage,
) -> Result<DpopNonce, OAuthFailure> {
    let values: Vec<&[u8]> = response
        .headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("dpop-nonce"))
        .map(|(_, v)| v.as_slice())
        .collect();
    let first = values
        .first()
        .copied()
        .ok_or_else(|| fail(op, stage, OAuthPredicate::Nonce).observed(response))?;
    if values.iter().any(|&v| v != first) {
        return Err(fail(op, stage, OAuthPredicate::Nonce).observed(response));
    }
    let Ok(s) = std::str::from_utf8(first) else {
        return Err(fail(op, stage, OAuthPredicate::Nonce).observed(response));
    };
    DpopNonce::parse(s.into()).map_err(|f| f.at(op, stage).observed(response))
}
