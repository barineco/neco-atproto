// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

use crate::admin::{scope_includes_admin, AdminConfig};
use crate::oauth::client::{
    validate_loopback_client_id, validate_par_client_params, validate_pkce_challenge,
    verify_pkce_s256,
};
use crate::oauth::dpop::{
    DpopNonceNamespace, ParsedDpopProof, StoredJti, StoredNonce, VerifiedDpopProof,
    DPOP_JTI_TTL_SECS, DPOP_NONCE_TTL_SECS,
};
use crate::oauth::service::{
    access_key, authorize_view_from_par, build_authorize_redirect_url, refresh_key,
    verify_consent_cookie, AuthenticatedAuthorizeSubject, AuthenticatedDpopAccess, AuthorizeStage,
    AuthorizeViewStage, ExchangeCodeInput, ParInput, ParOutput, PrepareAuthorizeOutcome,
    RefreshTokenInput, StoredAccessToken, StoredAuthCode, StoredParRequest, StoredRefreshToken,
    TokenOutput, ACCESS_TOKEN_TTL_SECS, CONSENT_TTL_SECS, PAR_TTL_SECS, REFRESH_TOKEN_TTL_SECS,
};
use crate::oauth::{constant_time_eq, random_base64url_token, sha256_base64url, OAuthAsError};
use crate::persistent_state::PersistenceFailure;
use crate::storage_ports::{
    MetadataBatchOp, TABLE_ACCOUNTS, TABLE_OAUTH_AUTH_CODES, TABLE_OAUTH_DPOP_JTIS,
    TABLE_OAUTH_DPOP_NONCES, TABLE_OAUTH_PAR_REQUESTS, TABLE_OAUTH_TOKENS,
};
use crate::write_transaction::failure::{
    Decision, OAuthRefusal, Operation, Outcome, TransactionFailure,
};
use crate::write_transaction::plan::BatchPlan;
use crate::write_transaction::view::TransactionView;

pub(crate) fn oauth_refusal_to_error(
    operation: &'static str,
    refusal: OAuthRefusal,
) -> OAuthAsError {
    let mut err = OAuthAsError::new(
        refusal.status,
        refusal.error,
        operation,
        refusal.description,
    );
    if refusal.status == 401 {
        match refusal.error {
            "invalid_dpop_proof" => {
                err = err.with_www_authenticate("DPoP error=\"invalid_dpop_proof\"");
            }
            "use_dpop_nonce" => {
                err = err.with_www_authenticate("DPoP error=\"use_dpop_nonce\"");
            }
            "invalid_token" => {
                err = err.with_www_authenticate("DPoP error=\"invalid_token\"");
            }
            _ => {}
        }
    }
    if let Some(nonce) = refusal.dpop_nonce {
        err = err.with_dpop_nonce(nonce);
    }
    err
}

pub(crate) fn transaction_failure_to_oauth_error(
    operation: &'static str,
    err: TransactionFailure,
    dpop_nonce: Option<String>,
) -> OAuthAsError {
    let message = err.to_string();
    let out = OAuthAsError::new(500, "server_error", operation, message).with_source(err);
    match dpop_nonce {
        Some(nonce) => out.with_dpop_nonce(nonce),
        None => out,
    }
}

fn static_client_description(message: &str) -> &'static str {
    match message {
        "client_id is not a valid URL" => "client_id is not a valid URL",
        "only loopback http://localhost client_id is supported" => {
            "only loopback http://localhost client_id is supported"
        }
        "unsupported query parameter in loopback client_id" => {
            "unsupported query parameter in loopback client_id"
        }
        "redirect_uri is not a valid URL" => "redirect_uri is not a valid URL",
        "redirect_uri must be an HTTP loopback IP address without fragment" => {
            "redirect_uri must be an HTTP loopback IP address without fragment"
        }
        "redirect_uri is not registered in loopback client_id" => {
            "redirect_uri is not registered in loopback client_id"
        }
        "scope must not be empty" => "scope must not be empty",
        "scope contains invalid characters" => "scope contains invalid characters",
        "scope must include atproto" => "scope must include atproto",
        "requested scope exceeds scopes declared in client_id" => {
            "requested scope exceeds scopes declared in client_id"
        }
        "code_challenge_method must be S256" => "code_challenge_method must be S256",
        "code_challenge must be valid base64url" => "code_challenge must be valid base64url",
        "code_challenge must encode a 32-byte SHA-256 digest" => {
            "code_challenge must encode a 32-byte SHA-256 digest"
        }
        "code_verifier format is invalid" => "code_verifier format is invalid",
        "PKCE S256 code_verifier does not match code_challenge" => {
            "PKCE S256 code_verifier does not match code_challenge"
        }
        _ => "OAuth client validation failed",
    }
}

fn refusal_from_oauth_error(err: &OAuthAsError, dpop_nonce: Option<String>) -> OAuthRefusal {
    OAuthRefusal {
        operation: Operation::OAuthRecords,
        status: err.status,
        error: err.code,
        description: static_client_description(&err.violated_condition),
        dpop_nonce,
    }
}

fn use_dpop_nonce_refusal(namespace: DpopNonceNamespace, fresh_nonce: &str) -> OAuthRefusal {
    match namespace {
        DpopNonceNamespace::AuthorizationServer => OAuthRefusal {
            operation: Operation::OAuthRecords,
            status: 400,
            error: "use_dpop_nonce",
            description: "valid DPoP nonce is required for authorization server request",
            dpop_nonce: Some(fresh_nonce.to_owned()),
        },
        DpopNonceNamespace::ResourceServer => OAuthRefusal {
            operation: Operation::OAuthRecords,
            status: 401,
            error: "use_dpop_nonce",
            description: "valid DPoP nonce is required for resource request",
            dpop_nonce: Some(fresh_nonce.to_owned()),
        },
    }
}

fn jti_reused_refusal(namespace: DpopNonceNamespace, fresh_nonce: &str) -> OAuthRefusal {
    let status = match namespace {
        DpopNonceNamespace::AuthorizationServer => 400,
        DpopNonceNamespace::ResourceServer => 401,
    };
    OAuthRefusal {
        operation: Operation::OAuthRecords,
        status,
        error: "invalid_dpop_proof",
        description: "DPoP proof jti has already been used",
        dpop_nonce: Some(fresh_nonce.to_owned()),
    }
}

fn encode_json<T: serde::Serialize>(
    value: &T,
    op: &'static str,
    subject: &str,
) -> Result<Vec<u8>, PersistenceFailure> {
    serde_json::to_vec(value)
        .map_err(|err| PersistenceFailure::decode_with_source(op, subject, err))
}

pub(crate) fn decide_issue_dpop_nonce(
    _view: &TransactionView<'_>,
    namespace: DpopNonceNamespace,
    nonce: String,
    now: u64,
) -> Result<Decision<String, OAuthRefusal>, PersistenceFailure> {
    let record = StoredNonce {
        expires_at: now.saturating_add(DPOP_NONCE_TTL_SECS),
    };
    let key = format!("{}:{nonce}", namespace.prefix());
    let encoded = encode_json(&record, "encode DPoP nonce", &key)?;
    Ok(Decision {
        writes: BatchPlan::new(vec![MetadataBatchOp::Put {
            table: TABLE_OAUTH_DPOP_NONCES,
            key,
            value: encoded,
        }]),
        outcome: Outcome::Admit(nonce),
    })
}

pub(crate) fn decide_verify_dpop_proof(
    view: &TransactionView<'_>,
    parsed: &ParsedDpopProof,
    namespace: DpopNonceNamespace,
    fresh_nonce: &str,
    now: u64,
) -> Result<Decision<VerifiedDpopProof, OAuthRefusal>, PersistenceFailure> {
    let nonce_record = StoredNonce {
        expires_at: now.saturating_add(DPOP_NONCE_TTL_SECS),
    };
    let nonce_key = format!("{}:{fresh_nonce}", namespace.prefix());
    let encoded_nonce = encode_json(&nonce_record, "encode DPoP nonce", &nonce_key)?;
    let put_nonce = MetadataBatchOp::Put {
        table: TABLE_OAUTH_DPOP_NONCES,
        key: nonce_key,
        value: encoded_nonce,
    };

    let nonce_valid = match parsed
        .nonce_claim
        .as_deref()
        .filter(|value| !value.is_empty())
    {
        Some(value) => {
            let stored_key = format!("{}:{value}", namespace.prefix());
            match view.get_kv(TABLE_OAUTH_DPOP_NONCES, &stored_key)? {
                Some(bytes) => {
                    let stored: StoredNonce = serde_json::from_slice(&bytes).map_err(|err| {
                        PersistenceFailure::decode_with_source(
                            "decode stored DPoP nonce",
                            &stored_key,
                            err,
                        )
                    })?;
                    now < stored.expires_at
                }
                None => false,
            }
        }
        None => false,
    };
    if !nonce_valid {
        return Ok(Decision {
            writes: BatchPlan::new(vec![put_nonce]),
            outcome: Outcome::Refuse(use_dpop_nonce_refusal(namespace, fresh_nonce)),
        });
    }

    if let Some(existing_bytes) = view.get_kv(TABLE_OAUTH_DPOP_JTIS, &parsed.jti_key)? {
        let stored_existing: StoredJti =
            serde_json::from_slice(&existing_bytes).map_err(|err| {
                PersistenceFailure::decode_with_source(
                    "decode stored DPoP jti",
                    &parsed.jti_key,
                    err,
                )
            })?;
        if now < stored_existing.expires_at {
            return Ok(Decision {
                writes: BatchPlan::new(vec![put_nonce]),
                outcome: Outcome::Refuse(jti_reused_refusal(namespace, fresh_nonce)),
            });
        }
    }

    crate::core::pause_at(crate::core::PausePoint::SingleUseAdmitted);

    let stored_jti = StoredJti {
        expires_at: now.saturating_add(DPOP_JTI_TTL_SECS),
    };
    let encoded_jti = encode_json(&stored_jti, "encode DPoP jti", &parsed.jti_key)?;
    let put_jti = MetadataBatchOp::Put {
        table: TABLE_OAUTH_DPOP_JTIS,
        key: parsed.jti_key.clone(),
        value: encoded_jti,
    };

    Ok(Decision {
        writes: BatchPlan::new(vec![put_nonce, put_jti]),
        outcome: Outcome::Admit(parsed.verified.clone()),
    })
}

fn decide_account_available(
    view: &TransactionView<'_>,
    did: &str,
    unavailable_refusal: impl FnOnce() -> OAuthRefusal,
) -> Result<Option<OAuthRefusal>, PersistenceFailure> {
    let Some(account_bytes) = view.get_kv(TABLE_ACCOUNTS, did)? else {
        return Ok(Some(unavailable_refusal()));
    };
    let account = crate::core::PdsCore::decode_account_bytes(&account_bytes)
        .map_err(|err| PersistenceFailure::decode_with_source("decode account", did, err))?;
    if account.credentials_revoked
        || !account.availability.is_available()
        || account.availability.policy() != crate::account::AccountStatusPolicy::Normal
    {
        return Ok(Some(unavailable_refusal()));
    }
    Ok(None)
}

pub(crate) fn decide_create_par(
    view: &TransactionView<'_>,
    parsed_dpop: &ParsedDpopProof,
    fresh_nonce: &str,
    input: &ParInput<'_>,
    request_uri: String,
    csrf_token: String,
) -> Result<Decision<ParOutput, OAuthRefusal>, PersistenceFailure> {
    let dpop_decision = decide_verify_dpop_proof(
        view,
        parsed_dpop,
        DpopNonceNamespace::AuthorizationServer,
        fresh_nonce,
        input.now,
    )?;
    let mut ops = dpop_decision.writes.ops().to_vec();
    let verified_dpop = match dpop_decision.outcome {
        Outcome::Admit(verified) => verified,
        Outcome::Refuse(refusal) => {
            return Ok(Decision {
                writes: BatchPlan::new(ops),
                outcome: Outcome::Refuse(refusal),
            });
        }
    };

    if input.response_type != "code" {
        return Ok(Decision {
            writes: BatchPlan::new(ops),
            outcome: Outcome::Refuse(OAuthRefusal {
                operation: Operation::OAuthRecords,
                status: 400,
                error: "unsupported_response_type",
                description: "response_type must be code",
                dpop_nonce: Some(fresh_nonce.to_owned()),
            }),
        });
    }

    let validated_client = match validate_par_client_params(
        "create_par",
        input.client_id,
        input.redirect_uri,
        input.scope,
    ) {
        Ok(client) => client,
        Err(err) => {
            return Ok(Decision {
                writes: BatchPlan::new(ops),
                outcome: Outcome::Refuse(refusal_from_oauth_error(
                    &err,
                    Some(fresh_nonce.to_owned()),
                )),
            });
        }
    };

    if let Err(err) = validate_pkce_challenge(
        "create_par",
        input.code_challenge,
        input.code_challenge_method,
    ) {
        return Ok(Decision {
            writes: BatchPlan::new(ops),
            outcome: Outcome::Refuse(refusal_from_oauth_error(&err, Some(fresh_nonce.to_owned()))),
        });
    }

    let stored = StoredParRequest {
        request_uri: request_uri.clone(),
        client_id: validated_client.client_id,
        redirect_uri: validated_client.redirect_uri,
        scope: validated_client.scope,
        state: input.state.filter(|v| !v.is_empty()).map(str::to_owned),
        code_challenge: input.code_challenge.to_owned(),
        login_hint: input
            .login_hint
            .filter(|v| !v.is_empty())
            .map(str::to_owned),
        dpop_jkt: verified_dpop.jkt,
        csrf_token,
        expires_at: input.now.saturating_add(PAR_TTL_SECS),
        max_expires_at: input.now.saturating_add(PAR_TTL_SECS + CONSENT_TTL_SECS),
        stage: AuthorizeStage::SignIn,
    };
    let encoded = encode_json(&stored, "encode PAR request", &request_uri)?;
    ops.push(MetadataBatchOp::Put {
        table: TABLE_OAUTH_PAR_REQUESTS,
        key: request_uri.clone(),
        value: encoded,
    });

    Ok(Decision {
        writes: BatchPlan::new(ops),
        outcome: Outcome::Admit(ParOutput {
            request_uri,
            expires_in: PAR_TTL_SECS,
            dpop_nonce: fresh_nonce.to_owned(),
        }),
    })
}

fn decide_load_valid_par(
    view: &TransactionView<'_>,
    client_id: &str,
    request_uri: &str,
    now: u64,
) -> Result<Decision<StoredParRequest, OAuthRefusal>, PersistenceFailure> {
    if request_uri.is_empty() || client_id.is_empty() {
        return Ok(Decision {
            writes: BatchPlan::empty(),
            outcome: Outcome::Refuse(OAuthRefusal {
                operation: Operation::OAuthRecords,
                status: 400,
                error: "invalid_request",
                description: "client_id and request_uri are required",
                dpop_nonce: None,
            }),
        });
    }
    let Some(bytes) = view.get_kv(TABLE_OAUTH_PAR_REQUESTS, request_uri)? else {
        return Ok(Decision {
            writes: BatchPlan::empty(),
            outcome: Outcome::Refuse(OAuthRefusal {
                operation: Operation::OAuthRecords,
                status: 400,
                error: "invalid_request",
                description: "request_uri is unknown or already consumed",
                dpop_nonce: None,
            }),
        });
    };
    let stored: StoredParRequest = serde_json::from_slice(&bytes).map_err(|err| {
        PersistenceFailure::decode_with_source("decode stored PAR request", request_uri, err)
    })?;
    if now >= stored.expires_at {
        return Ok(Decision {
            writes: BatchPlan::new(vec![MetadataBatchOp::Delete {
                table: TABLE_OAUTH_PAR_REQUESTS,
                key: request_uri.to_owned(),
            }]),
            outcome: Outcome::Refuse(OAuthRefusal {
                operation: Operation::OAuthRecords,
                status: 400,
                error: "invalid_request",
                description: "request_uri has expired",
                dpop_nonce: None,
            }),
        });
    }
    if stored.client_id != client_id {
        return Ok(Decision {
            writes: BatchPlan::empty(),
            outcome: Outcome::Refuse(OAuthRefusal {
                operation: Operation::OAuthRecords,
                status: 400,
                error: "invalid_request",
                description: "client_id does not match PAR request",
                dpop_nonce: None,
            }),
        });
    }
    Ok(Decision {
        writes: BatchPlan::empty(),
        outcome: Outcome::Admit(stored),
    })
}

pub(crate) enum ExpectedParStage<'a> {
    SignIn,
    Consent { tx_hash: &'a str },
}

fn decide_load_par_at_stage(
    view: &TransactionView<'_>,
    client_id: &str,
    request_uri: &str,
    expected_stage: ExpectedParStage<'_>,
    now: u64,
) -> Result<Decision<StoredParRequest, OAuthRefusal>, PersistenceFailure> {
    let loaded = decide_load_valid_par(view, client_id, request_uri, now)?;
    let stored = match loaded.outcome {
        Outcome::Admit(stored) => stored,
        Outcome::Refuse(refusal) => {
            return Ok(Decision {
                writes: loaded.writes,
                outcome: Outcome::Refuse(refusal),
            });
        }
    };
    match (expected_stage, &stored.stage) {
        (ExpectedParStage::SignIn, AuthorizeStage::SignIn) => Ok(Decision {
            writes: BatchPlan::empty(),
            outcome: Outcome::Admit(stored),
        }),
        (ExpectedParStage::SignIn, AuthorizeStage::Consent { .. }) => Ok(Decision {
            writes: BatchPlan::empty(),
            outcome: Outcome::Refuse(OAuthRefusal {
                operation: Operation::OAuthRecords,
                status: 400,
                error: "invalid_request",
                description: "sign-in is only valid before advancing to consent",
                dpop_nonce: None,
            }),
        }),
        (
            ExpectedParStage::Consent { tx_hash },
            AuthorizeStage::Consent {
                tx_hash: stored_tx_hash,
                ..
            },
        ) => {
            if !constant_time_eq(stored_tx_hash.as_bytes(), tx_hash.as_bytes()) {
                return Ok(Decision {
                    writes: BatchPlan::empty(),
                    outcome: Outcome::Refuse(OAuthRefusal {
                        operation: Operation::OAuthRecords,
                        status: 400,
                        error: "invalid_request",
                        description: "consent session cookie is missing or invalid",
                        dpop_nonce: None,
                    }),
                });
            }
            Ok(Decision {
                writes: BatchPlan::empty(),
                outcome: Outcome::Admit(stored),
            })
        }
        (ExpectedParStage::Consent { .. }, AuthorizeStage::SignIn) => Ok(Decision {
            writes: BatchPlan::empty(),
            outcome: Outcome::Refuse(OAuthRefusal {
                operation: Operation::OAuthRecords,
                status: 400,
                error: "invalid_request",
                description: "consent step requires an active consent stage",
                dpop_nonce: None,
            }),
        }),
    }
}

fn decide_verify_consent_subject_eligible(
    view: &TransactionView<'_>,
    admin_config: &AdminConfig,
    par: &StoredParRequest,
    subject_did: &str,
) -> Result<Option<Decision<(), OAuthRefusal>>, PersistenceFailure> {
    if let Some(refusal) = decide_account_available(view, subject_did, || OAuthRefusal {
        operation: Operation::OAuthRecords,
        status: 401,
        error: "access_denied",
        description: "account is not available",
        dpop_nonce: None,
    })? {
        return Ok(Some(Decision {
            writes: BatchPlan::new(vec![MetadataBatchOp::Delete {
                table: TABLE_OAUTH_PAR_REQUESTS,
                key: par.request_uri.clone(),
            }]),
            outcome: Outcome::Refuse(refusal),
        }));
    }
    if scope_includes_admin(&par.scope) && !admin_config.is_admin_did_str(subject_did) {
        return Ok(Some(Decision {
            writes: BatchPlan::new(vec![MetadataBatchOp::Delete {
                table: TABLE_OAUTH_PAR_REQUESTS,
                key: par.request_uri.clone(),
            }]),
            outcome: Outcome::Refuse(OAuthRefusal {
                operation: Operation::OAuthRecords,
                status: 403,
                error: "access_denied",
                description: "account is not authorized for PDS administration",
                dpop_nonce: None,
            }),
        }));
    }
    Ok(None)
}

pub(crate) fn decide_prepare_authorize(
    view: &TransactionView<'_>,
    admin_config: &AdminConfig,
    client_id: &str,
    request_uri: &str,
    consent_cookie: Option<&str>,
    now: u64,
) -> Result<Decision<PrepareAuthorizeOutcome, OAuthRefusal>, PersistenceFailure> {
    let loaded = decide_load_valid_par(view, client_id, request_uri, now)?;
    let par = match loaded.outcome {
        Outcome::Admit(par) => par,
        Outcome::Refuse(refusal) => {
            return Ok(Decision {
                writes: loaded.writes,
                outcome: Outcome::Refuse(refusal),
            });
        }
    };
    match &par.stage {
        AuthorizeStage::SignIn => Ok(Decision {
            writes: BatchPlan::empty(),
            outcome: Outcome::Admit(PrepareAuthorizeOutcome::Ready(authorize_view_from_par(
                par,
                AuthorizeViewStage::SignIn,
            ))),
        }),
        AuthorizeStage::Consent { subject, tx_hash } => {
            let cookie_ok = verify_consent_cookie("prepare_authorize", consent_cookie, tx_hash)
                .map_err(|err| {
                    PersistenceFailure::decode_with_source(
                        "verify consent cookie",
                        &par.request_uri,
                        err,
                    )
                })?;
            if !cookie_ok {
                return Ok(Decision {
                    writes: BatchPlan::empty(),
                    outcome: Outcome::Admit(PrepareAuthorizeOutcome::ConsentSessionMismatch {
                        client_id: par.client_id,
                    }),
                });
            }
            if let Some(refused) =
                decide_verify_consent_subject_eligible(view, admin_config, &par, &subject.did)?
            {
                let Outcome::Refuse(refusal) = refused.outcome else {
                    return Ok(Decision {
                        writes: BatchPlan::empty(),
                        outcome: Outcome::Admit(PrepareAuthorizeOutcome::ConsentSessionMismatch {
                            client_id: par.client_id,
                        }),
                    });
                };
                return Ok(Decision {
                    writes: refused.writes,
                    outcome: Outcome::Refuse(refusal),
                });
            }
            let subject = subject.clone();
            Ok(Decision {
                writes: BatchPlan::empty(),
                outcome: Outcome::Admit(PrepareAuthorizeOutcome::Ready(authorize_view_from_par(
                    par,
                    AuthorizeViewStage::Consent { subject },
                ))),
            })
        }
    }
}

pub(crate) fn decide_validate_authorize_csrf(
    view: &TransactionView<'_>,
    client_id: &str,
    request_uri: &str,
    csrf_token: &str,
    now: u64,
) -> Result<Decision<StoredParRequest, OAuthRefusal>, PersistenceFailure> {
    let loaded = decide_load_valid_par(view, client_id, request_uri, now)?;
    let par = match loaded.outcome {
        Outcome::Admit(par) => par,
        Outcome::Refuse(refusal) => {
            return Ok(Decision {
                writes: loaded.writes,
                outcome: Outcome::Refuse(refusal),
            });
        }
    };
    if !constant_time_eq(csrf_token.as_bytes(), par.csrf_token.as_bytes()) {
        return Ok(Decision {
            writes: BatchPlan::empty(),
            outcome: Outcome::Refuse(OAuthRefusal {
                operation: Operation::OAuthRecords,
                status: 400,
                error: "invalid_request",
                description: "CSRF token mismatch",
                dpop_nonce: None,
            }),
        });
    }
    Ok(Decision {
        writes: BatchPlan::empty(),
        outcome: Outcome::Admit(par),
    })
}

pub(crate) fn decide_save_par_request<A>(
    view: &TransactionView<'_>,
    client_id: &str,
    request_uri: &str,
    expected_stage: ExpectedParStage<'_>,
    now: u64,
    encoded_par: Vec<u8>,
    admitted: A,
) -> Result<Decision<A, OAuthRefusal>, PersistenceFailure> {
    let loaded = decide_load_par_at_stage(view, client_id, request_uri, expected_stage, now)?;
    match loaded.outcome {
        Outcome::Admit(_) => Ok(Decision {
            writes: BatchPlan::new(vec![MetadataBatchOp::Put {
                table: TABLE_OAUTH_PAR_REQUESTS,
                key: request_uri.to_owned(),
                value: encoded_par,
            }]),
            outcome: Outcome::Admit(admitted),
        }),
        Outcome::Refuse(refusal) => Ok(Decision {
            writes: loaded.writes,
            outcome: Outcome::Refuse(refusal),
        }),
    }
}

pub(crate) struct ApproveAuthorizeInput<'a> {
    pub(crate) admin_config: &'a AdminConfig,
    pub(crate) pds_endpoint: &'a str,
    pub(crate) par: &'a StoredParRequest,
    pub(crate) subject: &'a AuthenticatedAuthorizeSubject,
    pub(crate) tx_hash: &'a str,
    pub(crate) now: u64,
    pub(crate) code: &'a str,
    pub(crate) code_hash: &'a str,
    pub(crate) encoded_code: Vec<u8>,
}

pub(crate) fn decide_approve_authorize(
    view: &TransactionView<'_>,
    input: &ApproveAuthorizeInput<'_>,
) -> Result<Decision<String, OAuthRefusal>, PersistenceFailure> {
    let loaded = decide_load_par_at_stage(
        view,
        &input.par.client_id,
        &input.par.request_uri,
        ExpectedParStage::Consent {
            tx_hash: input.tx_hash,
        },
        input.now,
    )?;
    let stored_par = match loaded.outcome {
        Outcome::Admit(stored_par) => stored_par,
        Outcome::Refuse(refusal) => {
            return Ok(Decision {
                writes: loaded.writes,
                outcome: Outcome::Refuse(refusal),
            });
        }
    };
    let AuthorizeStage::Consent {
        subject: stored_subject,
        ..
    } = &stored_par.stage
    else {
        return Ok(Decision {
            writes: BatchPlan::empty(),
            outcome: Outcome::Refuse(OAuthRefusal {
                operation: Operation::OAuthRecords,
                status: 400,
                error: "invalid_request",
                description: "sign-in step must be completed before approving authorization",
                dpop_nonce: None,
            }),
        });
    };
    if stored_subject.did != input.subject.did {
        return Ok(Decision {
            writes: BatchPlan::empty(),
            outcome: Outcome::Refuse(OAuthRefusal {
                operation: Operation::OAuthRecords,
                status: 400,
                error: "invalid_request",
                description: "consent session cookie is missing or invalid",
                dpop_nonce: None,
            }),
        });
    }

    crate::core::pause_at(crate::core::PausePoint::SingleUseAdmitted);

    if let Some(refused) = decide_verify_consent_subject_eligible(
        view,
        input.admin_config,
        &stored_par,
        &stored_subject.did,
    )? {
        if let Outcome::Refuse(refusal) = refused.outcome {
            return Ok(Decision {
                writes: refused.writes,
                outcome: Outcome::Refuse(refusal),
            });
        }
    }

    let redirect_location = build_authorize_redirect_url(
        "approve_authorize",
        &stored_par.redirect_uri,
        input.pds_endpoint,
        stored_par.state.as_deref(),
        "code",
        input.code,
    )
    .map_err(|err| {
        PersistenceFailure::decode_with_source("parse redirect uri", &stored_par.redirect_uri, err)
    })?;

    Ok(Decision {
        writes: BatchPlan::new(vec![
            MetadataBatchOp::Delete {
                table: TABLE_OAUTH_PAR_REQUESTS,
                key: stored_par.request_uri,
            },
            MetadataBatchOp::Put {
                table: TABLE_OAUTH_AUTH_CODES,
                key: input.code_hash.to_owned(),
                value: input.encoded_code.clone(),
            },
        ]),
        outcome: Outcome::Admit(redirect_location),
    })
}

pub(crate) fn decide_deny_authorize(
    view: &TransactionView<'_>,
    request_uri: &str,
    redirect_location: String,
) -> Result<Decision<String, OAuthRefusal>, PersistenceFailure> {
    if view
        .get_kv(TABLE_OAUTH_PAR_REQUESTS, request_uri)?
        .is_none()
    {
        return Ok(Decision {
            writes: BatchPlan::empty(),
            outcome: Outcome::Refuse(OAuthRefusal {
                operation: Operation::OAuthRecords,
                status: 400,
                error: "invalid_request",
                description: "request_uri is unknown or already consumed",
                dpop_nonce: None,
            }),
        });
    }

    crate::core::pause_at(crate::core::PausePoint::SingleUseAdmitted);

    Ok(Decision {
        writes: BatchPlan::new(vec![MetadataBatchOp::Delete {
            table: TABLE_OAUTH_PAR_REQUESTS,
            key: request_uri.to_owned(),
        }]),
        outcome: Outcome::Admit(redirect_location),
    })
}

#[allow(clippy::too_many_arguments)]
fn build_token_pair_ops(
    operation: &'static str,
    origin: &str,
    did: &str,
    client_id: &str,
    scope: &str,
    dpop_jkt: &str,
    now: u64,
    fresh_nonce: String,
    ops: &mut Vec<MetadataBatchOp>,
) -> Result<TokenOutput, PersistenceFailure> {
    let access_token = random_base64url_token(operation)
        .map_err(|err| PersistenceFailure::decode_with_source("issue access token", did, err))?;
    let refresh_token = random_base64url_token(operation)
        .map_err(|err| PersistenceFailure::decode_with_source("issue refresh token", did, err))?;
    let access_hash = sha256_base64url(operation, access_token.as_bytes())
        .map_err(|err| PersistenceFailure::decode_with_source("hash access token", did, err))?;
    let refresh_hash = sha256_base64url(operation, refresh_token.as_bytes())
        .map_err(|err| PersistenceFailure::decode_with_source("hash refresh token", did, err))?;

    let access_record = StoredAccessToken {
        did: did.to_owned(),
        client_id: client_id.to_owned(),
        scope: scope.to_owned(),
        dpop_jkt: dpop_jkt.to_owned(),
        refresh_hash: refresh_hash.clone(),
        expires_at: now.saturating_add(ACCESS_TOKEN_TTL_SECS),
    };
    let refresh_record = StoredRefreshToken {
        did: did.to_owned(),
        client_id: client_id.to_owned(),
        scope: scope.to_owned(),
        dpop_jkt: dpop_jkt.to_owned(),
        access_hash: access_hash.clone(),
        expires_at: now.saturating_add(REFRESH_TOKEN_TTL_SECS),
    };
    let access_bytes = encode_json(&access_record, "encode access token", did)?;
    let refresh_bytes = encode_json(&refresh_record, "encode refresh token", did)?;

    ops.push(MetadataBatchOp::Put {
        table: TABLE_OAUTH_TOKENS,
        key: access_key(&access_hash),
        value: access_bytes,
    });
    ops.push(MetadataBatchOp::Put {
        table: TABLE_OAUTH_TOKENS,
        key: refresh_key(&refresh_hash),
        value: refresh_bytes,
    });

    Ok(TokenOutput {
        access_token,
        refresh_token,
        token_type: "DPoP",
        expires_in: ACCESS_TOKEN_TTL_SECS,
        scope: scope.to_owned(),
        sub: did.to_owned(),
        iss: origin.to_owned(),
        dpop_nonce: fresh_nonce,
    })
}

pub(crate) fn decide_exchange_code(
    view: &TransactionView<'_>,
    admin_config: &AdminConfig,
    origin: &str,
    parsed_dpop: &ParsedDpopProof,
    fresh_nonce: &str,
    code_hash: &str,
    input: &ExchangeCodeInput<'_>,
) -> Result<Decision<TokenOutput, OAuthRefusal>, PersistenceFailure> {
    let dpop_decision = decide_verify_dpop_proof(
        view,
        parsed_dpop,
        DpopNonceNamespace::AuthorizationServer,
        fresh_nonce,
        input.now,
    )?;
    let mut ops = dpop_decision.writes.ops().to_vec();
    let verified_dpop = match dpop_decision.outcome {
        Outcome::Admit(verified) => verified,
        Outcome::Refuse(refusal) => {
            return Ok(Decision {
                writes: BatchPlan::new(ops),
                outcome: Outcome::Refuse(refusal),
            });
        }
    };

    if let Err(err) = validate_loopback_client_id("exchange_code", input.client_id) {
        return Ok(Decision {
            writes: BatchPlan::new(ops),
            outcome: Outcome::Refuse(refusal_from_oauth_error(&err, Some(fresh_nonce.to_owned()))),
        });
    }

    let Some(code_bytes) = view.get_kv(TABLE_OAUTH_AUTH_CODES, code_hash)? else {
        return Ok(Decision {
            writes: BatchPlan::new(ops),
            outcome: Outcome::Refuse(OAuthRefusal {
                operation: Operation::OAuthRecords,
                status: 400,
                error: "invalid_grant",
                description: "authorization code is unknown or already consumed",
                dpop_nonce: Some(fresh_nonce.to_owned()),
            }),
        });
    };

    crate::core::pause_at(crate::core::PausePoint::SingleUseAdmitted);

    ops.push(MetadataBatchOp::Delete {
        table: TABLE_OAUTH_AUTH_CODES,
        key: code_hash.to_owned(),
    });

    let Ok(stored) = serde_json::from_slice::<StoredAuthCode>(&code_bytes) else {
        return Ok(Decision {
            writes: BatchPlan::new(ops),
            outcome: Outcome::Refuse(OAuthRefusal {
                operation: Operation::OAuthRecords,
                status: 500,
                error: "server_error",
                description: "failed to decode authorization code",
                dpop_nonce: Some(fresh_nonce.to_owned()),
            }),
        });
    };

    if input.now >= stored.expires_at {
        return Ok(Decision {
            writes: BatchPlan::new(ops),
            outcome: Outcome::Refuse(OAuthRefusal {
                operation: Operation::OAuthRecords,
                status: 400,
                error: "invalid_grant",
                description: "authorization code has expired",
                dpop_nonce: Some(fresh_nonce.to_owned()),
            }),
        });
    }
    if stored.client_id != input.client_id || stored.redirect_uri != input.redirect_uri {
        return Ok(Decision {
            writes: BatchPlan::new(ops),
            outcome: Outcome::Refuse(OAuthRefusal {
                operation: Operation::OAuthRecords,
                status: 400,
                error: "invalid_grant",
                description: "client_id or redirect_uri does not match authorization code",
                dpop_nonce: Some(fresh_nonce.to_owned()),
            }),
        });
    }
    if stored.dpop_jkt != verified_dpop.jkt {
        return Ok(Decision {
            writes: BatchPlan::new(ops),
            outcome: Outcome::Refuse(OAuthRefusal {
                operation: Operation::OAuthRecords,
                status: 400,
                error: "invalid_grant",
                description: "DPoP key thumbprint does not match PAR binding",
                dpop_nonce: Some(fresh_nonce.to_owned()),
            }),
        });
    }
    if let Err(err) = verify_pkce_s256("exchange_code", input.code_verifier, &stored.code_challenge)
    {
        return Ok(Decision {
            writes: BatchPlan::new(ops),
            outcome: Outcome::Refuse(refusal_from_oauth_error(&err, Some(fresh_nonce.to_owned()))),
        });
    }
    if let Some(refusal) = decide_account_available(view, &stored.did, || OAuthRefusal {
        operation: Operation::OAuthRecords,
        status: 400,
        error: "invalid_grant",
        description: "account is not available",
        dpop_nonce: Some(fresh_nonce.to_owned()),
    })? {
        return Ok(Decision {
            writes: BatchPlan::new(ops),
            outcome: Outcome::Refuse(refusal),
        });
    }
    if scope_includes_admin(&stored.scope) && !admin_config.is_admin_did_str(&stored.did) {
        return Ok(Decision {
            writes: BatchPlan::new(ops),
            outcome: Outcome::Refuse(OAuthRefusal {
                operation: Operation::OAuthRecords,
                status: 400,
                error: "invalid_grant",
                description: "account is not authorized for PDS administration",
                dpop_nonce: Some(fresh_nonce.to_owned()),
            }),
        });
    }

    let output = build_token_pair_ops(
        "exchange_code",
        origin,
        &stored.did,
        &stored.client_id,
        &stored.scope,
        &verified_dpop.jkt,
        input.now,
        fresh_nonce.to_owned(),
        &mut ops,
    )?;

    Ok(Decision {
        writes: BatchPlan::new(ops),
        outcome: Outcome::Admit(output),
    })
}

pub(crate) fn decide_refresh_token(
    view: &TransactionView<'_>,
    admin_config: &AdminConfig,
    origin: &str,
    parsed_dpop: &ParsedDpopProof,
    fresh_nonce: &str,
    old_refresh_key: &str,
    input: &RefreshTokenInput<'_>,
) -> Result<Decision<TokenOutput, OAuthRefusal>, PersistenceFailure> {
    let dpop_decision = decide_verify_dpop_proof(
        view,
        parsed_dpop,
        DpopNonceNamespace::AuthorizationServer,
        fresh_nonce,
        input.now,
    )?;
    let mut ops = dpop_decision.writes.ops().to_vec();
    let verified_dpop = match dpop_decision.outcome {
        Outcome::Admit(verified) => verified,
        Outcome::Refuse(refusal) => {
            return Ok(Decision {
                writes: BatchPlan::new(ops),
                outcome: Outcome::Refuse(refusal),
            });
        }
    };

    if let Err(err) = validate_loopback_client_id("refresh_token", input.client_id) {
        return Ok(Decision {
            writes: BatchPlan::new(ops),
            outcome: Outcome::Refuse(refusal_from_oauth_error(&err, Some(fresh_nonce.to_owned()))),
        });
    }

    let Some(bytes) = view.get_kv(TABLE_OAUTH_TOKENS, old_refresh_key)? else {
        return Ok(Decision {
            writes: BatchPlan::new(ops),
            outcome: Outcome::Refuse(OAuthRefusal {
                operation: Operation::OAuthRecords,
                status: 400,
                error: "invalid_grant",
                description: "refresh token is unknown or revoked",
                dpop_nonce: Some(fresh_nonce.to_owned()),
            }),
        });
    };

    crate::core::pause_at(crate::core::PausePoint::SingleUseAdmitted);

    let stored: StoredRefreshToken = serde_json::from_slice(&bytes).map_err(|err| {
        PersistenceFailure::decode_with_source("decode refresh token", old_refresh_key, err)
    })?;

    let deletions = [
        MetadataBatchOp::Delete {
            table: TABLE_OAUTH_TOKENS,
            key: old_refresh_key.to_owned(),
        },
        MetadataBatchOp::Delete {
            table: TABLE_OAUTH_TOKENS,
            key: access_key(&stored.access_hash),
        },
    ];

    if input.now >= stored.expires_at {
        ops.extend(deletions);
        return Ok(Decision {
            writes: BatchPlan::new(ops),
            outcome: Outcome::Refuse(OAuthRefusal {
                operation: Operation::OAuthRecords,
                status: 400,
                error: "invalid_grant",
                description: "refresh token has expired",
                dpop_nonce: Some(fresh_nonce.to_owned()),
            }),
        });
    }
    if stored.client_id != input.client_id {
        return Ok(Decision {
            writes: BatchPlan::new(ops),
            outcome: Outcome::Refuse(OAuthRefusal {
                operation: Operation::OAuthRecords,
                status: 400,
                error: "invalid_grant",
                description: "client_id does not match refresh token",
                dpop_nonce: Some(fresh_nonce.to_owned()),
            }),
        });
    }
    if stored.dpop_jkt != verified_dpop.jkt {
        return Ok(Decision {
            writes: BatchPlan::new(ops),
            outcome: Outcome::Refuse(OAuthRefusal {
                operation: Operation::OAuthRecords,
                status: 400,
                error: "invalid_grant",
                description: "DPoP key thumbprint does not match refresh token binding",
                dpop_nonce: Some(fresh_nonce.to_owned()),
            }),
        });
    }
    if let Some(refusal) = decide_account_available(view, &stored.did, || OAuthRefusal {
        operation: Operation::OAuthRecords,
        status: 400,
        error: "invalid_grant",
        description: "account is not available",
        dpop_nonce: Some(fresh_nonce.to_owned()),
    })? {
        return Ok(Decision {
            writes: BatchPlan::new(ops),
            outcome: Outcome::Refuse(refusal),
        });
    }
    if scope_includes_admin(&stored.scope) && !admin_config.is_admin_did_str(&stored.did) {
        ops.extend(deletions);
        return Ok(Decision {
            writes: BatchPlan::new(ops),
            outcome: Outcome::Refuse(OAuthRefusal {
                operation: Operation::OAuthRecords,
                status: 400,
                error: "invalid_grant",
                description: "account is not authorized for PDS administration",
                dpop_nonce: Some(fresh_nonce.to_owned()),
            }),
        });
    }

    ops.extend(deletions);
    let output = build_token_pair_ops(
        "refresh_token",
        origin,
        &stored.did,
        &stored.client_id,
        &stored.scope,
        &verified_dpop.jkt,
        input.now,
        fresh_nonce.to_owned(),
        &mut ops,
    )?;

    Ok(Decision {
        writes: BatchPlan::new(ops),
        outcome: Outcome::Admit(output),
    })
}

pub(crate) fn decide_revoke_token(
    view: &TransactionView<'_>,
    fresh_nonce: String,
    token_hash: Option<&str>,
    now: u64,
) -> Result<Decision<String, OAuthRefusal>, PersistenceFailure> {
    let nonce_record = StoredNonce {
        expires_at: now.saturating_add(DPOP_NONCE_TTL_SECS),
    };
    let nonce_key = format!(
        "{}:{fresh_nonce}",
        DpopNonceNamespace::AuthorizationServer.prefix()
    );
    let encoded_nonce = encode_json(&nonce_record, "encode DPoP nonce", &nonce_key)?;
    let mut ops = vec![MetadataBatchOp::Put {
        table: TABLE_OAUTH_DPOP_NONCES,
        key: nonce_key,
        value: encoded_nonce,
    }];

    let Some(token_hash) = token_hash else {
        return Ok(Decision {
            writes: BatchPlan::new(ops),
            outcome: Outcome::Refuse(OAuthRefusal {
                operation: Operation::OAuthRecords,
                status: 400,
                error: "invalid_request",
                description: "token parameter is required",
                dpop_nonce: Some(fresh_nonce),
            }),
        });
    };

    let acc_key = access_key(token_hash);
    if let Some(bytes) = view.get_kv(TABLE_OAUTH_TOKENS, &acc_key)? {
        ops.push(MetadataBatchOp::Delete {
            table: TABLE_OAUTH_TOKENS,
            key: acc_key,
        });
        if let Ok(record) = serde_json::from_slice::<StoredAccessToken>(&bytes) {
            ops.push(MetadataBatchOp::Delete {
                table: TABLE_OAUTH_TOKENS,
                key: refresh_key(&record.refresh_hash),
            });
        }
    }

    let ref_key = refresh_key(token_hash);
    if let Some(bytes) = view.get_kv(TABLE_OAUTH_TOKENS, &ref_key)? {
        ops.push(MetadataBatchOp::Delete {
            table: TABLE_OAUTH_TOKENS,
            key: ref_key,
        });
        if let Ok(record) = serde_json::from_slice::<StoredRefreshToken>(&bytes) {
            ops.push(MetadataBatchOp::Delete {
                table: TABLE_OAUTH_TOKENS,
                key: access_key(&record.access_hash),
            });
        }
    }

    Ok(Decision {
        writes: BatchPlan::new(ops),
        outcome: Outcome::Admit(fresh_nonce),
    })
}

pub(crate) fn decide_authenticate_dpop_access_token(
    view: &TransactionView<'_>,
    parsed_dpop: &ParsedDpopProof,
    fresh_nonce: &str,
    access_token_key: &str,
    now: u64,
) -> Result<Decision<AuthenticatedDpopAccess, OAuthRefusal>, PersistenceFailure> {
    let dpop_decision = decide_verify_dpop_proof(
        view,
        parsed_dpop,
        DpopNonceNamespace::ResourceServer,
        fresh_nonce,
        now,
    )?;
    let ops = dpop_decision.writes.ops().to_vec();
    let verified_dpop = match dpop_decision.outcome {
        Outcome::Admit(verified) => verified,
        Outcome::Refuse(refusal) => {
            return Ok(Decision {
                writes: BatchPlan::new(ops),
                outcome: Outcome::Refuse(refusal),
            });
        }
    };

    let Some(bytes) = view.get_kv(TABLE_OAUTH_TOKENS, access_token_key)? else {
        return Ok(Decision {
            writes: BatchPlan::new(ops),
            outcome: Outcome::Refuse(OAuthRefusal {
                operation: Operation::OAuthRecords,
                status: 401,
                error: "invalid_token",
                description: "access token is unknown or revoked",
                dpop_nonce: Some(fresh_nonce.to_owned()),
            }),
        });
    };
    let stored: StoredAccessToken = serde_json::from_slice(&bytes).map_err(|err| {
        PersistenceFailure::decode_with_source("decode access token", access_token_key, err)
    })?;
    if now >= stored.expires_at {
        return Ok(Decision {
            writes: BatchPlan::new(ops),
            outcome: Outcome::Refuse(OAuthRefusal {
                operation: Operation::OAuthRecords,
                status: 401,
                error: "invalid_token",
                description: "access token has expired",
                dpop_nonce: Some(fresh_nonce.to_owned()),
            }),
        });
    }
    if stored.dpop_jkt != verified_dpop.jkt {
        return Ok(Decision {
            writes: BatchPlan::new(ops),
            outcome: Outcome::Refuse(OAuthRefusal {
                operation: Operation::OAuthRecords,
                status: 401,
                error: "invalid_token",
                description: "DPoP key thumbprint does not match access token binding",
                dpop_nonce: Some(fresh_nonce.to_owned()),
            }),
        });
    }
    if let Some(refusal) = decide_account_available(view, &stored.did, || OAuthRefusal {
        operation: Operation::OAuthRecords,
        status: 401,
        error: "invalid_token",
        description: "account is not available",
        dpop_nonce: Some(fresh_nonce.to_owned()),
    })? {
        return Ok(Decision {
            writes: BatchPlan::new(ops),
            outcome: Outcome::Refuse(refusal),
        });
    }

    Ok(Decision {
        writes: BatchPlan::new(ops),
        outcome: Outcome::Admit(AuthenticatedDpopAccess {
            did: stored.did,
            client_id: stored.client_id,
            scope: stored.scope,
            dpop_nonce: fresh_nonce.to_owned(),
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persistent_state::PersistentStateStore;

    fn seed_nonce(store: &PersistentStateStore, ns: DpopNonceNamespace, nonce: &str, now: u64) {
        let key = format!("{}:{nonce}", ns.prefix());
        let encoded = serde_json::to_vec(&StoredNonce {
            expires_at: now + 60,
        })
        .expect("nonce json");
        store
            .metadata_write()
            .put_kv(TABLE_OAUTH_DPOP_NONCES, &key, &encoded)
            .expect("put nonce");
    }

    fn parsed_proof(jti: &str, nonce: Option<&str>, jkt: &str) -> ParsedDpopProof {
        ParsedDpopProof {
            verified: VerifiedDpopProof {
                jkt: jkt.to_owned(),
                jti: jti.to_owned(),
                iat: 1_700_000_000,
                nonce: nonce.unwrap_or_default().to_owned(),
                ath: None,
            },
            nonce_claim: nonce.map(str::to_owned),
            jti_key: format!("as:{jkt}:{jti}"),
        }
    }

    fn make_par(uri: &str, expires_at: u64, scope: &str) -> StoredParRequest {
        StoredParRequest {
            request_uri: uri.to_owned(),
            client_id: "http://localhost".to_owned(),
            redirect_uri: "http://127.0.0.1:4000/cb".to_owned(),
            scope: scope.to_owned(),
            state: None,
            code_challenge: "challenge".to_owned(),
            login_hint: None,
            dpop_jkt: "jkt-1".to_owned(),
            csrf_token: "csrf-1".to_owned(),
            expires_at,
            max_expires_at: expires_at + 100,
            stage: AuthorizeStage::SignIn,
        }
    }

    #[test]
    fn oauth_refusal_routes_persist_expected_deletes_and_refusal_metadata() {
        let persistent = PersistentStateStore::in_memory().expect("in memory store");
        let now = 1_700_000_000u64;
        seed_nonce(
            &persistent,
            DpopNonceNamespace::AuthorizationServer,
            "n1",
            now,
        );

        let view = TransactionView::new(
            persistent.metadata_read().as_ref(),
            persistent.block_reader(),
        );
        let admin = AdminConfig::default();

        persistent
            .metadata_write()
            .put_kv(TABLE_OAUTH_AUTH_CODES, "code-corrupt", b"not-json")
            .expect("put corrupt code");
        let parsed = parsed_proof("j1", Some("n1"), "jkt-1");
        let dec = decide_exchange_code(
            &view,
            &admin,
            "https://pds.example",
            &parsed,
            "fresh-1",
            "code-corrupt",
            &ExchangeCodeInput {
                pds_endpoint: "https://pds.example",
                dpop_header: None,
                client_id: "http://localhost",
                redirect_uri: "http://127.0.0.1:4000/cb",
                code: "c",
                code_verifier: "v",
                client_assertion_type: None,
                client_assertion: None,
                now,
            },
        )
        .expect("corrupt code decision");
        assert!(dec.writes.ops().iter().any(|op| matches!(
            op,
            MetadataBatchOp::Delete { table, key } if *table == TABLE_OAUTH_AUTH_CODES && key == "code-corrupt"
        )));
        assert!(matches!(
            dec.outcome,
            Outcome::Refuse(OAuthRefusal {
                status: 500,
                error: "server_error",
                dpop_nonce: Some(_),
                ..
            })
        ));

        let expired_code = StoredAuthCode {
            did: "did:plc:alice".to_owned(),
            client_id: "http://localhost".to_owned(),
            redirect_uri: "http://127.0.0.1:4000/cb".to_owned(),
            scope: "atproto".to_owned(),
            code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".to_owned(),
            dpop_jkt: "jkt-1".to_owned(),
            expires_at: now,
        };
        persistent
            .metadata_write()
            .put_kv(
                TABLE_OAUTH_AUTH_CODES,
                "code-exp",
                &serde_json::to_vec(&expired_code).expect("encode"),
            )
            .expect("put exp code");
        let dec_exp = decide_exchange_code(
            &view,
            &admin,
            "https://pds.example",
            &parsed,
            "fresh-2",
            "code-exp",
            &ExchangeCodeInput {
                pds_endpoint: "https://pds.example",
                dpop_header: None,
                client_id: "http://localhost",
                redirect_uri: "http://127.0.0.1:4000/cb",
                code: "c",
                code_verifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
                client_assertion_type: None,
                client_assertion: None,
                now,
            },
        )
        .expect("exp code decision");
        assert!(dec_exp.writes.ops().iter().any(|op| matches!(
            op,
            MetadataBatchOp::Delete { table, key } if *table == TABLE_OAUTH_AUTH_CODES && key == "code-exp"
        )));
        assert!(matches!(
            dec_exp.outcome,
            Outcome::Refuse(OAuthRefusal {
                status: 400,
                error: "invalid_grant",
                dpop_nonce: Some(_),
                ..
            })
        ));

        let admin_code = StoredAuthCode {
            expires_at: now + 60,
            scope: "atproto neco:pds.admin".to_owned(),
            ..expired_code.clone()
        };
        let alice_did = neco_atproto_core::Did::new("did:plc:alice").expect("did");
        let declaration =
            crate::account_lifecycle::AccountDeclaration::initial(alice_did, "https://pds.example")
                .expect("declaration");
        let account_json = serde_json::to_vec(&serde_json::json!({
            "did": "did:plc:alice",
            "handle": "alice.test",
            "passwordHash": "hash",
            "indexedAt": "2026-07-01T00:00:00Z",
            "stateDeclaration": declaration,
        }))
        .expect("encode account");
        persistent
            .metadata_write()
            .put_account_with_handle("did:plc:alice", "alice.test", &account_json)
            .expect("put active account");

        for (code_key, client_id, verifier, jkt, expect_status, expect_err) in [
            (
                "code-client",
                "http://localhost?redirect_uri=http%3A%2F%2F127.0.0.1%3A4000%2Fcb",
                "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
                "jkt-1",
                400,
                "invalid_grant",
            ),
            (
                "code-dpop",
                "http://localhost",
                "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
                "jkt-other",
                400,
                "invalid_grant",
            ),
            (
                "code-pkce",
                "http://localhost",
                "wrong-verifier-length-sufficient-for-pkce-check-1234567890",
                "jkt-1",
                400,
                "invalid_grant",
            ),
        ] {
            let code_rec = StoredAuthCode {
                did: "did:plc:alice".to_owned(),
                client_id: "http://localhost".to_owned(),
                redirect_uri: "http://127.0.0.1:4000/cb".to_owned(),
                scope: "atproto".to_owned(),
                code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".to_owned(),
                dpop_jkt: jkt.to_owned(),
                expires_at: now + 60,
            };
            persistent
                .metadata_write()
                .put_kv(
                    TABLE_OAUTH_AUTH_CODES,
                    code_key,
                    &serde_json::to_vec(&code_rec).expect("encode"),
                )
                .expect("put code");
            let dec_mismatch = decide_exchange_code(
                &view,
                &admin,
                "https://pds.example",
                &parsed,
                "fresh-m",
                code_key,
                &ExchangeCodeInput {
                    pds_endpoint: "https://pds.example",
                    dpop_header: None,
                    client_id,
                    redirect_uri: "http://127.0.0.1:4000/cb",
                    code: "c",
                    code_verifier: verifier,
                    client_assertion_type: None,
                    client_assertion: None,
                    now,
                },
            )
            .expect("mismatch decision");
            assert!(dec_mismatch.writes.ops().iter().any(|op| matches!(
                op,
                MetadataBatchOp::Delete { table, key } if *table == TABLE_OAUTH_AUTH_CODES && key == code_key
            )));
            assert!(matches!(
                dec_mismatch.outcome,
                Outcome::Refuse(OAuthRefusal {
                    status,
                    error,
                    dpop_nonce: Some(_),
                    ..
                }) if status == expect_status && error == expect_err
            ));
        }

        let unavail_code = StoredAuthCode {
            did: "did:plc:absent-code".to_owned(),
            expires_at: now + 60,
            ..expired_code.clone()
        };
        persistent
            .metadata_write()
            .put_kv(
                TABLE_OAUTH_AUTH_CODES,
                "code-unavail",
                &serde_json::to_vec(&unavail_code).expect("encode"),
            )
            .expect("put unavail code");
        let dec_unavail = decide_exchange_code(
            &view,
            &admin,
            "https://pds.example",
            &parsed,
            "fresh-u",
            "code-unavail",
            &ExchangeCodeInput {
                pds_endpoint: "https://pds.example",
                dpop_header: None,
                client_id: "http://localhost",
                redirect_uri: "http://127.0.0.1:4000/cb",
                code: "c",
                code_verifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
                client_assertion_type: None,
                client_assertion: None,
                now,
            },
        )
        .expect("unavail code");
        assert!(dec_unavail.writes.ops().iter().any(|op| matches!(
            op,
            MetadataBatchOp::Delete { table, key } if *table == TABLE_OAUTH_AUTH_CODES && key == "code-unavail"
        )));
        assert!(matches!(
            dec_unavail.outcome,
            Outcome::Refuse(OAuthRefusal {
                status: 400,
                error: "invalid_grant",
                dpop_nonce: Some(_),
                ..
            })
        ));
        persistent
            .metadata_write()
            .put_kv(
                TABLE_OAUTH_AUTH_CODES,
                "code-admin",
                &serde_json::to_vec(&admin_code).expect("encode"),
            )
            .expect("put admin code");
        let dec_adm = decide_exchange_code(
            &view,
            &admin,
            "https://pds.example",
            &parsed,
            "fresh-3",
            "code-admin",
            &ExchangeCodeInput {
                pds_endpoint: "https://pds.example",
                dpop_header: None,
                client_id: "http://localhost",
                redirect_uri: "http://127.0.0.1:4000/cb",
                code: "c",
                code_verifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
                client_assertion_type: None,
                client_assertion: None,
                now,
            },
        )
        .expect("admin unauthorized code");
        assert!(dec_adm.writes.ops().iter().any(|op| matches!(
            op,
            MetadataBatchOp::Delete { table, key } if *table == TABLE_OAUTH_AUTH_CODES && key == "code-admin"
        )));
        assert!(matches!(
            dec_adm.outcome,
            Outcome::Refuse(OAuthRefusal {
                status: 400,
                error: "invalid_grant",
                dpop_nonce: Some(_),
                ..
            })
        ));

        let exp_refresh = StoredRefreshToken {
            did: "did:plc:alice".to_owned(),
            client_id: "http://localhost".to_owned(),
            scope: "atproto".to_owned(),
            dpop_jkt: "jkt-1".to_owned(),
            access_hash: "acc-1".to_owned(),
            expires_at: now,
        };
        persistent
            .metadata_write()
            .put_kv(
                TABLE_OAUTH_TOKENS,
                "ref:old",
                &serde_json::to_vec(&exp_refresh).expect("encode"),
            )
            .expect("put exp refresh");
        let dec_ref = decide_refresh_token(
            &view,
            &admin,
            "https://pds.example",
            &parsed,
            "fresh-4",
            "ref:old",
            &RefreshTokenInput {
                pds_endpoint: "https://pds.example",
                dpop_header: None,
                client_id: "http://localhost",
                refresh_token: "rt",
                client_assertion_type: None,
                client_assertion: None,
                now,
            },
        )
        .expect("exp refresh");
        assert!(dec_ref.writes.ops().iter().any(|op| matches!(
            op,
            MetadataBatchOp::Delete { table, key } if *table == TABLE_OAUTH_TOKENS && key == "ref:old"
        )));
        let expected_acc_key = access_key("acc-1");
        assert!(dec_ref.writes.ops().iter().any(|op| matches!(
            op,
            MetadataBatchOp::Delete { table, key } if *table == TABLE_OAUTH_TOKENS && key == &expected_acc_key
        )));
        assert!(matches!(
            dec_ref.outcome,
            Outcome::Refuse(OAuthRefusal {
                status: 400,
                error: "invalid_grant",
                dpop_nonce: Some(_),
                ..
            })
        ));

        let exp_par = make_par("urn:par:exp", now, "atproto");
        persistent
            .metadata_write()
            .put_kv(
                TABLE_OAUTH_PAR_REQUESTS,
                "urn:par:exp",
                &serde_json::to_vec(&exp_par).expect("encode"),
            )
            .expect("put exp par");
        let dec_par_exp =
            decide_load_valid_par(&view, "http://localhost", "urn:par:exp", now).expect("exp par");
        assert!(dec_par_exp.writes.ops().iter().any(|op| matches!(
            op,
            MetadataBatchOp::Delete { table, key } if *table == TABLE_OAUTH_PAR_REQUESTS && key == "urn:par:exp"
        )));
        assert!(matches!(
            dec_par_exp.outcome,
            Outcome::Refuse(OAuthRefusal {
                status: 400,
                error: "invalid_request",
                ..
            })
        ));

        let active_par_admin = make_par("urn:par:adm", now + 60, "atproto neco:pds.admin");
        let dec_par_missing = decide_verify_consent_subject_eligible(
            &view,
            &admin,
            &active_par_admin,
            "did:plc:absent",
        )
        .expect("missing acct")
        .expect("refusal");
        assert!(dec_par_missing.writes.ops().iter().any(|op| matches!(
            op,
            MetadataBatchOp::Delete { table, key } if *table == TABLE_OAUTH_PAR_REQUESTS && key == "urn:par:adm"
        )));
        assert!(matches!(
            dec_par_missing.outcome,
            Outcome::Refuse(OAuthRefusal {
                status: 401,
                error: "access_denied",
                ..
            })
        ));

        let dec_par_403 = decide_verify_consent_subject_eligible(
            &view,
            &admin,
            &active_par_admin,
            "did:plc:alice",
        )
        .expect("admin denied")
        .expect("refusal");
        assert!(dec_par_403.writes.ops().iter().any(|op| matches!(
            op,
            MetadataBatchOp::Delete { table, key } if *table == TABLE_OAUTH_PAR_REQUESTS && key == "urn:par:adm"
        )));
        assert!(matches!(
            dec_par_403.outcome,
            Outcome::Refuse(OAuthRefusal {
                status: 403,
                error: "access_denied",
                ..
            })
        ));

        persistent
            .metadata_write()
            .put_kv(
                TABLE_OAUTH_DPOP_JTIS,
                &parsed.jti_key,
                &serde_json::to_vec(&StoredJti {
                    expires_at: now + 60,
                })
                .expect("encode jti"),
            )
            .expect("put jti");
        let dec_jti = decide_verify_dpop_proof(
            &view,
            &parsed,
            DpopNonceNamespace::AuthorizationServer,
            "fresh-5",
            now,
        )
        .expect("jti reuse");
        assert!(dec_jti.writes.ops().iter().any(|op| matches!(
            op,
            MetadataBatchOp::Put { table, .. } if *table == TABLE_OAUTH_DPOP_NONCES
        )));
        assert!(matches!(
            dec_jti.outcome,
            Outcome::Refuse(OAuthRefusal {
                status: 400,
                error: "invalid_dpop_proof",
                dpop_nonce: Some(_),
                ..
            })
        ));
    }
}
