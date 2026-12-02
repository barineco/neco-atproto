mod support;

use neco_atproto_adapter::*;

fn json(value: &str) -> ExactJson {
    parse_json(value.as_bytes()).unwrap()
}
fn no_audience() -> IncludeContext {
    IncludeContext::Resolved { audience: None }
}
fn rpc_request(method: &str) -> PermissionRequest {
    PermissionRequest::Rpc {
        lxm: method.into(),
        aud: "did:web:api.example.com#svc_appview".into(),
    }
}
fn repo_request(collection: &str, action: RepoAction) -> PermissionRequest {
    PermissionRequest::Repo {
        collection: collection.into(),
        action,
    }
}

#[test]
fn repo_omitted_action_grants_all_three_actions() {
    let p =
        json(r#"{"type":"permission","resource":"repo","collection":["app.example.feed.post"]}"#);
    for action in [RepoAction::Create, RepoAction::Update, RepoAction::Delete] {
        assert_eq!(
            authorize_permission(
                "app.example.feed.auth",
                &p,
                &repo_request("app.example.feed.post", action),
                &no_audience(),
                &support::profile(),
            ),
            Authorization::Allowed
        );
    }
    let p = json(
        r#"{"type":"permission","resource":"repo","collection":["app.example.feed.post"],"action":["delete"]}"#,
    );
    assert_eq!(
        authorize_permission(
            "app.example.feed.auth",
            &p,
            &repo_request("app.example.feed.post", RepoAction::Create),
            &no_audience(),
            &support::profile(),
        ),
        Authorization::Denied
    );
}
#[test]
fn namespace_authority_compares_complete_segments() {
    for (target, expected) in [
        ("app.example.feed.post", Authorization::Allowed),
        ("app.example.feed.deep.post", Authorization::Allowed),
        ("app.example.post", Authorization::Denied),
        ("app.example.actor.profile", Authorization::Denied),
        ("app.example.feeds.post", Authorization::Denied),
    ] {
        let p = json(&format!(
            r#"{{"type":"permission","resource":"repo","collection":["{target}"]}}"#
        ));
        assert_eq!(
            authorize_permission(
                "app.example.feed.auth",
                &p,
                &repo_request(target, RepoAction::Create),
                &no_audience(),
                &support::profile(),
            ),
            expected
        );
        let p = json(&format!(
            r#"{{"type":"permission","resource":"rpc","lxm":["{target}"],"aud":"*"}}"#
        ));
        assert_eq!(
            authorize_permission(
                "app.example.feed.auth",
                &p,
                &rpc_request(target),
                &no_audience(),
                &support::profile(),
            ),
            expected
        );
    }
    assert!(!namespace_authority("bad", "app.example.feed.post"));
    assert!(!namespace_authority(
        "app.example.feed.auth",
        "app.example.feed"
    ));
}
#[test]
fn inherited_audience_separates_unavailable_missing_and_present_context() {
    let p = json(
        r#"{"type":"permission","resource":"rpc","lxm":["app.example.feed.getPost"],"inheritAud":true}"#,
    );
    let request = rpc_request("app.example.feed.getPost");
    assert_eq!(
        interpret_permission(&p, &IncludeContext::Unavailable, &support::profile()).status,
        InterpretationStatus::Understood
    );
    assert_eq!(
        authorize_permission(
            "app.example.feed.auth",
            &p,
            &request,
            &IncludeContext::Unavailable,
            &support::profile(),
        ),
        Authorization::Unresolved
    );
    assert_eq!(
        interpret_permission(&p, &no_audience(), &support::profile()).status,
        InterpretationStatus::Ignored
    );
    assert!(matches!(
        interpret_permission(&p, &no_audience(), &support::profile()).reason,
        PermissionReason::Invalid(_)
    ));
    assert_eq!(
        authorize_permission(
            "app.example.feed.auth",
            &p,
            &request,
            &no_audience(),
            &support::profile()
        ),
        Authorization::Denied
    );
    let included = IncludeContext::Resolved {
        audience: Some("did:web:api.example.com#svc_appview".into()),
    };
    assert_eq!(
        authorize_permission(
            "app.example.feed.auth",
            &p,
            &request,
            &included,
            &support::profile()
        ),
        Authorization::Allowed
    );
    let other = IncludeContext::Resolved {
        audience: Some("did:web:other.example.com#svc_appview".into()),
    };
    assert_eq!(
        authorize_permission(
            "app.example.feed.auth",
            &p,
            &request,
            &other,
            &support::profile()
        ),
        Authorization::Denied
    );
    assert_eq!(
        authorize_permission(
            "app.example.feed.auth",
            &p,
            &rpc_request("app.example.feed.other"),
            &IncludeContext::Unavailable,
            &support::profile(),
        ),
        Authorization::Denied
    );
}
#[test]
fn audience_and_inheritance_are_invalid_individual_permissions_but_valid_documents() {
    let p = json(
        r#"{"type":"permission","resource":"rpc","lxm":["app.example.feed.getPost"],"aud":"*","inheritAud":true}"#,
    );
    let bytes = format!(r#"{{"lexicon":1,"id":"app.example.feed.auth","defs":{{"main":{{"type":"permission-set","permissions":[{}]}}}}}}"#,serde_json::to_string(&p).unwrap()).into_bytes();
    let source = SourceDocument {
        repository: "example/lexicons".into(),
        revision: "revision".into(),
        path: "auth.json".into(),
        content_digest: content_digest(&bytes),
        expected_identity: "app.example.feed.auth".into(),
        bytes,
    };
    assert_eq!(
        parse_document(&source, &support::profile())
            .unwrap()
            .semantic_status,
        SemanticStatus::Accepted
    );
    for context in [
        IncludeContext::Unavailable,
        no_audience(),
        IncludeContext::Resolved {
            audience: Some("did:web:api.example.com#svc_appview".into()),
        },
    ] {
        let interpreted = interpret_permission(&p, &context, &support::profile());
        assert_eq!(interpreted.status, InterpretationStatus::Ignored);
        assert!(matches!(interpreted.reason, PermissionReason::Invalid(_)));
        assert_eq!(
            authorize_permission(
                "app.example.feed.auth",
                &p,
                &rpc_request("app.example.feed.getPost"),
                &context,
                &support::profile(),
            ),
            Authorization::Denied
        );
    }
}
#[test]
fn unknown_fields_are_pending_and_unknown_resources_are_ignored_with_exact_values() {
    for resource in ["repo", "rpc"] {
        let p = json(&format!(
            r#"{{"type":"permission","resource":"{resource}","collection":["app.example.feed.post"],"future":{{"z":1.00e+2,"a":[null,true]}}}}"#
        ));
        let interpretation = interpret_permission(&p, &no_audience(), &support::profile());
        assert_eq!(interpretation.status, InterpretationStatus::Pending);
        assert_eq!(
            interpretation.unknown["future"],
            p.get("future").unwrap().clone()
        );
        let bytes = serde_json::to_vec(&interpretation).unwrap();
        let restored: PermissionInterpretation = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(restored, interpretation);
        assert_eq!(
            authorize_permission(
                "app.example.feed.auth",
                &p,
                &repo_request("app.example.feed.post", RepoAction::Create),
                &no_audience(),
                &support::profile(),
            ),
            Authorization::Denied
        );
    }
    for resource in ["blob", "account", "identity", "future"] {
        let p = json(&format!(
            r#"{{"type":"permission","resource":"{resource}","extra":[1.20,false]}}"#
        ));
        let interpreted = interpret_permission(&p, &no_audience(), &support::profile());
        assert_eq!(interpreted.status, InterpretationStatus::Ignored);
        assert_eq!(interpreted.declaration, p);
        assert!(matches!(
            interpreted.reason,
            PermissionReason::UnsupportedResource(_)
        ));
    }
    assert_eq!(
        interpret_permission_in(
            PermissionDomain::DeclaredData,
            &json(r#"{"resource":"future"}"#),
            &no_audience(),
            &support::profile(),
        )
        .status,
        InterpretationStatus::DeclaredData
    );
}
#[test]
fn rpc_wildcards_are_limited_by_domain_and_one_dimension() {
    let p = json(
        r#"{"type":"permission","resource":"rpc","lxm":["app.example.feed.getPost"],"aud":"*"}"#,
    );
    assert_eq!(
        authorize_permission(
            "app.example.feed.auth",
            &p,
            &rpc_request("app.example.feed.getPost"),
            &no_audience(),
            &support::profile(),
        ),
        Authorization::Allowed
    );
    let both = json(r#"{"type":"permission","resource":"rpc","lxm":["*"],"aud":"*"}"#);
    assert_eq!(
        interpret_permission_in(
            PermissionDomain::Granular,
            &both,
            &no_audience(),
            &support::profile()
        )
        .status,
        InterpretationStatus::Ignored
    );
    let any_method = json(
        r##"{"type":"permission","resource":"rpc","lxm":["*"],"aud":"did:web:api.example.com#svc_appview"}"##,
    );
    assert_eq!(
        interpret_permission_in(
            PermissionDomain::Granular,
            &any_method,
            &no_audience(),
            &support::profile()
        )
        .status,
        InterpretationStatus::Understood
    );
    assert_eq!(
        interpret_permission(&any_method, &no_audience(), &support::profile()).status,
        InterpretationStatus::Ignored
    );
    for field in ["com.example.*", "app.example.feed.*"] {
        let p = json(&format!(
            r#"{{"type":"permission","resource":"rpc","lxm":["{field}"],"aud":"*"}}"#
        ));
        assert_eq!(
            interpret_permission(&p, &no_audience(), &support::profile()).status,
            InterpretationStatus::Ignored
        );
    }
}
#[test]
fn set_union_continues_after_ignored_pending_and_unresolved_members() {
    let ignored = json(r#"{"type":"permission","resource":"blob","accept":["*/*"]}"#);
    let pending = json(
        r#"{"type":"permission","resource":"rpc","lxm":["app.example.feed.getPost"],"aud":"*","future":true}"#,
    );
    let inherited = json(
        r#"{"type":"permission","resource":"rpc","lxm":["app.example.feed.getPost"],"inheritAud":true}"#,
    );
    let allowed = json(
        r#"{"type":"permission","resource":"rpc","lxm":["app.example.feed.getPost"],"aud":"*"}"#,
    );
    let request = rpc_request("app.example.feed.getPost");
    assert_eq!(
        authorize_permission_set(
            "app.example.feed.auth",
            &[ignored.clone(), pending.clone()],
            &request,
            &IncludeContext::Unavailable,
            &support::profile(),
        ),
        Authorization::Denied
    );
    assert_eq!(
        authorize_permission_set(
            "app.example.feed.auth",
            &[ignored.clone(), pending.clone(), inherited.clone()],
            &request,
            &IncludeContext::Unavailable,
            &support::profile(),
        ),
        Authorization::Unresolved
    );
    let mut permissions = vec![ignored, pending, inherited, allowed];
    assert_eq!(
        authorize_permission_set(
            "app.example.feed.auth",
            &permissions,
            &request,
            &IncludeContext::Unavailable,
            &support::profile(),
        ),
        Authorization::Allowed
    );
    permissions.reverse();
    assert_eq!(
        authorize_permission_set(
            "app.example.feed.auth",
            &permissions,
            &request,
            &IncludeContext::Unavailable,
            &support::profile(),
        ),
        Authorization::Allowed
    );
    assert_eq!(
        authorize_permission_set(
            "app.example.feed.auth",
            &[],
            &request,
            &no_audience(),
            &support::profile()
        ),
        Authorization::Denied
    );
}
#[test]
fn malformed_known_parameters_are_ignored_as_a_whole() {
    for value in [
        r#"{"type":"permission","resource":"repo","collection":["app.example.feed.post"],"action":["write"]}"#,
        r#"{"type":"permission","resource":"repo","collection":["app.example.feed.post"],"action":["delete","delete"]}"#,
        r#"{"type":"permission","resource":"rpc","lxm":["app.example.feed.getPost"],"inheritAud":"true"}"#,
        r#"{"type":"permission","resource":"rpc","lxm":["app.example.feed.getPost"]}"#,
    ] {
        assert_eq!(
            interpret_permission(&json(value), &no_audience(), &support::profile()).status,
            InterpretationStatus::Ignored
        );
    }
}

#[test]
fn exact_json_wire_preserves_reserved_names_number_spelling_and_object_order() {
    let declaration = json(
        r#"{"z":{"$serde_json::private::Number":"1"},"a":[-0,1.00e+2,9223372036854775807,-9223372036854775808]}"#,
    );
    let interpretation = interpret_permission_in(
        PermissionDomain::DeclaredData,
        &declaration,
        &no_audience(),
        &support::profile(),
    );
    let encoded = serde_json::to_vec(&interpretation).unwrap();
    let restored: PermissionInterpretation = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(restored.declaration, declaration);
    assert_eq!(restored, interpretation);
    let mut corrupted: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
    let members = corrupted["declaration"]["value"].as_array_mut().unwrap();
    members.push(members[0].clone());
    assert!(serde_json::from_value::<PermissionInterpretation>(corrupted).is_err());
}

#[test]
fn an_explicit_empty_action_set_is_understood_and_grants_no_actions() {
    let p = json(
        r#"{"type":"permission","resource":"repo","collection":["app.example.feed.post"],"action":[]}"#,
    );
    assert_eq!(
        interpret_permission(&p, &no_audience(), &support::profile()).status,
        InterpretationStatus::Understood
    );
    for action in [RepoAction::Create, RepoAction::Update, RepoAction::Delete] {
        assert_eq!(
            authorize_permission(
                "app.example.feed.auth",
                &p,
                &repo_request("app.example.feed.post", action),
                &no_audience(),
                &support::profile(),
            ),
            Authorization::Denied
        );
    }
}

#[test]
fn repeated_rpc_methods_are_understood_and_authorize_the_same_method_set() {
    let single = json(
        r#"{"type":"permission","resource":"rpc","lxm":["app.example.feed.getPost","app.example.feed.getPosts"],"aud":"*"}"#,
    );
    let repeated = json(
        r#"{"type":"permission","resource":"rpc","lxm":["app.example.feed.getPosts","app.example.feed.getPost","app.example.feed.getPost"],"aud":"*"}"#,
    );
    let interpreted = interpret_permission(&repeated, &no_audience(), &support::profile());
    assert_eq!(interpreted.status, InterpretationStatus::Understood);
    assert_eq!(
        interpreted.understood,
        interpret_permission(&single, &no_audience(), &support::profile()).understood
    );
    assert_eq!(interpreted.declaration, repeated);
    for method in [
        "app.example.feed.getPost",
        "app.example.feed.getPosts",
        "app.example.feed.other",
    ] {
        assert_eq!(
            authorize_permission(
                "app.example.feed.auth",
                &repeated,
                &rpc_request(method),
                &no_audience(),
                &support::profile(),
            ),
            authorize_permission(
                "app.example.feed.auth",
                &single,
                &rpc_request(method),
                &no_audience(),
                &support::profile(),
            ),
        );
    }
    assert_eq!(
        authorize_permission(
            "app.example.feed.auth",
            &repeated,
            &rpc_request("app.example.feed.getPost"),
            &no_audience(),
            &support::profile(),
        ),
        Authorization::Allowed
    );
    let bytes = format!(r#"{{"lexicon":1,"id":"app.example.feed.auth","defs":{{"main":{{"type":"permission-set","permissions":[{}]}}}}}}"#,serde_json::to_string(&repeated).unwrap()).into_bytes();
    let source = SourceDocument {
        repository: "example/lexicons".into(),
        revision: "revision".into(),
        path: "auth.json".into(),
        content_digest: content_digest(&bytes),
        expected_identity: "app.example.feed.auth".into(),
        bytes,
    };
    parse_document(&source, &support::profile()).unwrap();
    let encoded = serde_json::to_vec(&interpreted).unwrap();
    assert_eq!(
        serde_json::from_slice::<PermissionInterpretation>(&encoded).unwrap(),
        interpreted
    );
}

#[test]
fn repeated_rpc_methods_preserve_wildcard_and_array_domain_constraints() {
    let both = json(r#"{"type":"permission","resource":"rpc","lxm":["*","*"],"aud":"*"}"#);
    let interpreted = interpret_permission_in(
        PermissionDomain::Granular,
        &both,
        &no_audience(),
        &support::profile(),
    );
    assert_eq!(interpreted.status, InterpretationStatus::Ignored);
    assert_eq!(
        interpreted.reason,
        PermissionReason::Invalid("lxm and aud cannot both be wildcard".into())
    );
    let limited_audience = json(
        r##"{"type":"permission","resource":"rpc","lxm":["*","*"],"aud":"did:web:api.example.com#svc_appview"}"##,
    );
    assert_eq!(
        interpret_permission_in(
            PermissionDomain::Granular,
            &limited_audience,
            &no_audience(),
            &support::profile(),
        )
        .status,
        InterpretationStatus::Understood
    );
    assert_eq!(
        interpret_permission(&limited_audience, &no_audience(), &support::profile()).status,
        InterpretationStatus::Ignored
    );
    for value in [
        r#"{"type":"permission","resource":"rpc","lxm":[],"aud":"*"}"#,
        r#"{"type":"permission","resource":"rpc","lxm":["app.example.feed.getPost",false],"aud":"*"}"#,
        r#"{"type":"permission","resource":"rpc","lxm":["app.example.feed.*","app.example.feed.*"],"aud":"*"}"#,
    ] {
        assert_eq!(
            interpret_permission(&json(value), &no_audience(), &support::profile()).status,
            InterpretationStatus::Ignored
        );
    }
}

#[test]
fn repeated_repo_collections_and_actions_remain_invalid_in_permissions_and_documents() {
    for value in [
        r#"{"type":"permission","resource":"repo","collection":["app.example.feed.post","app.example.feed.post"]}"#,
        r#"{"type":"permission","resource":"repo","collection":["app.example.feed.post"],"action":["delete","delete"]}"#,
    ] {
        let permission = json(value);
        let interpreted = interpret_permission(&permission, &no_audience(), &support::profile());
        assert_eq!(interpreted.status, InterpretationStatus::Ignored);
        assert!(
            matches!(interpreted.reason,PermissionReason::Invalid(ref reason) if reason.contains("duplicate"))
        );
        assert_eq!(
            authorize_permission(
                "app.example.feed.auth",
                &permission,
                &repo_request("app.example.feed.post", RepoAction::Delete),
                &no_audience(),
                &support::profile(),
            ),
            Authorization::Denied
        );
        let bytes = format!(r#"{{"lexicon":1,"id":"app.example.feed.auth","defs":{{"main":{{"type":"permission-set","permissions":[{value}]}}}}}}"#).into_bytes();
        let source = SourceDocument {
            repository: "example/lexicons".into(),
            revision: "revision".into(),
            path: "auth.json".into(),
            content_digest: content_digest(&bytes),
            expected_identity: "app.example.feed.auth".into(),
            bytes,
        };
        assert_eq!(
            parse_document(&source, &support::profile())
                .unwrap_err()
                .condition,
            Condition::DuplicateName
        );
    }
}

#[test]
fn permission_descriptions_preserve_interpretation_authorization_and_exact_data() {
    for (declaration, request) in [
        (
            r#"{"type":"permission","resource":"repo","collection":["app.example.feed.post"]}"#,
            repo_request("app.example.feed.post", RepoAction::Create),
        ),
        (
            r#"{"type":"permission","resource":"rpc","lxm":["app.example.feed.getPost"],"aud":"*"}"#,
            rpc_request("app.example.feed.getPost"),
        ),
    ] {
        let plain = json(declaration);
        let mut described = plain.clone();
        if let ExactJson::Object(fields) = &mut described {
            fields.push((
                "description".into(),
                ExactJson::String("説明: 投稿の参照と更新".into()),
            ));
        }
        let interpreted = interpret_permission(&described, &no_audience(), &support::profile());
        assert_eq!(interpreted.status, InterpretationStatus::Understood);
        assert_eq!(
            interpreted.understood,
            interpret_permission(&plain, &no_audience(), &support::profile()).understood
        );
        assert!(interpreted.unknown.is_empty());
        assert_eq!(
            interpreted
                .declaration
                .get("description")
                .and_then(ExactJson::text),
            Some("説明: 投稿の参照と更新")
        );
        assert_eq!(
            authorize_permission(
                "app.example.feed.auth",
                &described,
                &request,
                &no_audience(),
                &support::profile(),
            ),
            Authorization::Allowed
        );
        assert_eq!(
            serde_json::from_slice::<PermissionInterpretation>(
                &serde_json::to_vec(&interpreted).unwrap()
            )
            .unwrap(),
            interpreted
        );
    }
    for resource in ["blob", "account", "identity", "future"] {
        let declared = json(&format!(
            r#"{{"type":"permission","resource":"{resource}","description":"Explanation"}}"#
        ));
        let interpreted = interpret_permission(&declared, &no_audience(), &support::profile());
        assert_eq!(interpreted.status, InterpretationStatus::Ignored);
        assert!(interpreted.unknown.is_empty());
        assert_eq!(interpreted.declaration, declared);
    }
}

#[test]
fn malformed_service_audiences_are_invalid_and_never_authorize_requests() {
    let wildcard = json(
        r#"{"type":"permission","resource":"rpc","lxm":["app.example.feed.getPost"],"aud":"*"}"#,
    );
    let inherited = json(
        r#"{"type":"permission","resource":"rpc","lxm":["app.example.feed.getPost"],"inheritAud":true}"#,
    );
    for audience in [
        "did:1:x#svc",
        "did:WEB:api.example.com#svc",
        "did:m123:x#svc",
        "DID:web:api.example.com#svc",
        "did:web:#svc",
        "did:web:api.example.com/path#svc",
        "did:web:api.example.com:#svc",
        "did:web:api.example.com?query#svc",
        "did:web:api.example.com",
        "did:web:api.example.com#",
        "did:web:api.example.com#svc#other",
        "did:web:api.example.com#svc space",
        "did:web:api.example.com#svc[part]",
        "did:web:api.example.com#日本語",
        "did:web:api.example.com%#svc",
        "did:web:api.example.com%2#svc",
        "did:web:api.example.com%GG#svc",
        "did:web:api.example.com#svc%",
        "did:web:api.example.com#svc%0",
        "did:web:api.example.com#svc%ZZ",
    ] {
        let request = PermissionRequest::Rpc {
            lxm: "app.example.feed.getPost".into(),
            aud: audience.into(),
        };
        assert_eq!(
            authorize_permission(
                "app.example.feed.auth",
                &wildcard,
                &request,
                &no_audience(),
                &support::profile()
            ),
            Authorization::Denied,
            "{audience}"
        );
        let context = IncludeContext::Resolved {
            audience: Some(audience.into()),
        };
        let interpreted = interpret_permission(&inherited, &context, &support::profile());
        assert_eq!(
            interpreted.status,
            InterpretationStatus::Ignored,
            "{audience}"
        );
        assert!(
            matches!(interpreted.reason, PermissionReason::Invalid(_)),
            "{audience}"
        );
        assert_eq!(
            authorize_permission(
                "app.example.feed.auth",
                &inherited,
                &request,
                &context,
                &support::profile()
            ),
            Authorization::Denied,
            "{audience}"
        );
        let granular = json(&format!(
            r#"{{"type":"permission","resource":"rpc","lxm":["app.example.feed.getPost"],"aud":"{audience}"}}"#
        ));
        let interpreted = interpret_permission_in(
            PermissionDomain::Granular,
            &granular,
            &no_audience(),
            &support::profile(),
        );
        assert_eq!(
            interpreted.status,
            InterpretationStatus::Ignored,
            "{audience}"
        );
        assert!(
            matches!(interpreted.reason, PermissionReason::Invalid(_)),
            "{audience}"
        );
    }
}

#[test]
fn service_audiences_use_did_syntax_and_uri_fragment_character_rules() {
    let wildcard = json(
        r#"{"type":"permission","resource":"rpc","lxm":["app.example.feed.getPost"],"aud":"*"}"#,
    );
    let inherited = json(
        r#"{"type":"permission","resource":"rpc","lxm":["app.example.feed.getPost"],"inheritAud":true}"#,
    );
    for audience in [
        "did:web:api.example.com#svc_appview",
        "did:plc:ewvi7nxzyoun6zhxrhs64oiz#atproto_pds",
        "did:method:val:two#svc",
        "did:method::::val#svc",
        "did:method:-:_:._#svc",
        "did:web:localhost%3A8080#svc",
        "did:method:x%2Fy#svc",
        "did:web:api.example.com#svc%2Fpart",
        "did:web:api.example.com#AZaz09-._~!$&'()*+,;=:@/?",
    ] {
        let request = PermissionRequest::Rpc {
            lxm: "app.example.feed.getPost".into(),
            aud: audience.into(),
        };
        assert_eq!(
            authorize_permission(
                "app.example.feed.auth",
                &wildcard,
                &request,
                &no_audience(),
                &support::profile()
            ),
            Authorization::Allowed,
            "{audience}"
        );
        let context = IncludeContext::Resolved {
            audience: Some(audience.into()),
        };
        assert_eq!(
            interpret_permission(&inherited, &context, &support::profile()).status,
            InterpretationStatus::Understood,
            "{audience}"
        );
        assert_eq!(
            authorize_permission(
                "app.example.feed.auth",
                &inherited,
                &request,
                &context,
                &support::profile()
            ),
            Authorization::Allowed,
            "{audience}"
        );
        let granular = json(&format!(
            r#"{{"type":"permission","resource":"rpc","lxm":["app.example.feed.getPost"],"aud":"{audience}"}}"#
        ));
        assert_eq!(
            interpret_permission_in(
                PermissionDomain::Granular,
                &granular,
                &no_audience(),
                &support::profile()
            )
            .status,
            InterpretationStatus::Understood,
            "{audience}"
        );
    }
    let oversized = format!("did:web:{}#svc", "x".repeat(2041));
    let request = PermissionRequest::Rpc {
        lxm: "app.example.feed.getPost".into(),
        aud: oversized,
    };
    assert_eq!(
        authorize_permission(
            "app.example.feed.auth",
            &wildcard,
            &request,
            &no_audience(),
            &support::profile()
        ),
        Authorization::Denied
    );
    let wildcard_request = PermissionRequest::Rpc {
        lxm: "app.example.feed.getPost".into(),
        aud: "*".into(),
    };
    assert_eq!(
        authorize_permission(
            "app.example.feed.auth",
            &wildcard,
            &wildcard_request,
            &no_audience(),
            &support::profile(),
        ),
        Authorization::Denied
    );
}

#[test]
fn rpc_audience_strings_are_admitted_before_set_permission_interpretation() {
    let understood = json(
        r#"{"type":"permission","resource":"rpc","lxm":["app.example.feed.getPost"],"aud":"*"}"#,
    );
    for audience in [
        "did:web:api.example.com#svc_appview",
        "arbitrary audience",
        "",
        "did:web:api.example.com%GG#svc",
        "did:web:api.example.com%2#svc",
    ] {
        let permission = json(&format!(
            r#"{{"type":"permission","resource":"rpc","lxm":["app.example.feed.getPost"],"aud":"{audience}"}}"#
        ));
        let bytes = format!(r#"{{"lexicon":1,"id":"app.example.feed.auth","defs":{{"main":{{"type":"permission-set","permissions":[{}]}}}}}}"#,serde_json::to_string(&permission).unwrap()).into_bytes();
        let source = SourceDocument {
            repository: "example/lexicons".into(),
            revision: "revision".into(),
            path: "auth.json".into(),
            content_digest: content_digest(&bytes),
            expected_identity: "app.example.feed.auth".into(),
            bytes,
        };
        let document = parse_document(&source, &support::profile()).unwrap();
        assert_eq!(
            document.semantic_status,
            SemanticStatus::Accepted,
            "{audience}"
        );
        assert_eq!(
            document.definitions[0]
                .schema
                .get("permissions")
                .and_then(ExactJson::array)
                .unwrap()[0],
            permission
        );
        let interpreted = interpret_permission(&permission, &no_audience(), &support::profile());
        assert_eq!(
            interpreted.status,
            InterpretationStatus::Ignored,
            "{audience}"
        );
        assert!(matches!(interpreted.reason, PermissionReason::Invalid(_)));
        assert_eq!(interpreted.declaration, permission);
        assert_eq!(
            authorize_permission(
                "app.example.feed.auth",
                &permission,
                &rpc_request("app.example.feed.getPost"),
                &no_audience(),
                &support::profile(),
            ),
            Authorization::Denied
        );
        assert_eq!(
            authorize_permission_set(
                "app.example.feed.auth",
                &[permission, understood.clone()],
                &rpc_request("app.example.feed.getPost"),
                &no_audience(),
                &support::profile(),
            ),
            Authorization::Allowed
        );
    }
}

#[test]
fn rpc_audience_document_admission_retains_string_and_presence_requirements() {
    for audience in ["null", "true", "1", "[]", "{}"] {
        let bytes = format!(r#"{{"lexicon":1,"id":"app.example.feed.auth","defs":{{"main":{{"type":"permission-set","permissions":[{{"type":"permission","resource":"rpc","lxm":["app.example.feed.getPost"],"aud":{audience}}}]}}}}}}"#).into_bytes();
        let source = SourceDocument {
            repository: "example/lexicons".into(),
            revision: "revision".into(),
            path: "auth.json".into(),
            content_digest: content_digest(&bytes),
            expected_identity: "app.example.feed.auth".into(),
            bytes,
        };
        let failure = parse_document(&source, &support::profile()).unwrap_err();
        assert_eq!(failure.condition, Condition::AttributeType, "{audience}");
        assert_eq!(failure.path, "/defs/main/permissions/0/aud");
    }
    for inherit in ["false", "true"] {
        let bytes = format!(r#"{{"lexicon":1,"id":"app.example.feed.auth","defs":{{"main":{{"type":"permission-set","permissions":[{{"type":"permission","resource":"rpc","lxm":["app.example.feed.getPost"],"inheritAud":{inherit}}}]}}}}}}"#).into_bytes();
        let source = SourceDocument {
            repository: "example/lexicons".into(),
            revision: "revision".into(),
            path: "auth.json".into(),
            content_digest: content_digest(&bytes),
            expected_identity: "app.example.feed.auth".into(),
            bytes,
        };
        if inherit == "true" {
            assert_eq!(
                parse_document(&source, &support::profile())
                    .unwrap()
                    .semantic_status,
                SemanticStatus::Accepted
            );
        } else {
            let failure = parse_document(&source, &support::profile()).unwrap_err();
            assert_eq!(failure.condition, Condition::InvalidPermission);
            assert_eq!(failure.path, "/defs/main/permissions/0/aud");
        }
    }
}

#[test]
fn identifier_percent_encoding_is_checked_in_public_interpretation_and_authorization() {
    let wildcard = json(
        r#"{"type":"permission","resource":"rpc","lxm":["app.example.feed.getPost"],"aud":"*"}"#,
    );
    let inherited = json(
        r#"{"type":"permission","resource":"rpc","lxm":["app.example.feed.getPost"],"inheritAud":true}"#,
    );
    for (encoding, valid) in [("%20", true), ("%GG", false), ("%2", false)] {
        let audience = format!("did:web:api.example.com{encoding}#svc");
        let permission = json(&format!(
            r#"{{"type":"permission","resource":"rpc","lxm":["app.example.feed.getPost"],"aud":"{audience}"}}"#
        ));
        let granular = interpret_permission_in(
            PermissionDomain::Granular,
            &permission,
            &no_audience(),
            &support::profile(),
        );
        assert_eq!(
            granular.status,
            if valid {
                InterpretationStatus::Understood
            } else {
                InterpretationStatus::Ignored
            },
            "{encoding}"
        );
        let context = IncludeContext::Resolved {
            audience: Some(audience.clone()),
        };
        assert_eq!(
            interpret_permission(&inherited, &context, &support::profile()).status,
            if valid {
                InterpretationStatus::Understood
            } else {
                InterpretationStatus::Ignored
            },
            "{encoding}"
        );
        let request = PermissionRequest::Rpc {
            lxm: "app.example.feed.getPost".into(),
            aud: audience,
        };
        let expected = if valid {
            Authorization::Allowed
        } else {
            Authorization::Denied
        };
        assert_eq!(
            authorize_permission(
                "app.example.feed.auth",
                &wildcard,
                &request,
                &no_audience(),
                &support::profile()
            ),
            expected,
            "{encoding}"
        );
        assert_eq!(
            authorize_permission(
                "app.example.feed.auth",
                &inherited,
                &request,
                &context,
                &support::profile()
            ),
            expected,
            "{encoding}"
        );
    }
}

#[test]
fn invalid_description_types_are_ignored_and_denied_by_public_permission_apis() {
    for (declaration, request) in [
        (
            r#"{"type":"permission","resource":"repo","collection":["app.example.feed.post"]}"#,
            repo_request("app.example.feed.post", RepoAction::Create),
        ),
        (
            r#"{"type":"permission","resource":"rpc","lxm":["app.example.feed.getPost"],"aud":"*"}"#,
            rpc_request("app.example.feed.getPost"),
        ),
    ] {
        for invalid in [
            "42",
            r#"{"text":"Explanation"}"#,
            "null",
            r#"["Explanation"]"#,
            "true",
        ] {
            let mut permission = json(declaration);
            if let ExactJson::Object(fields) = &mut permission {
                fields.push(("description".into(), json(invalid)));
            }
            let interpreted =
                interpret_permission(&permission, &no_audience(), &support::profile());
            assert_eq!(
                interpreted.status,
                InterpretationStatus::Ignored,
                "{declaration}: {invalid}"
            );
            assert_eq!(
                interpreted.reason,
                PermissionReason::Invalid("/description must be a string".into())
            );
            assert!(interpreted.understood.is_none());
            assert!(interpreted.unknown.is_empty());
            assert_eq!(interpreted.declaration, permission);
            assert_eq!(
                authorize_permission(
                    "app.example.feed.auth",
                    &permission,
                    &request,
                    &no_audience(),
                    &support::profile(),
                ),
                Authorization::Denied
            );
            let granular = interpret_permission_in(
                PermissionDomain::Granular,
                &permission,
                &no_audience(),
                &support::profile(),
            );
            assert_eq!(granular.status, InterpretationStatus::Ignored);
            assert_eq!(granular.reason, interpreted.reason);
        }
    }
}

#[test]
fn invalid_description_preserves_unknown_fields_without_becoming_partially_understood() {
    let permission = json(
        r#"{"type":"permission","resource":"rpc","lxm":["app.example.feed.getPost"],"aud":"*","description":false,"future":{"mode":1}}"#,
    );
    let interpreted = interpret_permission(&permission, &no_audience(), &support::profile());
    assert_eq!(interpreted.status, InterpretationStatus::Ignored);
    assert_eq!(
        interpreted.reason,
        PermissionReason::Invalid("/description must be a string".into())
    );
    assert_eq!(
        interpreted.unknown["future"],
        permission.get("future").unwrap().clone()
    );
    assert_eq!(
        authorize_permission(
            "app.example.feed.auth",
            &permission,
            &rpc_request("app.example.feed.getPost"),
            &no_audience(),
            &support::profile(),
        ),
        Authorization::Denied
    );
}
