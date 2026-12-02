import gleam/int
import gleam/list
import gleam/option.{None, Some}
import gleam/string
import lib
import neco_atproto/adapter
import neco_atproto/permission.{
  Allowed, Any, Create, DeclaredData, DeclaredDataDomain, Delete, Denied,
  Granular, Ignored, Inherit, Invalid, KnownResource, OutsideGrammar, Pending,
  PermissionInterpretation, Repo, RepoPermission, Resolved, Rpc, RpcPermission,
  Unavailable, Understood, UnknownFields, Unresolved, UnsupportedResource,
  Update,
}
import necoherence/exact_json as json

fn repo(
  collections: List(String),
  extra: List(#(String, json.JsonValue)),
) -> json.JsonValue {
  json.JsonValueObj([
    #("type", json.JsonValueStr("permission")),
    #("resource", json.JsonValueStr("repo")),
    #("collection", json.JsonValueArr(list.map(collections, json.JsonValueStr))),
    ..extra
  ])
}

fn rpc(
  methods: List(String),
  extra: List(#(String, json.JsonValue)),
) -> json.JsonValue {
  json.JsonValueObj([
    #("type", json.JsonValueStr("permission")),
    #("resource", json.JsonValueStr("rpc")),
    #("lxm", json.JsonValueArr(list.map(methods, json.JsonValueStr))),
    ..extra
  ])
}

fn actions(values: List(String)) -> #(String, json.JsonValue) {
  #("action", json.JsonValueArr(list.map(values, json.JsonValueStr)))
}

fn audience(value: String) -> #(String, json.JsonValue) {
  #("aud", json.JsonValueStr(value))
}

fn inherit() -> #(String, json.JsonValue) {
  #("inheritAud", json.JsonValueBool(True))
}

fn service() -> String {
  "did:web:api.example.test#svc_appview"
}

fn set() -> String {
  "app.example.feed.authFull"
}

pub fn namespace_authority_uses_segments_and_valid_nsid_test() {
  let examples = [
    #("app.example.feed.post", Allowed),
    #("app.example.feed.child.post", Allowed),
    #("app.example.feed.deep.child.post", Allowed),
    #("app.example.post", Denied),
    #("app.example.actor.profile", Denied),
    #("app.example.feeds.post", Denied),
  ]
  list.each(examples, fn(example) {
    let assert True =
      permission.authorize_permission(
        set(),
        repo([example.0], []),
        Repo(example.0, Create),
        Resolved(None),
      )
      == example.1
    let assert True =
      permission.authorize_permission(
        set(),
        rpc([example.0], [audience("*")]),
        Rpc(example.0, service()),
        Resolved(None),
      )
      == example.1
  })
  list.each(
    [
      "app.example",
      "1app.example.post",
      "app.example.1post",
      "app.ex_ample.post",
      "app.example.feed.*",
      "app.example.feed.post-",
    ],
    fn(invalid) {
      let assert False = permission.namespace_authority(set(), invalid)
    },
  )
}

pub fn repo_defaults_actions_and_empty_actions_are_distinct_test() {
  let value = repo(["app.example.feed.post"], [])
  let assert PermissionInterpretation(
    Understood,
    KnownResource,
    _,
    _,
    Some(RepoPermission(["app.example.feed.post"], [Create, Update, Delete])),
  ) = lib.interpret_permission(value, Resolved(None))
  list.each([Create, Update, Delete], fn(action) {
    let assert Allowed =
      lib.authorize_permission(
        set(),
        value,
        Repo("app.example.feed.post", action),
        Resolved(None),
      )
  })
  let limited = repo(["app.example.feed.post"], [actions(["delete"])])
  let assert Allowed =
    lib.authorize_permission(
      set(),
      limited,
      Repo("app.example.feed.post", Delete),
      Resolved(None),
    )
  let assert Denied =
    lib.authorize_permission(
      set(),
      limited,
      Repo("app.example.feed.post", Create),
      Resolved(None),
    )
  let assert Denied =
    lib.authorize_permission(
      set(),
      repo(["app.example.feed.post"], [actions([])]),
      Repo("app.example.feed.post", Delete),
      Resolved(None),
    )
  let assert Denied =
    lib.authorize_permission(
      set(),
      value,
      Repo("app.example.feed.like", Delete),
      Resolved(None),
    )
}

pub fn rpc_inheritance_distinguishes_missing_and_unavailable_context_test() {
  let value = rpc(["app.example.feed.getFeed"], [inherit()])
  let request = Rpc("app.example.feed.getFeed", service())
  let assert PermissionInterpretation(
    Understood,
    _,
    _,
    _,
    Some(RpcPermission(_, Inherit)),
  ) = lib.interpret_permission(value, Unavailable)
  let assert Unresolved =
    lib.authorize_permission(set(), value, request, Unavailable)
  let assert Allowed =
    lib.authorize_permission(set(), value, request, Resolved(Some(service())))
  let assert Allowed =
    lib.authorize_permission(set(), value, request, Resolved(Some("*")))
  let assert Denied =
    lib.authorize_permission(
      set(),
      value,
      request,
      Resolved(Some("did:web:other.example.test#svc_appview")),
    )
  let assert PermissionInterpretation(
    Ignored,
    Invalid("include has no audience to inherit"),
    _,
    _,
    None,
  ) = lib.interpret_permission(value, Resolved(None))
  let assert Denied =
    lib.authorize_permission(set(), value, request, Resolved(None))
  let assert Denied =
    lib.authorize_permission(
      set(),
      value,
      Rpc("app.example.feed.other", service()),
      Unavailable,
    )
  let assert Denied =
    lib.authorize_permission(
      set(),
      value,
      Rpc("app.example.feed.getFeed", "not-a-service"),
      Unavailable,
    )
}

pub fn rpc_wildcard_and_invalid_audience_combinations_test() {
  let value = rpc(["app.example.feed.getFeed"], [audience("*")])
  let assert PermissionInterpretation(
    Understood,
    _,
    _,
    _,
    Some(RpcPermission(_, Any)),
  ) = lib.interpret_permission(value, Resolved(None))
  let assert Allowed =
    lib.authorize_permission(
      set(),
      value,
      Rpc("app.example.feed.getFeed", service()),
      Unavailable,
    )
  let invalid = [
    rpc(["app.example.feed.getFeed"], [inherit(), audience("*")]),
    rpc(["app.example.feed.getFeed"], [audience(service())]),
    rpc(["*"], [audience("*")]),
    rpc(["app.example.feed.getFeed"], []),
    rpc(["app.example.feed.getFeed"], [
      #("inheritAud", json.JsonValueStr("true")),
    ]),
  ]
  list.each(invalid, fn(value) {
    let assert PermissionInterpretation(Ignored, Invalid(_), _, _, None) =
      lib.interpret_permission(value, Unavailable)
  })
  let assert PermissionInterpretation(Understood, _, _, _, _) =
    lib.interpret_permission_in(
      Granular,
      rpc(["*"], [audience(service())]),
      Unavailable,
    )
  let assert PermissionInterpretation(Ignored, Invalid(_), _, _, None) =
    lib.interpret_permission_in(
      Granular,
      rpc(["*"], [audience("*")]),
      Unavailable,
    )
  let assert PermissionInterpretation(Ignored, Invalid(_), _, _, None) =
    lib.interpret_permission_in(
      Granular,
      rpc(["app.example.feed.getFeed"], [inherit()]),
      Unavailable,
    )
}

pub fn unknown_fields_and_resources_preserve_exact_values_and_status_test() {
  let exact =
    json.JsonValueObj([
      #("large", json.JsonValueDec("123456789012345678901234567890")),
      #("nested", json.JsonValueArr([json.JsonValueNull])),
    ])
  let raw = repo(["app.example.feed.post"], [#("future", exact)])
  let assert PermissionInterpretation(
    Pending,
    UnknownFields(["future"]),
    declaration,
    json.JsonValueObj([#("future", kept)]),
    None,
  ) = lib.interpret_permission(raw, Unavailable)
  let assert True = declaration == raw && kept == exact
  let assert Denied =
    lib.authorize_permission(
      set(),
      raw,
      Repo("app.example.feed.post", Create),
      Unavailable,
    )
  let unknown =
    json.JsonValueObj([
      #("type", json.JsonValueStr("permission")),
      #("resource", json.JsonValueStr("future")),
      #("exact", exact),
    ])
  let assert PermissionInterpretation(
    Ignored,
    UnsupportedResource("future"),
    declaration,
    fields,
    None,
  ) = lib.interpret_permission(unknown, Unavailable)
  let assert True = declaration == unknown && fields == unknown
  let assert PermissionInterpretation(
    DeclaredData,
    OutsideGrammar,
    declaration,
    _,
    None,
  ) = lib.interpret_permission_in(DeclaredDataDomain, unknown, Unavailable)
  let assert True = declaration == unknown
}

pub fn invalid_repo_fields_cannot_authorize_test() {
  let invalid = [
    repo([], []),
    repo(["*"], []),
    repo(["app.example.feed.*"], []),
    repo(["app.example.feed.post", "app.example.feed.post"], []),
    repo(["app.example.feed.post"], [actions(["read"])]),
    repo(["app.example.feed.post"], [actions(["create", "create"])]),
    json.JsonValueObj([
      #("type", json.JsonValueStr("permission")),
      #("resource", json.JsonValueStr("repo")),
      #("collection", json.JsonValueStr("app.example.feed.post")),
    ]),
    json.JsonValueNull,
  ]
  list.each(invalid, fn(value) {
    let assert PermissionInterpretation(Ignored, Invalid(_), _, _, None) =
      lib.interpret_permission(value, Resolved(None))
    let assert Denied =
      lib.authorize_permission(
        set(),
        value,
        Repo("app.example.feed.post", Create),
        Resolved(None),
      )
  })
  let assert PermissionInterpretation(
    Understood,
    _,
    _,
    _,
    Some(RepoPermission(["*"], _)),
  ) = lib.interpret_permission_in(Granular, repo(["*"], []), Unavailable)
}

pub fn set_union_skips_pending_and_ignored_and_prioritizes_allowed_test() {
  let request = Rpc("app.example.feed.getFeed", service())
  let pending =
    rpc(["app.example.feed.getFeed"], [
      inherit(),
      #("future", json.JsonValueBool(True)),
    ])
  let ignored = rpc(["app.example.feed.getFeed"], [inherit(), audience("*")])
  let unresolved = rpc(["app.example.feed.getFeed"], [inherit()])
  let allowed = rpc(["app.example.feed.getFeed"], [audience("*")])
  let assert Unresolved =
    permission.authorize_set(
      set(),
      [pending, ignored, unresolved],
      request,
      Unavailable,
    )
  let assert Allowed =
    permission.authorize_set(
      set(),
      [pending, ignored, unresolved, allowed],
      request,
      Unavailable,
    )
  let assert Allowed =
    permission.authorize_set(set(), [allowed, unresolved], request, Unavailable)
  let assert Denied =
    permission.authorize_set(set(), [pending, ignored], request, Unavailable)
  let assert Denied = permission.authorize_set(set(), [], request, Unavailable)
}

pub fn generated_permission_set_selection_and_context_reinterpretation_test() {
  let exact = rpc(["app.example.feed.getFeed"], [inherit()])
  let generated =
    json.JsonValueObj([
      #("identity", json.JsonValueStr(set())),
      #("marker_type", json.JsonValueStr("marker")),
      #(
        "permissions",
        json.JsonValueArr([
          json.JsonValueObj([
            #("status", json.JsonValueStr("understood")),
            #("reason", json.JsonValueObj([])),
            #("declaration", encoded_exact(exact)),
            #("unknown", json.JsonValueObj([])),
            #("understood", json.JsonValueNull),
          ]),
        ]),
      ),
    ])
  let library =
    adapter.Library(
      json.JsonValueObj([#("permission_sets", json.JsonValueArr([generated]))]),
      json.JsonValueObj([]),
    )
  let assert Ok(Some(selected)) = lib.permission_set(library, set())
  let assert True =
    selected.identity == set() && selected.marker_type == "marker"
  let assert Ok(None) = lib.permission_set(library, "app.example.feed.unknown")
  let assert Unresolved =
    lib.authorize_permission_set(
      selected,
      Rpc("app.example.feed.getFeed", service()),
      Unavailable,
    )
  let assert Allowed =
    lib.authorize_permission_set(
      selected,
      Rpc("app.example.feed.getFeed", service()),
      Resolved(Some(service())),
    )
  let assert Denied =
    lib.authorize_permission_set(
      selected,
      Rpc("app.example.feed.getFeed", service()),
      Resolved(None),
    )
  let assert Ok(library) = lib.initialize_adapter()
  let assert Ok([]) = adapter.permission_sets(library)
}

pub fn rpc_method_duplicates_preserve_declaration_and_deduplicate_authority_test() {
  let method = "app.example.feed.getFeed"
  let other = "app.example.feed.getProfile"
  let raw = rpc([method, other, method], [audience("*")])
  let interpretation = lib.interpret_permission(raw, Resolved(None))
  let assert PermissionInterpretation(
    Understood,
    KnownResource,
    declaration,
    _,
    Some(RpcPermission(methods, Any)),
  ) = interpretation
  let assert True = declaration == raw
  let assert True = methods == [method, other]
  let assert Ok(json.JsonValueArr([
    json.JsonValueStr(first),
    json.JsonValueStr(second),
    json.JsonValueStr(third),
  ])) = adapter.field(declaration, "lxm")
  let assert True = first == method && second == other && third == method
  list.each([method, other], fn(method) {
    let assert Allowed =
      lib.authorize_permission(
        set(),
        raw,
        Rpc(method, service()),
        Resolved(None),
      )
  })
  let assert Denied =
    lib.authorize_permission(
      set(),
      raw,
      Rpc("app.example.feed.other", service()),
      Resolved(None),
    )
  let inherited = rpc([method, method], [inherit()])
  let assert PermissionInterpretation(
    Understood,
    KnownResource,
    _,
    _,
    Some(RpcPermission([understood_method], Inherit)),
  ) = lib.interpret_permission(inherited, Unavailable)
  let assert True = understood_method == method
  let assert Unresolved =
    lib.authorize_permission(
      set(),
      inherited,
      Rpc(method, service()),
      Unavailable,
    )
  let assert Allowed =
    lib.authorize_permission(
      set(),
      inherited,
      Rpc(method, service()),
      Resolved(Some(service())),
    )
  let assert PermissionInterpretation(
    Understood,
    KnownResource,
    granular_declaration,
    _,
    Some(RpcPermission(["*"], _)),
  ) =
    lib.interpret_permission_in(
      Granular,
      rpc(["*", "*"], [audience(service())]),
      Unavailable,
    )
  let assert Ok(json.JsonValueArr([
    json.JsonValueStr("*"),
    json.JsonValueStr("*"),
  ])) = adapter.field(granular_declaration, "lxm")
  list.each(
    [
      repo(["app.example.feed.post", "app.example.feed.post"], []),
      repo(["app.example.feed.post"], [actions(["create", "create"])]),
    ],
    fn(raw) {
      let assert PermissionInterpretation(
        Ignored,
        Invalid(_),
        declaration,
        _,
        None,
      ) = lib.interpret_permission(raw, Resolved(None))
      let assert True = declaration == raw
      let assert Denied =
        lib.authorize_permission(
          set(),
          raw,
          Repo("app.example.feed.post", Create),
          Resolved(None),
        )
    },
  )
}

fn document(main: json.JsonValue) -> json.JsonValue {
  json.JsonValueObj([
    #("lexicon", json.JsonValueNum(1)),
    #("id", json.JsonValueStr(set())),
    #("defs", json.JsonValueObj([#("main", main)])),
  ])
}

fn document_permissions(permissions: List(json.JsonValue)) -> json.JsonValue {
  document(
    json.JsonValueObj([
      #("type", json.JsonValueStr("permission-set")),
      #("permissions", json.JsonValueArr(permissions)),
    ]),
  )
}

pub fn permission_document_admission_preserves_exact_data_before_interpretation_test() {
  let raw =
    rpc(["app.example.feed.getFeed", "app.example.feed.getFeed"], [
      audience("*"),
      inherit(),
    ])
  let unknown =
    json.JsonValueObj([
      #("type", json.JsonValueStr("permission")),
      #("resource", json.JsonValueStr("future")),
      #("exact", json.JsonValueDec("123456789012345678901234567890")),
    ])
  let original = document_permissions([raw, unknown])
  let assert Ok(admitted) = permission.admit_permission_set_document(original)
  let assert True =
    admitted.identity == set()
    && admitted.permissions == [raw, unknown]
    && admitted.declaration == original
  let assert PermissionInterpretation(Ignored, Invalid(_), _, _, None) =
    lib.interpret_permission(raw, Unavailable)
  let repeated =
    rpc(["app.example.feed.getFeed", "app.example.feed.getFeed"], [
      audience("*"),
    ])
  let assert Ok(admitted) =
    permission.admit_permission_set_document(document_permissions([repeated]))
  let assert True = admitted.permissions == [repeated]
  let assert Allowed =
    permission.authorize_set(
      admitted.identity,
      admitted.permissions,
      Rpc("app.example.feed.getFeed", service()),
      Resolved(None),
    )
  let assert Ok(admitted) =
    permission.admit_permission_set_document(document_permissions([]))
  let assert True = admitted.permissions == []
}

pub fn permission_document_failures_keep_pointer_condition_and_input_evidence_test() {
  let kind = #("type", json.JsonValueStr("permission-set"))
  let failures = [
    #(json.JsonValueNull, "", "AttributeType"),
    #(
      json.JsonValueObj([#("lexicon", json.JsonValueNum(2))]),
      "/lexicon",
      "LexiconVersion",
    ),
    #(
      json.JsonValueObj([#("lexicon", json.JsonValueDec("1.0"))]),
      "/lexicon",
      "LexiconVersion",
    ),
    #(
      json.JsonValueObj([
        #("lexicon", json.JsonValueNum(1)),
        #("id", json.JsonValueStr("invalid")),
      ]),
      "/id",
      "InvalidIdentity",
    ),
    #(
      json.JsonValueObj([
        #("lexicon", json.JsonValueNum(1)),
        #("id", json.JsonValueStr(set())),
      ]),
      "/defs",
      "MissingAttribute",
    ),
    #(
      json.JsonValueObj([
        #("lexicon", json.JsonValueNum(1)),
        #("id", json.JsonValueStr(set())),
        #("defs", json.JsonValueArr([])),
      ]),
      "/defs",
      "AttributeType",
    ),
    #(
      json.JsonValueObj([
        #("lexicon", json.JsonValueNum(1)),
        #("id", json.JsonValueStr(set())),
        #("defs", json.JsonValueObj([])),
      ]),
      "/defs",
      "EmptyDefinitions",
    ),
    #(
      document(json.JsonValueObj([kind])),
      "/defs/main/permissions",
      "MissingAttribute",
    ),
    #(
      document(json.JsonValueObj([kind, #("permissions", json.JsonValueNull)])),
      "/defs/main/permissions",
      "AttributeType",
    ),
    #(
      document(
        json.JsonValueObj([
          kind,
          #("permissions", json.JsonValueArr([])),
          #("title", json.JsonValueBool(True)),
        ]),
      ),
      "/defs/main/title",
      "AttributeType",
    ),
    #(
      document_permissions([json.JsonValueNull]),
      "/defs/main/permissions/0",
      "AttributeType",
    ),
    #(
      document_permissions([
        json.JsonValueObj([#("type", json.JsonValueStr("object"))]),
      ]),
      "/defs/main/permissions/0/type",
      "TypeContext",
    ),
    #(
      document_permissions([
        json.JsonValueObj([#("type", json.JsonValueStr("permission"))]),
      ]),
      "/defs/main/permissions/0/resource",
      "MissingAttribute",
    ),
    #(
      document_permissions([rpc(["app.example.feed.getFeed"], [])]),
      "/defs/main/permissions/0/aud",
      "InvalidPermission",
    ),
    #(
      document_permissions([
        rpc(["app.example.feed.getFeed"], [#("aud", json.JsonValueBool(True))]),
      ]),
      "/defs/main/permissions/0/aud",
      "AttributeType",
    ),
    #(
      document_permissions([
        rpc(["app.example.feed.getFeed"], [
          #("inheritAud", json.JsonValueStr("true")),
        ]),
      ]),
      "/defs/main/permissions/0/inheritAud",
      "AttributeType",
    ),
    #(
      document_permissions([repo(["*"], [])]),
      "/defs/main/permissions/0/collection",
      "InvalidPermission",
    ),
    #(
      document_permissions([
        repo(["app.example.feed.post", "app.example.feed.post"], []),
      ]),
      "/defs/main/permissions/0/collection",
      "DuplicateValue",
    ),
    #(
      document_permissions([
        repo(["app.example.feed.post"], [actions(["create", "create"])]),
      ]),
      "/defs/main/permissions/0/action",
      "DuplicateValue",
    ),
    #(
      document_permissions([
        repo(["app.example.feed.post"], [actions(["read"])]),
      ]),
      "/defs/main/permissions/0/action",
      "InvalidPermission",
    ),
  ]
  list.each(failures, fn(example) {
    let assert Error(failure) =
      permission.admit_permission_set_document(example.0)
    let assert True =
      failure.pointer == example.1 && failure.condition == example.2
    let assert True =
      failure.retained == example.0
      && failure.source_evidence.document == example.0
    let assert True = failure.source_evidence.pointer == example.1
  })
}

pub fn permission_document_metadata_and_primary_definition_context_test() {
  let metadata =
    json.JsonValueObj([
      #("type", json.JsonValueStr("permission-set")),
      #("permissions", json.JsonValueArr([])),
      #("title:lang", json.JsonValueObj([#("ja", json.JsonValueStr("権限"))])),
      #("detail", json.JsonValueStr("説明")),
      #("future", json.JsonValueDec("1.25")),
    ])
  let original = document(metadata)
  let assert Ok(admitted) = permission.admit_permission_set_document(original)
  let assert True = admitted.declaration == original
  let invalid =
    document(
      json.JsonValueObj([
        #("type", json.JsonValueStr("permission-set")),
        #("permissions", json.JsonValueArr([])),
        #("title:lang", json.JsonValueObj([#("ja", json.JsonValueNum(1))])),
      ]),
    )
  let assert Error(failure) = permission.admit_permission_set_document(invalid)
  let assert True =
    failure.pointer == "/defs/main/title:lang/ja"
    && failure.condition == "AttributeType"
  let named =
    json.JsonValueObj([
      #("lexicon", json.JsonValueNum(1)),
      #("id", json.JsonValueStr(set())),
      #(
        "defs",
        json.JsonValueObj([#("named/~", metadata), #("main", metadata)]),
      ),
    ])
  let assert Error(failure) = permission.admit_permission_set_document(named)
  let assert True =
    failure.pointer == "/defs/named~1~0" && failure.condition == "MainPlacement"
  let assert True =
    failure.source_evidence.identity == Some(set()) && failure.retained == named
}

fn encoded_exact(value: json.JsonValue) -> json.JsonValue {
  let #(kind, payload) = case value {
    json.JsonValueNull -> #("null", None)
    json.JsonValueBool(_) -> #("boolean", Some(value))
    json.JsonValueStr(_) -> #("string", Some(value))
    json.JsonValueNum(number) -> #(
      "integer",
      Some(json.JsonValueStr(int.to_string(number))),
    )
    json.JsonValueDec(text) -> #("decimal", Some(json.JsonValueStr(text)))
    json.JsonValueArr(items) -> #(
      "array",
      Some(json.JsonValueArr(list.map(items, encoded_exact))),
    )
    json.JsonValueObj(members) -> #(
      "object",
      Some(
        json.JsonValueArr(
          list.map(members, fn(member) {
            json.JsonValueObj([
              #("key", json.JsonValueStr(member.0)),
              #("value", encoded_exact(member.1)),
            ])
          }),
        ),
      ),
    )
  }
  json.JsonValueObj([
    #("kind", json.JsonValueStr(kind)),
    ..case payload {
      None -> []
      Some(value) -> [#("value", value)]
    }
  ])
}

pub fn generated_exact_permissions_restore_values_and_authorize_create_posts_test() {
  let exact =
    repo(["app.bsky.feed.post"], [
      actions(["create"]),
      #("description", json.JsonValueStr("Create posts")),
    ])
  let generated =
    adapter.PermissionSet("app.bsky.authCreatePosts", "marker", [
      adapter.PermissionInterpretation(
        "understood",
        json.JsonValueNull,
        encoded_exact(exact),
        json.JsonValueObj([]),
        json.JsonValueNull,
      ),
    ])
  let assert Ok(restored) = permission.generated_permission_set(generated)
  let assert True = restored.permissions == [exact]
  let assert Allowed =
    lib.authorize_permission_set(
      generated,
      Repo("app.bsky.feed.post", Create),
      Resolved(None),
    )
  let assert Denied =
    lib.authorize_permission_set(
      generated,
      Repo("app.bsky.feed.post", Delete),
      Resolved(None),
    )
  let unknown =
    json.JsonValueObj([
      #("integer", json.JsonValueNum(123_456_789_012_345_678_901_234_567_890)),
      #("decimal", json.JsonValueDec("1.23e-10")),
      #(
        "array",
        json.JsonValueArr([
          json.JsonValueNull,
          json.JsonValueBool(True),
          json.JsonValueStr("é"),
        ]),
      ),
    ])
  let assert Ok(decoded) = permission.decode_exact_json(encoded_exact(unknown))
  let assert True = decoded == unknown
  let assert Error(failure) =
    permission.decode_exact_json(
      json.JsonValueObj([
        #("kind", json.JsonValueStr("integer")),
        #("value", json.JsonValueStr("01")),
      ]),
    )
  let assert True = failure.condition == "ExactJson"
  let broken =
    adapter.PermissionSet(generated.identity, generated.marker_type, [
      adapter.PermissionInterpretation(
        "understood",
        json.JsonValueNull,
        json.JsonValueNull,
        json.JsonValueObj([]),
        json.JsonValueNull,
      ),
    ])
  let assert Error(_) = permission.generated_permission_set(broken)
  let assert Unresolved =
    lib.authorize_permission_set(
      broken,
      Repo("app.bsky.feed.post", Create),
      Resolved(None),
    )
}

pub fn description_is_known_metadata_and_future_attenuation_is_pending_test() {
  let descriptions = [
    repo(["app.example.feed.post"], [
      #("description", json.JsonValueStr("Create a post")),
    ]),
    rpc(["app.example.feed.getFeed"], [
      audience("*"),
      #("description", json.JsonValueStr("Read feed")),
    ]),
  ]
  list.each(descriptions, fn(value) {
    let assert PermissionInterpretation(
      Understood,
      KnownResource,
      _,
      json.JsonValueObj([]),
      Some(_),
    ) = lib.interpret_permission(value, Resolved(None))
  })
  let assert PermissionInterpretation(Ignored, Invalid(_), _, _, None) =
    lib.interpret_permission(
      repo(["app.example.feed.post"], [#("description", json.JsonValueNum(1))]),
      Resolved(None),
    )
  let assert PermissionInterpretation(
    Pending,
    UnknownFields(["future"]),
    _,
    _,
    None,
  ) =
    lib.interpret_permission(
      repo(["app.example.feed.post"], [
        #("description", json.JsonValueStr("Description")),
        #("future", json.JsonValueBool(True)),
      ]),
      Resolved(None),
    )
}

pub fn service_audience_obeys_did_identifier_and_uri_fragment_grammar_test() {
  let valid = [
    "did:web:api.example.test#svc_appview",
    "did:plc:abc#svc",
    "did:method:val:two#future-service",
    "did:m:v#%41",
    "did:method::::val#x/y?z",
    "did:key:zQ3#svc",
  ]
  list.each(valid, fn(value) {
    let assert True = permission.service_audience(value)
  })
  let invalid = [
    "did:METHOD:val#svc",
    "did:m123:val#svc",
    "did:1m:val#svc",
    "DID:method:val#svc",
    "did:m:val/#svc",
    "did:m:val?#svc",
    "did:m:val:#svc",
    "did:m:val%#svc",
    "did:m:val#svc#second",
    "did:m:val#svc|bad",
    "did:m:val#%xx",
    "did:m:val#%",
    "did:m:val#é",
    "did:m:val#",
    "did:m:val#svc space",
    "did:m:" <> string.repeat("v", 2048) <> "#svc",
  ]
  list.each(invalid, fn(value) {
    let assert False = permission.service_audience(value)
    let assert Denied =
      lib.authorize_permission(
        set(),
        rpc(["app.example.feed.getFeed"], [audience("*")]),
        Rpc("app.example.feed.getFeed", value),
        Resolved(None),
      )
    let assert PermissionInterpretation(Ignored, Invalid(_), _, _, None) =
      lib.interpret_permission(
        rpc(["app.example.feed.getFeed"], [inherit()]),
        Resolved(Some(value)),
      )
  })
}

pub fn document_metadata_language_tags_and_named_context_follow_core_rules_test() {
  let original = document_permissions([])
  let assert json.JsonValueObj(fields) = original
  list.each(["description", "title", "detail"], fn(field) {
    let invalid = json.JsonValueObj([#(field, json.JsonValueNum(1)), ..fields])
    let assert Error(failure) =
      permission.admit_permission_set_document(invalid)
    let assert True =
      failure.pointer == "/" <> field && failure.condition == "AttributeType"
  })
  list.each(["ja", "en-US", "zh-Hant", "i-klingon", "x-private"], fn(tag) {
    let assert Ok(_) =
      permission.admit_permission_set_document(
        json.JsonValueObj([
          #(
            "title:lang",
            json.JsonValueObj([#(tag, json.JsonValueStr("Title"))]),
          ),
          ..fields
        ]),
      )
  })
  list.each(["invalid_tag", "", "en--US", "1abc", "é"], fn(tag) {
    let invalid =
      json.JsonValueObj([
        #(
          "detail:lang",
          json.JsonValueObj([#(tag, json.JsonValueStr("Detail"))]),
        ),
        ..fields
      ])
    let assert Error(failure) =
      permission.admit_permission_set_document(invalid)
    let assert True =
      failure.pointer == "/detail:lang/" <> tag
      && failure.condition == "InvalidIdentity"
  })
  let metadata_permission =
    repo(["app.example.feed.post"], [#("title", json.JsonValueNum(1))])
  let assert Error(failure) =
    permission.admit_permission_set_document(
      document_permissions([metadata_permission]),
    )
  let assert True =
    failure.pointer == "/defs/main/permissions/0/title"
    && failure.condition == "AttributeType"
  let empty_resource =
    json.JsonValueObj([
      #("type", json.JsonValueStr("permission")),
      #("resource", json.JsonValueStr("")),
    ])
  let assert Ok(_) =
    permission.admit_permission_set_document(
      document_permissions([empty_resource]),
    )
}

pub fn fixed_rpc_audience_is_admitted_and_individually_ignored_test() {
  list.each([service(), "arbitrary-audience", ""], fn(fixed) {
    let raw = rpc(["app.example.feed.getFeed"], [audience(fixed)])
    let original = document_permissions([raw])
    let assert Ok(admitted) = permission.admit_permission_set_document(original)
    let assert True =
      admitted.declaration == original && admitted.permissions == [raw]
    let assert PermissionInterpretation(
      Ignored,
      Invalid(_),
      declaration,
      _,
      None,
    ) = permission.interpret(raw, Resolved(None))
    let assert True = declaration == raw
    let assert Denied =
      permission.authorize_set(
        admitted.identity,
        admitted.permissions,
        Rpc("app.example.feed.getFeed", service()),
        Resolved(None),
      )
    let inherited =
      rpc(["app.example.feed.getFeed"], [audience(fixed), inherit()])
    let assert Ok(_) =
      permission.admit_permission_set_document(
        document_permissions([inherited]),
      )
    let assert PermissionInterpretation(Ignored, Invalid(_), _, _, None) =
      permission.interpret(inherited, Resolved(Some(service())))
  })
  let union = [
    rpc(["app.example.feed.getFeed"], [audience(service())]),
    rpc(["app.example.feed.getFeed"], [audience("*")]),
  ]
  let assert Ok(admitted) =
    permission.admit_permission_set_document(document_permissions(union))
  let assert Allowed =
    permission.authorize_set(
      admitted.identity,
      admitted.permissions,
      Rpc("app.example.feed.getFeed", service()),
      Resolved(None),
    )
}

pub fn did_identifier_percent_encoding_is_checked_through_public_permission_paths_test() {
  let method = "app.example.feed.getFeed"
  list.each(["did:method:val%GG#svc", "did:method:val%2#svc"], fn(invalid) {
    let assert False = permission.service_audience(invalid)
    let granular = rpc([method], [audience(invalid)])
    let assert PermissionInterpretation(
      Ignored,
      Invalid(_),
      declaration,
      _,
      None,
    ) = lib.interpret_permission_in(Granular, granular, Unavailable)
    let assert True = declaration == granular
    let inherited = rpc([method], [inherit()])
    let assert PermissionInterpretation(Ignored, Invalid(_), _, _, None) =
      lib.interpret_permission(inherited, Resolved(Some(invalid)))
    let assert Denied =
      lib.authorize_permission(
        set(),
        inherited,
        Rpc(method, service()),
        Resolved(Some(invalid)),
      )
    let assert Denied =
      lib.authorize_permission(
        set(),
        inherited,
        Rpc(method, invalid),
        Resolved(Some(invalid)),
      )
    let assert Denied =
      lib.authorize_permission(
        set(),
        rpc([method], [audience("*")]),
        Rpc(method, invalid),
        Resolved(None),
      )
  })
  list.each(["did:method:val%41#svc", "did:method:val%2frest#svc"], fn(valid) {
    let assert True = permission.service_audience(valid)
    let assert PermissionInterpretation(
      Understood,
      KnownResource,
      _,
      _,
      Some(_),
    ) =
      lib.interpret_permission_in(
        Granular,
        rpc([method], [audience(valid)]),
        Unavailable,
      )
    let assert Allowed =
      lib.authorize_permission(
        set(),
        rpc([method], [inherit()]),
        Rpc(method, valid),
        Resolved(Some(valid)),
      )
  })
}

fn document_with_helper(helper: json.JsonValue) -> json.JsonValue {
  json.JsonValueObj([
    #("lexicon", json.JsonValueNum(1)),
    #("id", json.JsonValueStr(set())),
    #(
      "defs",
      json.JsonValueObj([
        #(
          "main",
          json.JsonValueObj([
            #("type", json.JsonValueStr("permission-set")),
            #("permissions", json.JsonValueArr([])),
          ]),
        ),
        #("helper", helper),
      ]),
    ),
  ])
}

fn helper(
  kind: String,
  fields: List(#(String, json.JsonValue)),
) -> json.JsonValue {
  json.JsonValueObj([#("type", json.JsonValueStr(kind)), ..fields])
}

pub fn auxiliary_definition_gate_examples_match_core_pointer_and_condition_test() {
  let examples = [
    #(
      helper("object", []),
      "/defs/helper/properties",
      "MissingRequiredAttribute",
    ),
    #(helper("array", []), "/defs/helper/items", "MissingAttribute"),
    #(
      helper("ref", [#("ref", json.JsonValueStr("#helper"))]),
      "/defs/helper/type",
      "TypeContext",
    ),
    #(
      helper("integer", [#("minimum", json.JsonValueStr("0"))]),
      "/defs/helper/minimum",
      "AttributeType",
    ),
    #(
      helper("integer", [
        #("minimum", json.JsonValueNum(2)),
        #("default", json.JsonValueNum(1)),
      ]),
      "/defs/helper/default",
      "InvalidDefault",
    ),
    #(
      helper("string", [
        #("format", json.JsonValueStr("did")),
        #("default", json.JsonValueStr("wrong")),
      ]),
      "/defs/helper/default",
      "InvalidDefault",
    ),
  ]
  list.each(examples, fn(example) {
    let original = document_with_helper(example.0)
    let assert Error(failure) =
      permission.admit_permission_set_document(original)
    let assert True =
      failure.pointer == example.1 && failure.condition == example.2
    let assert True =
      failure.retained == original
      && failure.source_evidence.document == original
  })
  let valid =
    document_with_helper(
      helper("object", [
        #(
          "properties",
          json.JsonValueObj([
            #(
              "number",
              helper("integer", [
                #("minimum", json.JsonValueNum(2)),
                #("default", json.JsonValueNum(2)),
              ]),
            ),
            #(
              "did",
              helper("string", [
                #("format", json.JsonValueStr("did")),
                #("default", json.JsonValueStr("did:plc:abc")),
              ]),
            ),
            #(
              "future",
              helper("string", [
                #("format", json.JsonValueStr("future")),
                #("default", json.JsonValueStr("arbitrary")),
              ]),
            ),
          ]),
        ),
        #("required", json.JsonValueArr([json.JsonValueStr("number")])),
      ]),
    )
  let assert Ok(admitted) = permission.admit_permission_set_document(valid)
  let assert True = admitted.declaration == valid
}

pub fn auxiliary_schema_context_presence_and_constraint_types_test() {
  let examples = [
    #(helper("unknown", []), "/defs/helper/type", "TypeContext"),
    #(
      helper("union", [#("refs", json.JsonValueArr([]))]),
      "/defs/helper/type",
      "TypeContext",
    ),
    #(
      helper("object", [#("properties", json.JsonValueArr([]))]),
      "/defs/helper/properties",
      "AttributeType",
    ),
    #(
      helper("object", [
        #("properties", json.JsonValueObj([])),
        #("required", json.JsonValueArr([json.JsonValueStr("missing")])),
      ]),
      "/defs/helper/required",
      "PresenceName",
    ),
    #(
      helper("object", [
        #("properties", json.JsonValueObj([])),
        #("nullable", json.JsonValueArr([json.JsonValueStr("missing")])),
      ]),
      "/defs/helper/nullable",
      "PresenceName",
    ),
    #(
      helper("object", [
        #(
          "properties",
          json.JsonValueObj([
            #(
              "child",
              helper("object", [#("properties", json.JsonValueObj([]))]),
            ),
          ]),
        ),
      ]),
      "/defs/helper/properties/child/type",
      "TypeContext",
    ),
    #(
      helper("array", [
        #("items", helper("object", [#("properties", json.JsonValueObj([]))])),
      ]),
      "/defs/helper/items/type",
      "TypeContext",
    ),
    #(
      helper("boolean", [#("default", json.JsonValueNum(1))]),
      "/defs/helper/default",
      "AttributeType",
    ),
    #(
      helper("boolean", [
        #("const", json.JsonValueBool(True)),
        #("default", json.JsonValueBool(False)),
      ]),
      "/defs/helper/default",
      "ExclusiveAttributes",
    ),
    #(
      helper("integer", [
        #("minimum", json.JsonValueNum(3)),
        #("maximum", json.JsonValueNum(2)),
      ]),
      "/defs/helper",
      "InvalidConstraintRange",
    ),
    #(
      helper("integer", [
        #(
          "enum",
          json.JsonValueArr([json.JsonValueNum(1), json.JsonValueNum(1)]),
        ),
      ]),
      "/defs/helper/enum",
      "DuplicateName",
    ),
    #(
      helper("integer", [#("enum", json.JsonValueArr([json.JsonValueStr("1")]))]),
      "/defs/helper/enum/0",
      "AttributeType",
    ),
    #(
      helper("integer", [
        #("enum", json.JsonValueArr([json.JsonValueNum(1)])),
        #("default", json.JsonValueNum(2)),
      ]),
      "/defs/helper/default",
      "InvalidDefault",
    ),
    #(
      helper("string", [#("minLength", json.JsonValueNum(-1))]),
      "/defs/helper/minLength",
      "InvalidConstraintRange",
    ),
    #(
      helper("string", [#("minGraphemes", json.JsonValueBool(True))]),
      "/defs/helper/minGraphemes",
      "AttributeType",
    ),
    #(
      helper("string", [
        #("minLength", json.JsonValueNum(3)),
        #("default", json.JsonValueStr("é")),
      ]),
      "/defs/helper/default",
      "InvalidDefault",
    ),
    #(
      helper("string", [
        #("enum", json.JsonValueArr([json.JsonValueStr("a")])),
        #("default", json.JsonValueStr("b")),
      ]),
      "/defs/helper/default",
      "InvalidDefault",
    ),
    #(
      helper("bytes", [#("maxLength", json.JsonValueStr("3"))]),
      "/defs/helper/maxLength",
      "AttributeType",
    ),
    #(
      helper("blob", [
        #("accept", json.JsonValueArr([json.JsonValueStr("not mime")])),
      ]),
      "/defs/helper/accept",
      "InvalidConstraintRange",
    ),
  ]
  list.each(examples, fn(example) {
    let assert Error(failure) =
      permission.admit_permission_set_document(document_with_helper(example.0))
    let assert True =
      failure.pointer == example.1 && failure.condition == example.2
  })
}

pub fn auxiliary_string_defaults_use_generated_format_and_grapheme_profile_test() {
  let rejected = [
    helper("string", [
      #("format", json.JsonValueStr("language")),
      #("default", json.JsonValueStr("invalid_tag")),
    ]),
    helper("string", [
      #("format", json.JsonValueStr("cid")),
      #("default", json.JsonValueStr("not-cid")),
    ]),
    helper("string", [
      #("format", json.JsonValueStr("datetime")),
      #("default", json.JsonValueStr("2026-02-30T00:00:00Z")),
    ]),
    helper("string", [
      #("minGraphemes", json.JsonValueNum(2)),
      #("default", json.JsonValueStr("é")),
    ]),
    helper("string", [
      #("maxGraphemes", json.JsonValueNum(1)),
      #("default", json.JsonValueStr("ab")),
    ]),
  ]
  list.each(rejected, fn(value) {
    let assert Error(failure) =
      permission.admit_permission_set_document(document_with_helper(value))
    let assert True =
      failure.pointer == "/defs/helper/default"
      && failure.condition == "InvalidDefault"
  })
  let accepted = [
    helper("string", [
      #("format", json.JsonValueStr("future-format")),
      #("default", json.JsonValueStr("wrong")),
    ]),
    helper("string", [
      #("format", json.JsonValueStr("language")),
      #("default", json.JsonValueStr("en-US")),
    ]),
    helper("string", [
      #("format", json.JsonValueStr("tid")),
      #("default", json.JsonValueStr("2222222222222")),
    ]),
    helper("string", [
      #("minGraphemes", json.JsonValueNum(1)),
      #("maxGraphemes", json.JsonValueNum(1)),
      #("default", json.JsonValueStr("é")),
    ]),
    helper("string", [
      #("maxGraphemes", json.JsonValueNum(1)),
      #("default", json.JsonValueStr("👩‍👩‍👧‍👦")),
    ]),
    helper("blob", [
      #(
        "accept",
        json.JsonValueArr([
          json.JsonValueStr("*/*"),
          json.JsonValueStr("image/*"),
          json.JsonValueStr("application/vnd.example+json"),
        ]),
      ),
    ]),
  ]
  list.each(accepted, fn(value) {
    let original = document_with_helper(value)
    let assert Ok(admitted) = permission.admit_permission_set_document(original)
    let assert True = admitted.declaration == original
  })
}

pub fn auxiliary_array_items_and_presence_names_preserve_context_test() {
  let rejected = [
    #(
      helper("array", [#("items", helper("future", []))]),
      "/defs/helper/items/type",
      "UnknownType",
    ),
    #(
      helper("array", [
        #(
          "items",
          helper("union", [
            #("refs", json.JsonValueArr([])),
            #("closed", json.JsonValueBool(True)),
          ]),
        ),
      ]),
      "/defs/helper/items/refs",
      "EmptyClosedUnion",
    ),
    #(
      helper("array", [#("items", helper("ref", []))]),
      "/defs/helper/items/ref",
      "MissingAttribute",
    ),
    #(
      helper("object", [
        #("properties", json.JsonValueObj([#("x", helper("integer", []))])),
        #(
          "required",
          json.JsonValueArr([json.JsonValueStr("x"), json.JsonValueStr("x")]),
        ),
      ]),
      "/defs/helper/required",
      "DuplicateName",
    ),
    #(
      helper("string", [#("format", json.JsonValueNum(1))]),
      "/defs/helper/format",
      "AttributeType",
    ),
    #(
      helper("blob", [#("maxSize", json.JsonValueNum(-1))]),
      "/defs/helper/maxSize",
      "InvalidConstraintRange",
    ),
  ]
  list.each(rejected, fn(example) {
    let assert Error(failure) =
      permission.admit_permission_set_document(document_with_helper(example.0))
    let assert True =
      failure.pointer == example.1 && failure.condition == example.2
  })
  let valid =
    helper("array", [
      #("items", helper("string", [])),
      #("minLength", json.JsonValueNum(0)),
      #("maxLength", json.JsonValueNum(5)),
    ])
  let assert Ok(_) =
    permission.admit_permission_set_document(document_with_helper(valid))
}
