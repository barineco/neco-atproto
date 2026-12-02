import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import neco_atproto/adapter
import neco_atproto/wire
import necoherence/exact_json as json
import necoherence/semantic_generation_values as values
import necoherence/semantic_types as types
import necoherence/semantic_validation as validation

pub type IncludeContext {
  Unavailable
  Resolved(audience: Option(String))
}

pub type Authorization {
  Allowed
  Denied
  Unresolved
}

pub type RepoAction {
  Create
  Update
  Delete
}

pub type PermissionRequest {
  Repo(collection: String, action: RepoAction)
  Rpc(lxm: String, aud: String)
}

pub type PermissionDomain {
  PermissionSet
  Granular
  DeclaredDataDomain
}

pub type Audience {
  Any
  Service(value: String)
  Inherit
}

pub type UnderstoodPermission {
  RepoPermission(collections: List(String), actions: List(RepoAction))
  RpcPermission(methods: List(String), audience: Audience)
}

pub type InterpretationStatus {
  Understood
  Pending
  Ignored
  DeclaredData
}

pub type PermissionReason {
  KnownResource
  UnknownFields(fields: List(String))
  UnsupportedResource(resource: String)
  Invalid(condition: String)
  OutsideGrammar
}

pub type PermissionInterpretation {
  PermissionInterpretation(
    status: InterpretationStatus,
    reason: PermissionReason,
    declaration: json.JsonValue,
    unknown: json.JsonValue,
    understood: Option(UnderstoodPermission),
  )
}

pub fn interpret(
  permission: json.JsonValue,
  context: IncludeContext,
) -> PermissionInterpretation {
  interpret_in(PermissionSet, permission, context)
}

pub fn interpret_in(
  domain: PermissionDomain,
  permission: json.JsonValue,
  context: IncludeContext,
) -> PermissionInterpretation {
  let base =
    PermissionInterpretation(
      Ignored,
      Invalid("permission must be an object with type=permission"),
      permission,
      json.JsonValueObj([]),
      None,
    )
  case domain {
    DeclaredDataDomain ->
      PermissionInterpretation(
        ..base,
        status: DeclaredData,
        reason: OutsideGrammar,
      )
    _ ->
      case adapter.text(permission, "type") {
        Ok("permission") ->
          interpret_resource(domain, permission, context, base)
        _ -> base
      }
  }
}

fn interpret_resource(
  domain: PermissionDomain,
  permission: json.JsonValue,
  context: IncludeContext,
  base: PermissionInterpretation,
) -> PermissionInterpretation {
  let resource = result.unwrap(adapter.text(permission, "resource"), "")
  let known = case resource {
    "repo" -> ["type", "description", "resource", "collection", "action"]
    "rpc" -> ["type", "description", "resource", "lxm", "aud", "inheritAud"]
    _ -> []
  }
  let members = case permission {
    json.JsonValueObj(members) -> members
    _ -> []
  }
  let unknown =
    list.filter(members, fn(member) { !list.contains(known, member.0) })
  case known, unknown {
    [], _ ->
      PermissionInterpretation(
        ..base,
        reason: UnsupportedResource(resource),
        unknown: json.JsonValueObj(members),
      )
    _, [_, ..] ->
      PermissionInterpretation(
        ..base,
        status: Pending,
        reason: UnknownFields(list.map(unknown, fn(member) { member.0 })),
        unknown: json.JsonValueObj(unknown),
      )
    _, [] ->
      case understood(domain, resource, permission, context) {
        Ok(value) ->
          PermissionInterpretation(
            ..base,
            status: Understood,
            reason: KnownResource,
            understood: Some(value),
          )
        Error(condition) ->
          PermissionInterpretation(..base, reason: Invalid(condition))
      }
  }
}

fn understood(
  domain: PermissionDomain,
  resource: String,
  permission: json.JsonValue,
  context: IncludeContext,
) -> Result(UnderstoodPermission, String) {
  use _ <- result.try(case adapter.field(permission, "description") {
    Error(_) | Ok(json.JsonValueStr(_)) -> Ok(Nil)
    _ -> Error("description must be string")
  })
  case resource {
    "repo" -> {
      use collections <- result.try(names(permission, "collection", domain))
      use actions <- result.try(case adapter.field(permission, "action") {
        Error(_) -> Ok([Create, Update, Delete])
        Ok(_) -> {
          use actions <- result.try(strings(permission, "action"))
          list.try_map(actions, fn(action) {
            case action {
              "create" -> Ok(Create)
              "update" -> Ok(Update)
              "delete" -> Ok(Delete)
              _ -> Error("unknown repo action " <> action)
            }
          })
        }
      })
      Ok(RepoPermission(collections, actions))
    }
    _ -> {
      use methods <- result.try(names(permission, "lxm", domain))
      use inherit <- result.try(case adapter.field(permission, "inheritAud") {
        Error(_) -> Ok(False)
        Ok(json.JsonValueBool(value)) -> Ok(value)
        _ -> Error("inheritAud must be boolean")
      })
      use audience <- result.try(rpc_audience(
        domain,
        permission,
        inherit,
        context,
      ))
      case list.contains(methods, "*") && audience == Any {
        True -> Error("lxm and aud cannot both be wildcard")
        False -> Ok(RpcPermission(methods, audience))
      }
    }
  }
}

fn rpc_audience(
  domain: PermissionDomain,
  permission: json.JsonValue,
  inherit: Bool,
  context: IncludeContext,
) -> Result(Audience, String) {
  case domain, adapter.field(permission, "inheritAud") {
    Granular, Ok(_) -> Error("inheritAud belongs to permission sets")
    _, _ ->
      case inherit {
        True ->
          case adapter.field(permission, "aud"), context {
            Ok(_), _ -> Error("aud and inheritAud=true coexist")
            _, Resolved(None) -> Error("include has no audience to inherit")
            _, Resolved(Some(aud)) ->
              case service_audience(aud) || aud == "*" {
                True -> Ok(Inherit)
                False ->
                  Error("include audience must be a DID service reference")
              }
            _, Unavailable -> Ok(Inherit)
          }
        False ->
          case adapter.text(permission, "aud") {
            Ok("*") -> Ok(Any)
            Ok(aud) ->
              case domain == Granular && service_audience(aud) {
                True -> Ok(Service(aud))
                False ->
                  Error(
                    "rpc audience must be wildcard in a set or DID service reference in a granular permission",
                  )
              }
            _ ->
              Error(
                "rpc audience must be wildcard in a set or DID service reference in a granular permission",
              )
          }
      }
  }
}

fn strings(
  permission: json.JsonValue,
  name: String,
) -> Result(List(String), String) {
  use values <- result.try(
    result.map_error(adapter.items(permission, name), fn(_) {
      name <> " must be an array"
    }),
  )
  use _ <- result.try(case values == [] && name != "action" {
    True -> Error(name <> " must be nonempty")
    False -> Ok(Nil)
  })
  use texts <- result.try(
    list.try_map(values, fn(value) {
      case value {
        json.JsonValueStr(text) -> Ok(text)
        _ -> Error(name <> " contains a non-string")
      }
    }),
  )
  case name, list.length(list.unique(texts)) == list.length(texts) {
    "lxm", _ -> Ok(list.unique(texts))
    _, True -> Ok(texts)
    _, False -> Error(name <> " contains a duplicate")
  }
}

fn names(
  permission: json.JsonValue,
  name: String,
  domain: PermissionDomain,
) -> Result(List(String), String) {
  use values <- result.try(strings(permission, name))
  case
    list.all(values, fn(value) {
      valid_nsid(value) || domain == Granular && value == "*"
    })
  {
    True -> Ok(values)
    False ->
      Error(
        name
        <> " requires NSIDs; a full wildcard is limited to granular permissions",
      )
  }
}

fn alpha(value: String) -> Bool {
  string.contains("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ", value)
  && string.byte_size(value) == 1
}

fn alphanumeric(value: String) -> Bool {
  alpha(value)
  || string.contains("0123456789", value)
  && string.byte_size(value) == 1
}

fn first(value: String) -> String {
  result.unwrap(list.first(string.to_graphemes(value)), "")
}

fn last(value: String) -> String {
  result.unwrap(list.last(string.to_graphemes(value)), "")
}

pub fn valid_nsid(value: String) -> Bool {
  let segments = string.split(value, ".")
  let group = list.take(segments, list.length(segments) - 1)
  let name = result.unwrap(list.last(segments), "")
  list.length(segments) >= 3
  && string.byte_size(value) <= 317
  && string.byte_size(string.join(group, ".")) <= 253
  && alpha(first(result.unwrap(list.first(group), "")))
  && list.all(group, fn(segment) {
    segment != ""
    && string.byte_size(segment) <= 63
    && alphanumeric(first(segment))
    && alphanumeric(last(segment))
    && list.all(string.to_graphemes(segment), fn(char) {
      alphanumeric(char) || char == "-"
    })
  })
  && name != ""
  && string.byte_size(name) <= 63
  && alpha(first(name))
  && list.all(string.to_graphemes(name), alphanumeric)
}

pub fn service_audience(value: String) -> Bool {
  case string.split(value, "#") {
    [did, fragment] ->
      valid_did(did)
      && fragment != ""
      && uri_fragment(string.to_graphemes(fragment))
    _ -> False
  }
}

fn valid_did(value: String) -> Bool {
  case string.split_once(value, ":") {
    Ok(#("did", rest)) ->
      case string.split_once(rest, ":") {
        Ok(#(method, identifier)) ->
          string.byte_size(value) <= 2048
          && method != ""
          && list.all(string.to_graphemes(method), fn(char) {
            string.byte_size(char) == 1
            && string.contains("abcdefghijklmnopqrstuvwxyz", char)
          })
          && identifier != ""
          && did_identifier(string.to_graphemes(identifier))
          && {
            alphanumeric(last(identifier))
            || list.contains([".", "_", "-"], last(identifier))
          }
        _ -> False
      }
    _ -> False
  }
}

fn hex_digit(value: String) -> Bool {
  string.byte_size(value) == 1
  && string.contains("0123456789abcdefABCDEF", value)
}

fn did_identifier(chars: List(String)) -> Bool {
  case chars {
    [] -> True
    ["%", a, b, ..rest] -> hex_digit(a) && hex_digit(b) && did_identifier(rest)
    ["%", ..] -> False
    [char, ..rest] ->
      { alphanumeric(char) || list.contains([".", "_", ":", "-"], char) }
      && did_identifier(rest)
  }
}

fn uri_fragment(chars: List(String)) -> Bool {
  case chars {
    [] -> True
    ["%", a, b, ..rest] -> hex_digit(a) && hex_digit(b) && uri_fragment(rest)
    ["%", ..] -> False
    [char, ..rest] ->
      {
        alphanumeric(char)
        || string.byte_size(char) == 1
        && string.contains("._~!$&'()*+,;=:@/?-", char)
      }
      && uri_fragment(rest)
  }
}

pub fn namespace_authority(set_nsid: String, resource_nsid: String) -> Bool {
  let segments = string.split(set_nsid, ".")
  let group = list.take(segments, list.length(segments) - 1)
  let resource = string.split(resource_nsid, ".")
  valid_nsid(set_nsid)
  && valid_nsid(resource_nsid)
  && list.length(resource) > list.length(group)
  && list.take(resource, list.length(group)) == group
}

pub fn authorize_permission(
  set_nsid: String,
  permission: json.JsonValue,
  request: PermissionRequest,
  context: IncludeContext,
) -> Authorization {
  let interpretation = interpret(permission, context)
  case interpretation.understood, request {
    Some(RepoPermission(collections, actions)), Repo(collection, action) ->
      case
        namespace_authority(set_nsid, collection)
        && list.contains(collections, collection)
        && list.contains(actions, action)
      {
        True -> Allowed
        False -> Denied
      }
    Some(RpcPermission(methods, audience)), Rpc(lxm, aud) ->
      case
        namespace_authority(set_nsid, lxm)
        && list.contains(methods, lxm)
        && service_audience(aud)
      {
        False -> Denied
        True ->
          case audience {
            Any -> Allowed
            Service(value) ->
              case value == aud {
                True -> Allowed
                False -> Denied
              }
            Inherit ->
              case context {
                Unavailable -> Unresolved
                Resolved(Some(value)) ->
                  case value == aud || value == "*" {
                    True -> Allowed
                    False -> Denied
                  }
                _ -> Denied
              }
          }
      }
    _, _ -> Denied
  }
}

pub fn authorize_set(
  set_nsid: String,
  permissions: List(json.JsonValue),
  request: PermissionRequest,
  context: IncludeContext,
) -> Authorization {
  let decisions =
    list.map(permissions, fn(permission) {
      authorize_permission(set_nsid, permission, request, context)
    })
  case list.contains(decisions, Allowed), list.contains(decisions, Unresolved) {
    True, _ -> Allowed
    _, True -> Unresolved
    _, _ -> Denied
  }
}

pub fn authorize_generated_set(
  set: adapter.PermissionSet,
  request: PermissionRequest,
  context: IncludeContext,
) -> Authorization {
  case generated_permission_set(set) {
    Ok(restored) ->
      authorize_set(restored.identity, restored.permissions, request, context)
    Error(_) -> Unresolved
  }
}

pub type PermissionDocumentEvidence {
  PermissionDocumentEvidence(
    identity: Option(String),
    pointer: String,
    document: json.JsonValue,
  )
}

pub type PermissionFailure {
  PermissionFailure(
    pointer: String,
    condition: String,
    retained: json.JsonValue,
    source_evidence: PermissionDocumentEvidence,
  )
}

pub type AdmittedPermissionSet {
  AdmittedPermissionSet(
    identity: String,
    permissions: List(json.JsonValue),
    declaration: json.JsonValue,
  )
}

pub fn generated_permission_set(
  set: adapter.PermissionSet,
) -> Result(AdmittedPermissionSet, PermissionFailure) {
  let retained =
    json.JsonValueArr(
      list.map(set.permissions, fn(permission) { permission.declaration }),
    )
  let evidence = PermissionDocumentEvidence(Some(set.identity), "", retained)
  use permissions <- result.try(
    list.try_map(
      list.index_map(set.permissions, fn(permission, index) {
        #(permission, index)
      }),
      fn(entry) {
        restore_exact(
          entry.0.declaration,
          "/permissions/" <> int.to_string(entry.1),
          evidence,
        )
      },
    ),
  )
  Ok(AdmittedPermissionSet(set.identity, permissions, retained))
}

pub fn decode_exact_json(
  value: json.JsonValue,
) -> Result(json.JsonValue, PermissionFailure) {
  restore_exact(value, "", PermissionDocumentEvidence(None, "", value))
}

fn restore_exact(
  value: json.JsonValue,
  path: String,
  evidence: PermissionDocumentEvidence,
) -> Result(json.JsonValue, PermissionFailure) {
  use members <- result.try(admission_object(value, path, evidence))
  use kind <- result.try(admission_text(value, "kind", path, evidence))
  use _ <- result.try(admission_require(
    list.length(members)
      == case kind {
      "null" -> 1
      _ -> 2
    },
    path,
    "ExactJson",
    evidence,
  ))
  case kind {
    "null" -> Ok(json.JsonValueNull)
    _ -> {
      use payload <- result.try(admission_field(value, "value", path, evidence))
      case kind, payload {
        "boolean", json.JsonValueBool(_) | "string", json.JsonValueStr(_) ->
          Ok(payload)
        "integer", json.JsonValueStr(text) -> {
          use number <- result.try(
            result.map_error(int.parse(text), fn(_) {
              PermissionFailure(
                path,
                "ExactJson",
                evidence.document,
                PermissionDocumentEvidence(..evidence, pointer: path),
              )
            }),
          )
          use _ <- result.try(admission_require(
            int.to_string(number) == text,
            path,
            "ExactJson",
            evidence,
          ))
          Ok(json.JsonValueNum(number))
        }
        "decimal", json.JsonValueStr(text) ->
          case values.parse_wire(text) {
            Ok(json.JsonValueDec(_)) -> Ok(json.JsonValueDec(text))
            _ -> admission_error(path, "ExactJson", evidence)
          }
        "array", json.JsonValueArr(items) ->
          result.map(
            list.try_map(
              list.index_map(items, fn(item, index) { #(item, index) }),
              fn(entry) {
                restore_exact(
                  entry.0,
                  path <> "/value/" <> int.to_string(entry.1),
                  evidence,
                )
              },
            ),
            json.JsonValueArr,
          )
        "object", json.JsonValueArr(items) -> {
          use restored <- result.try(
            list.try_map(
              list.index_map(items, fn(item, index) { #(item, index) }),
              fn(entry) {
                let member_path = path <> "/value/" <> int.to_string(entry.1)
                use fields <- result.try(admission_object(
                  entry.0,
                  member_path,
                  evidence,
                ))
                use _ <- result.try(admission_require(
                  list.length(fields) == 2,
                  member_path,
                  "ExactJson",
                  evidence,
                ))
                use key <- result.try(admission_text(
                  entry.0,
                  "key",
                  member_path,
                  evidence,
                ))
                use child <- result.try(admission_field(
                  entry.0,
                  "value",
                  member_path,
                  evidence,
                ))
                use child <- result.try(restore_exact(
                  child,
                  member_path <> "/value",
                  evidence,
                ))
                Ok(#(key, child))
              },
            ),
          )
          use _ <- result.try(admission_require(
            list.length(
              list.unique(list.map(restored, fn(member) { member.0 })),
            )
              == list.length(restored),
            path,
            "DuplicateJsonKey",
            evidence,
          ))
          Ok(json.JsonValueObj(restored))
        }
        _, _ -> admission_error(path, "ExactJson", evidence)
      }
    }
  }
}

pub fn admit_permission_set_document(
  document: json.JsonValue,
) -> Result(AdmittedPermissionSet, PermissionFailure) {
  let evidence =
    PermissionDocumentEvidence(
      case adapter.text(document, "id") {
        Ok(value) -> Some(value)
        _ -> None
      },
      "",
      document,
    )
  use members <- result.try(admission_object(document, "", evidence))
  use _ <- result.try(admission_require(
    list.key_find(members, "lexicon") == Ok(json.JsonValueNum(1)),
    "/lexicon",
    "LexiconVersion",
    evidence,
  ))
  use identity <- result.try(admission_text(document, "id", "", evidence))
  use _ <- result.try(admission_require(
    valid_nsid(identity),
    "/id",
    "InvalidIdentity",
    evidence,
  ))
  use _ <- result.try(admission_metadata(document, "", evidence))
  use _ <- result.try(case adapter.field(document, "revision") {
    Error(_) | Ok(json.JsonValueNum(_)) -> Ok(Nil)
    _ -> admission_error("/revision", "AttributeType", evidence)
  })
  use defs <- result.try(admission_field(document, "defs", "", evidence))
  use definitions <- result.try(admission_object(defs, "/defs", evidence))
  use _ <- result.try(admission_require(
    definitions != [],
    "/defs",
    "EmptyDefinitions",
    evidence,
  ))
  use _ <- result.try(
    list.try_map(definitions, fn(entry) {
      let path = "/defs/" <> pointer_segment(entry.0)
      use _ <- result.try(admission_object(entry.1, path, evidence))
      use _ <- result.try(admission_require(
        entry.0 != ""
          && !string.contains(entry.0, "#")
          && !string.contains(entry.0, "@")
          && !list.any(string.to_graphemes(entry.0), fn(char) {
          string.trim(char) == ""
        }),
        path,
        "InvalidIdentity",
        evidence,
      ))
      use kind <- result.try(admission_text(entry.1, "type", path, evidence))
      use _ <- result.try(admission_require(
        list.contains(
          [
            "boolean",
            "integer",
            "string",
            "bytes",
            "cid-link",
            "blob",
            "array",
            "object",
            "ref",
            "union",
            "token",
            "record",
            "query",
            "procedure",
            "subscription",
            "permission-set",
            "unknown",
            "params",
            "permission",
          ],
          kind,
        ),
        path <> "/type",
        "UnknownType",
        evidence,
      ))
      use _ <- result.try(admission_require(
        !list.contains(
          ["permission-set", "record", "query", "procedure", "subscription"],
          kind,
        )
          || entry.0 == "main",
        path,
        "MainPlacement",
        evidence,
      ))
      case entry.0 {
        "main" -> admission_metadata(entry.1, path, evidence)
        _ -> admit_helper_schema(entry.1, path, HelperDefinition, evidence)
      }
    }),
  )
  use main <- result.try(admission_field(defs, "main", "/defs", evidence))
  use _ <- result.try(admission_require(
    adapter.text(main, "type") == Ok("permission-set"),
    "/defs/main/type",
    "TypeContext",
    evidence,
  ))
  use _ <- result.try(admission_metadata(main, "/defs/main", evidence))
  use permissions <- result.try(admission_field(
    main,
    "permissions",
    "/defs/main",
    evidence,
  ))
  use permissions <- result.try(case permissions {
    json.JsonValueArr(values) -> Ok(values)
    _ -> admission_error("/defs/main/permissions", "AttributeType", evidence)
  })
  use _ <- result.try(
    list.try_map(
      list.index_map(permissions, fn(value, index) { #(value, index) }),
      fn(entry) {
        admit_permission(
          entry.0,
          "/defs/main/permissions/" <> int.to_string(entry.1),
          evidence,
        )
      },
    ),
  )
  Ok(AdmittedPermissionSet(identity, permissions, document))
}

fn pointer_segment(value: String) -> String {
  string.replace(string.replace(value, "~", "~0"), "/", "~1")
}

fn admission_metadata(
  value: json.JsonValue,
  path: String,
  evidence: PermissionDocumentEvidence,
) -> Result(Nil, PermissionFailure) {
  use _ <- result.try(
    list.try_map(["description", "title", "detail"], fn(field) {
      admission_optional_text(value, field, path, evidence)
    }),
  )
  use _ <- result.try(
    list.try_map(["title:lang", "detail:lang"], fn(field) {
      case adapter.field(value, field) {
        Error(_) -> Ok(Nil)
        Ok(localized) -> {
          let path = path <> "/" <> pointer_segment(field)
          use members <- result.try(admission_object(localized, path, evidence))
          use _ <- result.try(
            list.try_map(members, fn(entry) {
              let child_path = path <> "/" <> pointer_segment(entry.0)
              use _ <- result.try(admission_require(
                is_text(entry.1),
                child_path,
                "AttributeType",
                evidence,
              ))
              admission_require(
                validation.recognizes(
                  None,
                  types.LanguageTag([
                    "en-GB-oed", "i-ami", "i-bnn", "i-default", "i-enochian",
                    "i-hak", "i-klingon", "i-lux", "i-mingo", "i-navajo",
                    "i-pwn", "i-tao", "i-tay", "i-tsu", "sgn-BE-FR", "sgn-BE-NL",
                    "sgn-CH-DE", "art-lojban", "cel-gaulish", "no-bok", "no-nyn",
                    "zh-guoyu", "zh-hakka", "zh-min", "zh-min-nan", "zh-xiang",
                  ]),
                  entry.0,
                ),
                child_path,
                "InvalidIdentity",
                evidence,
              )
            }),
          )
          Ok(Nil)
        }
      }
    }),
  )
  Ok(Nil)
}

fn admission_error(
  path: String,
  condition: String,
  evidence: PermissionDocumentEvidence,
) -> Result(a, PermissionFailure) {
  Error(PermissionFailure(
    path,
    condition,
    evidence.document,
    PermissionDocumentEvidence(..evidence, pointer: path),
  ))
}

fn admission_require(
  value: Bool,
  path: String,
  condition: String,
  evidence: PermissionDocumentEvidence,
) -> Result(Nil, PermissionFailure) {
  case value {
    True -> Ok(Nil)
    False -> admission_error(path, condition, evidence)
  }
}

fn admission_field(
  value: json.JsonValue,
  name: String,
  path: String,
  evidence: PermissionDocumentEvidence,
) -> Result(json.JsonValue, PermissionFailure) {
  result.map_error(adapter.field(value, name), fn(_) {
    PermissionFailure(
      path <> "/" <> pointer_segment(name),
      "MissingAttribute",
      evidence.document,
      PermissionDocumentEvidence(
        ..evidence,
        pointer: path <> "/" <> pointer_segment(name),
      ),
    )
  })
}

fn admission_object(
  value: json.JsonValue,
  path: String,
  evidence: PermissionDocumentEvidence,
) -> Result(List(#(String, json.JsonValue)), PermissionFailure) {
  case value {
    json.JsonValueObj(entries) -> {
      use _ <- result.try(admission_require(
        list.length(list.unique(list.map(entries, fn(entry) { entry.0 })))
          == list.length(entries),
        path,
        "DuplicateJsonKey",
        evidence,
      ))
      Ok(entries)
    }
    _ -> admission_error(path, "AttributeType", evidence)
  }
}

fn is_text(value: json.JsonValue) -> Bool {
  case value {
    json.JsonValueStr(_) -> True
    _ -> False
  }
}

fn admission_text(
  value: json.JsonValue,
  name: String,
  path: String,
  evidence: PermissionDocumentEvidence,
) -> Result(String, PermissionFailure) {
  use value <- result.try(admission_field(value, name, path, evidence))
  case value {
    json.JsonValueStr(text) -> Ok(text)
    _ ->
      admission_error(
        path <> "/" <> pointer_segment(name),
        "AttributeType",
        evidence,
      )
  }
}

fn admission_optional_text(
  value: json.JsonValue,
  name: String,
  path: String,
  evidence: PermissionDocumentEvidence,
) -> Result(Nil, PermissionFailure) {
  case adapter.field(value, name) {
    Error(_) -> Ok(Nil)
    Ok(value) ->
      admission_require(
        is_text(value),
        path <> "/" <> pointer_segment(name),
        "AttributeType",
        evidence,
      )
  }
}

fn admission_names(
  value: json.JsonValue,
  name: String,
  path: String,
  evidence: PermissionDocumentEvidence,
) -> Result(List(String), PermissionFailure) {
  use values <- result.try(admission_field(value, name, path, evidence))
  use values <- result.try(case values {
    json.JsonValueArr(values) -> Ok(values)
    _ -> admission_error(path <> "/" <> name, "AttributeType", evidence)
  })
  list.try_map(
    list.index_map(values, fn(value, index) { #(value, index) }),
    fn(entry) {
      case entry.0 {
        json.JsonValueStr(value) -> Ok(value)
        _ ->
          admission_error(
            path <> "/" <> name <> "/" <> int.to_string(entry.1),
            "AttributeType",
            evidence,
          )
      }
    },
  )
}

fn admit_permission(
  value: json.JsonValue,
  path: String,
  evidence: PermissionDocumentEvidence,
) -> Result(Nil, PermissionFailure) {
  use _ <- result.try(admission_object(value, path, evidence))
  use _ <- result.try(admission_require(
    adapter.text(value, "type") == Ok("permission"),
    path <> "/type",
    "TypeContext",
    evidence,
  ))
  use resource <- result.try(admission_text(value, "resource", path, evidence))
  use _ <- result.try(admission_metadata(value, path, evidence))
  use _ <- result.try(
    list.try_map(["collection", "action", "lxm", "accept", "attr"], fn(name) {
      case adapter.field(value, name) {
        Error(_) -> Ok(Nil)
        Ok(_) ->
          result.map(admission_names(value, name, path, evidence), fn(_) { Nil })
      }
    }),
  )
  use _ <- result.try(admission_optional_text(value, "aud", path, evidence))
  use _ <- result.try(case adapter.field(value, "inheritAud") {
    Error(_) | Ok(json.JsonValueBool(_)) -> Ok(Nil)
    _ -> admission_error(path <> "/inheritAud", "AttributeType", evidence)
  })
  case resource {
    "repo" -> {
      use targets <- result.try(admission_names(
        value,
        "collection",
        path,
        evidence,
      ))
      use _ <- result.try(admission_require(
        targets != [] && list.all(targets, valid_nsid),
        path <> "/collection",
        "InvalidPermission",
        evidence,
      ))
      use _ <- result.try(admission_require(
        list.length(list.unique(targets)) == list.length(targets),
        path <> "/collection",
        "DuplicateValue",
        evidence,
      ))
      case adapter.field(value, "action") {
        Error(_) -> Ok(Nil)
        Ok(_) -> {
          use actions <- result.try(admission_names(
            value,
            "action",
            path,
            evidence,
          ))
          use _ <- result.try(admission_require(
            list.length(list.unique(actions)) == list.length(actions),
            path <> "/action",
            "DuplicateValue",
            evidence,
          ))
          admission_require(
            list.all(actions, fn(action) {
              list.contains(["create", "update", "delete"], action)
            }),
            path <> "/action",
            "InvalidPermission",
            evidence,
          )
        }
      }
    }
    "rpc" -> {
      use targets <- result.try(admission_names(value, "lxm", path, evidence))
      use _ <- result.try(admission_require(
        targets != [] && list.all(targets, valid_nsid),
        path <> "/lxm",
        "InvalidPermission",
        evidence,
      ))
      let audience = adapter.field(value, "aud")
      admission_require(
        case audience {
          Ok(json.JsonValueStr(_)) -> True
          Error(_) ->
            adapter.field(value, "inheritAud") == Ok(json.JsonValueBool(True))
          _ -> False
        },
        path <> "/aud",
        "InvalidPermission",
        evidence,
      )
    }
    _ -> Ok(Nil)
  }
}

type HelperContext {
  HelperDefinition
  HelperField
  HelperItem
}

fn admit_helper_schema(
  value: json.JsonValue,
  path: String,
  context: HelperContext,
  evidence: PermissionDocumentEvidence,
) -> Result(Nil, PermissionFailure) {
  use _ <- result.try(admission_object(value, path, evidence))
  use kind <- result.try(admission_text(value, "type", path, evidence))
  let primitive = [
    "boolean",
    "integer",
    "string",
    "bytes",
    "cid-link",
    "blob",
    "array",
    "ref",
    "union",
    "unknown",
  ]
  use _ <- result.try(admission_require(
    list.contains(
      list.append(primitive, [
        "object",
        "token",
        "params",
        "permission",
        "record",
        "query",
        "procedure",
        "subscription",
        "permission-set",
      ]),
      kind,
    ),
    path <> "/type",
    "UnknownType",
    evidence,
  ))
  let allowed = case context {
    HelperDefinition -> [
      "boolean",
      "integer",
      "string",
      "bytes",
      "cid-link",
      "blob",
      "array",
      "object",
      "token",
    ]
    HelperField | HelperItem -> primitive
  }
  use _ <- result.try(admission_require(
    list.contains(allowed, kind),
    path <> "/type",
    "TypeContext",
    evidence,
  ))
  use _ <- result.try(admission_metadata(value, path, evidence))
  let exclusive = case
    adapter.field(value, "const"),
    adapter.field(value, "default")
  {
    Ok(_), Ok(_) -> False
    _, _ -> True
  }
  use _ <- result.try(admission_require(
    !list.contains(["boolean", "integer", "string"], kind) || exclusive,
    path <> "/default",
    "ExclusiveAttributes",
    evidence,
  ))
  case kind {
    "boolean" -> {
      use _ <- result.try(helper_optional_bool(value, "const", path, evidence))
      result.map(helper_optional_bool(value, "default", path, evidence), fn(_) {
        Nil
      })
    }
    "integer" -> admit_helper_integer(value, path, evidence)
    "string" -> admit_helper_string(value, path, evidence)
    "bytes" -> helper_lengths(value, path, "minLength", "maxLength", evidence)
    "blob" -> {
      use _ <- result.try(helper_optional_integer(
        value,
        "maxSize",
        path,
        True,
        evidence,
      ))
      use accepts <- result.try(helper_optional_strings(
        value,
        "accept",
        path,
        evidence,
      ))
      admission_require(
        case accepts {
          None -> True
          Some(items) -> list.all(items, helper_mime_pattern)
        },
        path <> "/accept",
        "InvalidConstraintRange",
        evidence,
      )
    }
    "object" -> {
      use properties <- result.try(case adapter.field(value, "properties") {
        Error(_) ->
          admission_error(
            path <> "/properties",
            "MissingRequiredAttribute",
            evidence,
          )
        Ok(properties) ->
          admission_object(properties, path <> "/properties", evidence)
      })
      use _ <- result.try(
        list.try_map(["required", "nullable"], fn(name) {
          use names <- result.try(helper_optional_strings(
            value,
            name,
            path,
            evidence,
          ))
          let names = option_list(names)
          use _ <- result.try(helper_unique(
            names,
            path <> "/" <> name,
            evidence,
          ))
          admission_require(
            list.all(names, fn(name) {
              list.any(properties, fn(property) { property.0 == name })
            }),
            path <> "/" <> name,
            "PresenceName",
            evidence,
          )
        }),
      )
      use _ <- result.try(
        list.try_map(properties, fn(property) {
          admit_helper_schema(
            property.1,
            path <> "/properties/" <> pointer_segment(property.0),
            HelperField,
            evidence,
          )
        }),
      )
      Ok(Nil)
    }
    "array" -> {
      use _ <- result.try(helper_lengths(
        value,
        path,
        "minLength",
        "maxLength",
        evidence,
      ))
      use items <- result.try(admission_field(value, "items", path, evidence))
      admit_helper_schema(items, path <> "/items", HelperItem, evidence)
    }
    "ref" ->
      result.map(admission_text(value, "ref", path, evidence), fn(_) { Nil })
    "union" -> {
      use refs <- result.try(admission_names(value, "refs", path, evidence))
      use _ <- result.try(helper_unique(refs, path <> "/refs", evidence))
      use closed <- result.try(helper_optional_bool(
        value,
        "closed",
        path,
        evidence,
      ))
      admission_require(
        closed != Some(True) || refs != [],
        path <> "/refs",
        "EmptyClosedUnion",
        evidence,
      )
    }
    _ -> Ok(Nil)
  }
}

fn option_list(value: Option(List(a))) -> List(a) {
  case value {
    None -> []
    Some(items) -> items
  }
}

fn helper_optional_bool(
  value: json.JsonValue,
  name: String,
  path: String,
  evidence: PermissionDocumentEvidence,
) -> Result(Option(Bool), PermissionFailure) {
  case adapter.field(value, name) {
    Error(_) -> Ok(None)
    Ok(json.JsonValueBool(value)) -> Ok(Some(value))
    _ -> admission_error(path <> "/" <> name, "AttributeType", evidence)
  }
}

fn helper_optional_integer(
  value: json.JsonValue,
  name: String,
  path: String,
  natural: Bool,
  evidence: PermissionDocumentEvidence,
) -> Result(Option(Int), PermissionFailure) {
  case adapter.field(value, name) {
    Error(_) -> Ok(None)
    Ok(json.JsonValueNum(value)) -> {
      use _ <- result.try(admission_require(
        !natural || value >= 0,
        path <> "/" <> name,
        "InvalidConstraintRange",
        evidence,
      ))
      Ok(Some(value))
    }
    _ -> admission_error(path <> "/" <> name, "AttributeType", evidence)
  }
}

fn helper_optional_string(
  value: json.JsonValue,
  name: String,
  path: String,
  evidence: PermissionDocumentEvidence,
) -> Result(Option(String), PermissionFailure) {
  case adapter.field(value, name) {
    Error(_) -> Ok(None)
    Ok(json.JsonValueStr(text)) -> Ok(Some(text))
    _ -> admission_error(path <> "/" <> name, "AttributeType", evidence)
  }
}

fn helper_optional_strings(
  value: json.JsonValue,
  name: String,
  path: String,
  evidence: PermissionDocumentEvidence,
) -> Result(Option(List(String)), PermissionFailure) {
  case adapter.field(value, name) {
    Error(_) -> Ok(None)
    Ok(json.JsonValueArr(items)) ->
      result.map(
        list.try_map(
          list.index_map(items, fn(item, index) { #(item, index) }),
          fn(entry) {
            case entry.0 {
              json.JsonValueStr(text) -> Ok(text)
              _ ->
                admission_error(
                  path <> "/" <> name <> "/" <> int.to_string(entry.1),
                  "AttributeType",
                  evidence,
                )
            }
          },
        ),
        Some,
      )
    _ -> admission_error(path <> "/" <> name, "AttributeType", evidence)
  }
}

fn helper_unique(
  items: List(a),
  path: String,
  evidence: PermissionDocumentEvidence,
) -> Result(Nil, PermissionFailure) {
  admission_require(
    list.length(list.unique(items)) == list.length(items),
    path,
    "DuplicateName",
    evidence,
  )
}

fn helper_range(
  minimum: Option(Int),
  maximum: Option(Int),
  path: String,
  evidence: PermissionDocumentEvidence,
) -> Result(Nil, PermissionFailure) {
  admission_require(
    case minimum, maximum {
      Some(a), Some(b) -> a <= b
      _, _ -> True
    },
    path,
    "InvalidConstraintRange",
    evidence,
  )
}

fn helper_lengths(
  value: json.JsonValue,
  path: String,
  min_name: String,
  max_name: String,
  evidence: PermissionDocumentEvidence,
) -> Result(Nil, PermissionFailure) {
  use minimum <- result.try(helper_optional_integer(
    value,
    min_name,
    path,
    True,
    evidence,
  ))
  use maximum <- result.try(helper_optional_integer(
    value,
    max_name,
    path,
    True,
    evidence,
  ))
  helper_range(minimum, maximum, path, evidence)
}

fn inside_bounds(
  value: Int,
  minimum: Option(Int),
  maximum: Option(Int),
) -> Bool {
  {
    case minimum {
      None -> True
      Some(minimum) -> value >= minimum
    }
  }
  && {
    case maximum {
      None -> True
      Some(maximum) -> value <= maximum
    }
  }
}

fn admit_helper_integer(
  value: json.JsonValue,
  path: String,
  evidence: PermissionDocumentEvidence,
) -> Result(Nil, PermissionFailure) {
  use minimum <- result.try(helper_optional_integer(
    value,
    "minimum",
    path,
    False,
    evidence,
  ))
  use maximum <- result.try(helper_optional_integer(
    value,
    "maximum",
    path,
    False,
    evidence,
  ))
  use _ <- result.try(helper_range(minimum, maximum, path, evidence))
  use enumeration <- result.try(case adapter.field(value, "enum") {
    Error(_) -> Ok(None)
    Ok(json.JsonValueArr(items)) -> {
      use integers <- result.try(
        list.try_map(
          list.index_map(items, fn(item, index) { #(item, index) }),
          fn(entry) {
            case entry.0 {
              json.JsonValueNum(number) -> Ok(number)
              _ ->
                admission_error(
                  path <> "/enum/" <> int.to_string(entry.1),
                  "AttributeType",
                  evidence,
                )
            }
          },
        ),
      )
      use _ <- result.try(helper_unique(integers, path <> "/enum", evidence))
      Ok(Some(integers))
    }
    _ -> admission_error(path <> "/enum", "AttributeType", evidence)
  })
  use _ <- result.try(
    list.try_map(["const", "default"], fn(name) {
      use integer <- result.try(helper_optional_integer(
        value,
        name,
        path,
        False,
        evidence,
      ))
      case integer {
        None -> Ok(Nil)
        Some(integer) ->
          admission_require(
            inside_bounds(integer, minimum, maximum)
              && case enumeration {
              None -> True
              Some(items) -> list.contains(items, integer)
            },
            path <> "/" <> name,
            "InvalidDefault",
            evidence,
          )
      }
    }),
  )
  Ok(Nil)
}

fn admit_helper_string(
  value: json.JsonValue,
  path: String,
  evidence: PermissionDocumentEvidence,
) -> Result(Nil, PermissionFailure) {
  use _ <- result.try(helper_lengths(
    value,
    path,
    "minLength",
    "maxLength",
    evidence,
  ))
  use _ <- result.try(helper_lengths(
    value,
    path,
    "minGraphemes",
    "maxGraphemes",
    evidence,
  ))
  use format <- result.try(helper_optional_string(
    value,
    "format",
    path,
    evidence,
  ))
  use enumeration <- result.try(helper_optional_strings(
    value,
    "enum",
    path,
    evidence,
  ))
  use _ <- result.try(helper_unique(
    option_list(enumeration),
    path <> "/enum",
    evidence,
  ))
  use _ <- result.try(helper_optional_strings(
    value,
    "knownValues",
    path,
    evidence,
  ))
  use minimum <- result.try(helper_optional_integer(
    value,
    "minLength",
    path,
    True,
    evidence,
  ))
  use maximum <- result.try(helper_optional_integer(
    value,
    "maxLength",
    path,
    True,
    evidence,
  ))
  use min_graphemes <- result.try(helper_optional_integer(
    value,
    "minGraphemes",
    path,
    True,
    evidence,
  ))
  use max_graphemes <- result.try(helper_optional_integer(
    value,
    "maxGraphemes",
    path,
    True,
    evidence,
  ))
  use _ <- result.try(
    list.try_map(["const", "default"], fn(name) {
      use text <- result.try(helper_optional_string(value, name, path, evidence))
      case text {
        None -> Ok(Nil)
        Some(text) -> {
          use context <- result.try(
            result.map_error(wire.initialize_values(), fn(_) {
              PermissionFailure(
                path,
                "Profile",
                evidence.document,
                PermissionDocumentEvidence(..evidence, pointer: path),
              )
            }),
          )
          use graphemes <- result.try(
            result.map_error(adapter.grapheme_count(context, text), fn(_) {
              PermissionFailure(
                path,
                "Profile",
                evidence.document,
                PermissionDocumentEvidence(..evidence, pointer: path),
              )
            }),
          )
          let format_valid = case format {
            None -> True
            Some(format) ->
              case adapter.recognize_format(context, format, text) {
                None -> True
                Some(valid) -> valid
              }
          }
          admission_require(
            inside_bounds(string.byte_size(text), minimum, maximum)
              && inside_bounds(graphemes, min_graphemes, max_graphemes)
              && case enumeration {
              None -> True
              Some(items) -> list.contains(items, text)
            }
              && format_valid,
            path <> "/" <> name,
            "InvalidDefault",
            evidence,
          )
        }
      }
    }),
  )
  Ok(Nil)
}

fn helper_mime_pattern(value: String) -> Bool {
  case string.split(value, "/") {
    [major, minor] ->
      major != ""
      && minor != ""
      && { major != "*" || minor == "*" }
      && list.all([major, minor], fn(part) {
        part == "*"
        || list.all(string.to_graphemes(part), fn(char) {
          alphanumeric(char)
          || string.byte_size(char) == 1
          && string.contains("!#$%&'+-.^_`|~", char)
        })
      })
    _ -> False
  }
}
