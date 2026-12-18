import gleam/bit_array
import gleam/list
import gleam/option.{None, Some}
import gleam/order.{Gt, Lt}
import gleam/string
import lib
import neco_atproto/lexicon
import neco_atproto/stream.{Ignored, Message, RawStreamFrame, SchemaFailure}
import neco_atproto/wire
import necoherence/exact_json as json
import necoherence/semantic_generation_runtime as runtime
import necoherence/semantic_types as types
import necoherence/semantic_validation as validation

fn text(value: String) -> BitArray {
  let bytes = bit_array.from_string(value)
  let size = bit_array.byte_size(bytes)
  case size < 24 {
    True -> {
      let tag = 96 + size
      <<tag, bytes:bits>>
    }
    False -> <<120, size, bytes:bits>>
  }
}

fn object(members: List(#(String, BitArray))) -> BitArray {
  let sorted =
    list.sort(members, fn(a, b) {
      let left = bit_array.byte_size(bit_array.from_string(a.0))
      let right = bit_array.byte_size(bit_array.from_string(b.0))
      case left < right, left > right {
        True, _ -> Lt
        _, True -> Gt
        _, _ -> string.compare(a.0, b.0)
      }
    })
  let tag = 160 + list.length(sorted)
  list.fold(sorted, <<tag>>, fn(bytes, pair) {
    <<bytes:bits, text(pair.0):bits, pair.1:bits>>
  })
}

fn identity(did: BitArray) -> BitArray {
  object([
    #("seq", <<1>>),
    #("did", did),
    #("time", text("2026-10-04T00:00:00Z")),
  ])
}

pub fn identity_schema_failure_preserves_path_condition_and_generated_cause_test() {
  let assert Ok(context) = lib.initialize_context()
  let inputs = [
    #(
      object([#("seq", <<1>>), #("time", text("2026-10-04T00:00:00Z"))]),
      types.MissingRequiredCondition,
    ),
    #(identity(<<1>>), types.WrongValueKindCondition("string")),
    #(identity(text("invalid")), types.FormatFailureCondition("did")),
  ]
  list.each(inputs, fn(input) {
    let assert Error(failure) =
      lib.decode_message_with_context(
        context,
        RawStreamFrame(1, Some("#identity"), input.0),
      )
    let assert SchemaFailure(
      "com.atproto.sync.subscribeRepos",
      "com.atproto.sync.subscribeRepos@/defs/main/message/schema",
      "/did",
      "schema_violation",
      runtime.Constraint(validation.Rejected(cause)),
    ) = failure
    let assert True = cause.condition == input.1
    let assert Ok(origins) =
      lib.source_evidence(
        "com.atproto.sync.subscribeRepos@/defs/main/message/schema",
      )
    let assert [origin, ..] = origins
    let assert True = origin.source.repository == "bluesky-social/atproto"
    let assert True =
      origin.source.path == "lexicons/com/atproto/sync/subscribeRepos.json"
    let assert json.JsonValueObj(fields) =
      lib.normalize_message_failure(failure)
    let assert Ok(json.JsonValueStr("/did")) = list.key_find(fields, "path")
    let assert Ok(json.JsonValueNull) = list.key_find(fields, "offset")
    let assert Ok(json.JsonValueStr("message")) = list.key_find(fields, "phase")
  })
}

pub fn message_schema_checks_nested_array_and_nullable_required_fields_test() {
  let assert Ok(context) = lib.initialize_context()
  let cid = <<216, 42, 88, 37, 0, 1, 113, 18, 32, 0:size(256)>>
  let base = [
    #("seq", <<1>>),
    #("rebase", <<244>>),
    #("tooBig", <<244>>),
    #("repo", text("did:plc:abc")),
    #("commit", cid),
    #("rev", text("2222222222222")),
    #("since", <<246>>),
    #("blocks", <<64>>),
    #("blobs", <<128>>),
    #("time", text("2026-10-04T00:00:00Z")),
  ]
  let valid_op =
    object([
      #("action", text("future-action")),
      #("path", text("app.bsky.feed.post/key")),
      #("cid", <<246>>),
    ])
  let valid = object([#("ops", <<129, valid_op:bits>>), ..base])
  let assert Ok(Message("#commit", typed, None)) =
    lib.decode_message_with_context(
      context,
      RawStreamFrame(1, Some("#commit"), valid),
    )
  let assert lexicon.ComAtprotoSyncSubscribeReposDefsMainMessageSchemaComAtprotoSyncSubscribeReposCommit(
    commit,
  ) = lexicon.value_comatprotosyncsubscribereposdefsmainmessageschema(typed)
  let commit_payload = lexicon.preserved_product_value(commit)
  let assert types.Present("did:plc:abc") = commit_payload.repo
  let assert types.Present(1) = commit_payload.seq
  let invalid_op =
    object([
      #("action", text("delete")),
      #("path", text("app.bsky.feed.post/key")),
      #("cid", <<1>>),
    ])
  let invalid = object([#("ops", <<129, invalid_op:bits>>), ..base])
  let assert Error(SchemaFailure(
    "com.atproto.sync.subscribeRepos",
    "com.atproto.sync.subscribeRepos@/defs/main/message/schema",
    "/ops/0/cid",
    "schema_violation",
    _,
  )) =
    lib.decode_message_with_context(
      context,
      RawStreamFrame(1, Some("#commit"), invalid),
    )
  let absent_since =
    object([
      #("ops", <<129, valid_op:bits>>),
      ..list.filter(base, fn(pair) { pair.0 != "since" })
    ])
  let assert Error(SchemaFailure(
    "com.atproto.sync.subscribeRepos",
    "com.atproto.sync.subscribeRepos@/defs/main/message/schema",
    "/since",
    "schema_violation",
    _,
  )) =
    lib.decode_message_with_context(
      context,
      RawStreamFrame(1, Some("#commit"), absent_since),
    )
}

pub fn schema_preserves_unknown_fields_and_open_known_values_test() {
  let assert Ok(context) = lib.initialize_context()
  let payload = object([#("name", text("FutureInfo")), #("new/field~", <<1>>)])
  let assert Ok(message) =
    lib.decode_message_with_context(
      context,
      RawStreamFrame(1, Some("#info"), payload),
    )
  let assert Message("#info", typed, None) = message
  let assert lexicon.ComAtprotoSyncSubscribeReposDefsMainMessageSchemaComAtprotoSyncSubscribeReposInfo(
    info,
  ) = lexicon.value_comatprotosyncsubscribereposdefsmainmessageschema(typed)
  let info_payload = lexicon.preserved_product_value(info)
  let assert types.Present("FutureInfo") = info_payload.name
  let assert Ok(json.JsonValueNum(1)) =
    list.key_find(info_payload.extras, "new/field~")
  let assert Ok(json.JsonValueObj(envelope)) =
    lib.normalize_message(context, message)
  let assert Ok(json.JsonValueObj(fields)) = list.key_find(envelope, "value")
  let assert Ok(json.JsonValueStr("FutureInfo")) = list.key_find(fields, "name")
  let assert Ok(json.JsonValueNum(1)) = list.key_find(fields, "new/field~")
  let assert Error(Nil) = list.key_find(fields, "$type")
  let tagged_payload =
    object([
      #("$type", text("custom.original#tag")),
      #("name", text("FutureInfo")),
    ])
  let assert Ok(tagged_message) =
    lib.decode_message_with_context(
      context,
      RawStreamFrame(1, Some("#info"), tagged_payload),
    )
  let assert Message("#info", _, Some("custom.original#tag")) = tagged_message
  let assert Ok(json.JsonValueObj(tagged_envelope)) =
    lib.normalize_message(context, tagged_message)
  let assert Ok(json.JsonValueObj(tagged_fields)) =
    list.key_find(tagged_envelope, "value")
  let assert Ok(json.JsonValueStr("custom.original#tag")) =
    list.key_find(tagged_fields, "$type")
  let assert Error(SchemaFailure(
    "com.atproto.sync.subscribeRepos",
    "com.atproto.sync.subscribeRepos@/defs/main/message/schema",
    "/active",
    "schema_violation",
    _,
  )) =
    lib.decode_message_with_context(
      context,
      RawStreamFrame(1, Some("#account"), identity(text("did:plc:abc"))),
    )
  let assert Ok(Ignored(2, None)) =
    lib.decode_message_with_context(
      context,
      RawStreamFrame(2, None, <<251, 1.5:float-size(64)>>),
    )
}

pub fn all_subscription_variants_follow_generated_message_tags_test() {
  let assert Ok(context) = lib.initialize_context()
  let assert Ok(operation) =
    lib.wire_operation(context, "com.atproto.sync.subscribeRepos")
  let assert Ok(tags) = wire.message_tags(operation)
  let cid = <<216, 42, 88, 37, 0, 1, 113, 18, 32, 0:size(256)>>
  let shared = [
    #("seq", <<1>>),
    #("did", text("did:plc:abc")),
    #("time", text("2026-10-04T00:00:00Z")),
  ]
  let variants = [
    #("#identity", object(shared)),
    #("#account", object([#("active", <<245>>), ..shared])),
    #(
      "#sync",
      object([#("blocks", <<64>>), #("rev", text("revision")), ..shared]),
    ),
    #("#info", object([#("name", text("OutdatedCursor"))])),
    #(
      "#commit",
      object([
        #("seq", <<1>>),
        #("rebase", <<244>>),
        #("tooBig", <<244>>),
        #("repo", text("did:plc:abc")),
        #("commit", cid),
        #("rev", text("2222222222222")),
        #("since", <<246>>),
        #("blocks", <<64>>),
        #("ops", <<128>>),
        #("blobs", <<128>>),
        #("time", text("2026-10-04T00:00:00Z")),
      ]),
    ),
  ]
  let assert True = list.length(tags) == list.length(variants)
  list.each(variants, fn(example) {
    let assert True =
      list.contains(tags, "com.atproto.sync.subscribeRepos" <> example.0)
    let assert Ok(Message(variant, typed, None)) =
      lib.decode_message_with_context(
        context,
        RawStreamFrame(1, Some(example.0), example.1),
      )
    let assert True = variant == example.0
    let assert True = case
      example.0,
      lexicon.value_comatprotosyncsubscribereposdefsmainmessageschema(typed)
    {
      "#identity",
        lexicon.ComAtprotoSyncSubscribeReposDefsMainMessageSchemaComAtprotoSyncSubscribeReposIdentity(
          _,
        )
      -> True
      "#account",
        lexicon.ComAtprotoSyncSubscribeReposDefsMainMessageSchemaComAtprotoSyncSubscribeReposAccount(
          _,
        )
      -> True
      "#sync",
        lexicon.ComAtprotoSyncSubscribeReposDefsMainMessageSchemaComAtprotoSyncSubscribeReposSync(
          _,
        )
      -> True
      "#info",
        lexicon.ComAtprotoSyncSubscribeReposDefsMainMessageSchemaComAtprotoSyncSubscribeReposInfo(
          _,
        )
      -> True
      "#commit",
        lexicon.ComAtprotoSyncSubscribeReposDefsMainMessageSchemaComAtprotoSyncSubscribeReposCommit(
          _,
        )
      -> True
      _, _ -> False
    }
  })
  let assert Ok(Ignored(1, Some("#future"))) =
    lib.decode_message_with_context(
      context,
      RawStreamFrame(1, Some("#future"), <<255>>),
    )
}

pub fn non_string_type_is_rejected_before_rewrite_and_seq_follows_typed_value_test() {
  let assert Ok(context) = lib.initialize_context()
  let expected_type_id =
    "com.atproto.sync.subscribeRepos@/defs/main/message/schema"
  list.each([<<42>>, <<246>>, <<245>>, <<128>>, <<160>>], fn(bad_type) {
    let payload =
      object([#("$type", bad_type), #("name", text("OutdatedCursor"))])
    let assert Error(SchemaFailure(
      "com.atproto.sync.subscribeRepos",
      type_id,
      "/$type",
      "schema_violation",
      _,
    )) =
      lib.decode_message_with_context(
        context,
        RawStreamFrame(1, Some("#info"), payload),
      )
    let assert True = type_id == expected_type_id
  })

  let cid = <<216, 42, 88, 37, 0, 1, 113, 18, 32, 0:size(256)>>
  let commit_base = [
    #("seq", <<24, 99>>),
    #("rebase", <<244>>),
    #("tooBig", <<244>>),
    #("repo", text("did:plc:abc")),
    #("commit", cid),
    #("rev", text("2222222222222")),
    #("since", <<246>>),
    #("blocks", <<64>>),
    #("ops", <<128>>),
    #("blobs", <<128>>),
    #("time", text("2026-10-04T00:00:00Z")),
  ]
  let assert Ok(commit_no_type) =
    lib.decode_message_with_context(
      context,
      RawStreamFrame(1, Some("#commit"), object(commit_base)),
    )
  let assert Some(99) = lib.stream_message_seq(commit_no_type)
  let assert Ok(json.JsonValueObj(no_type_env)) =
    lib.normalize_message(context, commit_no_type)
  let assert Ok(json.JsonValueObj(no_type_fields)) =
    list.key_find(no_type_env, "value")
  let assert Error(Nil) = list.key_find(no_type_fields, "$type")

  let commit_with_type_payload =
    object([#("$type", text("custom.commit#v1")), ..commit_base])
  let assert Ok(commit_with_type) =
    lib.decode_message_with_context(
      context,
      RawStreamFrame(1, Some("#commit"), commit_with_type_payload),
    )
  let assert Some(99) = lib.stream_message_seq(commit_with_type)
  let assert Ok(json.JsonValueObj(with_type_env)) =
    lib.normalize_message(context, commit_with_type)
  let assert Ok(json.JsonValueObj(with_type_fields)) =
    list.key_find(with_type_env, "value")
  let assert Ok(json.JsonValueStr("custom.commit#v1")) =
    list.key_find(with_type_fields, "$type")

  let assert Ok(info_msg) =
    lib.decode_message_with_context(
      context,
      RawStreamFrame(
        1,
        Some("#info"),
        object([#("name", text("OutdatedCursor"))]),
      ),
    )
  let assert None = lib.stream_message_seq(info_msg)
}
