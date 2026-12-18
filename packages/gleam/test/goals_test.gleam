import gleam/list
import gleam/option.{Some}
import neco_atproto/adapter
import neco_atproto/drisl
import neco_atproto/goals
import neco_atproto/lexicon
import necoherence/exact_json as json
import necoherence/semantic_generation_native as native
import necoherence/semantic_signatures as signatures

pub fn catalog_lists_64_goals_and_66_recipes_test() {
  let assert 64 = list.length(goals.goal_ids())
  let assert 66 = list.length(goals.recipe_ids())
  let profile_recipes = goals.recipes_for_goal("profile.current")
  let assert True = list.contains(profile_recipes, "profile.current.with-login")
  let assert True =
    list.contains(profile_recipes, "profile.current.with-session")
  let assert ["video.upload.status"] = goals.recipes_for_goal("video.status")
}

pub fn single_site_resolve_handle_goal_test() {
  let result =
    goals.execute_recipe(
      "com.atproto.identity.resolveHandle.default",
      [
        #(
          "operation.params",
          json.JsonValueObj([#("handle", json.JsonValueStr("alice.test"))]),
        ),
      ],
      fn(call) {
        let assert "operation" = call.site_id
        let assert "com.atproto.identity.resolveHandle" = call.operation
        let assert Some(json.JsonValueObj(members)) = call.params
        let assert Ok(json.JsonValueStr("alice.test")) =
          list.key_find(members, "handle")
        goals.site_success(
          Some(
            json.JsonValueObj([#("did", json.JsonValueStr("did:plc:alice"))]),
          ),
        )
      },
    )
  let assert goals.GoalSuccess(Some(json.JsonValueObj(out)), _) = result
  let assert Ok(json.JsonValueStr("did:plc:alice")) = list.key_find(out, "did")
}

pub fn multi_site_profile_current_with_login_goal_test() {
  let result =
    goals.execute_recipe(
      "profile.current.with-login",
      [
        #(
          "login.input",
          json.JsonValueObj([
            #("identifier", json.JsonValueStr("alice.test")),
            #("password", json.JsonValueStr("secret")),
          ]),
        ),
      ],
      fn(call) {
        case call.site_id {
          "login" ->
            goals.site_success(
              Some(
                json.JsonValueObj([
                  #("did", json.JsonValueStr("did:plc:alice")),
                  #("handle", json.JsonValueStr("alice.test")),
                  #("accessJwt", json.JsonValueStr("access-jwt")),
                  #("refreshJwt", json.JsonValueStr("refresh-jwt")),
                ]),
              ),
            )
          "profile" -> {
            let assert Some(json.JsonValueObj(params)) = call.params
            let assert Ok(json.JsonValueStr("did:plc:alice")) =
              list.key_find(params, "actor")
            goals.site_success(
              Some(
                json.JsonValueObj([
                  #("did", json.JsonValueStr("did:plc:alice")),
                  #("handle", json.JsonValueStr("alice.test")),
                ]),
              ),
            )
          }
          _ -> panic as "unexpected site"
        }
      },
    )
  let assert goals.GoalSuccess(Some(json.JsonValueObj(out)), _) = result
  let assert Ok(json.JsonValueStr("alice.test")) = list.key_find(out, "handle")
}

pub fn four_site_video_upload_status_goal_test() {
  let assert Ok(b64) =
    native.encode_bytes_with_policy(
      drisl.atproto_bytes_policy(),
      drisl.bit_array_to_bytes(<<"video-bytes":utf8>>),
    )
  let result =
    goals.execute_recipe(
      "video.upload.status",
      [
        #(
          "login.input",
          json.JsonValueObj([
            #("identifier", json.JsonValueStr("alice.test")),
            #("password", json.JsonValueStr("secret")),
          ]),
        ),
        #(
          "service-auth.params",
          json.JsonValueObj([
            #("aud", json.JsonValueStr("did:web:video.example")),
            #("lxm", json.JsonValueStr("app.bsky.video.uploadVideo")),
            #("exp", json.JsonValueNum(1_700_000_000)),
          ]),
        ),
        #(
          "upload.input",
          json.JsonValueObj([#("$bytes", json.JsonValueStr(b64))]),
        ),
      ],
      fn(call) {
        case call.site_id {
          "login" ->
            goals.site_success(
              Some(
                json.JsonValueObj([
                  #("did", json.JsonValueStr("did:plc:alice")),
                  #("handle", json.JsonValueStr("alice.test")),
                  #("accessJwt", json.JsonValueStr("access-jwt")),
                  #("refreshJwt", json.JsonValueStr("refresh-jwt")),
                ]),
              ),
            )
          "service-auth" ->
            goals.site_success(
              Some(
                json.JsonValueObj([
                  #("token", json.JsonValueStr("service-token")),
                ]),
              ),
            )
          "upload" ->
            goals.site_success(
              Some(
                json.JsonValueObj([
                  #(
                    "jobStatus",
                    json.JsonValueObj([
                      #("jobId", json.JsonValueStr("job-42")),
                      #("did", json.JsonValueStr("did:plc:alice")),
                      #("state", json.JsonValueStr("JOB_STATE_CREATED")),
                    ]),
                  ),
                ]),
              ),
            )
          "status" -> {
            let assert Some(json.JsonValueObj(params)) = call.params
            let assert Ok(json.JsonValueStr("job-42")) =
              list.key_find(params, "jobId")
            goals.site_success(
              Some(
                json.JsonValueObj([
                  #(
                    "jobStatus",
                    json.JsonValueObj([
                      #("jobId", json.JsonValueStr("job-42")),
                      #("did", json.JsonValueStr("did:plc:alice")),
                      #("state", json.JsonValueStr("JOB_STATE_COMPLETED")),
                    ]),
                  ),
                ]),
              ),
            )
          }
          _ -> panic as "unexpected site"
        }
      },
    )
  let assert goals.GoalSuccess(Some(json.JsonValueObj(out)), _) = result
  let assert Ok(json.JsonValueStr("JOB_STATE_COMPLETED")) =
    list.key_find(out, "state")
}

pub fn invalid_input_and_declared_failure_goal_test() {
  let invalid =
    goals.execute_recipe(
      "profile.current.with-session",
      [#("selected-did", json.JsonValueStr("not-a-did"))],
      fn(_) { panic as "must not dispatch" },
    )
  let assert goals.GoalExecutionFailure("execution", _) = invalid

  let declared =
    goals.execute_recipe(
      "profile.current.with-login",
      [
        #(
          "login.input",
          json.JsonValueObj([
            #("identifier", json.JsonValueStr("alice.test")),
            #("password", json.JsonValueStr("secret")),
          ]),
        ),
      ],
      fn(_) {
        goals.site_error(
          "AccountTakedown",
          json.JsonValueObj([
            #("error", json.JsonValueStr("AccountTakedown")),
            #("message", json.JsonValueStr("taken down")),
          ]),
        )
      },
    )
  let assert goals.GoalDeclaredFailure(
    "login:error:AccountTakedown:error",
    Some(json.JsonValueObj(err)),
  ) = declared
  let assert Ok(json.JsonValueStr("AccountTakedown")) =
    list.key_find(err, "error")
}

pub fn catalog_resolution_rejects_invalid_refs_test() {
  let assert Ok(Nil) =
    goals.resolve_catalog_json(
      "{\"schema\":\"atproto-goal-catalog@3\",\"shared\":[{\"k\":1},{\"nested\":{\"$catalog_ref\":0}}],\"recipes\":[{\"item\":{\"$catalog_ref\":1}}]}",
    )
  let invalid = [
    "{\"schema\":\"atproto-goal-catalog@3\",\"shared\":[],\"recipes\":[{\"$catalog_ref\":0}]}",
    "{\"schema\":\"atproto-goal-catalog@3\",\"shared\":[{\"a\":1}],\"recipes\":[{\"$catalog_ref\":1}]}",
    "{\"schema\":\"atproto-goal-catalog@3\",\"shared\":[{\"a\":1}],\"recipes\":[{\"$catalog_ref\":-1}]}",
    "{\"schema\":\"atproto-goal-catalog@3\",\"shared\":[{\"$catalog_ref\":0}],\"recipes\":[]}",
    "{\"schema\":\"atproto-goal-catalog@3\",\"shared\":[{\"$catalog_ref\":1},{\"a\":1}],\"recipes\":[]}",
    "{\"schema\":\"atproto-goal-catalog@3\",\"shared\":[{\"a\":1}],\"recipes\":[{\"$catalog_ref\":0,\"extra\":1}]}",
    "{\"schema\":\"atproto-goal-catalog@1\",\"shared\":[],\"recipes\":[]}",
    "not-json",
  ]
  let assert True =
    list.all(invalid, fn(text) {
      case goals.resolve_catalog_json(text) {
        Error(_) -> True
        Ok(_) -> False
      }
    })
}

pub fn materialization_lookup_distinguishes_states_test() {
  let assert Ok(checked) = adapter.admitted_generation()
  let assert Ok(ctx) = lexicon.initialize(checked)
  let manifest = adapter.materialization_manifest()
  let assert 340 = list.length(manifest.public_types)
  let assert signatures.Materialized(_) =
    adapter.lookup_type(ctx, "app.bsky.actor.getProfile@/defs/main/parameters")
  let unmat_id =
    "app.bsky.actor.defs#bskyAppProgressGuide@/defs/bskyAppProgressGuide/properties/guide"
  let assert signatures.NotMaterialized(target_ref, scope_digest) =
    adapter.lookup_type(ctx, unmat_id)
  let assert True = target_ref == unmat_id
  let assert True = scope_digest == lexicon.materialized_scope_digest
  let assert signatures.UnknownTarget("com.example.nonexistent@/defs/missing") =
    adapter.lookup_type(ctx, "com.example.nonexistent@/defs/missing")
}
