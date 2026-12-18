import gleam/list
import gleam/result
import gleam/string
import gleam/option.{type Option, None, Some}
import neco_atproto/lexicon
import necoherence/exact_json as json
import necoherence/semantic_generation_values as values
import necoherence/semantic_signatures as signatures
import necoherence/semantic_types as types
import necoherence/semantic_validation as validation
import necoherence/semantic_generation_runtime as runtime

pub type TypeDescriptor { TypeDescriptor(type_id: String, kind: String, field_names: List(String), wire_tags: List(String), encoding: Option(String)) }
pub type SourceIdentity { SourceIdentity(repository: String, revision: String, path: String, content_digest: String) }
pub type Origin { Origin(source: SourceIdentity, locator: List(String)) }
@external(erlang, "adapter_ffi", "type_descriptor")
fn ffi_type_descriptor(type_id: String) -> Result(#(String, String, List(String), List(String), Result(String, Nil)), Nil)
@external(erlang, "adapter_ffi", "origins_for")
fn ffi_origins_for(type_id: String) -> List(#(#(String, String, String, String), List(String)))
pub fn type_descriptor(type_id: String) -> Option(TypeDescriptor) {
  case ffi_type_descriptor(type_id) {
    Ok(#(tid, kind, fields, tags, enc)) -> Some(TypeDescriptor(tid, kind, fields, tags, option.from_result(enc)))
    Error(_) -> None
  }
}
pub fn origins_for(type_id: String) -> List(Origin) {
  list.map(ffi_origins_for(type_id), fn(item) {
    let #(#(repo, rev, path, digest), locator) = item
    Origin(SourceIdentity(repo, rev, path, digest), locator)
  })
}
@external(erlang, "adapter_ffi", "adapter_json")
fn ffi_adapter_json() -> Result(String, String)
@external(erlang, "adapter_ffi", "metadata_json")
fn ffi_metadata_json() -> Result(String, String)
@external(erlang, "adapter_ffi", "non_codec_reason")
fn ffi_non_codec_reason(type_id: String) -> Result(String, Nil)
@external(erlang, "adapter_ffi", "definition_type_ids")
fn ffi_definition_type_ids(identity: String) -> List(String)

pub type Library { Library(value: json.JsonValue, metadata: json.JsonValue) }
pub fn initialize() -> Result(Library, signatures.Failure) {
  use raw_adapter <- result.try(result.map_error(ffi_adapter_json(), signatures.syntax))
  use raw_metadata <- result.try(result.map_error(ffi_metadata_json(), signatures.syntax))
  use value <- result.try(result.map_error(values.parse_wire(raw_adapter), signatures.Json))
  use metadata <- result.try(result.map_error(values.parse_wire(raw_metadata), signatures.Json))
  Ok(Library(value, metadata))
}
pub fn field(value: json.JsonValue, name: String) -> Result(json.JsonValue, signatures.Failure) { signatures.field(value, name) }
pub fn text(value: json.JsonValue, name: String) -> Result(String, signatures.Failure) {
  use item <- result.try(field(value, name))
  case item { json.JsonValueStr(value) -> Ok(value) _ -> Error(signatures.syntax("string field: " <> name)) }
}
pub fn items(value: json.JsonValue, name: String) -> Result(List(json.JsonValue), signatures.Failure) {
  use item <- result.try(field(value, name))
  case item { json.JsonValueArr(value) -> Ok(value) _ -> Error(signatures.syntax("array field: " <> name)) }
}
pub fn schema(library: Library) -> Result(String, signatures.Failure) { text(library.value, "schema") }
pub fn identity(library: Library) -> Result(String, signatures.Failure) { text(library.value, "identity") }
pub fn revision(library: Library) -> Result(String, signatures.Failure) { text(library.value, "revision") }
pub fn sources(library: Library) -> Result(List(json.JsonValue), signatures.Failure) { items(library.value, "sources") }
pub fn definitions(library: Library) -> Result(List(json.JsonValue), signatures.Failure) { items(library.value, "definitions") }
pub fn operations(library: Library) -> Result(List(json.JsonValue), signatures.Failure) { items(library.value, "operations") }
pub const refresh_auth_operations: List(String) = ["com.atproto.server.deleteSession", "com.atproto.server.refreshSession"]
pub fn subscriptions(library: Library) -> Result(List(json.JsonValue), signatures.Failure) { items(library.value, "subscriptions") }
pub fn permission_sets(library: Library) -> Result(List(json.JsonValue), signatures.Failure) { items(library.value, "permission_sets") }
pub fn external_catalog(library: Library) -> Result(json.JsonValue, signatures.Failure) { field(library.value, "external") }
pub fn unsupported_attributes(library: Library) -> Result(List(json.JsonValue), signatures.Failure) { items(library.value, "unsupported_attributes") }
pub fn semantic_issues(library: Library) -> Result(List(json.JsonValue), signatures.Failure) { items(library.value, "semantic_issues") }
pub fn constraints(library: Library) -> Result(List(json.JsonValue), signatures.Failure) { items(library.value, "constraints") }
pub fn groups(library: Library) -> Result(List(json.JsonValue), signatures.Failure) { items(library.metadata, "groups") }
pub fn annotations_for(library: Library, target: json.JsonValue) -> Result(List(json.JsonValue), signatures.Failure) {
  use annotations <- result.try(items(library.metadata, "annotations"))
  Ok(list.filter(annotations, fn(item) { field(item, "target") == Ok(target) }))
}
fn lookup(items: List(json.JsonValue), key: String, identity: String) -> Option(json.JsonValue) {
  case list.find(items, fn(item) { text(item, key) == Ok(identity) }) { Ok(item) -> Some(item) Error(_) -> None }
}
pub fn declaration(library: Library, identity: String) -> Result(Option(json.JsonValue), signatures.Failure) { result.map(definitions(library), fn(items) { lookup(items, "identity", identity) }) }
pub fn group(library: Library, identity: String) -> Result(Option(json.JsonValue), signatures.Failure) { result.map(groups(library), fn(items) { lookup(items, "id", identity) }) }
pub type Body { Body(type_id: String, encoding: Option(String)) }
fn body(value: json.JsonValue) -> Result(Body, signatures.Failure) {
  use type_id <- result.try(text(value, "type_id"))
  use encoding <- result.try(field(value, "encoding"))
  case encoding { json.JsonValueNull -> Ok(Body(type_id, None)) json.JsonValueStr(value) -> Ok(Body(type_id, Some(value))) _ -> Error(signatures.syntax("body encoding")) }
}
pub type AuthBasis { AuthBasis(status: String, owner: String, evidence: String, origins: List(json.JsonValue)) }
fn auth_basis(value: json.JsonValue) -> Result(AuthBasis, signatures.Failure) {
  use status <- result.try(text(value, "status"))
  use owner <- result.try(text(value, "owner"))
  use evidence <- result.try(text(value, "evidence"))
  use origins <- result.try(items(value, "origins"))
  Ok(AuthBasis(status, owner, evidence, origins))
}
pub type Operation { Operation(identity: String, kind: String, method: String, path: String, params: String, input: Body, output: Body, auth_basis: AuthBasis, declaration: json.JsonValue) }
fn operation_value(value: json.JsonValue) -> Result(Operation, signatures.Failure) {
  use identity <- result.try(text(value, "identity"))
  use kind <- result.try(text(value, "kind"))
  use method <- result.try(text(value, "method"))
  use path <- result.try(text(value, "path"))
  use params <- result.try(text(value, "params"))
  use input <- result.try(result.try(field(value, "input"), body))
  use output <- result.try(result.try(field(value, "output"), body))
  use auth <- result.try(result.try(field(value, "auth_basis"), auth_basis))
  Ok(Operation(identity, kind, method, path, params, input, output, auth, value))
}
pub fn operation(library: Library, identity: String) -> Result(Option(Operation), signatures.Failure) {
  use all <- result.try(operations(library))
  case lookup(all, "identity", identity) { None -> Ok(None) Some(value) -> result.map(operation_value(value), Some) }
}
pub type Subscription { Subscription(identity: String, params: String, message: Body, auth_basis: AuthBasis, declaration: json.JsonValue) }
pub fn subscription(library: Library, identity: String) -> Result(Option(Subscription), signatures.Failure) {
  use all <- result.try(subscriptions(library))
  case lookup(all, "identity", identity) {
    None -> Ok(None)
    Some(value) -> {
      use params <- result.try(text(value, "params"))
      use message <- result.try(result.try(field(value, "message"), body))
      use auth <- result.try(result.try(field(value, "auth_basis"), auth_basis))
      Ok(Some(Subscription(identity, params, message, auth, value)))
    }
  }
}
pub type PermissionInterpretation { PermissionInterpretation(status: String, reason: json.JsonValue, declaration: json.JsonValue, unknown: json.JsonValue, understood: json.JsonValue) }
fn permission(value: json.JsonValue) -> Result(PermissionInterpretation, signatures.Failure) {
  use status <- result.try(text(value, "status"))
  use reason <- result.try(field(value, "reason"))
  use declaration <- result.try(field(value, "declaration"))
  use unknown <- result.try(field(value, "unknown"))
  use understood <- result.try(field(value, "understood"))
  Ok(PermissionInterpretation(status, reason, declaration, unknown, understood))
}
pub type PermissionSet { PermissionSet(identity: String, marker_type: String, permissions: List(PermissionInterpretation)) }
pub fn permission_set(library: Library, identity: String) -> Result(Option(PermissionSet), signatures.Failure) {
  use all <- result.try(permission_sets(library))
  case lookup(all, "identity", identity) {
    None -> Ok(None)
    Some(value) -> {
      use marker <- result.try(text(value, "marker_type"))
      use permissions <- result.try(items(value, "permissions"))
      use permissions <- result.try(list.try_map(permissions, permission))
      Ok(Some(PermissionSet(identity, marker, permissions)))
    }
  }
}
fn graph_type_ref(context: lexicon.Context, type_id: String) -> Result(#(validation.PreparedGraph, types.TypeRef), lexicon.ValueFailure) {
  let graph = signatures.checked_graph(lexicon.checked_generation(context))
  case list.find(graph.nodes, fn(node) { node.reference.definition_name == type_id }) {
    Ok(node) -> Ok(#(validation.prepare(graph), node.reference))
    Error(_) -> {
      let reference = types.TypeRef(types.SourceRef("", "", "", "", "", None), type_id, [])
      Error(runtime.Constraint(validation.Unresolved([types.SemanticObligation(reference, [], types.UnresolvedTypeReason, types.occurrence(reference), graph.profile.reference)])))
    }
  }
}
fn decode_graph_json(type_id: String, context: lexicon.Context, wire: String) -> Result(DecodedValue, lexicon.ValueFailure) {
  use #(prep, reference) <- result.try(graph_type_ref(context, type_id))
  use raw <- result.try(result.map_error(values.parse_wire(wire), fn(failure) { runtime.Wire(reference, failure) }))
  use _ <- result.try(runtime.validate_value(prep, reference, raw))
  Ok(DecodedValue(type_id, GraphJson(raw)))
}
fn decode_graph_json_defaults(type_id: String, context: lexicon.Context, wire: String) -> Result(DecodedValue, lexicon.ValueFailure) {
  use #(prep, reference) <- result.try(graph_type_ref(context, type_id))
  use raw <- result.try(result.map_error(values.parse_wire(wire), fn(failure) { runtime.Wire(reference, failure) }))
  use defaulted <- result.try(result.map_error(validation.materialize_defaults(prep, reference, raw), runtime.Constraint))
  Ok(DecodedValue(type_id, GraphJson(validation.defaulted_value(defaulted))))
}
fn encode_graph_json(type_id: String, context: lexicon.Context, raw: json.JsonValue) -> Result(String, lexicon.ValueFailure) {
  use #(prep, reference) <- result.try(graph_type_ref(context, type_id))
  use _ <- result.try(runtime.validate_value(prep, reference, raw))
  result.map_error(values.encode_wire(raw), fn(failure) { runtime.Wire(reference, failure) })
}
pub opaque type DecodedValue { DecodedValue(type_id: String, value: NativeValue) }
type NativeValue {
  GraphJson(json.JsonValue)
  C0(lexicon.AppBskyActorDefsAdultContentPrefDefsAdultContentPref)
  C1(lexicon.AppBskyActorDefsBskyAppProgressGuideDefsBskyAppProgressGuide)
  C2(lexicon.AppBskyActorDefsBskyAppStatePrefDefsBskyAppStatePref)
  C3(lexicon.AppBskyActorDefsContentLabelPrefDefsContentLabelPref)
  C4(lexicon.AppBskyActorDefsDeclaredAgePrefDefsDeclaredAgePref)
  C5(lexicon.AppBskyActorDefsFeedViewPrefDefsFeedViewPref)
  C6(lexicon.AppBskyActorDefsHiddenPostsPrefDefsHiddenPostsPref)
  C7(lexicon.AppBskyActorDefsInterestsPrefDefsInterestsPref)
  C8(lexicon.AppBskyActorDefsKnownFollowersDefsKnownFollowers)
  C9(lexicon.AppBskyActorDefsLabelerPrefItemDefsLabelerPrefItem)
  C10(lexicon.AppBskyActorDefsLabelersPrefDefsLabelersPref)
  C11(lexicon.AppBskyActorDefsLiveEventPreferencesDefsLiveEventPreferences)
  C12(lexicon.AppBskyActorDefsMutedWordDefsMutedWord)
  C13(lexicon.AppBskyActorDefsMutedWordTargetDefsMutedWordTarget)
  C14(lexicon.AppBskyActorDefsMutedWordsPrefDefsMutedWordsPref)
  C15(lexicon.AppBskyActorDefsNuxDefsNux)
  C16(lexicon.AppBskyActorDefsPersonalDetailsPrefDefsPersonalDetailsPref)
  C17(lexicon.AppBskyActorDefsPostInteractionSettingsPrefDefsPostInteractionSettingsPref)
  C18(lexicon.AppBskyActorDefsPreferencesDefsPreferences)
  C19(lexicon.AppBskyActorDefsProfileAssociatedDefsProfileAssociated)
  C20(lexicon.AppBskyActorDefsProfileAssociatedActivitySubscriptionDefsProfileAssociatedActivitySubscription)
  C21(lexicon.AppBskyActorDefsProfileAssociatedChatDefsProfileAssociatedChat)
  C22(lexicon.AppBskyActorDefsProfileAssociatedGermDefsProfileAssociatedGerm)
  C23(lexicon.AppBskyActorDefsProfileViewDefsProfileView)
  C24(lexicon.AppBskyActorDefsProfileViewBasicDefsProfileViewBasic)
  C25(lexicon.AppBskyActorDefsProfileViewDetailedDefsProfileViewDetailed)
  C26(lexicon.AppBskyActorDefsSavedFeedDefsSavedFeed)
  C27(lexicon.AppBskyActorDefsSavedFeedsPrefDefsSavedFeedsPref)
  C28(lexicon.AppBskyActorDefsSavedFeedsPrefV2DefsSavedFeedsPrefV2)
  C29(lexicon.AppBskyActorDefsStatusViewDefsStatusView)
  C30(lexicon.AppBskyActorDefsThreadViewPrefDefsThreadViewPref)
  C31(lexicon.AppBskyActorDefsVerificationPrefsDefsVerificationPrefs)
  C32(lexicon.AppBskyActorDefsVerificationStateDefsVerificationState)
  C33(lexicon.AppBskyActorDefsVerificationViewDefsVerificationView)
  C34(lexicon.AppBskyActorDefsViewerStateDefsViewerState)
  C35(lexicon.AppBskyActorGetPreferencesDefsMainInput)
  C36(lexicon.AppBskyActorGetPreferencesDefsMainOutputSchema)
  C37(lexicon.AppBskyActorGetPreferencesDefsMainParameters)
  C38(lexicon.AppBskyActorGetProfileDefsMainInput)
  C39(lexicon.AppBskyActorGetProfileDefsMainOutputSchema)
  C40(lexicon.AppBskyActorGetProfileDefsMainParameters)
  C41(lexicon.AppBskyActorGetProfilesDefsMainInput)
  C42(lexicon.AppBskyActorGetProfilesDefsMainOutputSchema)
  C43(lexicon.AppBskyActorGetProfilesDefsMainParameters)
  C44(lexicon.AppBskyActorGetSuggestionsDefsMainInput)
  C45(lexicon.AppBskyActorGetSuggestionsDefsMainOutputSchema)
  C46(lexicon.AppBskyActorGetSuggestionsDefsMainParameters)
  C47(lexicon.AppBskyActorPutPreferencesDefsMainInputSchema)
  C48(lexicon.AppBskyActorPutPreferencesDefsMainOutput)
  C49(lexicon.AppBskyActorPutPreferencesDefsMainParameters)
  C50(lexicon.AppBskyActorSearchActorsDefsMainInput)
  C51(lexicon.AppBskyActorSearchActorsDefsMainOutputSchema)
  C52(lexicon.AppBskyActorSearchActorsDefsMainParameters)
  C53(lexicon.AppBskyActorSearchActorsTypeaheadDefsMainInput)
  C54(lexicon.AppBskyActorSearchActorsTypeaheadDefsMainOutputSchema)
  C55(lexicon.AppBskyActorSearchActorsTypeaheadDefsMainParameters)
  C56(lexicon.AppBskyBookmarkCreateBookmarkDefsMainInputSchema)
  C57(lexicon.AppBskyBookmarkCreateBookmarkDefsMainOutput)
  C58(lexicon.AppBskyBookmarkCreateBookmarkDefsMainParameters)
  C59(lexicon.AppBskyBookmarkDefsBookmarkDefsBookmark)
  C60(lexicon.AppBskyBookmarkDefsBookmarkViewDefsBookmarkView)
  C61(lexicon.AppBskyBookmarkDeleteBookmarkDefsMainInputSchema)
  C62(lexicon.AppBskyBookmarkDeleteBookmarkDefsMainOutput)
  C63(lexicon.AppBskyBookmarkDeleteBookmarkDefsMainParameters)
  C64(lexicon.AppBskyBookmarkGetBookmarksDefsMainInput)
  C65(lexicon.AppBskyBookmarkGetBookmarksDefsMainOutputSchema)
  C66(lexicon.AppBskyBookmarkGetBookmarksDefsMainParameters)
  C67(lexicon.AppBskyEmbedDefsAspectRatioDefsAspectRatio)
  C68(lexicon.AppBskyEmbedExternalColorRGBDefsColorRGB)
  C69(lexicon.AppBskyEmbedExternalExternalDefsExternal)
  C70(lexicon.AppBskyEmbedExternalViewDefsView)
  C71(lexicon.AppBskyEmbedExternalViewExternalDefsViewExternal)
  C72(lexicon.AppBskyEmbedExternalViewExternalSourceDefsViewExternalSource)
  C73(lexicon.AppBskyEmbedExternalViewExternalSourceThemeDefsViewExternalSourceTheme)
  C74(lexicon.AppBskyEmbedExternalDefsMain)
  C75(lexicon.AppBskyEmbedGalleryImageDefsImage)
  C76(lexicon.AppBskyEmbedGalleryViewDefsView)
  C77(lexicon.AppBskyEmbedGalleryViewImageDefsViewImage)
  C78(lexicon.AppBskyEmbedGalleryDefsMain)
  C79(lexicon.AppBskyEmbedImagesImageDefsImage)
  C80(lexicon.AppBskyEmbedImagesViewDefsView)
  C81(lexicon.AppBskyEmbedImagesViewImageDefsViewImage)
  C82(lexicon.AppBskyEmbedImagesDefsMain)
  C83(lexicon.AppBskyEmbedRecordViewDefsView)
  C84(lexicon.AppBskyEmbedRecordViewBlockedDefsViewBlocked)
  C85(lexicon.AppBskyEmbedRecordViewDetachedDefsViewDetached)
  C86(lexicon.AppBskyEmbedRecordViewNotFoundDefsViewNotFound)
  C87(lexicon.AppBskyEmbedRecordViewRecordDefsViewRecord)
  C88(lexicon.AppBskyEmbedRecordDefsMain)
  C89(lexicon.AppBskyEmbedRecordWithMediaViewDefsView)
  C90(lexicon.AppBskyEmbedRecordWithMediaDefsMain)
  C91(lexicon.AppBskyEmbedVideoCaptionDefsCaption)
  C92(lexicon.AppBskyEmbedVideoViewDefsView)
  C93(lexicon.AppBskyEmbedVideoDefsMain)
  C94(lexicon.AppBskyFeedDefsBlockedAuthorDefsBlockedAuthor)
  C95(lexicon.AppBskyFeedDefsBlockedPostDefsBlockedPost)
  C96(lexicon.AppBskyFeedDefsFeedViewPostDefsFeedViewPost)
  C97(lexicon.AppBskyFeedDefsGeneratorViewDefsGeneratorView)
  C98(lexicon.AppBskyFeedDefsGeneratorViewerStateDefsGeneratorViewerState)
  C99(lexicon.AppBskyFeedDefsInteractionDefsInteraction)
  C100(lexicon.AppBskyFeedDefsKnownLikersDefsKnownLikers)
  C101(lexicon.AppBskyFeedDefsNotFoundPostDefsNotFoundPost)
  C102(lexicon.AppBskyFeedDefsPostViewDefsPostView)
  C103(lexicon.AppBskyFeedDefsReasonPinDefsReasonPin)
  C104(lexicon.AppBskyFeedDefsReasonRepostDefsReasonRepost)
  C105(lexicon.AppBskyFeedDefsReplyRefDefsReplyRef)
  C106(lexicon.AppBskyFeedDefsSkeletonFeedPostDefsSkeletonFeedPost)
  C107(lexicon.AppBskyFeedDefsSkeletonReasonPinDefsSkeletonReasonPin)
  C108(lexicon.AppBskyFeedDefsSkeletonReasonRepostDefsSkeletonReasonRepost)
  C109(lexicon.AppBskyFeedDefsThreadContextDefsThreadContext)
  C110(lexicon.AppBskyFeedDefsThreadViewPostDefsThreadViewPost)
  C111(lexicon.AppBskyFeedDefsThreadgateViewDefsThreadgateView)
  C112(lexicon.AppBskyFeedDefsViewerStateDefsViewerState)
  C113(lexicon.AppBskyFeedGetAuthorFeedDefsMainInput)
  C114(lexicon.AppBskyFeedGetAuthorFeedDefsMainOutputSchema)
  C115(lexicon.AppBskyFeedGetAuthorFeedDefsMainParameters)
  C116(lexicon.AppBskyFeedGetFeedDefsMainInput)
  C117(lexicon.AppBskyFeedGetFeedDefsMainOutputSchema)
  C118(lexicon.AppBskyFeedGetFeedDefsMainParameters)
  C119(lexicon.AppBskyFeedGetFeedGeneratorDefsMainInput)
  C120(lexicon.AppBskyFeedGetFeedGeneratorDefsMainOutputSchema)
  C121(lexicon.AppBskyFeedGetFeedGeneratorDefsMainParameters)
  C122(lexicon.AppBskyFeedGetFeedGeneratorsDefsMainInput)
  C123(lexicon.AppBskyFeedGetFeedGeneratorsDefsMainOutputSchema)
  C124(lexicon.AppBskyFeedGetFeedGeneratorsDefsMainParameters)
  C125(lexicon.AppBskyFeedGetLikesLikeDefsLike)
  C126(lexicon.AppBskyFeedGetLikesDefsMainInput)
  C127(lexicon.AppBskyFeedGetLikesDefsMainOutputSchema)
  C128(lexicon.AppBskyFeedGetLikesDefsMainParameters)
  C129(lexicon.AppBskyFeedGetListFeedDefsMainInput)
  C130(lexicon.AppBskyFeedGetListFeedDefsMainOutputSchema)
  C131(lexicon.AppBskyFeedGetListFeedDefsMainParameters)
  C132(lexicon.AppBskyFeedGetPostThreadDefsMainInput)
  C133(lexicon.AppBskyFeedGetPostThreadDefsMainOutputSchema)
  C134(lexicon.AppBskyFeedGetPostThreadDefsMainParameters)
  C135(lexicon.AppBskyFeedGetPostsDefsMainInput)
  C136(lexicon.AppBskyFeedGetPostsDefsMainOutputSchema)
  C137(lexicon.AppBskyFeedGetPostsDefsMainParameters)
  C138(lexicon.AppBskyFeedGetQuotesDefsMainInput)
  C139(lexicon.AppBskyFeedGetQuotesDefsMainOutputSchema)
  C140(lexicon.AppBskyFeedGetQuotesDefsMainParameters)
  C141(lexicon.AppBskyFeedGetRepostedByDefsMainInput)
  C142(lexicon.AppBskyFeedGetRepostedByDefsMainOutputSchema)
  C143(lexicon.AppBskyFeedGetRepostedByDefsMainParameters)
  C144(lexicon.AppBskyFeedGetSuggestedFeedsDefsMainInput)
  C145(lexicon.AppBskyFeedGetSuggestedFeedsDefsMainOutputSchema)
  C146(lexicon.AppBskyFeedGetSuggestedFeedsDefsMainParameters)
  C147(lexicon.AppBskyFeedGetTimelineDefsMainInput)
  C148(lexicon.AppBskyFeedGetTimelineDefsMainOutputSchema)
  C149(lexicon.AppBskyFeedGetTimelineDefsMainParameters)
  C150(lexicon.AppBskyFeedPostEntityDefsEntity)
  C151(lexicon.AppBskyFeedPostReplyRefDefsReplyRef)
  C152(lexicon.AppBskyFeedPostTextSliceDefsTextSlice)
  C153(lexicon.AppBskyFeedPostDefsMain)
  C154(lexicon.AppBskyFeedPostgateDisableRuleDefsDisableRule)
  C155(lexicon.AppBskyFeedPostgateDefsMain)
  C156(lexicon.AppBskyFeedSearchPostsDefsMainInput)
  C157(lexicon.AppBskyFeedSearchPostsDefsMainOutputSchema)
  C158(lexicon.AppBskyFeedSearchPostsDefsMainParameters)
  C159(lexicon.AppBskyFeedSendInteractionsDefsMainInputSchema)
  C160(lexicon.AppBskyFeedSendInteractionsDefsMainOutputSchema)
  C161(lexicon.AppBskyFeedSendInteractionsDefsMainParameters)
  C162(lexicon.AppBskyFeedThreadgateFollowerRuleDefsFollowerRule)
  C163(lexicon.AppBskyFeedThreadgateFollowingRuleDefsFollowingRule)
  C164(lexicon.AppBskyFeedThreadgateListRuleDefsListRule)
  C165(lexicon.AppBskyFeedThreadgateMentionRuleDefsMentionRule)
  C166(lexicon.AppBskyFeedThreadgateDefsMain)
  C167(lexicon.AppBskyGraphBlockDefsMain)
  C168(lexicon.AppBskyGraphDefsListItemViewDefsListItemView)
  C169(lexicon.AppBskyGraphDefsListPurposeDefsListPurpose)
  C170(lexicon.AppBskyGraphDefsListViewDefsListView)
  C171(lexicon.AppBskyGraphDefsListViewBasicDefsListViewBasic)
  C172(lexicon.AppBskyGraphDefsListViewerStateDefsListViewerState)
  C173(lexicon.AppBskyGraphDefsNotFoundActorDefsNotFoundActor)
  C174(lexicon.AppBskyGraphDefsRelationshipDefsRelationship)
  C175(lexicon.AppBskyGraphDefsStarterPackViewDefsStarterPackView)
  C176(lexicon.AppBskyGraphDefsStarterPackViewBasicDefsStarterPackViewBasic)
  C177(lexicon.AppBskyGraphFollowDefsMain)
  C178(lexicon.AppBskyGraphGetBlocksDefsMainInput)
  C179(lexicon.AppBskyGraphGetBlocksDefsMainOutputSchema)
  C180(lexicon.AppBskyGraphGetBlocksDefsMainParameters)
  C181(lexicon.AppBskyGraphGetFollowersDefsMainInput)
  C182(lexicon.AppBskyGraphGetFollowersDefsMainOutputSchema)
  C183(lexicon.AppBskyGraphGetFollowersDefsMainParameters)
  C184(lexicon.AppBskyGraphGetFollowsDefsMainInput)
  C185(lexicon.AppBskyGraphGetFollowsDefsMainOutputSchema)
  C186(lexicon.AppBskyGraphGetFollowsDefsMainParameters)
  C187(lexicon.AppBskyGraphGetKnownFollowersDefsMainInput)
  C188(lexicon.AppBskyGraphGetKnownFollowersDefsMainOutputSchema)
  C189(lexicon.AppBskyGraphGetKnownFollowersDefsMainParameters)
  C190(lexicon.AppBskyGraphGetListDefsMainInput)
  C191(lexicon.AppBskyGraphGetListDefsMainOutputSchema)
  C192(lexicon.AppBskyGraphGetListDefsMainParameters)
  C193(lexicon.AppBskyGraphGetListsDefsMainInput)
  C194(lexicon.AppBskyGraphGetListsDefsMainOutputSchema)
  C195(lexicon.AppBskyGraphGetListsDefsMainParameters)
  C196(lexicon.AppBskyGraphGetMutesDefsMainInput)
  C197(lexicon.AppBskyGraphGetMutesDefsMainOutputSchema)
  C198(lexicon.AppBskyGraphGetMutesDefsMainParameters)
  C199(lexicon.AppBskyGraphGetRelationshipsDefsMainInput)
  C200(lexicon.AppBskyGraphGetRelationshipsDefsMainOutputSchema)
  C201(lexicon.AppBskyGraphGetRelationshipsDefsMainParameters)
  C202(lexicon.AppBskyGraphGetStarterPackDefsMainInput)
  C203(lexicon.AppBskyGraphGetStarterPackDefsMainOutputSchema)
  C204(lexicon.AppBskyGraphGetStarterPackDefsMainParameters)
  C205(lexicon.AppBskyGraphGetStarterPacksDefsMainInput)
  C206(lexicon.AppBskyGraphGetStarterPacksDefsMainOutputSchema)
  C207(lexicon.AppBskyGraphGetStarterPacksDefsMainParameters)
  C208(lexicon.AppBskyGraphMuteActorDefsMainInputSchema)
  C209(lexicon.AppBskyGraphMuteActorDefsMainOutput)
  C210(lexicon.AppBskyGraphMuteActorDefsMainParameters)
  C211(lexicon.AppBskyGraphUnmuteActorDefsMainInputSchema)
  C212(lexicon.AppBskyGraphUnmuteActorDefsMainOutput)
  C213(lexicon.AppBskyGraphUnmuteActorDefsMainParameters)
  C214(lexicon.AppBskyLabelerDefsLabelerPoliciesDefsLabelerPolicies)
  C215(lexicon.AppBskyLabelerDefsLabelerViewDefsLabelerView)
  C216(lexicon.AppBskyLabelerDefsLabelerViewDetailedDefsLabelerViewDetailed)
  C217(lexicon.AppBskyLabelerDefsLabelerViewerStateDefsLabelerViewerState)
  C218(lexicon.AppBskyNotificationDefsActivitySubscriptionDefsActivitySubscription)
  C219(lexicon.AppBskyNotificationDefsChatPreferenceDefsChatPreference)
  C220(lexicon.AppBskyNotificationDefsFilterablePreferenceDefsFilterablePreference)
  C221(lexicon.AppBskyNotificationDefsPreferenceDefsPreference)
  C222(lexicon.AppBskyNotificationDefsPreferencesDefsPreferences)
  C223(lexicon.AppBskyNotificationDefsRecordDeletedDefsRecordDeleted)
  C224(lexicon.AppBskyNotificationDefsSubjectActivitySubscriptionDefsSubjectActivitySubscription)
  C225(lexicon.AppBskyNotificationGetUnreadCountDefsMainInput)
  C226(lexicon.AppBskyNotificationGetUnreadCountDefsMainOutputSchema)
  C227(lexicon.AppBskyNotificationGetUnreadCountDefsMainParameters)
  C228(lexicon.AppBskyNotificationListNotificationsNotificationDefsNotification)
  C229(lexicon.AppBskyNotificationListNotificationsDefsMainInput)
  C230(lexicon.AppBskyNotificationListNotificationsDefsMainOutputSchema)
  C231(lexicon.AppBskyNotificationListNotificationsDefsMainParameters)
  C232(lexicon.AppBskyNotificationRegisterPushDefsMainInputSchema)
  C233(lexicon.AppBskyNotificationRegisterPushDefsMainOutput)
  C234(lexicon.AppBskyNotificationRegisterPushDefsMainParameters)
  C235(lexicon.AppBskyNotificationUpdateSeenDefsMainInputSchema)
  C236(lexicon.AppBskyNotificationUpdateSeenDefsMainOutput)
  C237(lexicon.AppBskyNotificationUpdateSeenDefsMainParameters)
  C238(lexicon.AppBskyRichtextFacetByteSliceDefsByteSlice)
  C239(lexicon.AppBskyRichtextFacetLinkDefsLink)
  C240(lexicon.AppBskyRichtextFacetMentionDefsMention)
  C241(lexicon.AppBskyRichtextFacetTagDefsTag)
  C242(lexicon.AppBskyRichtextFacetDefsMain)
  C243(lexicon.AppBskyVideoDefsJobStatusDefsJobStatus)
  C244(lexicon.AppBskyVideoGetJobStatusDefsMainInput)
  C245(lexicon.AppBskyVideoGetJobStatusDefsMainOutputSchema)
  C246(lexicon.AppBskyVideoGetJobStatusDefsMainParameters)
  C247(lexicon.AppBskyVideoGetUploadLimitsDefsMainInput)
  C248(lexicon.AppBskyVideoGetUploadLimitsDefsMainOutputSchema)
  C249(lexicon.AppBskyVideoGetUploadLimitsDefsMainParameters)
  C250(lexicon.AppBskyVideoUploadVideoDefsMainInput)
  C251(lexicon.AppBskyVideoUploadVideoDefsMainOutputSchema)
  C252(lexicon.AppBskyVideoUploadVideoDefsMainParameters)
  C253(lexicon.ComAtprotoIdentityResolveHandleDefsMainInput)
  C254(lexicon.ComAtprotoIdentityResolveHandleDefsMainOutputSchema)
  C255(lexicon.ComAtprotoIdentityResolveHandleDefsMainParameters)
  C256(lexicon.ComAtprotoLabelDefsLabelDefsLabel)
  C257(lexicon.ComAtprotoLabelDefsLabelValueDefsLabelValue)
  C258(lexicon.ComAtprotoLabelDefsLabelValueDefinitionDefsLabelValueDefinition)
  C259(lexicon.ComAtprotoLabelDefsLabelValueDefinitionStringsDefsLabelValueDefinitionStrings)
  C260(lexicon.ComAtprotoLabelDefsSelfLabelDefsSelfLabel)
  C261(lexicon.ComAtprotoLabelDefsSelfLabelsDefsSelfLabels)
  C262(lexicon.ComAtprotoModerationDefsReasonTypeDefsReasonType)
  C263(lexicon.ComAtprotoModerationDefsSubjectTypeDefsSubjectType)
  C264(lexicon.ComAtprotoRepoApplyWritesCreateDefsCreate)
  C265(lexicon.ComAtprotoRepoApplyWritesCreateResultDefsCreateResult)
  C266(lexicon.ComAtprotoRepoApplyWritesDeleteDefsDelete)
  C267(lexicon.ComAtprotoRepoApplyWritesDeleteResultDefsDeleteResult)
  C268(lexicon.ComAtprotoRepoApplyWritesUpdateDefsUpdate)
  C269(lexicon.ComAtprotoRepoApplyWritesUpdateResultDefsUpdateResult)
  C270(lexicon.ComAtprotoRepoApplyWritesDefsMainInputSchema)
  C271(lexicon.ComAtprotoRepoApplyWritesDefsMainOutputSchema)
  C272(lexicon.ComAtprotoRepoApplyWritesDefsMainParameters)
  C273(lexicon.ComAtprotoRepoCreateRecordDefsMainInputSchema)
  C274(lexicon.ComAtprotoRepoCreateRecordDefsMainOutputSchema)
  C275(lexicon.ComAtprotoRepoCreateRecordDefsMainParameters)
  C276(lexicon.ComAtprotoRepoDefsCommitMetaDefsCommitMeta)
  C277(lexicon.ComAtprotoRepoDeleteRecordDefsMainInputSchema)
  C278(lexicon.ComAtprotoRepoDeleteRecordDefsMainOutputSchema)
  C279(lexicon.ComAtprotoRepoDeleteRecordDefsMainParameters)
  C280(lexicon.ComAtprotoRepoDescribeRepoDefsMainInput)
  C281(lexicon.ComAtprotoRepoDescribeRepoDefsMainOutputSchema)
  C282(lexicon.ComAtprotoRepoDescribeRepoDefsMainParameters)
  C283(lexicon.ComAtprotoRepoGetRecordDefsMainInput)
  C284(lexicon.ComAtprotoRepoGetRecordDefsMainOutputSchema)
  C285(lexicon.ComAtprotoRepoGetRecordDefsMainParameters)
  C286(lexicon.ComAtprotoRepoImportRepoDefsMainInput)
  C287(lexicon.ComAtprotoRepoImportRepoDefsMainOutput)
  C288(lexicon.ComAtprotoRepoImportRepoDefsMainParameters)
  C289(lexicon.ComAtprotoRepoListRecordsRecordDefsRecord)
  C290(lexicon.ComAtprotoRepoListRecordsDefsMainInput)
  C291(lexicon.ComAtprotoRepoListRecordsDefsMainOutputSchema)
  C292(lexicon.ComAtprotoRepoListRecordsDefsMainParameters)
  C293(lexicon.ComAtprotoRepoPutRecordDefsMainInputSchema)
  C294(lexicon.ComAtprotoRepoPutRecordDefsMainOutputSchema)
  C295(lexicon.ComAtprotoRepoPutRecordDefsMainParameters)
  C296(lexicon.ComAtprotoRepoStrongRefDefsMain)
  C297(lexicon.ComAtprotoRepoUploadBlobDefsMainInput)
  C298(lexicon.ComAtprotoRepoUploadBlobDefsMainOutputSchema)
  C299(lexicon.ComAtprotoRepoUploadBlobDefsMainParameters)
  C300(lexicon.ComAtprotoServerCreateAccountDefsMainInputSchema)
  C301(lexicon.ComAtprotoServerCreateAccountDefsMainOutputSchema)
  C302(lexicon.ComAtprotoServerCreateAccountDefsMainParameters)
  C303(lexicon.ComAtprotoServerCreateSessionDefsMainInputSchema)
  C304(lexicon.ComAtprotoServerCreateSessionDefsMainOutputSchema)
  C305(lexicon.ComAtprotoServerCreateSessionDefsMainParameters)
  C306(lexicon.ComAtprotoServerDeleteSessionDefsMainInput)
  C307(lexicon.ComAtprotoServerDeleteSessionDefsMainOutput)
  C308(lexicon.ComAtprotoServerDeleteSessionDefsMainParameters)
  C309(lexicon.ComAtprotoServerDescribeServerContactDefsContact)
  C310(lexicon.ComAtprotoServerDescribeServerLinksDefsLinks)
  C311(lexicon.ComAtprotoServerDescribeServerDefsMainInput)
  C312(lexicon.ComAtprotoServerDescribeServerDefsMainOutputSchema)
  C313(lexicon.ComAtprotoServerDescribeServerDefsMainParameters)
  C314(lexicon.ComAtprotoServerGetServiceAuthDefsMainInput)
  C315(lexicon.ComAtprotoServerGetServiceAuthDefsMainOutputSchema)
  C316(lexicon.ComAtprotoServerGetServiceAuthDefsMainParameters)
  C317(lexicon.ComAtprotoServerGetSessionDefsMainInput)
  C318(lexicon.ComAtprotoServerGetSessionDefsMainOutputSchema)
  C319(lexicon.ComAtprotoServerGetSessionDefsMainParameters)
  C320(lexicon.ComAtprotoServerRefreshSessionDefsMainInput)
  C321(lexicon.ComAtprotoServerRefreshSessionDefsMainOutputSchema)
  C322(lexicon.ComAtprotoServerRefreshSessionDefsMainParameters)
  C323(lexicon.ComAtprotoSyncGetBlobDefsMainInput)
  C324(lexicon.ComAtprotoSyncGetBlobDefsMainOutput)
  C325(lexicon.ComAtprotoSyncGetBlobDefsMainParameters)
  C326(lexicon.ComAtprotoSyncGetRecordDefsMainInput)
  C327(lexicon.ComAtprotoSyncGetRecordDefsMainOutput)
  C328(lexicon.ComAtprotoSyncGetRecordDefsMainParameters)
  C329(lexicon.ComAtprotoSyncGetRepoDefsMainInput)
  C330(lexicon.ComAtprotoSyncGetRepoDefsMainOutput)
  C331(lexicon.ComAtprotoSyncGetRepoDefsMainParameters)
  C332(lexicon.ComAtprotoSyncSubscribeReposAccountDefsAccount)
  C333(lexicon.ComAtprotoSyncSubscribeReposCommitDefsCommit)
  C334(lexicon.ComAtprotoSyncSubscribeReposIdentityDefsIdentity)
  C335(lexicon.ComAtprotoSyncSubscribeReposInfoDefsInfo)
  C336(lexicon.ComAtprotoSyncSubscribeReposRepoOpDefsRepoOp)
  C337(lexicon.ComAtprotoSyncSubscribeReposSyncDefsSync)
  C338(lexicon.ComAtprotoSyncSubscribeReposDefsMainMessageSchema)
  C339(lexicon.NecoAtprotoXrpcErrorBodyDefsErrorBody)
}
pub opaque type Codec { Codec(type_id: String, descriptor: TypeDescriptor, decode: fn(lexicon.Context, String) -> Result(DecodedValue, lexicon.ValueFailure), decode_with_defaults: fn(lexicon.Context, String) -> Result(DecodedValue, lexicon.ValueFailure)) }
pub type CodecLookup { ValueCodec(Codec) NonCodec(reason: String) UnknownType }
pub fn codec(type_id: String) -> CodecLookup {
  case ffi_non_codec_reason(type_id) {
    Ok(reason) -> NonCodec(reason)
    Error(_) -> case type_descriptor(type_id) {
      None -> UnknownType
      Some(descriptor) -> case type_id {
        "app.bsky.actor.defs#adultContentPref@/defs/adultContentPref" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactordefsadultcontentprefdefsadultcontentpref(context, wire), fn(value) { DecodedValue(type_id, C0(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactordefsadultcontentprefdefsadultcontentpref(context, wire), fn(value) { DecodedValue(type_id, C0(value)) }) }))
        "app.bsky.actor.defs#bskyAppProgressGuide@/defs/bskyAppProgressGuide" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactordefsbskyappprogressguidedefsbskyappprogressguide(context, wire), fn(value) { DecodedValue(type_id, C1(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactordefsbskyappprogressguidedefsbskyappprogressguide(context, wire), fn(value) { DecodedValue(type_id, C1(value)) }) }))
        "app.bsky.actor.defs#bskyAppStatePref@/defs/bskyAppStatePref" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactordefsbskyappstateprefdefsbskyappstatepref(context, wire), fn(value) { DecodedValue(type_id, C2(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactordefsbskyappstateprefdefsbskyappstatepref(context, wire), fn(value) { DecodedValue(type_id, C2(value)) }) }))
        "app.bsky.actor.defs#contentLabelPref@/defs/contentLabelPref" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactordefscontentlabelprefdefscontentlabelpref(context, wire), fn(value) { DecodedValue(type_id, C3(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactordefscontentlabelprefdefscontentlabelpref(context, wire), fn(value) { DecodedValue(type_id, C3(value)) }) }))
        "app.bsky.actor.defs#declaredAgePref@/defs/declaredAgePref" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactordefsdeclaredageprefdefsdeclaredagepref(context, wire), fn(value) { DecodedValue(type_id, C4(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactordefsdeclaredageprefdefsdeclaredagepref(context, wire), fn(value) { DecodedValue(type_id, C4(value)) }) }))
        "app.bsky.actor.defs#feedViewPref@/defs/feedViewPref" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactordefsfeedviewprefdefsfeedviewpref(context, wire), fn(value) { DecodedValue(type_id, C5(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactordefsfeedviewprefdefsfeedviewpref(context, wire), fn(value) { DecodedValue(type_id, C5(value)) }) }))
        "app.bsky.actor.defs#hiddenPostsPref@/defs/hiddenPostsPref" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactordefshiddenpostsprefdefshiddenpostspref(context, wire), fn(value) { DecodedValue(type_id, C6(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactordefshiddenpostsprefdefshiddenpostspref(context, wire), fn(value) { DecodedValue(type_id, C6(value)) }) }))
        "app.bsky.actor.defs#interestsPref@/defs/interestsPref" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactordefsinterestsprefdefsinterestspref(context, wire), fn(value) { DecodedValue(type_id, C7(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactordefsinterestsprefdefsinterestspref(context, wire), fn(value) { DecodedValue(type_id, C7(value)) }) }))
        "app.bsky.actor.defs#knownFollowers@/defs/knownFollowers" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactordefsknownfollowersdefsknownfollowers(context, wire), fn(value) { DecodedValue(type_id, C8(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactordefsknownfollowersdefsknownfollowers(context, wire), fn(value) { DecodedValue(type_id, C8(value)) }) }))
        "app.bsky.actor.defs#labelerPrefItem@/defs/labelerPrefItem" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactordefslabelerprefitemdefslabelerprefitem(context, wire), fn(value) { DecodedValue(type_id, C9(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactordefslabelerprefitemdefslabelerprefitem(context, wire), fn(value) { DecodedValue(type_id, C9(value)) }) }))
        "app.bsky.actor.defs#labelersPref@/defs/labelersPref" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactordefslabelersprefdefslabelerspref(context, wire), fn(value) { DecodedValue(type_id, C10(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactordefslabelersprefdefslabelerspref(context, wire), fn(value) { DecodedValue(type_id, C10(value)) }) }))
        "app.bsky.actor.defs#liveEventPreferences@/defs/liveEventPreferences" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactordefsliveeventpreferencesdefsliveeventpreferences(context, wire), fn(value) { DecodedValue(type_id, C11(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactordefsliveeventpreferencesdefsliveeventpreferences(context, wire), fn(value) { DecodedValue(type_id, C11(value)) }) }))
        "app.bsky.actor.defs#mutedWord@/defs/mutedWord" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactordefsmutedworddefsmutedword(context, wire), fn(value) { DecodedValue(type_id, C12(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactordefsmutedworddefsmutedword(context, wire), fn(value) { DecodedValue(type_id, C12(value)) }) }))
        "app.bsky.actor.defs#mutedWordTarget@/defs/mutedWordTarget" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactordefsmutedwordtargetdefsmutedwordtarget(context, wire), fn(value) { DecodedValue(type_id, C13(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactordefsmutedwordtargetdefsmutedwordtarget(context, wire), fn(value) { DecodedValue(type_id, C13(value)) }) }))
        "app.bsky.actor.defs#mutedWordsPref@/defs/mutedWordsPref" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactordefsmutedwordsprefdefsmutedwordspref(context, wire), fn(value) { DecodedValue(type_id, C14(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactordefsmutedwordsprefdefsmutedwordspref(context, wire), fn(value) { DecodedValue(type_id, C14(value)) }) }))
        "app.bsky.actor.defs#nux@/defs/nux" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactordefsnuxdefsnux(context, wire), fn(value) { DecodedValue(type_id, C15(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactordefsnuxdefsnux(context, wire), fn(value) { DecodedValue(type_id, C15(value)) }) }))
        "app.bsky.actor.defs#personalDetailsPref@/defs/personalDetailsPref" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactordefspersonaldetailsprefdefspersonaldetailspref(context, wire), fn(value) { DecodedValue(type_id, C16(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactordefspersonaldetailsprefdefspersonaldetailspref(context, wire), fn(value) { DecodedValue(type_id, C16(value)) }) }))
        "app.bsky.actor.defs#postInteractionSettingsPref@/defs/postInteractionSettingsPref" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactordefspostinteractionsettingsprefdefspostinteractionsettingspref(context, wire), fn(value) { DecodedValue(type_id, C17(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactordefspostinteractionsettingsprefdefspostinteractionsettingspref(context, wire), fn(value) { DecodedValue(type_id, C17(value)) }) }))
        "app.bsky.actor.defs#preferences@/defs/preferences" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactordefspreferencesdefspreferences(context, wire), fn(value) { DecodedValue(type_id, C18(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactordefspreferencesdefspreferences(context, wire), fn(value) { DecodedValue(type_id, C18(value)) }) }))
        "app.bsky.actor.defs#profileAssociated@/defs/profileAssociated" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactordefsprofileassociateddefsprofileassociated(context, wire), fn(value) { DecodedValue(type_id, C19(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactordefsprofileassociateddefsprofileassociated(context, wire), fn(value) { DecodedValue(type_id, C19(value)) }) }))
        "app.bsky.actor.defs#profileAssociatedActivitySubscription@/defs/profileAssociatedActivitySubscription" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactordefsprofileassociatedactivitysubscriptiondefsprofileassociatedactivitysubscription(context, wire), fn(value) { DecodedValue(type_id, C20(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactordefsprofileassociatedactivitysubscriptiondefsprofileassociatedactivitysubscription(context, wire), fn(value) { DecodedValue(type_id, C20(value)) }) }))
        "app.bsky.actor.defs#profileAssociatedChat@/defs/profileAssociatedChat" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactordefsprofileassociatedchatdefsprofileassociatedchat(context, wire), fn(value) { DecodedValue(type_id, C21(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactordefsprofileassociatedchatdefsprofileassociatedchat(context, wire), fn(value) { DecodedValue(type_id, C21(value)) }) }))
        "app.bsky.actor.defs#profileAssociatedGerm@/defs/profileAssociatedGerm" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactordefsprofileassociatedgermdefsprofileassociatedgerm(context, wire), fn(value) { DecodedValue(type_id, C22(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactordefsprofileassociatedgermdefsprofileassociatedgerm(context, wire), fn(value) { DecodedValue(type_id, C22(value)) }) }))
        "app.bsky.actor.defs#profileView@/defs/profileView" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactordefsprofileviewdefsprofileview(context, wire), fn(value) { DecodedValue(type_id, C23(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactordefsprofileviewdefsprofileview(context, wire), fn(value) { DecodedValue(type_id, C23(value)) }) }))
        "app.bsky.actor.defs#profileViewBasic@/defs/profileViewBasic" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactordefsprofileviewbasicdefsprofileviewbasic(context, wire), fn(value) { DecodedValue(type_id, C24(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactordefsprofileviewbasicdefsprofileviewbasic(context, wire), fn(value) { DecodedValue(type_id, C24(value)) }) }))
        "app.bsky.actor.defs#profileViewDetailed@/defs/profileViewDetailed" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactordefsprofileviewdetaileddefsprofileviewdetailed(context, wire), fn(value) { DecodedValue(type_id, C25(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactordefsprofileviewdetaileddefsprofileviewdetailed(context, wire), fn(value) { DecodedValue(type_id, C25(value)) }) }))
        "app.bsky.actor.defs#savedFeed@/defs/savedFeed" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactordefssavedfeeddefssavedfeed(context, wire), fn(value) { DecodedValue(type_id, C26(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactordefssavedfeeddefssavedfeed(context, wire), fn(value) { DecodedValue(type_id, C26(value)) }) }))
        "app.bsky.actor.defs#savedFeedsPref@/defs/savedFeedsPref" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactordefssavedfeedsprefdefssavedfeedspref(context, wire), fn(value) { DecodedValue(type_id, C27(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactordefssavedfeedsprefdefssavedfeedspref(context, wire), fn(value) { DecodedValue(type_id, C27(value)) }) }))
        "app.bsky.actor.defs#savedFeedsPrefV2@/defs/savedFeedsPrefV2" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactordefssavedfeedsprefv2defssavedfeedsprefv2(context, wire), fn(value) { DecodedValue(type_id, C28(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactordefssavedfeedsprefv2defssavedfeedsprefv2(context, wire), fn(value) { DecodedValue(type_id, C28(value)) }) }))
        "app.bsky.actor.defs#statusView@/defs/statusView" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactordefsstatusviewdefsstatusview(context, wire), fn(value) { DecodedValue(type_id, C29(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactordefsstatusviewdefsstatusview(context, wire), fn(value) { DecodedValue(type_id, C29(value)) }) }))
        "app.bsky.actor.defs#threadViewPref@/defs/threadViewPref" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactordefsthreadviewprefdefsthreadviewpref(context, wire), fn(value) { DecodedValue(type_id, C30(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactordefsthreadviewprefdefsthreadviewpref(context, wire), fn(value) { DecodedValue(type_id, C30(value)) }) }))
        "app.bsky.actor.defs#verificationPrefs@/defs/verificationPrefs" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactordefsverificationprefsdefsverificationprefs(context, wire), fn(value) { DecodedValue(type_id, C31(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactordefsverificationprefsdefsverificationprefs(context, wire), fn(value) { DecodedValue(type_id, C31(value)) }) }))
        "app.bsky.actor.defs#verificationState@/defs/verificationState" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactordefsverificationstatedefsverificationstate(context, wire), fn(value) { DecodedValue(type_id, C32(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactordefsverificationstatedefsverificationstate(context, wire), fn(value) { DecodedValue(type_id, C32(value)) }) }))
        "app.bsky.actor.defs#verificationView@/defs/verificationView" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactordefsverificationviewdefsverificationview(context, wire), fn(value) { DecodedValue(type_id, C33(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactordefsverificationviewdefsverificationview(context, wire), fn(value) { DecodedValue(type_id, C33(value)) }) }))
        "app.bsky.actor.defs#viewerState@/defs/viewerState" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactordefsviewerstatedefsviewerstate(context, wire), fn(value) { DecodedValue(type_id, C34(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactordefsviewerstatedefsviewerstate(context, wire), fn(value) { DecodedValue(type_id, C34(value)) }) }))
        "app.bsky.actor.getPreferences@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactorgetpreferencesdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C35(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactorgetpreferencesdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C35(value)) }) }))
        "app.bsky.actor.getPreferences@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactorgetpreferencesdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C36(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactorgetpreferencesdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C36(value)) }) }))
        "app.bsky.actor.getPreferences@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactorgetpreferencesdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C37(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactorgetpreferencesdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C37(value)) }) }))
        "app.bsky.actor.getProfile@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactorgetprofiledefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C38(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactorgetprofiledefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C38(value)) }) }))
        "app.bsky.actor.getProfile@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactorgetprofiledefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C39(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactorgetprofiledefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C39(value)) }) }))
        "app.bsky.actor.getProfile@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactorgetprofiledefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C40(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactorgetprofiledefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C40(value)) }) }))
        "app.bsky.actor.getProfiles@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactorgetprofilesdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C41(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactorgetprofilesdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C41(value)) }) }))
        "app.bsky.actor.getProfiles@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactorgetprofilesdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C42(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactorgetprofilesdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C42(value)) }) }))
        "app.bsky.actor.getProfiles@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactorgetprofilesdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C43(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactorgetprofilesdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C43(value)) }) }))
        "app.bsky.actor.getSuggestions@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactorgetsuggestionsdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C44(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactorgetsuggestionsdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C44(value)) }) }))
        "app.bsky.actor.getSuggestions@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactorgetsuggestionsdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C45(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactorgetsuggestionsdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C45(value)) }) }))
        "app.bsky.actor.getSuggestions@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactorgetsuggestionsdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C46(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactorgetsuggestionsdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C46(value)) }) }))
        "app.bsky.actor.putPreferences@/defs/main/input/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactorputpreferencesdefsmaininputschema(context, wire), fn(value) { DecodedValue(type_id, C47(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactorputpreferencesdefsmaininputschema(context, wire), fn(value) { DecodedValue(type_id, C47(value)) }) }))
        "app.bsky.actor.putPreferences@/defs/main/output" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactorputpreferencesdefsmainoutput(context, wire), fn(value) { DecodedValue(type_id, C48(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactorputpreferencesdefsmainoutput(context, wire), fn(value) { DecodedValue(type_id, C48(value)) }) }))
        "app.bsky.actor.putPreferences@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactorputpreferencesdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C49(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactorputpreferencesdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C49(value)) }) }))
        "app.bsky.actor.searchActors@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactorsearchactorsdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C50(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactorsearchactorsdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C50(value)) }) }))
        "app.bsky.actor.searchActors@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactorsearchactorsdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C51(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactorsearchactorsdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C51(value)) }) }))
        "app.bsky.actor.searchActors@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactorsearchactorsdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C52(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactorsearchactorsdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C52(value)) }) }))
        "app.bsky.actor.searchActorsTypeahead@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactorsearchactorstypeaheaddefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C53(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactorsearchactorstypeaheaddefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C53(value)) }) }))
        "app.bsky.actor.searchActorsTypeahead@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactorsearchactorstypeaheaddefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C54(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactorsearchactorstypeaheaddefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C54(value)) }) }))
        "app.bsky.actor.searchActorsTypeahead@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyactorsearchactorstypeaheaddefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C55(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyactorsearchactorstypeaheaddefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C55(value)) }) }))
        "app.bsky.bookmark.createBookmark@/defs/main/input/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskybookmarkcreatebookmarkdefsmaininputschema(context, wire), fn(value) { DecodedValue(type_id, C56(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskybookmarkcreatebookmarkdefsmaininputschema(context, wire), fn(value) { DecodedValue(type_id, C56(value)) }) }))
        "app.bsky.bookmark.createBookmark@/defs/main/output" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskybookmarkcreatebookmarkdefsmainoutput(context, wire), fn(value) { DecodedValue(type_id, C57(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskybookmarkcreatebookmarkdefsmainoutput(context, wire), fn(value) { DecodedValue(type_id, C57(value)) }) }))
        "app.bsky.bookmark.createBookmark@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskybookmarkcreatebookmarkdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C58(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskybookmarkcreatebookmarkdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C58(value)) }) }))
        "app.bsky.bookmark.defs#bookmark@/defs/bookmark" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskybookmarkdefsbookmarkdefsbookmark(context, wire), fn(value) { DecodedValue(type_id, C59(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskybookmarkdefsbookmarkdefsbookmark(context, wire), fn(value) { DecodedValue(type_id, C59(value)) }) }))
        "app.bsky.bookmark.defs#bookmarkView@/defs/bookmarkView" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskybookmarkdefsbookmarkviewdefsbookmarkview(context, wire), fn(value) { DecodedValue(type_id, C60(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskybookmarkdefsbookmarkviewdefsbookmarkview(context, wire), fn(value) { DecodedValue(type_id, C60(value)) }) }))
        "app.bsky.bookmark.deleteBookmark@/defs/main/input/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskybookmarkdeletebookmarkdefsmaininputschema(context, wire), fn(value) { DecodedValue(type_id, C61(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskybookmarkdeletebookmarkdefsmaininputschema(context, wire), fn(value) { DecodedValue(type_id, C61(value)) }) }))
        "app.bsky.bookmark.deleteBookmark@/defs/main/output" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskybookmarkdeletebookmarkdefsmainoutput(context, wire), fn(value) { DecodedValue(type_id, C62(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskybookmarkdeletebookmarkdefsmainoutput(context, wire), fn(value) { DecodedValue(type_id, C62(value)) }) }))
        "app.bsky.bookmark.deleteBookmark@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskybookmarkdeletebookmarkdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C63(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskybookmarkdeletebookmarkdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C63(value)) }) }))
        "app.bsky.bookmark.getBookmarks@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskybookmarkgetbookmarksdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C64(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskybookmarkgetbookmarksdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C64(value)) }) }))
        "app.bsky.bookmark.getBookmarks@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskybookmarkgetbookmarksdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C65(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskybookmarkgetbookmarksdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C65(value)) }) }))
        "app.bsky.bookmark.getBookmarks@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskybookmarkgetbookmarksdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C66(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskybookmarkgetbookmarksdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C66(value)) }) }))
        "app.bsky.embed.defs#aspectRatio@/defs/aspectRatio" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyembeddefsaspectratiodefsaspectratio(context, wire), fn(value) { DecodedValue(type_id, C67(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyembeddefsaspectratiodefsaspectratio(context, wire), fn(value) { DecodedValue(type_id, C67(value)) }) }))
        "app.bsky.embed.external#colorRGB@/defs/colorRGB" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyembedexternalcolorrgbdefscolorrgb(context, wire), fn(value) { DecodedValue(type_id, C68(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyembedexternalcolorrgbdefscolorrgb(context, wire), fn(value) { DecodedValue(type_id, C68(value)) }) }))
        "app.bsky.embed.external#external@/defs/external" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyembedexternalexternaldefsexternal(context, wire), fn(value) { DecodedValue(type_id, C69(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyembedexternalexternaldefsexternal(context, wire), fn(value) { DecodedValue(type_id, C69(value)) }) }))
        "app.bsky.embed.external#view@/defs/view" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyembedexternalviewdefsview(context, wire), fn(value) { DecodedValue(type_id, C70(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyembedexternalviewdefsview(context, wire), fn(value) { DecodedValue(type_id, C70(value)) }) }))
        "app.bsky.embed.external#viewExternal@/defs/viewExternal" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyembedexternalviewexternaldefsviewexternal(context, wire), fn(value) { DecodedValue(type_id, C71(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyembedexternalviewexternaldefsviewexternal(context, wire), fn(value) { DecodedValue(type_id, C71(value)) }) }))
        "app.bsky.embed.external#viewExternalSource@/defs/viewExternalSource" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyembedexternalviewexternalsourcedefsviewexternalsource(context, wire), fn(value) { DecodedValue(type_id, C72(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyembedexternalviewexternalsourcedefsviewexternalsource(context, wire), fn(value) { DecodedValue(type_id, C72(value)) }) }))
        "app.bsky.embed.external#viewExternalSourceTheme@/defs/viewExternalSourceTheme" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyembedexternalviewexternalsourcethemedefsviewexternalsourcetheme(context, wire), fn(value) { DecodedValue(type_id, C73(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyembedexternalviewexternalsourcethemedefsviewexternalsourcetheme(context, wire), fn(value) { DecodedValue(type_id, C73(value)) }) }))
        "app.bsky.embed.external@/defs/main" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyembedexternaldefsmain(context, wire), fn(value) { DecodedValue(type_id, C74(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyembedexternaldefsmain(context, wire), fn(value) { DecodedValue(type_id, C74(value)) }) }))
        "app.bsky.embed.gallery#image@/defs/image" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyembedgalleryimagedefsimage(context, wire), fn(value) { DecodedValue(type_id, C75(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyembedgalleryimagedefsimage(context, wire), fn(value) { DecodedValue(type_id, C75(value)) }) }))
        "app.bsky.embed.gallery#view@/defs/view" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyembedgalleryviewdefsview(context, wire), fn(value) { DecodedValue(type_id, C76(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyembedgalleryviewdefsview(context, wire), fn(value) { DecodedValue(type_id, C76(value)) }) }))
        "app.bsky.embed.gallery#viewImage@/defs/viewImage" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyembedgalleryviewimagedefsviewimage(context, wire), fn(value) { DecodedValue(type_id, C77(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyembedgalleryviewimagedefsviewimage(context, wire), fn(value) { DecodedValue(type_id, C77(value)) }) }))
        "app.bsky.embed.gallery@/defs/main" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyembedgallerydefsmain(context, wire), fn(value) { DecodedValue(type_id, C78(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyembedgallerydefsmain(context, wire), fn(value) { DecodedValue(type_id, C78(value)) }) }))
        "app.bsky.embed.images#image@/defs/image" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyembedimagesimagedefsimage(context, wire), fn(value) { DecodedValue(type_id, C79(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyembedimagesimagedefsimage(context, wire), fn(value) { DecodedValue(type_id, C79(value)) }) }))
        "app.bsky.embed.images#view@/defs/view" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyembedimagesviewdefsview(context, wire), fn(value) { DecodedValue(type_id, C80(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyembedimagesviewdefsview(context, wire), fn(value) { DecodedValue(type_id, C80(value)) }) }))
        "app.bsky.embed.images#viewImage@/defs/viewImage" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyembedimagesviewimagedefsviewimage(context, wire), fn(value) { DecodedValue(type_id, C81(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyembedimagesviewimagedefsviewimage(context, wire), fn(value) { DecodedValue(type_id, C81(value)) }) }))
        "app.bsky.embed.images@/defs/main" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyembedimagesdefsmain(context, wire), fn(value) { DecodedValue(type_id, C82(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyembedimagesdefsmain(context, wire), fn(value) { DecodedValue(type_id, C82(value)) }) }))
        "app.bsky.embed.record#view@/defs/view" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyembedrecordviewdefsview(context, wire), fn(value) { DecodedValue(type_id, C83(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyembedrecordviewdefsview(context, wire), fn(value) { DecodedValue(type_id, C83(value)) }) }))
        "app.bsky.embed.record#viewBlocked@/defs/viewBlocked" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyembedrecordviewblockeddefsviewblocked(context, wire), fn(value) { DecodedValue(type_id, C84(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyembedrecordviewblockeddefsviewblocked(context, wire), fn(value) { DecodedValue(type_id, C84(value)) }) }))
        "app.bsky.embed.record#viewDetached@/defs/viewDetached" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyembedrecordviewdetacheddefsviewdetached(context, wire), fn(value) { DecodedValue(type_id, C85(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyembedrecordviewdetacheddefsviewdetached(context, wire), fn(value) { DecodedValue(type_id, C85(value)) }) }))
        "app.bsky.embed.record#viewNotFound@/defs/viewNotFound" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyembedrecordviewnotfounddefsviewnotfound(context, wire), fn(value) { DecodedValue(type_id, C86(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyembedrecordviewnotfounddefsviewnotfound(context, wire), fn(value) { DecodedValue(type_id, C86(value)) }) }))
        "app.bsky.embed.record#viewRecord@/defs/viewRecord" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyembedrecordviewrecorddefsviewrecord(context, wire), fn(value) { DecodedValue(type_id, C87(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyembedrecordviewrecorddefsviewrecord(context, wire), fn(value) { DecodedValue(type_id, C87(value)) }) }))
        "app.bsky.embed.record@/defs/main" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyembedrecorddefsmain(context, wire), fn(value) { DecodedValue(type_id, C88(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyembedrecorddefsmain(context, wire), fn(value) { DecodedValue(type_id, C88(value)) }) }))
        "app.bsky.embed.recordWithMedia#view@/defs/view" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyembedrecordwithmediaviewdefsview(context, wire), fn(value) { DecodedValue(type_id, C89(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyembedrecordwithmediaviewdefsview(context, wire), fn(value) { DecodedValue(type_id, C89(value)) }) }))
        "app.bsky.embed.recordWithMedia@/defs/main" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyembedrecordwithmediadefsmain(context, wire), fn(value) { DecodedValue(type_id, C90(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyembedrecordwithmediadefsmain(context, wire), fn(value) { DecodedValue(type_id, C90(value)) }) }))
        "app.bsky.embed.video#caption@/defs/caption" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyembedvideocaptiondefscaption(context, wire), fn(value) { DecodedValue(type_id, C91(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyembedvideocaptiondefscaption(context, wire), fn(value) { DecodedValue(type_id, C91(value)) }) }))
        "app.bsky.embed.video#view@/defs/view" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyembedvideoviewdefsview(context, wire), fn(value) { DecodedValue(type_id, C92(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyembedvideoviewdefsview(context, wire), fn(value) { DecodedValue(type_id, C92(value)) }) }))
        "app.bsky.embed.video@/defs/main" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyembedvideodefsmain(context, wire), fn(value) { DecodedValue(type_id, C93(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyembedvideodefsmain(context, wire), fn(value) { DecodedValue(type_id, C93(value)) }) }))
        "app.bsky.feed.defs#blockedAuthor@/defs/blockedAuthor" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeeddefsblockedauthordefsblockedauthor(context, wire), fn(value) { DecodedValue(type_id, C94(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeeddefsblockedauthordefsblockedauthor(context, wire), fn(value) { DecodedValue(type_id, C94(value)) }) }))
        "app.bsky.feed.defs#blockedPost@/defs/blockedPost" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeeddefsblockedpostdefsblockedpost(context, wire), fn(value) { DecodedValue(type_id, C95(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeeddefsblockedpostdefsblockedpost(context, wire), fn(value) { DecodedValue(type_id, C95(value)) }) }))
        "app.bsky.feed.defs#feedViewPost@/defs/feedViewPost" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeeddefsfeedviewpostdefsfeedviewpost(context, wire), fn(value) { DecodedValue(type_id, C96(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeeddefsfeedviewpostdefsfeedviewpost(context, wire), fn(value) { DecodedValue(type_id, C96(value)) }) }))
        "app.bsky.feed.defs#generatorView@/defs/generatorView" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeeddefsgeneratorviewdefsgeneratorview(context, wire), fn(value) { DecodedValue(type_id, C97(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeeddefsgeneratorviewdefsgeneratorview(context, wire), fn(value) { DecodedValue(type_id, C97(value)) }) }))
        "app.bsky.feed.defs#generatorViewerState@/defs/generatorViewerState" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeeddefsgeneratorviewerstatedefsgeneratorviewerstate(context, wire), fn(value) { DecodedValue(type_id, C98(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeeddefsgeneratorviewerstatedefsgeneratorviewerstate(context, wire), fn(value) { DecodedValue(type_id, C98(value)) }) }))
        "app.bsky.feed.defs#interaction@/defs/interaction" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeeddefsinteractiondefsinteraction(context, wire), fn(value) { DecodedValue(type_id, C99(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeeddefsinteractiondefsinteraction(context, wire), fn(value) { DecodedValue(type_id, C99(value)) }) }))
        "app.bsky.feed.defs#knownLikers@/defs/knownLikers" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeeddefsknownlikersdefsknownlikers(context, wire), fn(value) { DecodedValue(type_id, C100(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeeddefsknownlikersdefsknownlikers(context, wire), fn(value) { DecodedValue(type_id, C100(value)) }) }))
        "app.bsky.feed.defs#notFoundPost@/defs/notFoundPost" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeeddefsnotfoundpostdefsnotfoundpost(context, wire), fn(value) { DecodedValue(type_id, C101(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeeddefsnotfoundpostdefsnotfoundpost(context, wire), fn(value) { DecodedValue(type_id, C101(value)) }) }))
        "app.bsky.feed.defs#postView@/defs/postView" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeeddefspostviewdefspostview(context, wire), fn(value) { DecodedValue(type_id, C102(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeeddefspostviewdefspostview(context, wire), fn(value) { DecodedValue(type_id, C102(value)) }) }))
        "app.bsky.feed.defs#reasonPin@/defs/reasonPin" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeeddefsreasonpindefsreasonpin(context, wire), fn(value) { DecodedValue(type_id, C103(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeeddefsreasonpindefsreasonpin(context, wire), fn(value) { DecodedValue(type_id, C103(value)) }) }))
        "app.bsky.feed.defs#reasonRepost@/defs/reasonRepost" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeeddefsreasonrepostdefsreasonrepost(context, wire), fn(value) { DecodedValue(type_id, C104(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeeddefsreasonrepostdefsreasonrepost(context, wire), fn(value) { DecodedValue(type_id, C104(value)) }) }))
        "app.bsky.feed.defs#replyRef@/defs/replyRef" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeeddefsreplyrefdefsreplyref(context, wire), fn(value) { DecodedValue(type_id, C105(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeeddefsreplyrefdefsreplyref(context, wire), fn(value) { DecodedValue(type_id, C105(value)) }) }))
        "app.bsky.feed.defs#skeletonFeedPost@/defs/skeletonFeedPost" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeeddefsskeletonfeedpostdefsskeletonfeedpost(context, wire), fn(value) { DecodedValue(type_id, C106(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeeddefsskeletonfeedpostdefsskeletonfeedpost(context, wire), fn(value) { DecodedValue(type_id, C106(value)) }) }))
        "app.bsky.feed.defs#skeletonReasonPin@/defs/skeletonReasonPin" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeeddefsskeletonreasonpindefsskeletonreasonpin(context, wire), fn(value) { DecodedValue(type_id, C107(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeeddefsskeletonreasonpindefsskeletonreasonpin(context, wire), fn(value) { DecodedValue(type_id, C107(value)) }) }))
        "app.bsky.feed.defs#skeletonReasonRepost@/defs/skeletonReasonRepost" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeeddefsskeletonreasonrepostdefsskeletonreasonrepost(context, wire), fn(value) { DecodedValue(type_id, C108(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeeddefsskeletonreasonrepostdefsskeletonreasonrepost(context, wire), fn(value) { DecodedValue(type_id, C108(value)) }) }))
        "app.bsky.feed.defs#threadContext@/defs/threadContext" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeeddefsthreadcontextdefsthreadcontext(context, wire), fn(value) { DecodedValue(type_id, C109(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeeddefsthreadcontextdefsthreadcontext(context, wire), fn(value) { DecodedValue(type_id, C109(value)) }) }))
        "app.bsky.feed.defs#threadViewPost@/defs/threadViewPost" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeeddefsthreadviewpostdefsthreadviewpost(context, wire), fn(value) { DecodedValue(type_id, C110(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeeddefsthreadviewpostdefsthreadviewpost(context, wire), fn(value) { DecodedValue(type_id, C110(value)) }) }))
        "app.bsky.feed.defs#threadgateView@/defs/threadgateView" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeeddefsthreadgateviewdefsthreadgateview(context, wire), fn(value) { DecodedValue(type_id, C111(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeeddefsthreadgateviewdefsthreadgateview(context, wire), fn(value) { DecodedValue(type_id, C111(value)) }) }))
        "app.bsky.feed.defs#viewerState@/defs/viewerState" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeeddefsviewerstatedefsviewerstate(context, wire), fn(value) { DecodedValue(type_id, C112(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeeddefsviewerstatedefsviewerstate(context, wire), fn(value) { DecodedValue(type_id, C112(value)) }) }))
        "app.bsky.feed.getAuthorFeed@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedgetauthorfeeddefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C113(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedgetauthorfeeddefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C113(value)) }) }))
        "app.bsky.feed.getAuthorFeed@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedgetauthorfeeddefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C114(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedgetauthorfeeddefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C114(value)) }) }))
        "app.bsky.feed.getAuthorFeed@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedgetauthorfeeddefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C115(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedgetauthorfeeddefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C115(value)) }) }))
        "app.bsky.feed.getFeed@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedgetfeeddefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C116(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedgetfeeddefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C116(value)) }) }))
        "app.bsky.feed.getFeed@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedgetfeeddefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C117(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedgetfeeddefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C117(value)) }) }))
        "app.bsky.feed.getFeed@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedgetfeeddefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C118(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedgetfeeddefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C118(value)) }) }))
        "app.bsky.feed.getFeedGenerator@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedgetfeedgeneratordefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C119(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedgetfeedgeneratordefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C119(value)) }) }))
        "app.bsky.feed.getFeedGenerator@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedgetfeedgeneratordefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C120(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedgetfeedgeneratordefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C120(value)) }) }))
        "app.bsky.feed.getFeedGenerator@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedgetfeedgeneratordefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C121(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedgetfeedgeneratordefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C121(value)) }) }))
        "app.bsky.feed.getFeedGenerators@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedgetfeedgeneratorsdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C122(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedgetfeedgeneratorsdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C122(value)) }) }))
        "app.bsky.feed.getFeedGenerators@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedgetfeedgeneratorsdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C123(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedgetfeedgeneratorsdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C123(value)) }) }))
        "app.bsky.feed.getFeedGenerators@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedgetfeedgeneratorsdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C124(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedgetfeedgeneratorsdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C124(value)) }) }))
        "app.bsky.feed.getLikes#like@/defs/like" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedgetlikeslikedefslike(context, wire), fn(value) { DecodedValue(type_id, C125(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedgetlikeslikedefslike(context, wire), fn(value) { DecodedValue(type_id, C125(value)) }) }))
        "app.bsky.feed.getLikes@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedgetlikesdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C126(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedgetlikesdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C126(value)) }) }))
        "app.bsky.feed.getLikes@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedgetlikesdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C127(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedgetlikesdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C127(value)) }) }))
        "app.bsky.feed.getLikes@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedgetlikesdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C128(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedgetlikesdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C128(value)) }) }))
        "app.bsky.feed.getListFeed@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedgetlistfeeddefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C129(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedgetlistfeeddefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C129(value)) }) }))
        "app.bsky.feed.getListFeed@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedgetlistfeeddefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C130(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedgetlistfeeddefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C130(value)) }) }))
        "app.bsky.feed.getListFeed@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedgetlistfeeddefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C131(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedgetlistfeeddefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C131(value)) }) }))
        "app.bsky.feed.getPostThread@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedgetpostthreaddefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C132(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedgetpostthreaddefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C132(value)) }) }))
        "app.bsky.feed.getPostThread@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedgetpostthreaddefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C133(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedgetpostthreaddefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C133(value)) }) }))
        "app.bsky.feed.getPostThread@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedgetpostthreaddefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C134(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedgetpostthreaddefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C134(value)) }) }))
        "app.bsky.feed.getPosts@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedgetpostsdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C135(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedgetpostsdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C135(value)) }) }))
        "app.bsky.feed.getPosts@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedgetpostsdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C136(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedgetpostsdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C136(value)) }) }))
        "app.bsky.feed.getPosts@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedgetpostsdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C137(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedgetpostsdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C137(value)) }) }))
        "app.bsky.feed.getQuotes@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedgetquotesdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C138(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedgetquotesdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C138(value)) }) }))
        "app.bsky.feed.getQuotes@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedgetquotesdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C139(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedgetquotesdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C139(value)) }) }))
        "app.bsky.feed.getQuotes@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedgetquotesdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C140(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedgetquotesdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C140(value)) }) }))
        "app.bsky.feed.getRepostedBy@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedgetrepostedbydefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C141(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedgetrepostedbydefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C141(value)) }) }))
        "app.bsky.feed.getRepostedBy@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedgetrepostedbydefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C142(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedgetrepostedbydefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C142(value)) }) }))
        "app.bsky.feed.getRepostedBy@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedgetrepostedbydefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C143(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedgetrepostedbydefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C143(value)) }) }))
        "app.bsky.feed.getSuggestedFeeds@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedgetsuggestedfeedsdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C144(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedgetsuggestedfeedsdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C144(value)) }) }))
        "app.bsky.feed.getSuggestedFeeds@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedgetsuggestedfeedsdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C145(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedgetsuggestedfeedsdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C145(value)) }) }))
        "app.bsky.feed.getSuggestedFeeds@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedgetsuggestedfeedsdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C146(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedgetsuggestedfeedsdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C146(value)) }) }))
        "app.bsky.feed.getTimeline@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedgettimelinedefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C147(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedgettimelinedefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C147(value)) }) }))
        "app.bsky.feed.getTimeline@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedgettimelinedefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C148(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedgettimelinedefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C148(value)) }) }))
        "app.bsky.feed.getTimeline@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedgettimelinedefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C149(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedgettimelinedefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C149(value)) }) }))
        "app.bsky.feed.post#entity@/defs/entity" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedpostentitydefsentity(context, wire), fn(value) { DecodedValue(type_id, C150(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedpostentitydefsentity(context, wire), fn(value) { DecodedValue(type_id, C150(value)) }) }))
        "app.bsky.feed.post#replyRef@/defs/replyRef" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedpostreplyrefdefsreplyref(context, wire), fn(value) { DecodedValue(type_id, C151(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedpostreplyrefdefsreplyref(context, wire), fn(value) { DecodedValue(type_id, C151(value)) }) }))
        "app.bsky.feed.post#textSlice@/defs/textSlice" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedposttextslicedefstextslice(context, wire), fn(value) { DecodedValue(type_id, C152(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedposttextslicedefstextslice(context, wire), fn(value) { DecodedValue(type_id, C152(value)) }) }))
        "app.bsky.feed.post@/defs/main" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedpostdefsmain(context, wire), fn(value) { DecodedValue(type_id, C153(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedpostdefsmain(context, wire), fn(value) { DecodedValue(type_id, C153(value)) }) }))
        "app.bsky.feed.postgate#disableRule@/defs/disableRule" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedpostgatedisableruledefsdisablerule(context, wire), fn(value) { DecodedValue(type_id, C154(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedpostgatedisableruledefsdisablerule(context, wire), fn(value) { DecodedValue(type_id, C154(value)) }) }))
        "app.bsky.feed.postgate@/defs/main" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedpostgatedefsmain(context, wire), fn(value) { DecodedValue(type_id, C155(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedpostgatedefsmain(context, wire), fn(value) { DecodedValue(type_id, C155(value)) }) }))
        "app.bsky.feed.searchPosts@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedsearchpostsdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C156(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedsearchpostsdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C156(value)) }) }))
        "app.bsky.feed.searchPosts@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedsearchpostsdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C157(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedsearchpostsdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C157(value)) }) }))
        "app.bsky.feed.searchPosts@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedsearchpostsdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C158(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedsearchpostsdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C158(value)) }) }))
        "app.bsky.feed.sendInteractions@/defs/main/input/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedsendinteractionsdefsmaininputschema(context, wire), fn(value) { DecodedValue(type_id, C159(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedsendinteractionsdefsmaininputschema(context, wire), fn(value) { DecodedValue(type_id, C159(value)) }) }))
        "app.bsky.feed.sendInteractions@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedsendinteractionsdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C160(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedsendinteractionsdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C160(value)) }) }))
        "app.bsky.feed.sendInteractions@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedsendinteractionsdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C161(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedsendinteractionsdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C161(value)) }) }))
        "app.bsky.feed.threadgate#followerRule@/defs/followerRule" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedthreadgatefollowerruledefsfollowerrule(context, wire), fn(value) { DecodedValue(type_id, C162(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedthreadgatefollowerruledefsfollowerrule(context, wire), fn(value) { DecodedValue(type_id, C162(value)) }) }))
        "app.bsky.feed.threadgate#followingRule@/defs/followingRule" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedthreadgatefollowingruledefsfollowingrule(context, wire), fn(value) { DecodedValue(type_id, C163(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedthreadgatefollowingruledefsfollowingrule(context, wire), fn(value) { DecodedValue(type_id, C163(value)) }) }))
        "app.bsky.feed.threadgate#listRule@/defs/listRule" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedthreadgatelistruledefslistrule(context, wire), fn(value) { DecodedValue(type_id, C164(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedthreadgatelistruledefslistrule(context, wire), fn(value) { DecodedValue(type_id, C164(value)) }) }))
        "app.bsky.feed.threadgate#mentionRule@/defs/mentionRule" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedthreadgatementionruledefsmentionrule(context, wire), fn(value) { DecodedValue(type_id, C165(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedthreadgatementionruledefsmentionrule(context, wire), fn(value) { DecodedValue(type_id, C165(value)) }) }))
        "app.bsky.feed.threadgate@/defs/main" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyfeedthreadgatedefsmain(context, wire), fn(value) { DecodedValue(type_id, C166(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyfeedthreadgatedefsmain(context, wire), fn(value) { DecodedValue(type_id, C166(value)) }) }))
        "app.bsky.graph.block@/defs/main" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphblockdefsmain(context, wire), fn(value) { DecodedValue(type_id, C167(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphblockdefsmain(context, wire), fn(value) { DecodedValue(type_id, C167(value)) }) }))
        "app.bsky.graph.defs#listItemView@/defs/listItemView" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphdefslistitemviewdefslistitemview(context, wire), fn(value) { DecodedValue(type_id, C168(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphdefslistitemviewdefslistitemview(context, wire), fn(value) { DecodedValue(type_id, C168(value)) }) }))
        "app.bsky.graph.defs#listPurpose@/defs/listPurpose" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphdefslistpurposedefslistpurpose(context, wire), fn(value) { DecodedValue(type_id, C169(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphdefslistpurposedefslistpurpose(context, wire), fn(value) { DecodedValue(type_id, C169(value)) }) }))
        "app.bsky.graph.defs#listView@/defs/listView" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphdefslistviewdefslistview(context, wire), fn(value) { DecodedValue(type_id, C170(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphdefslistviewdefslistview(context, wire), fn(value) { DecodedValue(type_id, C170(value)) }) }))
        "app.bsky.graph.defs#listViewBasic@/defs/listViewBasic" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphdefslistviewbasicdefslistviewbasic(context, wire), fn(value) { DecodedValue(type_id, C171(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphdefslistviewbasicdefslistviewbasic(context, wire), fn(value) { DecodedValue(type_id, C171(value)) }) }))
        "app.bsky.graph.defs#listViewerState@/defs/listViewerState" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphdefslistviewerstatedefslistviewerstate(context, wire), fn(value) { DecodedValue(type_id, C172(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphdefslistviewerstatedefslistviewerstate(context, wire), fn(value) { DecodedValue(type_id, C172(value)) }) }))
        "app.bsky.graph.defs#notFoundActor@/defs/notFoundActor" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphdefsnotfoundactordefsnotfoundactor(context, wire), fn(value) { DecodedValue(type_id, C173(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphdefsnotfoundactordefsnotfoundactor(context, wire), fn(value) { DecodedValue(type_id, C173(value)) }) }))
        "app.bsky.graph.defs#relationship@/defs/relationship" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphdefsrelationshipdefsrelationship(context, wire), fn(value) { DecodedValue(type_id, C174(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphdefsrelationshipdefsrelationship(context, wire), fn(value) { DecodedValue(type_id, C174(value)) }) }))
        "app.bsky.graph.defs#starterPackView@/defs/starterPackView" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphdefsstarterpackviewdefsstarterpackview(context, wire), fn(value) { DecodedValue(type_id, C175(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphdefsstarterpackviewdefsstarterpackview(context, wire), fn(value) { DecodedValue(type_id, C175(value)) }) }))
        "app.bsky.graph.defs#starterPackViewBasic@/defs/starterPackViewBasic" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphdefsstarterpackviewbasicdefsstarterpackviewbasic(context, wire), fn(value) { DecodedValue(type_id, C176(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphdefsstarterpackviewbasicdefsstarterpackviewbasic(context, wire), fn(value) { DecodedValue(type_id, C176(value)) }) }))
        "app.bsky.graph.follow@/defs/main" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphfollowdefsmain(context, wire), fn(value) { DecodedValue(type_id, C177(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphfollowdefsmain(context, wire), fn(value) { DecodedValue(type_id, C177(value)) }) }))
        "app.bsky.graph.getBlocks@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphgetblocksdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C178(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphgetblocksdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C178(value)) }) }))
        "app.bsky.graph.getBlocks@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphgetblocksdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C179(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphgetblocksdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C179(value)) }) }))
        "app.bsky.graph.getBlocks@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphgetblocksdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C180(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphgetblocksdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C180(value)) }) }))
        "app.bsky.graph.getFollowers@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphgetfollowersdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C181(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphgetfollowersdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C181(value)) }) }))
        "app.bsky.graph.getFollowers@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphgetfollowersdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C182(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphgetfollowersdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C182(value)) }) }))
        "app.bsky.graph.getFollowers@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphgetfollowersdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C183(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphgetfollowersdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C183(value)) }) }))
        "app.bsky.graph.getFollows@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphgetfollowsdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C184(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphgetfollowsdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C184(value)) }) }))
        "app.bsky.graph.getFollows@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphgetfollowsdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C185(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphgetfollowsdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C185(value)) }) }))
        "app.bsky.graph.getFollows@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphgetfollowsdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C186(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphgetfollowsdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C186(value)) }) }))
        "app.bsky.graph.getKnownFollowers@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphgetknownfollowersdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C187(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphgetknownfollowersdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C187(value)) }) }))
        "app.bsky.graph.getKnownFollowers@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphgetknownfollowersdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C188(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphgetknownfollowersdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C188(value)) }) }))
        "app.bsky.graph.getKnownFollowers@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphgetknownfollowersdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C189(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphgetknownfollowersdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C189(value)) }) }))
        "app.bsky.graph.getList@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphgetlistdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C190(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphgetlistdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C190(value)) }) }))
        "app.bsky.graph.getList@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphgetlistdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C191(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphgetlistdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C191(value)) }) }))
        "app.bsky.graph.getList@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphgetlistdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C192(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphgetlistdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C192(value)) }) }))
        "app.bsky.graph.getLists@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphgetlistsdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C193(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphgetlistsdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C193(value)) }) }))
        "app.bsky.graph.getLists@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphgetlistsdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C194(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphgetlistsdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C194(value)) }) }))
        "app.bsky.graph.getLists@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphgetlistsdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C195(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphgetlistsdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C195(value)) }) }))
        "app.bsky.graph.getMutes@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphgetmutesdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C196(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphgetmutesdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C196(value)) }) }))
        "app.bsky.graph.getMutes@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphgetmutesdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C197(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphgetmutesdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C197(value)) }) }))
        "app.bsky.graph.getMutes@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphgetmutesdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C198(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphgetmutesdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C198(value)) }) }))
        "app.bsky.graph.getRelationships@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphgetrelationshipsdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C199(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphgetrelationshipsdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C199(value)) }) }))
        "app.bsky.graph.getRelationships@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphgetrelationshipsdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C200(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphgetrelationshipsdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C200(value)) }) }))
        "app.bsky.graph.getRelationships@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphgetrelationshipsdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C201(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphgetrelationshipsdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C201(value)) }) }))
        "app.bsky.graph.getStarterPack@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphgetstarterpackdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C202(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphgetstarterpackdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C202(value)) }) }))
        "app.bsky.graph.getStarterPack@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphgetstarterpackdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C203(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphgetstarterpackdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C203(value)) }) }))
        "app.bsky.graph.getStarterPack@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphgetstarterpackdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C204(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphgetstarterpackdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C204(value)) }) }))
        "app.bsky.graph.getStarterPacks@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphgetstarterpacksdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C205(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphgetstarterpacksdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C205(value)) }) }))
        "app.bsky.graph.getStarterPacks@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphgetstarterpacksdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C206(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphgetstarterpacksdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C206(value)) }) }))
        "app.bsky.graph.getStarterPacks@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphgetstarterpacksdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C207(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphgetstarterpacksdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C207(value)) }) }))
        "app.bsky.graph.muteActor@/defs/main/input/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphmuteactordefsmaininputschema(context, wire), fn(value) { DecodedValue(type_id, C208(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphmuteactordefsmaininputschema(context, wire), fn(value) { DecodedValue(type_id, C208(value)) }) }))
        "app.bsky.graph.muteActor@/defs/main/output" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphmuteactordefsmainoutput(context, wire), fn(value) { DecodedValue(type_id, C209(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphmuteactordefsmainoutput(context, wire), fn(value) { DecodedValue(type_id, C209(value)) }) }))
        "app.bsky.graph.muteActor@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphmuteactordefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C210(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphmuteactordefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C210(value)) }) }))
        "app.bsky.graph.unmuteActor@/defs/main/input/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphunmuteactordefsmaininputschema(context, wire), fn(value) { DecodedValue(type_id, C211(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphunmuteactordefsmaininputschema(context, wire), fn(value) { DecodedValue(type_id, C211(value)) }) }))
        "app.bsky.graph.unmuteActor@/defs/main/output" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphunmuteactordefsmainoutput(context, wire), fn(value) { DecodedValue(type_id, C212(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphunmuteactordefsmainoutput(context, wire), fn(value) { DecodedValue(type_id, C212(value)) }) }))
        "app.bsky.graph.unmuteActor@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskygraphunmuteactordefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C213(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskygraphunmuteactordefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C213(value)) }) }))
        "app.bsky.labeler.defs#labelerPolicies@/defs/labelerPolicies" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskylabelerdefslabelerpoliciesdefslabelerpolicies(context, wire), fn(value) { DecodedValue(type_id, C214(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskylabelerdefslabelerpoliciesdefslabelerpolicies(context, wire), fn(value) { DecodedValue(type_id, C214(value)) }) }))
        "app.bsky.labeler.defs#labelerView@/defs/labelerView" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskylabelerdefslabelerviewdefslabelerview(context, wire), fn(value) { DecodedValue(type_id, C215(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskylabelerdefslabelerviewdefslabelerview(context, wire), fn(value) { DecodedValue(type_id, C215(value)) }) }))
        "app.bsky.labeler.defs#labelerViewDetailed@/defs/labelerViewDetailed" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskylabelerdefslabelerviewdetaileddefslabelerviewdetailed(context, wire), fn(value) { DecodedValue(type_id, C216(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskylabelerdefslabelerviewdetaileddefslabelerviewdetailed(context, wire), fn(value) { DecodedValue(type_id, C216(value)) }) }))
        "app.bsky.labeler.defs#labelerViewerState@/defs/labelerViewerState" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskylabelerdefslabelerviewerstatedefslabelerviewerstate(context, wire), fn(value) { DecodedValue(type_id, C217(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskylabelerdefslabelerviewerstatedefslabelerviewerstate(context, wire), fn(value) { DecodedValue(type_id, C217(value)) }) }))
        "app.bsky.notification.defs#activitySubscription@/defs/activitySubscription" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskynotificationdefsactivitysubscriptiondefsactivitysubscription(context, wire), fn(value) { DecodedValue(type_id, C218(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskynotificationdefsactivitysubscriptiondefsactivitysubscription(context, wire), fn(value) { DecodedValue(type_id, C218(value)) }) }))
        "app.bsky.notification.defs#chatPreference@/defs/chatPreference" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskynotificationdefschatpreferencedefschatpreference(context, wire), fn(value) { DecodedValue(type_id, C219(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskynotificationdefschatpreferencedefschatpreference(context, wire), fn(value) { DecodedValue(type_id, C219(value)) }) }))
        "app.bsky.notification.defs#filterablePreference@/defs/filterablePreference" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskynotificationdefsfilterablepreferencedefsfilterablepreference(context, wire), fn(value) { DecodedValue(type_id, C220(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskynotificationdefsfilterablepreferencedefsfilterablepreference(context, wire), fn(value) { DecodedValue(type_id, C220(value)) }) }))
        "app.bsky.notification.defs#preference@/defs/preference" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskynotificationdefspreferencedefspreference(context, wire), fn(value) { DecodedValue(type_id, C221(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskynotificationdefspreferencedefspreference(context, wire), fn(value) { DecodedValue(type_id, C221(value)) }) }))
        "app.bsky.notification.defs#preferences@/defs/preferences" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskynotificationdefspreferencesdefspreferences(context, wire), fn(value) { DecodedValue(type_id, C222(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskynotificationdefspreferencesdefspreferences(context, wire), fn(value) { DecodedValue(type_id, C222(value)) }) }))
        "app.bsky.notification.defs#recordDeleted@/defs/recordDeleted" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskynotificationdefsrecorddeleteddefsrecorddeleted(context, wire), fn(value) { DecodedValue(type_id, C223(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskynotificationdefsrecorddeleteddefsrecorddeleted(context, wire), fn(value) { DecodedValue(type_id, C223(value)) }) }))
        "app.bsky.notification.defs#subjectActivitySubscription@/defs/subjectActivitySubscription" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskynotificationdefssubjectactivitysubscriptiondefssubjectactivitysubscription(context, wire), fn(value) { DecodedValue(type_id, C224(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskynotificationdefssubjectactivitysubscriptiondefssubjectactivitysubscription(context, wire), fn(value) { DecodedValue(type_id, C224(value)) }) }))
        "app.bsky.notification.getUnreadCount@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskynotificationgetunreadcountdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C225(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskynotificationgetunreadcountdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C225(value)) }) }))
        "app.bsky.notification.getUnreadCount@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskynotificationgetunreadcountdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C226(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskynotificationgetunreadcountdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C226(value)) }) }))
        "app.bsky.notification.getUnreadCount@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskynotificationgetunreadcountdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C227(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskynotificationgetunreadcountdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C227(value)) }) }))
        "app.bsky.notification.listNotifications#notification@/defs/notification" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskynotificationlistnotificationsnotificationdefsnotification(context, wire), fn(value) { DecodedValue(type_id, C228(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskynotificationlistnotificationsnotificationdefsnotification(context, wire), fn(value) { DecodedValue(type_id, C228(value)) }) }))
        "app.bsky.notification.listNotifications@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskynotificationlistnotificationsdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C229(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskynotificationlistnotificationsdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C229(value)) }) }))
        "app.bsky.notification.listNotifications@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskynotificationlistnotificationsdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C230(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskynotificationlistnotificationsdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C230(value)) }) }))
        "app.bsky.notification.listNotifications@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskynotificationlistnotificationsdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C231(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskynotificationlistnotificationsdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C231(value)) }) }))
        "app.bsky.notification.registerPush@/defs/main/input/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskynotificationregisterpushdefsmaininputschema(context, wire), fn(value) { DecodedValue(type_id, C232(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskynotificationregisterpushdefsmaininputschema(context, wire), fn(value) { DecodedValue(type_id, C232(value)) }) }))
        "app.bsky.notification.registerPush@/defs/main/output" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskynotificationregisterpushdefsmainoutput(context, wire), fn(value) { DecodedValue(type_id, C233(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskynotificationregisterpushdefsmainoutput(context, wire), fn(value) { DecodedValue(type_id, C233(value)) }) }))
        "app.bsky.notification.registerPush@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskynotificationregisterpushdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C234(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskynotificationregisterpushdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C234(value)) }) }))
        "app.bsky.notification.updateSeen@/defs/main/input/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskynotificationupdateseendefsmaininputschema(context, wire), fn(value) { DecodedValue(type_id, C235(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskynotificationupdateseendefsmaininputschema(context, wire), fn(value) { DecodedValue(type_id, C235(value)) }) }))
        "app.bsky.notification.updateSeen@/defs/main/output" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskynotificationupdateseendefsmainoutput(context, wire), fn(value) { DecodedValue(type_id, C236(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskynotificationupdateseendefsmainoutput(context, wire), fn(value) { DecodedValue(type_id, C236(value)) }) }))
        "app.bsky.notification.updateSeen@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskynotificationupdateseendefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C237(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskynotificationupdateseendefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C237(value)) }) }))
        "app.bsky.richtext.facet#byteSlice@/defs/byteSlice" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyrichtextfacetbyteslicedefsbyteslice(context, wire), fn(value) { DecodedValue(type_id, C238(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyrichtextfacetbyteslicedefsbyteslice(context, wire), fn(value) { DecodedValue(type_id, C238(value)) }) }))
        "app.bsky.richtext.facet#link@/defs/link" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyrichtextfacetlinkdefslink(context, wire), fn(value) { DecodedValue(type_id, C239(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyrichtextfacetlinkdefslink(context, wire), fn(value) { DecodedValue(type_id, C239(value)) }) }))
        "app.bsky.richtext.facet#mention@/defs/mention" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyrichtextfacetmentiondefsmention(context, wire), fn(value) { DecodedValue(type_id, C240(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyrichtextfacetmentiondefsmention(context, wire), fn(value) { DecodedValue(type_id, C240(value)) }) }))
        "app.bsky.richtext.facet#tag@/defs/tag" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyrichtextfacettagdefstag(context, wire), fn(value) { DecodedValue(type_id, C241(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyrichtextfacettagdefstag(context, wire), fn(value) { DecodedValue(type_id, C241(value)) }) }))
        "app.bsky.richtext.facet@/defs/main" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyrichtextfacetdefsmain(context, wire), fn(value) { DecodedValue(type_id, C242(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyrichtextfacetdefsmain(context, wire), fn(value) { DecodedValue(type_id, C242(value)) }) }))
        "app.bsky.video.defs#jobStatus@/defs/jobStatus" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyvideodefsjobstatusdefsjobstatus(context, wire), fn(value) { DecodedValue(type_id, C243(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyvideodefsjobstatusdefsjobstatus(context, wire), fn(value) { DecodedValue(type_id, C243(value)) }) }))
        "app.bsky.video.getJobStatus@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyvideogetjobstatusdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C244(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyvideogetjobstatusdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C244(value)) }) }))
        "app.bsky.video.getJobStatus@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyvideogetjobstatusdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C245(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyvideogetjobstatusdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C245(value)) }) }))
        "app.bsky.video.getJobStatus@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyvideogetjobstatusdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C246(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyvideogetjobstatusdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C246(value)) }) }))
        "app.bsky.video.getUploadLimits@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyvideogetuploadlimitsdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C247(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyvideogetuploadlimitsdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C247(value)) }) }))
        "app.bsky.video.getUploadLimits@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyvideogetuploadlimitsdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C248(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyvideogetuploadlimitsdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C248(value)) }) }))
        "app.bsky.video.getUploadLimits@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyvideogetuploadlimitsdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C249(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyvideogetuploadlimitsdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C249(value)) }) }))
        "app.bsky.video.uploadVideo@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyvideouploadvideodefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C250(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyvideouploadvideodefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C250(value)) }) }))
        "app.bsky.video.uploadVideo@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyvideouploadvideodefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C251(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyvideouploadvideodefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C251(value)) }) }))
        "app.bsky.video.uploadVideo@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_appbskyvideouploadvideodefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C252(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_appbskyvideouploadvideodefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C252(value)) }) }))
        "com.atproto.identity.resolveHandle@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotoidentityresolvehandledefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C253(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotoidentityresolvehandledefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C253(value)) }) }))
        "com.atproto.identity.resolveHandle@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotoidentityresolvehandledefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C254(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotoidentityresolvehandledefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C254(value)) }) }))
        "com.atproto.identity.resolveHandle@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotoidentityresolvehandledefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C255(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotoidentityresolvehandledefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C255(value)) }) }))
        "com.atproto.label.defs#label@/defs/label" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotolabeldefslabeldefslabel(context, wire), fn(value) { DecodedValue(type_id, C256(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotolabeldefslabeldefslabel(context, wire), fn(value) { DecodedValue(type_id, C256(value)) }) }))
        "com.atproto.label.defs#labelValue@/defs/labelValue" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotolabeldefslabelvaluedefslabelvalue(context, wire), fn(value) { DecodedValue(type_id, C257(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotolabeldefslabelvaluedefslabelvalue(context, wire), fn(value) { DecodedValue(type_id, C257(value)) }) }))
        "com.atproto.label.defs#labelValueDefinition@/defs/labelValueDefinition" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotolabeldefslabelvaluedefinitiondefslabelvaluedefinition(context, wire), fn(value) { DecodedValue(type_id, C258(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotolabeldefslabelvaluedefinitiondefslabelvaluedefinition(context, wire), fn(value) { DecodedValue(type_id, C258(value)) }) }))
        "com.atproto.label.defs#labelValueDefinitionStrings@/defs/labelValueDefinitionStrings" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotolabeldefslabelvaluedefinitionstringsdefslabelvaluedefinitionstrings(context, wire), fn(value) { DecodedValue(type_id, C259(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotolabeldefslabelvaluedefinitionstringsdefslabelvaluedefinitionstrings(context, wire), fn(value) { DecodedValue(type_id, C259(value)) }) }))
        "com.atproto.label.defs#selfLabel@/defs/selfLabel" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotolabeldefsselflabeldefsselflabel(context, wire), fn(value) { DecodedValue(type_id, C260(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotolabeldefsselflabeldefsselflabel(context, wire), fn(value) { DecodedValue(type_id, C260(value)) }) }))
        "com.atproto.label.defs#selfLabels@/defs/selfLabels" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotolabeldefsselflabelsdefsselflabels(context, wire), fn(value) { DecodedValue(type_id, C261(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotolabeldefsselflabelsdefsselflabels(context, wire), fn(value) { DecodedValue(type_id, C261(value)) }) }))
        "com.atproto.moderation.defs#reasonType@/defs/reasonType" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotomoderationdefsreasontypedefsreasontype(context, wire), fn(value) { DecodedValue(type_id, C262(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotomoderationdefsreasontypedefsreasontype(context, wire), fn(value) { DecodedValue(type_id, C262(value)) }) }))
        "com.atproto.moderation.defs#subjectType@/defs/subjectType" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotomoderationdefssubjecttypedefssubjecttype(context, wire), fn(value) { DecodedValue(type_id, C263(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotomoderationdefssubjecttypedefssubjecttype(context, wire), fn(value) { DecodedValue(type_id, C263(value)) }) }))
        "com.atproto.repo.applyWrites#create@/defs/create" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotorepoapplywritescreatedefscreate(context, wire), fn(value) { DecodedValue(type_id, C264(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotorepoapplywritescreatedefscreate(context, wire), fn(value) { DecodedValue(type_id, C264(value)) }) }))
        "com.atproto.repo.applyWrites#createResult@/defs/createResult" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotorepoapplywritescreateresultdefscreateresult(context, wire), fn(value) { DecodedValue(type_id, C265(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotorepoapplywritescreateresultdefscreateresult(context, wire), fn(value) { DecodedValue(type_id, C265(value)) }) }))
        "com.atproto.repo.applyWrites#delete@/defs/delete" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotorepoapplywritesdeletedefsdelete(context, wire), fn(value) { DecodedValue(type_id, C266(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotorepoapplywritesdeletedefsdelete(context, wire), fn(value) { DecodedValue(type_id, C266(value)) }) }))
        "com.atproto.repo.applyWrites#deleteResult@/defs/deleteResult" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotorepoapplywritesdeleteresultdefsdeleteresult(context, wire), fn(value) { DecodedValue(type_id, C267(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotorepoapplywritesdeleteresultdefsdeleteresult(context, wire), fn(value) { DecodedValue(type_id, C267(value)) }) }))
        "com.atproto.repo.applyWrites#update@/defs/update" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotorepoapplywritesupdatedefsupdate(context, wire), fn(value) { DecodedValue(type_id, C268(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotorepoapplywritesupdatedefsupdate(context, wire), fn(value) { DecodedValue(type_id, C268(value)) }) }))
        "com.atproto.repo.applyWrites#updateResult@/defs/updateResult" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotorepoapplywritesupdateresultdefsupdateresult(context, wire), fn(value) { DecodedValue(type_id, C269(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotorepoapplywritesupdateresultdefsupdateresult(context, wire), fn(value) { DecodedValue(type_id, C269(value)) }) }))
        "com.atproto.repo.applyWrites@/defs/main/input/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotorepoapplywritesdefsmaininputschema(context, wire), fn(value) { DecodedValue(type_id, C270(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotorepoapplywritesdefsmaininputschema(context, wire), fn(value) { DecodedValue(type_id, C270(value)) }) }))
        "com.atproto.repo.applyWrites@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotorepoapplywritesdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C271(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotorepoapplywritesdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C271(value)) }) }))
        "com.atproto.repo.applyWrites@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotorepoapplywritesdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C272(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotorepoapplywritesdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C272(value)) }) }))
        "com.atproto.repo.createRecord@/defs/main/input/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotorepocreaterecorddefsmaininputschema(context, wire), fn(value) { DecodedValue(type_id, C273(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotorepocreaterecorddefsmaininputschema(context, wire), fn(value) { DecodedValue(type_id, C273(value)) }) }))
        "com.atproto.repo.createRecord@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotorepocreaterecorddefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C274(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotorepocreaterecorddefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C274(value)) }) }))
        "com.atproto.repo.createRecord@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotorepocreaterecorddefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C275(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotorepocreaterecorddefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C275(value)) }) }))
        "com.atproto.repo.defs#commitMeta@/defs/commitMeta" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotorepodefscommitmetadefscommitmeta(context, wire), fn(value) { DecodedValue(type_id, C276(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotorepodefscommitmetadefscommitmeta(context, wire), fn(value) { DecodedValue(type_id, C276(value)) }) }))
        "com.atproto.repo.deleteRecord@/defs/main/input/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotorepodeleterecorddefsmaininputschema(context, wire), fn(value) { DecodedValue(type_id, C277(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotorepodeleterecorddefsmaininputschema(context, wire), fn(value) { DecodedValue(type_id, C277(value)) }) }))
        "com.atproto.repo.deleteRecord@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotorepodeleterecorddefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C278(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotorepodeleterecorddefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C278(value)) }) }))
        "com.atproto.repo.deleteRecord@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotorepodeleterecorddefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C279(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotorepodeleterecorddefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C279(value)) }) }))
        "com.atproto.repo.describeRepo@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotorepodescriberepodefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C280(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotorepodescriberepodefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C280(value)) }) }))
        "com.atproto.repo.describeRepo@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotorepodescriberepodefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C281(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotorepodescriberepodefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C281(value)) }) }))
        "com.atproto.repo.describeRepo@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotorepodescriberepodefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C282(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotorepodescriberepodefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C282(value)) }) }))
        "com.atproto.repo.getRecord@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotorepogetrecorddefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C283(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotorepogetrecorddefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C283(value)) }) }))
        "com.atproto.repo.getRecord@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotorepogetrecorddefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C284(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotorepogetrecorddefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C284(value)) }) }))
        "com.atproto.repo.getRecord@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotorepogetrecorddefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C285(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotorepogetrecorddefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C285(value)) }) }))
        "com.atproto.repo.importRepo@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotorepoimportrepodefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C286(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotorepoimportrepodefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C286(value)) }) }))
        "com.atproto.repo.importRepo@/defs/main/output" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotorepoimportrepodefsmainoutput(context, wire), fn(value) { DecodedValue(type_id, C287(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotorepoimportrepodefsmainoutput(context, wire), fn(value) { DecodedValue(type_id, C287(value)) }) }))
        "com.atproto.repo.importRepo@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotorepoimportrepodefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C288(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotorepoimportrepodefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C288(value)) }) }))
        "com.atproto.repo.listRecords#record@/defs/record" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotorepolistrecordsrecorddefsrecord(context, wire), fn(value) { DecodedValue(type_id, C289(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotorepolistrecordsrecorddefsrecord(context, wire), fn(value) { DecodedValue(type_id, C289(value)) }) }))
        "com.atproto.repo.listRecords@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotorepolistrecordsdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C290(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotorepolistrecordsdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C290(value)) }) }))
        "com.atproto.repo.listRecords@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotorepolistrecordsdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C291(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotorepolistrecordsdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C291(value)) }) }))
        "com.atproto.repo.listRecords@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotorepolistrecordsdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C292(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotorepolistrecordsdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C292(value)) }) }))
        "com.atproto.repo.putRecord@/defs/main/input/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotorepoputrecorddefsmaininputschema(context, wire), fn(value) { DecodedValue(type_id, C293(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotorepoputrecorddefsmaininputschema(context, wire), fn(value) { DecodedValue(type_id, C293(value)) }) }))
        "com.atproto.repo.putRecord@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotorepoputrecorddefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C294(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotorepoputrecorddefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C294(value)) }) }))
        "com.atproto.repo.putRecord@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotorepoputrecorddefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C295(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotorepoputrecorddefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C295(value)) }) }))
        "com.atproto.repo.strongRef@/defs/main" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotorepostrongrefdefsmain(context, wire), fn(value) { DecodedValue(type_id, C296(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotorepostrongrefdefsmain(context, wire), fn(value) { DecodedValue(type_id, C296(value)) }) }))
        "com.atproto.repo.uploadBlob@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotorepouploadblobdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C297(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotorepouploadblobdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C297(value)) }) }))
        "com.atproto.repo.uploadBlob@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotorepouploadblobdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C298(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotorepouploadblobdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C298(value)) }) }))
        "com.atproto.repo.uploadBlob@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotorepouploadblobdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C299(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotorepouploadblobdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C299(value)) }) }))
        "com.atproto.server.createAccount@/defs/main/input/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotoservercreateaccountdefsmaininputschema(context, wire), fn(value) { DecodedValue(type_id, C300(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotoservercreateaccountdefsmaininputschema(context, wire), fn(value) { DecodedValue(type_id, C300(value)) }) }))
        "com.atproto.server.createAccount@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotoservercreateaccountdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C301(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotoservercreateaccountdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C301(value)) }) }))
        "com.atproto.server.createAccount@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotoservercreateaccountdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C302(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotoservercreateaccountdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C302(value)) }) }))
        "com.atproto.server.createSession@/defs/main/input/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotoservercreatesessiondefsmaininputschema(context, wire), fn(value) { DecodedValue(type_id, C303(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotoservercreatesessiondefsmaininputschema(context, wire), fn(value) { DecodedValue(type_id, C303(value)) }) }))
        "com.atproto.server.createSession@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotoservercreatesessiondefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C304(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotoservercreatesessiondefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C304(value)) }) }))
        "com.atproto.server.createSession@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotoservercreatesessiondefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C305(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotoservercreatesessiondefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C305(value)) }) }))
        "com.atproto.server.deleteSession@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotoserverdeletesessiondefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C306(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotoserverdeletesessiondefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C306(value)) }) }))
        "com.atproto.server.deleteSession@/defs/main/output" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotoserverdeletesessiondefsmainoutput(context, wire), fn(value) { DecodedValue(type_id, C307(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotoserverdeletesessiondefsmainoutput(context, wire), fn(value) { DecodedValue(type_id, C307(value)) }) }))
        "com.atproto.server.deleteSession@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotoserverdeletesessiondefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C308(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotoserverdeletesessiondefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C308(value)) }) }))
        "com.atproto.server.describeServer#contact@/defs/contact" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotoserverdescribeservercontactdefscontact(context, wire), fn(value) { DecodedValue(type_id, C309(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotoserverdescribeservercontactdefscontact(context, wire), fn(value) { DecodedValue(type_id, C309(value)) }) }))
        "com.atproto.server.describeServer#links@/defs/links" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotoserverdescribeserverlinksdefslinks(context, wire), fn(value) { DecodedValue(type_id, C310(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotoserverdescribeserverlinksdefslinks(context, wire), fn(value) { DecodedValue(type_id, C310(value)) }) }))
        "com.atproto.server.describeServer@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotoserverdescribeserverdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C311(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotoserverdescribeserverdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C311(value)) }) }))
        "com.atproto.server.describeServer@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotoserverdescribeserverdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C312(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotoserverdescribeserverdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C312(value)) }) }))
        "com.atproto.server.describeServer@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotoserverdescribeserverdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C313(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotoserverdescribeserverdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C313(value)) }) }))
        "com.atproto.server.getServiceAuth@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotoservergetserviceauthdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C314(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotoservergetserviceauthdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C314(value)) }) }))
        "com.atproto.server.getServiceAuth@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotoservergetserviceauthdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C315(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotoservergetserviceauthdefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C315(value)) }) }))
        "com.atproto.server.getServiceAuth@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotoservergetserviceauthdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C316(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotoservergetserviceauthdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C316(value)) }) }))
        "com.atproto.server.getSession@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotoservergetsessiondefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C317(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotoservergetsessiondefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C317(value)) }) }))
        "com.atproto.server.getSession@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotoservergetsessiondefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C318(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotoservergetsessiondefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C318(value)) }) }))
        "com.atproto.server.getSession@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotoservergetsessiondefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C319(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotoservergetsessiondefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C319(value)) }) }))
        "com.atproto.server.refreshSession@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotoserverrefreshsessiondefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C320(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotoserverrefreshsessiondefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C320(value)) }) }))
        "com.atproto.server.refreshSession@/defs/main/output/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotoserverrefreshsessiondefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C321(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotoserverrefreshsessiondefsmainoutputschema(context, wire), fn(value) { DecodedValue(type_id, C321(value)) }) }))
        "com.atproto.server.refreshSession@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotoserverrefreshsessiondefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C322(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotoserverrefreshsessiondefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C322(value)) }) }))
        "com.atproto.sync.getBlob@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotosyncgetblobdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C323(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotosyncgetblobdefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C323(value)) }) }))
        "com.atproto.sync.getBlob@/defs/main/output" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotosyncgetblobdefsmainoutput(context, wire), fn(value) { DecodedValue(type_id, C324(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotosyncgetblobdefsmainoutput(context, wire), fn(value) { DecodedValue(type_id, C324(value)) }) }))
        "com.atproto.sync.getBlob@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotosyncgetblobdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C325(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotosyncgetblobdefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C325(value)) }) }))
        "com.atproto.sync.getRecord@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotosyncgetrecorddefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C326(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotosyncgetrecorddefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C326(value)) }) }))
        "com.atproto.sync.getRecord@/defs/main/output" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotosyncgetrecorddefsmainoutput(context, wire), fn(value) { DecodedValue(type_id, C327(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotosyncgetrecorddefsmainoutput(context, wire), fn(value) { DecodedValue(type_id, C327(value)) }) }))
        "com.atproto.sync.getRecord@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotosyncgetrecorddefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C328(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotosyncgetrecorddefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C328(value)) }) }))
        "com.atproto.sync.getRepo@/defs/main/input" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotosyncgetrepodefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C329(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotosyncgetrepodefsmaininput(context, wire), fn(value) { DecodedValue(type_id, C329(value)) }) }))
        "com.atproto.sync.getRepo@/defs/main/output" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotosyncgetrepodefsmainoutput(context, wire), fn(value) { DecodedValue(type_id, C330(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotosyncgetrepodefsmainoutput(context, wire), fn(value) { DecodedValue(type_id, C330(value)) }) }))
        "com.atproto.sync.getRepo@/defs/main/parameters" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotosyncgetrepodefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C331(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotosyncgetrepodefsmainparameters(context, wire), fn(value) { DecodedValue(type_id, C331(value)) }) }))
        "com.atproto.sync.subscribeRepos#account@/defs/account" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotosyncsubscribereposaccountdefsaccount(context, wire), fn(value) { DecodedValue(type_id, C332(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotosyncsubscribereposaccountdefsaccount(context, wire), fn(value) { DecodedValue(type_id, C332(value)) }) }))
        "com.atproto.sync.subscribeRepos#commit@/defs/commit" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotosyncsubscribereposcommitdefscommit(context, wire), fn(value) { DecodedValue(type_id, C333(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotosyncsubscribereposcommitdefscommit(context, wire), fn(value) { DecodedValue(type_id, C333(value)) }) }))
        "com.atproto.sync.subscribeRepos#identity@/defs/identity" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotosyncsubscribereposidentitydefsidentity(context, wire), fn(value) { DecodedValue(type_id, C334(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotosyncsubscribereposidentitydefsidentity(context, wire), fn(value) { DecodedValue(type_id, C334(value)) }) }))
        "com.atproto.sync.subscribeRepos#info@/defs/info" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotosyncsubscribereposinfodefsinfo(context, wire), fn(value) { DecodedValue(type_id, C335(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotosyncsubscribereposinfodefsinfo(context, wire), fn(value) { DecodedValue(type_id, C335(value)) }) }))
        "com.atproto.sync.subscribeRepos#repoOp@/defs/repoOp" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotosyncsubscribereposrepoopdefsrepoop(context, wire), fn(value) { DecodedValue(type_id, C336(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotosyncsubscribereposrepoopdefsrepoop(context, wire), fn(value) { DecodedValue(type_id, C336(value)) }) }))
        "com.atproto.sync.subscribeRepos#sync@/defs/sync" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotosyncsubscriberepossyncdefssync(context, wire), fn(value) { DecodedValue(type_id, C337(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotosyncsubscriberepossyncdefssync(context, wire), fn(value) { DecodedValue(type_id, C337(value)) }) }))
        "com.atproto.sync.subscribeRepos@/defs/main/message/schema" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_comatprotosyncsubscribereposdefsmainmessageschema(context, wire), fn(value) { DecodedValue(type_id, C338(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_comatprotosyncsubscribereposdefsmainmessageschema(context, wire), fn(value) { DecodedValue(type_id, C338(value)) }) }))
        "neco.atproto.xrpc#errorBody@/defs/errorBody" -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { result.map(lexicon.decode_necoatprotoxrpcerrorbodydefserrorbody(context, wire), fn(value) { DecodedValue(type_id, C339(value)) }) }, fn(context, wire) { result.map(lexicon.with_defaults_necoatprotoxrpcerrorbodydefserrorbody(context, wire), fn(value) { DecodedValue(type_id, C339(value)) }) }))
        _ -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { decode_graph_json(type_id, context, wire) }, fn(context, wire) { decode_graph_json_defaults(type_id, context, wire) }))
      }
    }
  }
}
pub fn encode(context: lexicon.Context, value: DecodedValue) -> Result(String, lexicon.ValueFailure) { case value.value {
  GraphJson(raw) -> encode_graph_json(value.type_id, context, raw)
  C0(v) -> lexicon.encode_appbskyactordefsadultcontentprefdefsadultcontentpref(context, v)
  C1(v) -> lexicon.encode_appbskyactordefsbskyappprogressguidedefsbskyappprogressguide(context, v)
  C2(v) -> lexicon.encode_appbskyactordefsbskyappstateprefdefsbskyappstatepref(context, v)
  C3(v) -> lexicon.encode_appbskyactordefscontentlabelprefdefscontentlabelpref(context, v)
  C4(v) -> lexicon.encode_appbskyactordefsdeclaredageprefdefsdeclaredagepref(context, v)
  C5(v) -> lexicon.encode_appbskyactordefsfeedviewprefdefsfeedviewpref(context, v)
  C6(v) -> lexicon.encode_appbskyactordefshiddenpostsprefdefshiddenpostspref(context, v)
  C7(v) -> lexicon.encode_appbskyactordefsinterestsprefdefsinterestspref(context, v)
  C8(v) -> lexicon.encode_appbskyactordefsknownfollowersdefsknownfollowers(context, v)
  C9(v) -> lexicon.encode_appbskyactordefslabelerprefitemdefslabelerprefitem(context, v)
  C10(v) -> lexicon.encode_appbskyactordefslabelersprefdefslabelerspref(context, v)
  C11(v) -> lexicon.encode_appbskyactordefsliveeventpreferencesdefsliveeventpreferences(context, v)
  C12(v) -> lexicon.encode_appbskyactordefsmutedworddefsmutedword(context, v)
  C13(v) -> lexicon.encode_appbskyactordefsmutedwordtargetdefsmutedwordtarget(context, v)
  C14(v) -> lexicon.encode_appbskyactordefsmutedwordsprefdefsmutedwordspref(context, v)
  C15(v) -> lexicon.encode_appbskyactordefsnuxdefsnux(context, v)
  C16(v) -> lexicon.encode_appbskyactordefspersonaldetailsprefdefspersonaldetailspref(context, v)
  C17(v) -> lexicon.encode_appbskyactordefspostinteractionsettingsprefdefspostinteractionsettingspref(context, v)
  C18(v) -> lexicon.encode_appbskyactordefspreferencesdefspreferences(context, v)
  C19(v) -> lexicon.encode_appbskyactordefsprofileassociateddefsprofileassociated(context, v)
  C20(v) -> lexicon.encode_appbskyactordefsprofileassociatedactivitysubscriptiondefsprofileassociatedactivitysubscription(context, v)
  C21(v) -> lexicon.encode_appbskyactordefsprofileassociatedchatdefsprofileassociatedchat(context, v)
  C22(v) -> lexicon.encode_appbskyactordefsprofileassociatedgermdefsprofileassociatedgerm(context, v)
  C23(v) -> lexicon.encode_appbskyactordefsprofileviewdefsprofileview(context, v)
  C24(v) -> lexicon.encode_appbskyactordefsprofileviewbasicdefsprofileviewbasic(context, v)
  C25(v) -> lexicon.encode_appbskyactordefsprofileviewdetaileddefsprofileviewdetailed(context, v)
  C26(v) -> lexicon.encode_appbskyactordefssavedfeeddefssavedfeed(context, v)
  C27(v) -> lexicon.encode_appbskyactordefssavedfeedsprefdefssavedfeedspref(context, v)
  C28(v) -> lexicon.encode_appbskyactordefssavedfeedsprefv2defssavedfeedsprefv2(context, v)
  C29(v) -> lexicon.encode_appbskyactordefsstatusviewdefsstatusview(context, v)
  C30(v) -> lexicon.encode_appbskyactordefsthreadviewprefdefsthreadviewpref(context, v)
  C31(v) -> lexicon.encode_appbskyactordefsverificationprefsdefsverificationprefs(context, v)
  C32(v) -> lexicon.encode_appbskyactordefsverificationstatedefsverificationstate(context, v)
  C33(v) -> lexicon.encode_appbskyactordefsverificationviewdefsverificationview(context, v)
  C34(v) -> lexicon.encode_appbskyactordefsviewerstatedefsviewerstate(context, v)
  C35(v) -> lexicon.encode_appbskyactorgetpreferencesdefsmaininput(context, v)
  C36(v) -> lexicon.encode_appbskyactorgetpreferencesdefsmainoutputschema(context, v)
  C37(v) -> lexicon.encode_appbskyactorgetpreferencesdefsmainparameters(context, v)
  C38(v) -> lexicon.encode_appbskyactorgetprofiledefsmaininput(context, v)
  C39(v) -> lexicon.encode_appbskyactorgetprofiledefsmainoutputschema(context, v)
  C40(v) -> lexicon.encode_appbskyactorgetprofiledefsmainparameters(context, v)
  C41(v) -> lexicon.encode_appbskyactorgetprofilesdefsmaininput(context, v)
  C42(v) -> lexicon.encode_appbskyactorgetprofilesdefsmainoutputschema(context, v)
  C43(v) -> lexicon.encode_appbskyactorgetprofilesdefsmainparameters(context, v)
  C44(v) -> lexicon.encode_appbskyactorgetsuggestionsdefsmaininput(context, v)
  C45(v) -> lexicon.encode_appbskyactorgetsuggestionsdefsmainoutputschema(context, v)
  C46(v) -> lexicon.encode_appbskyactorgetsuggestionsdefsmainparameters(context, v)
  C47(v) -> lexicon.encode_appbskyactorputpreferencesdefsmaininputschema(context, v)
  C48(v) -> lexicon.encode_appbskyactorputpreferencesdefsmainoutput(context, v)
  C49(v) -> lexicon.encode_appbskyactorputpreferencesdefsmainparameters(context, v)
  C50(v) -> lexicon.encode_appbskyactorsearchactorsdefsmaininput(context, v)
  C51(v) -> lexicon.encode_appbskyactorsearchactorsdefsmainoutputschema(context, v)
  C52(v) -> lexicon.encode_appbskyactorsearchactorsdefsmainparameters(context, v)
  C53(v) -> lexicon.encode_appbskyactorsearchactorstypeaheaddefsmaininput(context, v)
  C54(v) -> lexicon.encode_appbskyactorsearchactorstypeaheaddefsmainoutputschema(context, v)
  C55(v) -> lexicon.encode_appbskyactorsearchactorstypeaheaddefsmainparameters(context, v)
  C56(v) -> lexicon.encode_appbskybookmarkcreatebookmarkdefsmaininputschema(context, v)
  C57(v) -> lexicon.encode_appbskybookmarkcreatebookmarkdefsmainoutput(context, v)
  C58(v) -> lexicon.encode_appbskybookmarkcreatebookmarkdefsmainparameters(context, v)
  C59(v) -> lexicon.encode_appbskybookmarkdefsbookmarkdefsbookmark(context, v)
  C60(v) -> lexicon.encode_appbskybookmarkdefsbookmarkviewdefsbookmarkview(context, v)
  C61(v) -> lexicon.encode_appbskybookmarkdeletebookmarkdefsmaininputschema(context, v)
  C62(v) -> lexicon.encode_appbskybookmarkdeletebookmarkdefsmainoutput(context, v)
  C63(v) -> lexicon.encode_appbskybookmarkdeletebookmarkdefsmainparameters(context, v)
  C64(v) -> lexicon.encode_appbskybookmarkgetbookmarksdefsmaininput(context, v)
  C65(v) -> lexicon.encode_appbskybookmarkgetbookmarksdefsmainoutputschema(context, v)
  C66(v) -> lexicon.encode_appbskybookmarkgetbookmarksdefsmainparameters(context, v)
  C67(v) -> lexicon.encode_appbskyembeddefsaspectratiodefsaspectratio(context, v)
  C68(v) -> lexicon.encode_appbskyembedexternalcolorrgbdefscolorrgb(context, v)
  C69(v) -> lexicon.encode_appbskyembedexternalexternaldefsexternal(context, v)
  C70(v) -> lexicon.encode_appbskyembedexternalviewdefsview(context, v)
  C71(v) -> lexicon.encode_appbskyembedexternalviewexternaldefsviewexternal(context, v)
  C72(v) -> lexicon.encode_appbskyembedexternalviewexternalsourcedefsviewexternalsource(context, v)
  C73(v) -> lexicon.encode_appbskyembedexternalviewexternalsourcethemedefsviewexternalsourcetheme(context, v)
  C74(v) -> lexicon.encode_appbskyembedexternaldefsmain(context, v)
  C75(v) -> lexicon.encode_appbskyembedgalleryimagedefsimage(context, v)
  C76(v) -> lexicon.encode_appbskyembedgalleryviewdefsview(context, v)
  C77(v) -> lexicon.encode_appbskyembedgalleryviewimagedefsviewimage(context, v)
  C78(v) -> lexicon.encode_appbskyembedgallerydefsmain(context, v)
  C79(v) -> lexicon.encode_appbskyembedimagesimagedefsimage(context, v)
  C80(v) -> lexicon.encode_appbskyembedimagesviewdefsview(context, v)
  C81(v) -> lexicon.encode_appbskyembedimagesviewimagedefsviewimage(context, v)
  C82(v) -> lexicon.encode_appbskyembedimagesdefsmain(context, v)
  C83(v) -> lexicon.encode_appbskyembedrecordviewdefsview(context, v)
  C84(v) -> lexicon.encode_appbskyembedrecordviewblockeddefsviewblocked(context, v)
  C85(v) -> lexicon.encode_appbskyembedrecordviewdetacheddefsviewdetached(context, v)
  C86(v) -> lexicon.encode_appbskyembedrecordviewnotfounddefsviewnotfound(context, v)
  C87(v) -> lexicon.encode_appbskyembedrecordviewrecorddefsviewrecord(context, v)
  C88(v) -> lexicon.encode_appbskyembedrecorddefsmain(context, v)
  C89(v) -> lexicon.encode_appbskyembedrecordwithmediaviewdefsview(context, v)
  C90(v) -> lexicon.encode_appbskyembedrecordwithmediadefsmain(context, v)
  C91(v) -> lexicon.encode_appbskyembedvideocaptiondefscaption(context, v)
  C92(v) -> lexicon.encode_appbskyembedvideoviewdefsview(context, v)
  C93(v) -> lexicon.encode_appbskyembedvideodefsmain(context, v)
  C94(v) -> lexicon.encode_appbskyfeeddefsblockedauthordefsblockedauthor(context, v)
  C95(v) -> lexicon.encode_appbskyfeeddefsblockedpostdefsblockedpost(context, v)
  C96(v) -> lexicon.encode_appbskyfeeddefsfeedviewpostdefsfeedviewpost(context, v)
  C97(v) -> lexicon.encode_appbskyfeeddefsgeneratorviewdefsgeneratorview(context, v)
  C98(v) -> lexicon.encode_appbskyfeeddefsgeneratorviewerstatedefsgeneratorviewerstate(context, v)
  C99(v) -> lexicon.encode_appbskyfeeddefsinteractiondefsinteraction(context, v)
  C100(v) -> lexicon.encode_appbskyfeeddefsknownlikersdefsknownlikers(context, v)
  C101(v) -> lexicon.encode_appbskyfeeddefsnotfoundpostdefsnotfoundpost(context, v)
  C102(v) -> lexicon.encode_appbskyfeeddefspostviewdefspostview(context, v)
  C103(v) -> lexicon.encode_appbskyfeeddefsreasonpindefsreasonpin(context, v)
  C104(v) -> lexicon.encode_appbskyfeeddefsreasonrepostdefsreasonrepost(context, v)
  C105(v) -> lexicon.encode_appbskyfeeddefsreplyrefdefsreplyref(context, v)
  C106(v) -> lexicon.encode_appbskyfeeddefsskeletonfeedpostdefsskeletonfeedpost(context, v)
  C107(v) -> lexicon.encode_appbskyfeeddefsskeletonreasonpindefsskeletonreasonpin(context, v)
  C108(v) -> lexicon.encode_appbskyfeeddefsskeletonreasonrepostdefsskeletonreasonrepost(context, v)
  C109(v) -> lexicon.encode_appbskyfeeddefsthreadcontextdefsthreadcontext(context, v)
  C110(v) -> lexicon.encode_appbskyfeeddefsthreadviewpostdefsthreadviewpost(context, v)
  C111(v) -> lexicon.encode_appbskyfeeddefsthreadgateviewdefsthreadgateview(context, v)
  C112(v) -> lexicon.encode_appbskyfeeddefsviewerstatedefsviewerstate(context, v)
  C113(v) -> lexicon.encode_appbskyfeedgetauthorfeeddefsmaininput(context, v)
  C114(v) -> lexicon.encode_appbskyfeedgetauthorfeeddefsmainoutputschema(context, v)
  C115(v) -> lexicon.encode_appbskyfeedgetauthorfeeddefsmainparameters(context, v)
  C116(v) -> lexicon.encode_appbskyfeedgetfeeddefsmaininput(context, v)
  C117(v) -> lexicon.encode_appbskyfeedgetfeeddefsmainoutputschema(context, v)
  C118(v) -> lexicon.encode_appbskyfeedgetfeeddefsmainparameters(context, v)
  C119(v) -> lexicon.encode_appbskyfeedgetfeedgeneratordefsmaininput(context, v)
  C120(v) -> lexicon.encode_appbskyfeedgetfeedgeneratordefsmainoutputschema(context, v)
  C121(v) -> lexicon.encode_appbskyfeedgetfeedgeneratordefsmainparameters(context, v)
  C122(v) -> lexicon.encode_appbskyfeedgetfeedgeneratorsdefsmaininput(context, v)
  C123(v) -> lexicon.encode_appbskyfeedgetfeedgeneratorsdefsmainoutputschema(context, v)
  C124(v) -> lexicon.encode_appbskyfeedgetfeedgeneratorsdefsmainparameters(context, v)
  C125(v) -> lexicon.encode_appbskyfeedgetlikeslikedefslike(context, v)
  C126(v) -> lexicon.encode_appbskyfeedgetlikesdefsmaininput(context, v)
  C127(v) -> lexicon.encode_appbskyfeedgetlikesdefsmainoutputschema(context, v)
  C128(v) -> lexicon.encode_appbskyfeedgetlikesdefsmainparameters(context, v)
  C129(v) -> lexicon.encode_appbskyfeedgetlistfeeddefsmaininput(context, v)
  C130(v) -> lexicon.encode_appbskyfeedgetlistfeeddefsmainoutputschema(context, v)
  C131(v) -> lexicon.encode_appbskyfeedgetlistfeeddefsmainparameters(context, v)
  C132(v) -> lexicon.encode_appbskyfeedgetpostthreaddefsmaininput(context, v)
  C133(v) -> lexicon.encode_appbskyfeedgetpostthreaddefsmainoutputschema(context, v)
  C134(v) -> lexicon.encode_appbskyfeedgetpostthreaddefsmainparameters(context, v)
  C135(v) -> lexicon.encode_appbskyfeedgetpostsdefsmaininput(context, v)
  C136(v) -> lexicon.encode_appbskyfeedgetpostsdefsmainoutputschema(context, v)
  C137(v) -> lexicon.encode_appbskyfeedgetpostsdefsmainparameters(context, v)
  C138(v) -> lexicon.encode_appbskyfeedgetquotesdefsmaininput(context, v)
  C139(v) -> lexicon.encode_appbskyfeedgetquotesdefsmainoutputschema(context, v)
  C140(v) -> lexicon.encode_appbskyfeedgetquotesdefsmainparameters(context, v)
  C141(v) -> lexicon.encode_appbskyfeedgetrepostedbydefsmaininput(context, v)
  C142(v) -> lexicon.encode_appbskyfeedgetrepostedbydefsmainoutputschema(context, v)
  C143(v) -> lexicon.encode_appbskyfeedgetrepostedbydefsmainparameters(context, v)
  C144(v) -> lexicon.encode_appbskyfeedgetsuggestedfeedsdefsmaininput(context, v)
  C145(v) -> lexicon.encode_appbskyfeedgetsuggestedfeedsdefsmainoutputschema(context, v)
  C146(v) -> lexicon.encode_appbskyfeedgetsuggestedfeedsdefsmainparameters(context, v)
  C147(v) -> lexicon.encode_appbskyfeedgettimelinedefsmaininput(context, v)
  C148(v) -> lexicon.encode_appbskyfeedgettimelinedefsmainoutputschema(context, v)
  C149(v) -> lexicon.encode_appbskyfeedgettimelinedefsmainparameters(context, v)
  C150(v) -> lexicon.encode_appbskyfeedpostentitydefsentity(context, v)
  C151(v) -> lexicon.encode_appbskyfeedpostreplyrefdefsreplyref(context, v)
  C152(v) -> lexicon.encode_appbskyfeedposttextslicedefstextslice(context, v)
  C153(v) -> lexicon.encode_appbskyfeedpostdefsmain(context, v)
  C154(v) -> lexicon.encode_appbskyfeedpostgatedisableruledefsdisablerule(context, v)
  C155(v) -> lexicon.encode_appbskyfeedpostgatedefsmain(context, v)
  C156(v) -> lexicon.encode_appbskyfeedsearchpostsdefsmaininput(context, v)
  C157(v) -> lexicon.encode_appbskyfeedsearchpostsdefsmainoutputschema(context, v)
  C158(v) -> lexicon.encode_appbskyfeedsearchpostsdefsmainparameters(context, v)
  C159(v) -> lexicon.encode_appbskyfeedsendinteractionsdefsmaininputschema(context, v)
  C160(v) -> lexicon.encode_appbskyfeedsendinteractionsdefsmainoutputschema(context, v)
  C161(v) -> lexicon.encode_appbskyfeedsendinteractionsdefsmainparameters(context, v)
  C162(v) -> lexicon.encode_appbskyfeedthreadgatefollowerruledefsfollowerrule(context, v)
  C163(v) -> lexicon.encode_appbskyfeedthreadgatefollowingruledefsfollowingrule(context, v)
  C164(v) -> lexicon.encode_appbskyfeedthreadgatelistruledefslistrule(context, v)
  C165(v) -> lexicon.encode_appbskyfeedthreadgatementionruledefsmentionrule(context, v)
  C166(v) -> lexicon.encode_appbskyfeedthreadgatedefsmain(context, v)
  C167(v) -> lexicon.encode_appbskygraphblockdefsmain(context, v)
  C168(v) -> lexicon.encode_appbskygraphdefslistitemviewdefslistitemview(context, v)
  C169(v) -> lexicon.encode_appbskygraphdefslistpurposedefslistpurpose(context, v)
  C170(v) -> lexicon.encode_appbskygraphdefslistviewdefslistview(context, v)
  C171(v) -> lexicon.encode_appbskygraphdefslistviewbasicdefslistviewbasic(context, v)
  C172(v) -> lexicon.encode_appbskygraphdefslistviewerstatedefslistviewerstate(context, v)
  C173(v) -> lexicon.encode_appbskygraphdefsnotfoundactordefsnotfoundactor(context, v)
  C174(v) -> lexicon.encode_appbskygraphdefsrelationshipdefsrelationship(context, v)
  C175(v) -> lexicon.encode_appbskygraphdefsstarterpackviewdefsstarterpackview(context, v)
  C176(v) -> lexicon.encode_appbskygraphdefsstarterpackviewbasicdefsstarterpackviewbasic(context, v)
  C177(v) -> lexicon.encode_appbskygraphfollowdefsmain(context, v)
  C178(v) -> lexicon.encode_appbskygraphgetblocksdefsmaininput(context, v)
  C179(v) -> lexicon.encode_appbskygraphgetblocksdefsmainoutputschema(context, v)
  C180(v) -> lexicon.encode_appbskygraphgetblocksdefsmainparameters(context, v)
  C181(v) -> lexicon.encode_appbskygraphgetfollowersdefsmaininput(context, v)
  C182(v) -> lexicon.encode_appbskygraphgetfollowersdefsmainoutputschema(context, v)
  C183(v) -> lexicon.encode_appbskygraphgetfollowersdefsmainparameters(context, v)
  C184(v) -> lexicon.encode_appbskygraphgetfollowsdefsmaininput(context, v)
  C185(v) -> lexicon.encode_appbskygraphgetfollowsdefsmainoutputschema(context, v)
  C186(v) -> lexicon.encode_appbskygraphgetfollowsdefsmainparameters(context, v)
  C187(v) -> lexicon.encode_appbskygraphgetknownfollowersdefsmaininput(context, v)
  C188(v) -> lexicon.encode_appbskygraphgetknownfollowersdefsmainoutputschema(context, v)
  C189(v) -> lexicon.encode_appbskygraphgetknownfollowersdefsmainparameters(context, v)
  C190(v) -> lexicon.encode_appbskygraphgetlistdefsmaininput(context, v)
  C191(v) -> lexicon.encode_appbskygraphgetlistdefsmainoutputschema(context, v)
  C192(v) -> lexicon.encode_appbskygraphgetlistdefsmainparameters(context, v)
  C193(v) -> lexicon.encode_appbskygraphgetlistsdefsmaininput(context, v)
  C194(v) -> lexicon.encode_appbskygraphgetlistsdefsmainoutputschema(context, v)
  C195(v) -> lexicon.encode_appbskygraphgetlistsdefsmainparameters(context, v)
  C196(v) -> lexicon.encode_appbskygraphgetmutesdefsmaininput(context, v)
  C197(v) -> lexicon.encode_appbskygraphgetmutesdefsmainoutputschema(context, v)
  C198(v) -> lexicon.encode_appbskygraphgetmutesdefsmainparameters(context, v)
  C199(v) -> lexicon.encode_appbskygraphgetrelationshipsdefsmaininput(context, v)
  C200(v) -> lexicon.encode_appbskygraphgetrelationshipsdefsmainoutputschema(context, v)
  C201(v) -> lexicon.encode_appbskygraphgetrelationshipsdefsmainparameters(context, v)
  C202(v) -> lexicon.encode_appbskygraphgetstarterpackdefsmaininput(context, v)
  C203(v) -> lexicon.encode_appbskygraphgetstarterpackdefsmainoutputschema(context, v)
  C204(v) -> lexicon.encode_appbskygraphgetstarterpackdefsmainparameters(context, v)
  C205(v) -> lexicon.encode_appbskygraphgetstarterpacksdefsmaininput(context, v)
  C206(v) -> lexicon.encode_appbskygraphgetstarterpacksdefsmainoutputschema(context, v)
  C207(v) -> lexicon.encode_appbskygraphgetstarterpacksdefsmainparameters(context, v)
  C208(v) -> lexicon.encode_appbskygraphmuteactordefsmaininputschema(context, v)
  C209(v) -> lexicon.encode_appbskygraphmuteactordefsmainoutput(context, v)
  C210(v) -> lexicon.encode_appbskygraphmuteactordefsmainparameters(context, v)
  C211(v) -> lexicon.encode_appbskygraphunmuteactordefsmaininputschema(context, v)
  C212(v) -> lexicon.encode_appbskygraphunmuteactordefsmainoutput(context, v)
  C213(v) -> lexicon.encode_appbskygraphunmuteactordefsmainparameters(context, v)
  C214(v) -> lexicon.encode_appbskylabelerdefslabelerpoliciesdefslabelerpolicies(context, v)
  C215(v) -> lexicon.encode_appbskylabelerdefslabelerviewdefslabelerview(context, v)
  C216(v) -> lexicon.encode_appbskylabelerdefslabelerviewdetaileddefslabelerviewdetailed(context, v)
  C217(v) -> lexicon.encode_appbskylabelerdefslabelerviewerstatedefslabelerviewerstate(context, v)
  C218(v) -> lexicon.encode_appbskynotificationdefsactivitysubscriptiondefsactivitysubscription(context, v)
  C219(v) -> lexicon.encode_appbskynotificationdefschatpreferencedefschatpreference(context, v)
  C220(v) -> lexicon.encode_appbskynotificationdefsfilterablepreferencedefsfilterablepreference(context, v)
  C221(v) -> lexicon.encode_appbskynotificationdefspreferencedefspreference(context, v)
  C222(v) -> lexicon.encode_appbskynotificationdefspreferencesdefspreferences(context, v)
  C223(v) -> lexicon.encode_appbskynotificationdefsrecorddeleteddefsrecorddeleted(context, v)
  C224(v) -> lexicon.encode_appbskynotificationdefssubjectactivitysubscriptiondefssubjectactivitysubscription(context, v)
  C225(v) -> lexicon.encode_appbskynotificationgetunreadcountdefsmaininput(context, v)
  C226(v) -> lexicon.encode_appbskynotificationgetunreadcountdefsmainoutputschema(context, v)
  C227(v) -> lexicon.encode_appbskynotificationgetunreadcountdefsmainparameters(context, v)
  C228(v) -> lexicon.encode_appbskynotificationlistnotificationsnotificationdefsnotification(context, v)
  C229(v) -> lexicon.encode_appbskynotificationlistnotificationsdefsmaininput(context, v)
  C230(v) -> lexicon.encode_appbskynotificationlistnotificationsdefsmainoutputschema(context, v)
  C231(v) -> lexicon.encode_appbskynotificationlistnotificationsdefsmainparameters(context, v)
  C232(v) -> lexicon.encode_appbskynotificationregisterpushdefsmaininputschema(context, v)
  C233(v) -> lexicon.encode_appbskynotificationregisterpushdefsmainoutput(context, v)
  C234(v) -> lexicon.encode_appbskynotificationregisterpushdefsmainparameters(context, v)
  C235(v) -> lexicon.encode_appbskynotificationupdateseendefsmaininputschema(context, v)
  C236(v) -> lexicon.encode_appbskynotificationupdateseendefsmainoutput(context, v)
  C237(v) -> lexicon.encode_appbskynotificationupdateseendefsmainparameters(context, v)
  C238(v) -> lexicon.encode_appbskyrichtextfacetbyteslicedefsbyteslice(context, v)
  C239(v) -> lexicon.encode_appbskyrichtextfacetlinkdefslink(context, v)
  C240(v) -> lexicon.encode_appbskyrichtextfacetmentiondefsmention(context, v)
  C241(v) -> lexicon.encode_appbskyrichtextfacettagdefstag(context, v)
  C242(v) -> lexicon.encode_appbskyrichtextfacetdefsmain(context, v)
  C243(v) -> lexicon.encode_appbskyvideodefsjobstatusdefsjobstatus(context, v)
  C244(v) -> lexicon.encode_appbskyvideogetjobstatusdefsmaininput(context, v)
  C245(v) -> lexicon.encode_appbskyvideogetjobstatusdefsmainoutputschema(context, v)
  C246(v) -> lexicon.encode_appbskyvideogetjobstatusdefsmainparameters(context, v)
  C247(v) -> lexicon.encode_appbskyvideogetuploadlimitsdefsmaininput(context, v)
  C248(v) -> lexicon.encode_appbskyvideogetuploadlimitsdefsmainoutputschema(context, v)
  C249(v) -> lexicon.encode_appbskyvideogetuploadlimitsdefsmainparameters(context, v)
  C250(v) -> lexicon.encode_appbskyvideouploadvideodefsmaininput(context, v)
  C251(v) -> lexicon.encode_appbskyvideouploadvideodefsmainoutputschema(context, v)
  C252(v) -> lexicon.encode_appbskyvideouploadvideodefsmainparameters(context, v)
  C253(v) -> lexicon.encode_comatprotoidentityresolvehandledefsmaininput(context, v)
  C254(v) -> lexicon.encode_comatprotoidentityresolvehandledefsmainoutputschema(context, v)
  C255(v) -> lexicon.encode_comatprotoidentityresolvehandledefsmainparameters(context, v)
  C256(v) -> lexicon.encode_comatprotolabeldefslabeldefslabel(context, v)
  C257(v) -> lexicon.encode_comatprotolabeldefslabelvaluedefslabelvalue(context, v)
  C258(v) -> lexicon.encode_comatprotolabeldefslabelvaluedefinitiondefslabelvaluedefinition(context, v)
  C259(v) -> lexicon.encode_comatprotolabeldefslabelvaluedefinitionstringsdefslabelvaluedefinitionstrings(context, v)
  C260(v) -> lexicon.encode_comatprotolabeldefsselflabeldefsselflabel(context, v)
  C261(v) -> lexicon.encode_comatprotolabeldefsselflabelsdefsselflabels(context, v)
  C262(v) -> lexicon.encode_comatprotomoderationdefsreasontypedefsreasontype(context, v)
  C263(v) -> lexicon.encode_comatprotomoderationdefssubjecttypedefssubjecttype(context, v)
  C264(v) -> lexicon.encode_comatprotorepoapplywritescreatedefscreate(context, v)
  C265(v) -> lexicon.encode_comatprotorepoapplywritescreateresultdefscreateresult(context, v)
  C266(v) -> lexicon.encode_comatprotorepoapplywritesdeletedefsdelete(context, v)
  C267(v) -> lexicon.encode_comatprotorepoapplywritesdeleteresultdefsdeleteresult(context, v)
  C268(v) -> lexicon.encode_comatprotorepoapplywritesupdatedefsupdate(context, v)
  C269(v) -> lexicon.encode_comatprotorepoapplywritesupdateresultdefsupdateresult(context, v)
  C270(v) -> lexicon.encode_comatprotorepoapplywritesdefsmaininputschema(context, v)
  C271(v) -> lexicon.encode_comatprotorepoapplywritesdefsmainoutputschema(context, v)
  C272(v) -> lexicon.encode_comatprotorepoapplywritesdefsmainparameters(context, v)
  C273(v) -> lexicon.encode_comatprotorepocreaterecorddefsmaininputschema(context, v)
  C274(v) -> lexicon.encode_comatprotorepocreaterecorddefsmainoutputschema(context, v)
  C275(v) -> lexicon.encode_comatprotorepocreaterecorddefsmainparameters(context, v)
  C276(v) -> lexicon.encode_comatprotorepodefscommitmetadefscommitmeta(context, v)
  C277(v) -> lexicon.encode_comatprotorepodeleterecorddefsmaininputschema(context, v)
  C278(v) -> lexicon.encode_comatprotorepodeleterecorddefsmainoutputschema(context, v)
  C279(v) -> lexicon.encode_comatprotorepodeleterecorddefsmainparameters(context, v)
  C280(v) -> lexicon.encode_comatprotorepodescriberepodefsmaininput(context, v)
  C281(v) -> lexicon.encode_comatprotorepodescriberepodefsmainoutputschema(context, v)
  C282(v) -> lexicon.encode_comatprotorepodescriberepodefsmainparameters(context, v)
  C283(v) -> lexicon.encode_comatprotorepogetrecorddefsmaininput(context, v)
  C284(v) -> lexicon.encode_comatprotorepogetrecorddefsmainoutputschema(context, v)
  C285(v) -> lexicon.encode_comatprotorepogetrecorddefsmainparameters(context, v)
  C286(v) -> lexicon.encode_comatprotorepoimportrepodefsmaininput(context, v)
  C287(v) -> lexicon.encode_comatprotorepoimportrepodefsmainoutput(context, v)
  C288(v) -> lexicon.encode_comatprotorepoimportrepodefsmainparameters(context, v)
  C289(v) -> lexicon.encode_comatprotorepolistrecordsrecorddefsrecord(context, v)
  C290(v) -> lexicon.encode_comatprotorepolistrecordsdefsmaininput(context, v)
  C291(v) -> lexicon.encode_comatprotorepolistrecordsdefsmainoutputschema(context, v)
  C292(v) -> lexicon.encode_comatprotorepolistrecordsdefsmainparameters(context, v)
  C293(v) -> lexicon.encode_comatprotorepoputrecorddefsmaininputschema(context, v)
  C294(v) -> lexicon.encode_comatprotorepoputrecorddefsmainoutputschema(context, v)
  C295(v) -> lexicon.encode_comatprotorepoputrecorddefsmainparameters(context, v)
  C296(v) -> lexicon.encode_comatprotorepostrongrefdefsmain(context, v)
  C297(v) -> lexicon.encode_comatprotorepouploadblobdefsmaininput(context, v)
  C298(v) -> lexicon.encode_comatprotorepouploadblobdefsmainoutputschema(context, v)
  C299(v) -> lexicon.encode_comatprotorepouploadblobdefsmainparameters(context, v)
  C300(v) -> lexicon.encode_comatprotoservercreateaccountdefsmaininputschema(context, v)
  C301(v) -> lexicon.encode_comatprotoservercreateaccountdefsmainoutputschema(context, v)
  C302(v) -> lexicon.encode_comatprotoservercreateaccountdefsmainparameters(context, v)
  C303(v) -> lexicon.encode_comatprotoservercreatesessiondefsmaininputschema(context, v)
  C304(v) -> lexicon.encode_comatprotoservercreatesessiondefsmainoutputschema(context, v)
  C305(v) -> lexicon.encode_comatprotoservercreatesessiondefsmainparameters(context, v)
  C306(v) -> lexicon.encode_comatprotoserverdeletesessiondefsmaininput(context, v)
  C307(v) -> lexicon.encode_comatprotoserverdeletesessiondefsmainoutput(context, v)
  C308(v) -> lexicon.encode_comatprotoserverdeletesessiondefsmainparameters(context, v)
  C309(v) -> lexicon.encode_comatprotoserverdescribeservercontactdefscontact(context, v)
  C310(v) -> lexicon.encode_comatprotoserverdescribeserverlinksdefslinks(context, v)
  C311(v) -> lexicon.encode_comatprotoserverdescribeserverdefsmaininput(context, v)
  C312(v) -> lexicon.encode_comatprotoserverdescribeserverdefsmainoutputschema(context, v)
  C313(v) -> lexicon.encode_comatprotoserverdescribeserverdefsmainparameters(context, v)
  C314(v) -> lexicon.encode_comatprotoservergetserviceauthdefsmaininput(context, v)
  C315(v) -> lexicon.encode_comatprotoservergetserviceauthdefsmainoutputschema(context, v)
  C316(v) -> lexicon.encode_comatprotoservergetserviceauthdefsmainparameters(context, v)
  C317(v) -> lexicon.encode_comatprotoservergetsessiondefsmaininput(context, v)
  C318(v) -> lexicon.encode_comatprotoservergetsessiondefsmainoutputschema(context, v)
  C319(v) -> lexicon.encode_comatprotoservergetsessiondefsmainparameters(context, v)
  C320(v) -> lexicon.encode_comatprotoserverrefreshsessiondefsmaininput(context, v)
  C321(v) -> lexicon.encode_comatprotoserverrefreshsessiondefsmainoutputschema(context, v)
  C322(v) -> lexicon.encode_comatprotoserverrefreshsessiondefsmainparameters(context, v)
  C323(v) -> lexicon.encode_comatprotosyncgetblobdefsmaininput(context, v)
  C324(v) -> lexicon.encode_comatprotosyncgetblobdefsmainoutput(context, v)
  C325(v) -> lexicon.encode_comatprotosyncgetblobdefsmainparameters(context, v)
  C326(v) -> lexicon.encode_comatprotosyncgetrecorddefsmaininput(context, v)
  C327(v) -> lexicon.encode_comatprotosyncgetrecorddefsmainoutput(context, v)
  C328(v) -> lexicon.encode_comatprotosyncgetrecorddefsmainparameters(context, v)
  C329(v) -> lexicon.encode_comatprotosyncgetrepodefsmaininput(context, v)
  C330(v) -> lexicon.encode_comatprotosyncgetrepodefsmainoutput(context, v)
  C331(v) -> lexicon.encode_comatprotosyncgetrepodefsmainparameters(context, v)
  C332(v) -> lexicon.encode_comatprotosyncsubscribereposaccountdefsaccount(context, v)
  C333(v) -> lexicon.encode_comatprotosyncsubscribereposcommitdefscommit(context, v)
  C334(v) -> lexicon.encode_comatprotosyncsubscribereposidentitydefsidentity(context, v)
  C335(v) -> lexicon.encode_comatprotosyncsubscribereposinfodefsinfo(context, v)
  C336(v) -> lexicon.encode_comatprotosyncsubscribereposrepoopdefsrepoop(context, v)
  C337(v) -> lexicon.encode_comatprotosyncsubscriberepossyncdefssync(context, v)
  C338(v) -> lexicon.encode_comatprotosyncsubscribereposdefsmainmessageschema(context, v)
  C339(v) -> lexicon.encode_necoatprotoxrpcerrorbodydefserrorbody(context, v)
} }
pub fn decode(codec: Codec, context: lexicon.Context, wire: String) -> Result(DecodedValue, lexicon.ValueFailure) { codec.decode(context, wire) }
pub fn decode_with_defaults(codec: Codec, context: lexicon.Context, wire: String) -> Result(DecodedValue, lexicon.ValueFailure) { codec.decode_with_defaults(context, wire) }
pub fn codec_descriptor(codec: Codec) -> TypeDescriptor { codec.descriptor }
pub fn decoded_type_id(value: DecodedValue) -> String { value.type_id }
pub const type_ids: List(String) = [
  "app.bsky.actor.defs#adultContentPref@/defs/adultContentPref",
  "app.bsky.actor.defs#adultContentPref@/defs/adultContentPref/$extras",
  "app.bsky.actor.defs#adultContentPref@/defs/adultContentPref/properties/enabled",
  "app.bsky.actor.defs#bskyAppProgressGuide@/defs/bskyAppProgressGuide",
  "app.bsky.actor.defs#bskyAppProgressGuide@/defs/bskyAppProgressGuide/$extras",
  "app.bsky.actor.defs#bskyAppProgressGuide@/defs/bskyAppProgressGuide/properties/guide",
  "app.bsky.actor.defs#bskyAppStatePref@/defs/bskyAppStatePref",
  "app.bsky.actor.defs#bskyAppStatePref@/defs/bskyAppStatePref/$extras",
  "app.bsky.actor.defs#bskyAppStatePref@/defs/bskyAppStatePref/properties/activeProgressGuide",
  "app.bsky.actor.defs#bskyAppStatePref@/defs/bskyAppStatePref/properties/isBetaUser",
  "app.bsky.actor.defs#bskyAppStatePref@/defs/bskyAppStatePref/properties/nuxs",
  "app.bsky.actor.defs#bskyAppStatePref@/defs/bskyAppStatePref/properties/nuxs/items",
  "app.bsky.actor.defs#bskyAppStatePref@/defs/bskyAppStatePref/properties/queuedNudges",
  "app.bsky.actor.defs#bskyAppStatePref@/defs/bskyAppStatePref/properties/queuedNudges/items",
  "app.bsky.actor.defs#contentLabelPref@/defs/contentLabelPref",
  "app.bsky.actor.defs#contentLabelPref@/defs/contentLabelPref/$extras",
  "app.bsky.actor.defs#contentLabelPref@/defs/contentLabelPref/properties/label",
  "app.bsky.actor.defs#contentLabelPref@/defs/contentLabelPref/properties/labelerDid",
  "app.bsky.actor.defs#contentLabelPref@/defs/contentLabelPref/properties/visibility",
  "app.bsky.actor.defs#declaredAgePref@/defs/declaredAgePref",
  "app.bsky.actor.defs#declaredAgePref@/defs/declaredAgePref/$extras",
  "app.bsky.actor.defs#declaredAgePref@/defs/declaredAgePref/properties/isOverAge13",
  "app.bsky.actor.defs#declaredAgePref@/defs/declaredAgePref/properties/isOverAge16",
  "app.bsky.actor.defs#declaredAgePref@/defs/declaredAgePref/properties/isOverAge18",
  "app.bsky.actor.defs#feedViewPref@/defs/feedViewPref",
  "app.bsky.actor.defs#feedViewPref@/defs/feedViewPref/$extras",
  "app.bsky.actor.defs#feedViewPref@/defs/feedViewPref/properties/feed",
  "app.bsky.actor.defs#feedViewPref@/defs/feedViewPref/properties/hideQuotePosts",
  "app.bsky.actor.defs#feedViewPref@/defs/feedViewPref/properties/hideReplies",
  "app.bsky.actor.defs#feedViewPref@/defs/feedViewPref/properties/hideRepliesByLikeCount",
  "app.bsky.actor.defs#feedViewPref@/defs/feedViewPref/properties/hideRepliesByUnfollowed",
  "app.bsky.actor.defs#feedViewPref@/defs/feedViewPref/properties/hideReposts",
  "app.bsky.actor.defs#hiddenPostsPref@/defs/hiddenPostsPref",
  "app.bsky.actor.defs#hiddenPostsPref@/defs/hiddenPostsPref/$extras",
  "app.bsky.actor.defs#hiddenPostsPref@/defs/hiddenPostsPref/properties/items",
  "app.bsky.actor.defs#hiddenPostsPref@/defs/hiddenPostsPref/properties/items/items",
  "app.bsky.actor.defs#interestsPref@/defs/interestsPref",
  "app.bsky.actor.defs#interestsPref@/defs/interestsPref/$extras",
  "app.bsky.actor.defs#interestsPref@/defs/interestsPref/properties/tags",
  "app.bsky.actor.defs#interestsPref@/defs/interestsPref/properties/tags/items",
  "app.bsky.actor.defs#interestsPref@/defs/interestsPref/properties/updatedAt",
  "app.bsky.actor.defs#knownFollowers@/defs/knownFollowers",
  "app.bsky.actor.defs#knownFollowers@/defs/knownFollowers/$extras",
  "app.bsky.actor.defs#knownFollowers@/defs/knownFollowers/properties/count",
  "app.bsky.actor.defs#knownFollowers@/defs/knownFollowers/properties/followers",
  "app.bsky.actor.defs#knownFollowers@/defs/knownFollowers/properties/followers/items",
  "app.bsky.actor.defs#labelerPrefItem@/defs/labelerPrefItem",
  "app.bsky.actor.defs#labelerPrefItem@/defs/labelerPrefItem/$extras",
  "app.bsky.actor.defs#labelerPrefItem@/defs/labelerPrefItem/properties/did",
  "app.bsky.actor.defs#labelersPref@/defs/labelersPref",
  "app.bsky.actor.defs#labelersPref@/defs/labelersPref/$extras",
  "app.bsky.actor.defs#labelersPref@/defs/labelersPref/properties/labelers",
  "app.bsky.actor.defs#labelersPref@/defs/labelersPref/properties/labelers/items",
  "app.bsky.actor.defs#liveEventPreferences@/defs/liveEventPreferences",
  "app.bsky.actor.defs#liveEventPreferences@/defs/liveEventPreferences/$extras",
  "app.bsky.actor.defs#liveEventPreferences@/defs/liveEventPreferences/properties/hiddenFeedIds",
  "app.bsky.actor.defs#liveEventPreferences@/defs/liveEventPreferences/properties/hiddenFeedIds/items",
  "app.bsky.actor.defs#liveEventPreferences@/defs/liveEventPreferences/properties/hideAllFeeds",
  "app.bsky.actor.defs#mutedWord@/defs/mutedWord",
  "app.bsky.actor.defs#mutedWord@/defs/mutedWord/$extras",
  "app.bsky.actor.defs#mutedWord@/defs/mutedWord/properties/actorTarget",
  "app.bsky.actor.defs#mutedWord@/defs/mutedWord/properties/expiresAt",
  "app.bsky.actor.defs#mutedWord@/defs/mutedWord/properties/id",
  "app.bsky.actor.defs#mutedWord@/defs/mutedWord/properties/targets",
  "app.bsky.actor.defs#mutedWord@/defs/mutedWord/properties/targets/items",
  "app.bsky.actor.defs#mutedWord@/defs/mutedWord/properties/value",
  "app.bsky.actor.defs#mutedWordTarget@/defs/mutedWordTarget",
  "app.bsky.actor.defs#mutedWordsPref@/defs/mutedWordsPref",
  "app.bsky.actor.defs#mutedWordsPref@/defs/mutedWordsPref/$extras",
  "app.bsky.actor.defs#mutedWordsPref@/defs/mutedWordsPref/properties/items",
  "app.bsky.actor.defs#mutedWordsPref@/defs/mutedWordsPref/properties/items/items",
  "app.bsky.actor.defs#nux@/defs/nux",
  "app.bsky.actor.defs#nux@/defs/nux/$extras",
  "app.bsky.actor.defs#nux@/defs/nux/properties/completed",
  "app.bsky.actor.defs#nux@/defs/nux/properties/data",
  "app.bsky.actor.defs#nux@/defs/nux/properties/expiresAt",
  "app.bsky.actor.defs#nux@/defs/nux/properties/id",
  "app.bsky.actor.defs#personalDetailsPref@/defs/personalDetailsPref",
  "app.bsky.actor.defs#personalDetailsPref@/defs/personalDetailsPref/$extras",
  "app.bsky.actor.defs#personalDetailsPref@/defs/personalDetailsPref/properties/birthDate",
  "app.bsky.actor.defs#postInteractionSettingsPref@/defs/postInteractionSettingsPref",
  "app.bsky.actor.defs#postInteractionSettingsPref@/defs/postInteractionSettingsPref/$extras",
  "app.bsky.actor.defs#postInteractionSettingsPref@/defs/postInteractionSettingsPref/properties/postgateEmbeddingRules",
  "app.bsky.actor.defs#postInteractionSettingsPref@/defs/postInteractionSettingsPref/properties/postgateEmbeddingRules/items",
  "app.bsky.actor.defs#postInteractionSettingsPref@/defs/postInteractionSettingsPref/properties/postgateEmbeddingRules/items/$open-union-value",
  "app.bsky.actor.defs#postInteractionSettingsPref@/defs/postInteractionSettingsPref/properties/postgateEmbeddingRules/items/$otherwise-extras",
  "app.bsky.actor.defs#postInteractionSettingsPref@/defs/postInteractionSettingsPref/properties/postgateEmbeddingRules/items/$otherwise-tag",
  "app.bsky.actor.defs#postInteractionSettingsPref@/defs/postInteractionSettingsPref/properties/postgateEmbeddingRules/items/$variant/app.bsky.feed.postgate#disableRule",
  "app.bsky.actor.defs#postInteractionSettingsPref@/defs/postInteractionSettingsPref/properties/postgateEmbeddingRules/items/$variant/app.bsky.feed.postgate#disableRule/$tag",
  "app.bsky.actor.defs#postInteractionSettingsPref@/defs/postInteractionSettingsPref/properties/threadgateAllowRules",
  "app.bsky.actor.defs#postInteractionSettingsPref@/defs/postInteractionSettingsPref/properties/threadgateAllowRules/items",
  "app.bsky.actor.defs#postInteractionSettingsPref@/defs/postInteractionSettingsPref/properties/threadgateAllowRules/items/$open-union-value",
  "app.bsky.actor.defs#postInteractionSettingsPref@/defs/postInteractionSettingsPref/properties/threadgateAllowRules/items/$otherwise-extras",
  "app.bsky.actor.defs#postInteractionSettingsPref@/defs/postInteractionSettingsPref/properties/threadgateAllowRules/items/$otherwise-tag",
  "app.bsky.actor.defs#postInteractionSettingsPref@/defs/postInteractionSettingsPref/properties/threadgateAllowRules/items/$variant/app.bsky.feed.threadgate#followerRule",
  "app.bsky.actor.defs#postInteractionSettingsPref@/defs/postInteractionSettingsPref/properties/threadgateAllowRules/items/$variant/app.bsky.feed.threadgate#followerRule/$tag",
  "app.bsky.actor.defs#postInteractionSettingsPref@/defs/postInteractionSettingsPref/properties/threadgateAllowRules/items/$variant/app.bsky.feed.threadgate#followingRule",
  "app.bsky.actor.defs#postInteractionSettingsPref@/defs/postInteractionSettingsPref/properties/threadgateAllowRules/items/$variant/app.bsky.feed.threadgate#followingRule/$tag",
  "app.bsky.actor.defs#postInteractionSettingsPref@/defs/postInteractionSettingsPref/properties/threadgateAllowRules/items/$variant/app.bsky.feed.threadgate#listRule",
  "app.bsky.actor.defs#postInteractionSettingsPref@/defs/postInteractionSettingsPref/properties/threadgateAllowRules/items/$variant/app.bsky.feed.threadgate#listRule/$tag",
  "app.bsky.actor.defs#postInteractionSettingsPref@/defs/postInteractionSettingsPref/properties/threadgateAllowRules/items/$variant/app.bsky.feed.threadgate#mentionRule",
  "app.bsky.actor.defs#postInteractionSettingsPref@/defs/postInteractionSettingsPref/properties/threadgateAllowRules/items/$variant/app.bsky.feed.threadgate#mentionRule/$tag",
  "app.bsky.actor.defs#preferences@/defs/preferences",
  "app.bsky.actor.defs#preferences@/defs/preferences/items",
  "app.bsky.actor.defs#preferences@/defs/preferences/items/$open-union-value",
  "app.bsky.actor.defs#preferences@/defs/preferences/items/$otherwise-extras",
  "app.bsky.actor.defs#preferences@/defs/preferences/items/$otherwise-tag",
  "app.bsky.actor.defs#preferences@/defs/preferences/items/$variant/app.bsky.actor.defs#adultContentPref",
  "app.bsky.actor.defs#preferences@/defs/preferences/items/$variant/app.bsky.actor.defs#adultContentPref/$tag",
  "app.bsky.actor.defs#preferences@/defs/preferences/items/$variant/app.bsky.actor.defs#bskyAppStatePref",
  "app.bsky.actor.defs#preferences@/defs/preferences/items/$variant/app.bsky.actor.defs#bskyAppStatePref/$tag",
  "app.bsky.actor.defs#preferences@/defs/preferences/items/$variant/app.bsky.actor.defs#contentLabelPref",
  "app.bsky.actor.defs#preferences@/defs/preferences/items/$variant/app.bsky.actor.defs#contentLabelPref/$tag",
  "app.bsky.actor.defs#preferences@/defs/preferences/items/$variant/app.bsky.actor.defs#declaredAgePref",
  "app.bsky.actor.defs#preferences@/defs/preferences/items/$variant/app.bsky.actor.defs#declaredAgePref/$tag",
  "app.bsky.actor.defs#preferences@/defs/preferences/items/$variant/app.bsky.actor.defs#feedViewPref",
  "app.bsky.actor.defs#preferences@/defs/preferences/items/$variant/app.bsky.actor.defs#feedViewPref/$tag",
  "app.bsky.actor.defs#preferences@/defs/preferences/items/$variant/app.bsky.actor.defs#hiddenPostsPref",
  "app.bsky.actor.defs#preferences@/defs/preferences/items/$variant/app.bsky.actor.defs#hiddenPostsPref/$tag",
  "app.bsky.actor.defs#preferences@/defs/preferences/items/$variant/app.bsky.actor.defs#interestsPref",
  "app.bsky.actor.defs#preferences@/defs/preferences/items/$variant/app.bsky.actor.defs#interestsPref/$tag",
  "app.bsky.actor.defs#preferences@/defs/preferences/items/$variant/app.bsky.actor.defs#labelersPref",
  "app.bsky.actor.defs#preferences@/defs/preferences/items/$variant/app.bsky.actor.defs#labelersPref/$tag",
  "app.bsky.actor.defs#preferences@/defs/preferences/items/$variant/app.bsky.actor.defs#liveEventPreferences",
  "app.bsky.actor.defs#preferences@/defs/preferences/items/$variant/app.bsky.actor.defs#liveEventPreferences/$tag",
  "app.bsky.actor.defs#preferences@/defs/preferences/items/$variant/app.bsky.actor.defs#mutedWordsPref",
  "app.bsky.actor.defs#preferences@/defs/preferences/items/$variant/app.bsky.actor.defs#mutedWordsPref/$tag",
  "app.bsky.actor.defs#preferences@/defs/preferences/items/$variant/app.bsky.actor.defs#personalDetailsPref",
  "app.bsky.actor.defs#preferences@/defs/preferences/items/$variant/app.bsky.actor.defs#personalDetailsPref/$tag",
  "app.bsky.actor.defs#preferences@/defs/preferences/items/$variant/app.bsky.actor.defs#postInteractionSettingsPref",
  "app.bsky.actor.defs#preferences@/defs/preferences/items/$variant/app.bsky.actor.defs#postInteractionSettingsPref/$tag",
  "app.bsky.actor.defs#preferences@/defs/preferences/items/$variant/app.bsky.actor.defs#savedFeedsPref",
  "app.bsky.actor.defs#preferences@/defs/preferences/items/$variant/app.bsky.actor.defs#savedFeedsPref/$tag",
  "app.bsky.actor.defs#preferences@/defs/preferences/items/$variant/app.bsky.actor.defs#savedFeedsPrefV2",
  "app.bsky.actor.defs#preferences@/defs/preferences/items/$variant/app.bsky.actor.defs#savedFeedsPrefV2/$tag",
  "app.bsky.actor.defs#preferences@/defs/preferences/items/$variant/app.bsky.actor.defs#threadViewPref",
  "app.bsky.actor.defs#preferences@/defs/preferences/items/$variant/app.bsky.actor.defs#threadViewPref/$tag",
  "app.bsky.actor.defs#preferences@/defs/preferences/items/$variant/app.bsky.actor.defs#verificationPrefs",
  "app.bsky.actor.defs#preferences@/defs/preferences/items/$variant/app.bsky.actor.defs#verificationPrefs/$tag",
  "app.bsky.actor.defs#profileAssociated@/defs/profileAssociated",
  "app.bsky.actor.defs#profileAssociated@/defs/profileAssociated/$extras",
  "app.bsky.actor.defs#profileAssociated@/defs/profileAssociated/properties/activitySubscription",
  "app.bsky.actor.defs#profileAssociated@/defs/profileAssociated/properties/chat",
  "app.bsky.actor.defs#profileAssociated@/defs/profileAssociated/properties/feedgens",
  "app.bsky.actor.defs#profileAssociated@/defs/profileAssociated/properties/germ",
  "app.bsky.actor.defs#profileAssociated@/defs/profileAssociated/properties/labeler",
  "app.bsky.actor.defs#profileAssociated@/defs/profileAssociated/properties/lists",
  "app.bsky.actor.defs#profileAssociated@/defs/profileAssociated/properties/starterPacks",
  "app.bsky.actor.defs#profileAssociatedActivitySubscription@/defs/profileAssociatedActivitySubscription",
  "app.bsky.actor.defs#profileAssociatedActivitySubscription@/defs/profileAssociatedActivitySubscription/$extras",
  "app.bsky.actor.defs#profileAssociatedActivitySubscription@/defs/profileAssociatedActivitySubscription/properties/allowSubscriptions",
  "app.bsky.actor.defs#profileAssociatedChat@/defs/profileAssociatedChat",
  "app.bsky.actor.defs#profileAssociatedChat@/defs/profileAssociatedChat/$extras",
  "app.bsky.actor.defs#profileAssociatedChat@/defs/profileAssociatedChat/properties/allowGroupInvites",
  "app.bsky.actor.defs#profileAssociatedChat@/defs/profileAssociatedChat/properties/allowIncoming",
  "app.bsky.actor.defs#profileAssociatedGerm@/defs/profileAssociatedGerm",
  "app.bsky.actor.defs#profileAssociatedGerm@/defs/profileAssociatedGerm/$extras",
  "app.bsky.actor.defs#profileAssociatedGerm@/defs/profileAssociatedGerm/properties/messageMeUrl",
  "app.bsky.actor.defs#profileAssociatedGerm@/defs/profileAssociatedGerm/properties/showButtonTo",
  "app.bsky.actor.defs#profileView@/defs/profileView",
  "app.bsky.actor.defs#profileView@/defs/profileView/$extras",
  "app.bsky.actor.defs#profileView@/defs/profileView/properties/associated",
  "app.bsky.actor.defs#profileView@/defs/profileView/properties/avatar",
  "app.bsky.actor.defs#profileView@/defs/profileView/properties/createdAt",
  "app.bsky.actor.defs#profileView@/defs/profileView/properties/debug",
  "app.bsky.actor.defs#profileView@/defs/profileView/properties/description",
  "app.bsky.actor.defs#profileView@/defs/profileView/properties/did",
  "app.bsky.actor.defs#profileView@/defs/profileView/properties/displayName",
  "app.bsky.actor.defs#profileView@/defs/profileView/properties/handle",
  "app.bsky.actor.defs#profileView@/defs/profileView/properties/indexedAt",
  "app.bsky.actor.defs#profileView@/defs/profileView/properties/labels",
  "app.bsky.actor.defs#profileView@/defs/profileView/properties/labels/items",
  "app.bsky.actor.defs#profileView@/defs/profileView/properties/pronouns",
  "app.bsky.actor.defs#profileView@/defs/profileView/properties/status",
  "app.bsky.actor.defs#profileView@/defs/profileView/properties/verification",
  "app.bsky.actor.defs#profileView@/defs/profileView/properties/viewer",
  "app.bsky.actor.defs#profileViewBasic@/defs/profileViewBasic",
  "app.bsky.actor.defs#profileViewBasic@/defs/profileViewBasic/$extras",
  "app.bsky.actor.defs#profileViewBasic@/defs/profileViewBasic/properties/associated",
  "app.bsky.actor.defs#profileViewBasic@/defs/profileViewBasic/properties/avatar",
  "app.bsky.actor.defs#profileViewBasic@/defs/profileViewBasic/properties/createdAt",
  "app.bsky.actor.defs#profileViewBasic@/defs/profileViewBasic/properties/debug",
  "app.bsky.actor.defs#profileViewBasic@/defs/profileViewBasic/properties/did",
  "app.bsky.actor.defs#profileViewBasic@/defs/profileViewBasic/properties/displayName",
  "app.bsky.actor.defs#profileViewBasic@/defs/profileViewBasic/properties/handle",
  "app.bsky.actor.defs#profileViewBasic@/defs/profileViewBasic/properties/labels",
  "app.bsky.actor.defs#profileViewBasic@/defs/profileViewBasic/properties/labels/items",
  "app.bsky.actor.defs#profileViewBasic@/defs/profileViewBasic/properties/pronouns",
  "app.bsky.actor.defs#profileViewBasic@/defs/profileViewBasic/properties/status",
  "app.bsky.actor.defs#profileViewBasic@/defs/profileViewBasic/properties/verification",
  "app.bsky.actor.defs#profileViewBasic@/defs/profileViewBasic/properties/viewer",
  "app.bsky.actor.defs#profileViewDetailed@/defs/profileViewDetailed",
  "app.bsky.actor.defs#profileViewDetailed@/defs/profileViewDetailed/$extras",
  "app.bsky.actor.defs#profileViewDetailed@/defs/profileViewDetailed/properties/associated",
  "app.bsky.actor.defs#profileViewDetailed@/defs/profileViewDetailed/properties/avatar",
  "app.bsky.actor.defs#profileViewDetailed@/defs/profileViewDetailed/properties/banner",
  "app.bsky.actor.defs#profileViewDetailed@/defs/profileViewDetailed/properties/createdAt",
  "app.bsky.actor.defs#profileViewDetailed@/defs/profileViewDetailed/properties/debug",
  "app.bsky.actor.defs#profileViewDetailed@/defs/profileViewDetailed/properties/description",
  "app.bsky.actor.defs#profileViewDetailed@/defs/profileViewDetailed/properties/did",
  "app.bsky.actor.defs#profileViewDetailed@/defs/profileViewDetailed/properties/displayName",
  "app.bsky.actor.defs#profileViewDetailed@/defs/profileViewDetailed/properties/followersCount",
  "app.bsky.actor.defs#profileViewDetailed@/defs/profileViewDetailed/properties/followsCount",
  "app.bsky.actor.defs#profileViewDetailed@/defs/profileViewDetailed/properties/handle",
  "app.bsky.actor.defs#profileViewDetailed@/defs/profileViewDetailed/properties/indexedAt",
  "app.bsky.actor.defs#profileViewDetailed@/defs/profileViewDetailed/properties/joinedViaStarterPack",
  "app.bsky.actor.defs#profileViewDetailed@/defs/profileViewDetailed/properties/labels",
  "app.bsky.actor.defs#profileViewDetailed@/defs/profileViewDetailed/properties/labels/items",
  "app.bsky.actor.defs#profileViewDetailed@/defs/profileViewDetailed/properties/pinnedPost",
  "app.bsky.actor.defs#profileViewDetailed@/defs/profileViewDetailed/properties/postsCount",
  "app.bsky.actor.defs#profileViewDetailed@/defs/profileViewDetailed/properties/pronouns",
  "app.bsky.actor.defs#profileViewDetailed@/defs/profileViewDetailed/properties/status",
  "app.bsky.actor.defs#profileViewDetailed@/defs/profileViewDetailed/properties/verification",
  "app.bsky.actor.defs#profileViewDetailed@/defs/profileViewDetailed/properties/viewer",
  "app.bsky.actor.defs#profileViewDetailed@/defs/profileViewDetailed/properties/website",
  "app.bsky.actor.defs#savedFeed@/defs/savedFeed",
  "app.bsky.actor.defs#savedFeed@/defs/savedFeed/$extras",
  "app.bsky.actor.defs#savedFeed@/defs/savedFeed/properties/id",
  "app.bsky.actor.defs#savedFeed@/defs/savedFeed/properties/pinned",
  "app.bsky.actor.defs#savedFeed@/defs/savedFeed/properties/type",
  "app.bsky.actor.defs#savedFeed@/defs/savedFeed/properties/value",
  "app.bsky.actor.defs#savedFeedsPref@/defs/savedFeedsPref",
  "app.bsky.actor.defs#savedFeedsPref@/defs/savedFeedsPref/$extras",
  "app.bsky.actor.defs#savedFeedsPref@/defs/savedFeedsPref/properties/pinned",
  "app.bsky.actor.defs#savedFeedsPref@/defs/savedFeedsPref/properties/pinned/items",
  "app.bsky.actor.defs#savedFeedsPref@/defs/savedFeedsPref/properties/saved",
  "app.bsky.actor.defs#savedFeedsPref@/defs/savedFeedsPref/properties/saved/items",
  "app.bsky.actor.defs#savedFeedsPref@/defs/savedFeedsPref/properties/timelineIndex",
  "app.bsky.actor.defs#savedFeedsPrefV2@/defs/savedFeedsPrefV2",
  "app.bsky.actor.defs#savedFeedsPrefV2@/defs/savedFeedsPrefV2/$extras",
  "app.bsky.actor.defs#savedFeedsPrefV2@/defs/savedFeedsPrefV2/properties/items",
  "app.bsky.actor.defs#savedFeedsPrefV2@/defs/savedFeedsPrefV2/properties/items/items",
  "app.bsky.actor.defs#statusView@/defs/statusView",
  "app.bsky.actor.defs#statusView@/defs/statusView/$extras",
  "app.bsky.actor.defs#statusView@/defs/statusView/properties/cid",
  "app.bsky.actor.defs#statusView@/defs/statusView/properties/embed",
  "app.bsky.actor.defs#statusView@/defs/statusView/properties/embed/$open-union-value",
  "app.bsky.actor.defs#statusView@/defs/statusView/properties/embed/$otherwise-extras",
  "app.bsky.actor.defs#statusView@/defs/statusView/properties/embed/$otherwise-tag",
  "app.bsky.actor.defs#statusView@/defs/statusView/properties/embed/$variant/app.bsky.embed.external#view",
  "app.bsky.actor.defs#statusView@/defs/statusView/properties/embed/$variant/app.bsky.embed.external#view/$tag",
  "app.bsky.actor.defs#statusView@/defs/statusView/properties/expiresAt",
  "app.bsky.actor.defs#statusView@/defs/statusView/properties/isActive",
  "app.bsky.actor.defs#statusView@/defs/statusView/properties/isDisabled",
  "app.bsky.actor.defs#statusView@/defs/statusView/properties/labels",
  "app.bsky.actor.defs#statusView@/defs/statusView/properties/labels/items",
  "app.bsky.actor.defs#statusView@/defs/statusView/properties/record",
  "app.bsky.actor.defs#statusView@/defs/statusView/properties/status",
  "app.bsky.actor.defs#statusView@/defs/statusView/properties/uri",
  "app.bsky.actor.defs#threadViewPref@/defs/threadViewPref",
  "app.bsky.actor.defs#threadViewPref@/defs/threadViewPref/$extras",
  "app.bsky.actor.defs#threadViewPref@/defs/threadViewPref/properties/sort",
  "app.bsky.actor.defs#verificationPrefs@/defs/verificationPrefs",
  "app.bsky.actor.defs#verificationPrefs@/defs/verificationPrefs/$extras",
  "app.bsky.actor.defs#verificationPrefs@/defs/verificationPrefs/properties/hideBadges",
  "app.bsky.actor.defs#verificationState@/defs/verificationState",
  "app.bsky.actor.defs#verificationState@/defs/verificationState/$extras",
  "app.bsky.actor.defs#verificationState@/defs/verificationState/properties/trustedVerifierStatus",
  "app.bsky.actor.defs#verificationState@/defs/verificationState/properties/verifications",
  "app.bsky.actor.defs#verificationState@/defs/verificationState/properties/verifications/items",
  "app.bsky.actor.defs#verificationState@/defs/verificationState/properties/verifiedStatus",
  "app.bsky.actor.defs#verificationView@/defs/verificationView",
  "app.bsky.actor.defs#verificationView@/defs/verificationView/$extras",
  "app.bsky.actor.defs#verificationView@/defs/verificationView/properties/createdAt",
  "app.bsky.actor.defs#verificationView@/defs/verificationView/properties/isValid",
  "app.bsky.actor.defs#verificationView@/defs/verificationView/properties/issuer",
  "app.bsky.actor.defs#verificationView@/defs/verificationView/properties/issuerDisplayName",
  "app.bsky.actor.defs#verificationView@/defs/verificationView/properties/issuerHandle",
  "app.bsky.actor.defs#verificationView@/defs/verificationView/properties/uri",
  "app.bsky.actor.defs#viewerState@/defs/viewerState",
  "app.bsky.actor.defs#viewerState@/defs/viewerState/$extras",
  "app.bsky.actor.defs#viewerState@/defs/viewerState/properties/activitySubscription",
  "app.bsky.actor.defs#viewerState@/defs/viewerState/properties/blockedBy",
  "app.bsky.actor.defs#viewerState@/defs/viewerState/properties/blocking",
  "app.bsky.actor.defs#viewerState@/defs/viewerState/properties/blockingByList",
  "app.bsky.actor.defs#viewerState@/defs/viewerState/properties/followedBy",
  "app.bsky.actor.defs#viewerState@/defs/viewerState/properties/following",
  "app.bsky.actor.defs#viewerState@/defs/viewerState/properties/knownFollowers",
  "app.bsky.actor.defs#viewerState@/defs/viewerState/properties/muted",
  "app.bsky.actor.defs#viewerState@/defs/viewerState/properties/mutedByList",
  "app.bsky.actor.defs#viewerState@/defs/viewerState/properties/mutedOnlyQuoteposts",
  "app.bsky.actor.defs#viewerState@/defs/viewerState/properties/mutedOnlyReposts",
  "app.bsky.actor.getPreferences@/defs/main/input",
  "app.bsky.actor.getPreferences@/defs/main/output/schema",
  "app.bsky.actor.getPreferences@/defs/main/output/schema/$extras",
  "app.bsky.actor.getPreferences@/defs/main/output/schema/properties/preferences",
  "app.bsky.actor.getPreferences@/defs/main/parameters",
  "app.bsky.actor.getPreferences@/defs/main/parameters/$extras",
  "app.bsky.actor.getProfile@/defs/main/input",
  "app.bsky.actor.getProfile@/defs/main/output/schema",
  "app.bsky.actor.getProfile@/defs/main/parameters",
  "app.bsky.actor.getProfile@/defs/main/parameters/$extras",
  "app.bsky.actor.getProfile@/defs/main/parameters/properties/actor",
  "app.bsky.actor.getProfiles@/defs/main/input",
  "app.bsky.actor.getProfiles@/defs/main/output/schema",
  "app.bsky.actor.getProfiles@/defs/main/output/schema/$extras",
  "app.bsky.actor.getProfiles@/defs/main/output/schema/properties/profiles",
  "app.bsky.actor.getProfiles@/defs/main/output/schema/properties/profiles/items",
  "app.bsky.actor.getProfiles@/defs/main/parameters",
  "app.bsky.actor.getProfiles@/defs/main/parameters/$extras",
  "app.bsky.actor.getProfiles@/defs/main/parameters/properties/actors",
  "app.bsky.actor.getProfiles@/defs/main/parameters/properties/actors/items",
  "app.bsky.actor.getSuggestions@/defs/main/input",
  "app.bsky.actor.getSuggestions@/defs/main/output/schema",
  "app.bsky.actor.getSuggestions@/defs/main/output/schema/$extras",
  "app.bsky.actor.getSuggestions@/defs/main/output/schema/properties/actors",
  "app.bsky.actor.getSuggestions@/defs/main/output/schema/properties/actors/items",
  "app.bsky.actor.getSuggestions@/defs/main/output/schema/properties/cursor",
  "app.bsky.actor.getSuggestions@/defs/main/output/schema/properties/recId",
  "app.bsky.actor.getSuggestions@/defs/main/output/schema/properties/recIdStr",
  "app.bsky.actor.getSuggestions@/defs/main/parameters",
  "app.bsky.actor.getSuggestions@/defs/main/parameters/$extras",
  "app.bsky.actor.getSuggestions@/defs/main/parameters/properties/cursor",
  "app.bsky.actor.getSuggestions@/defs/main/parameters/properties/limit",
  "app.bsky.actor.putPreferences@/defs/main/input/schema",
  "app.bsky.actor.putPreferences@/defs/main/input/schema/$extras",
  "app.bsky.actor.putPreferences@/defs/main/input/schema/properties/preferences",
  "app.bsky.actor.putPreferences@/defs/main/output",
  "app.bsky.actor.putPreferences@/defs/main/parameters",
  "app.bsky.actor.searchActors@/defs/main/input",
  "app.bsky.actor.searchActors@/defs/main/output/schema",
  "app.bsky.actor.searchActors@/defs/main/output/schema/$extras",
  "app.bsky.actor.searchActors@/defs/main/output/schema/properties/actors",
  "app.bsky.actor.searchActors@/defs/main/output/schema/properties/actors/items",
  "app.bsky.actor.searchActors@/defs/main/output/schema/properties/cursor",
  "app.bsky.actor.searchActors@/defs/main/parameters",
  "app.bsky.actor.searchActors@/defs/main/parameters/$extras",
  "app.bsky.actor.searchActors@/defs/main/parameters/properties/cursor",
  "app.bsky.actor.searchActors@/defs/main/parameters/properties/limit",
  "app.bsky.actor.searchActors@/defs/main/parameters/properties/q",
  "app.bsky.actor.searchActors@/defs/main/parameters/properties/term",
  "app.bsky.actor.searchActorsTypeahead@/defs/main/input",
  "app.bsky.actor.searchActorsTypeahead@/defs/main/output/schema",
  "app.bsky.actor.searchActorsTypeahead@/defs/main/output/schema/$extras",
  "app.bsky.actor.searchActorsTypeahead@/defs/main/output/schema/properties/actors",
  "app.bsky.actor.searchActorsTypeahead@/defs/main/output/schema/properties/actors/items",
  "app.bsky.actor.searchActorsTypeahead@/defs/main/parameters",
  "app.bsky.actor.searchActorsTypeahead@/defs/main/parameters/$extras",
  "app.bsky.actor.searchActorsTypeahead@/defs/main/parameters/properties/limit",
  "app.bsky.actor.searchActorsTypeahead@/defs/main/parameters/properties/q",
  "app.bsky.actor.searchActorsTypeahead@/defs/main/parameters/properties/term",
  "app.bsky.bookmark.createBookmark@/defs/main/input/schema",
  "app.bsky.bookmark.createBookmark@/defs/main/input/schema/$extras",
  "app.bsky.bookmark.createBookmark@/defs/main/input/schema/properties/cid",
  "app.bsky.bookmark.createBookmark@/defs/main/input/schema/properties/uri",
  "app.bsky.bookmark.createBookmark@/defs/main/output",
  "app.bsky.bookmark.createBookmark@/defs/main/parameters",
  "app.bsky.bookmark.defs#bookmark@/defs/bookmark",
  "app.bsky.bookmark.defs#bookmark@/defs/bookmark/$extras",
  "app.bsky.bookmark.defs#bookmark@/defs/bookmark/properties/subject",
  "app.bsky.bookmark.defs#bookmarkView@/defs/bookmarkView",
  "app.bsky.bookmark.defs#bookmarkView@/defs/bookmarkView/$extras",
  "app.bsky.bookmark.defs#bookmarkView@/defs/bookmarkView/properties/createdAt",
  "app.bsky.bookmark.defs#bookmarkView@/defs/bookmarkView/properties/item",
  "app.bsky.bookmark.defs#bookmarkView@/defs/bookmarkView/properties/item/$open-union-value",
  "app.bsky.bookmark.defs#bookmarkView@/defs/bookmarkView/properties/item/$otherwise-extras",
  "app.bsky.bookmark.defs#bookmarkView@/defs/bookmarkView/properties/item/$otherwise-tag",
  "app.bsky.bookmark.defs#bookmarkView@/defs/bookmarkView/properties/item/$variant/app.bsky.feed.defs#blockedPost",
  "app.bsky.bookmark.defs#bookmarkView@/defs/bookmarkView/properties/item/$variant/app.bsky.feed.defs#blockedPost/$tag",
  "app.bsky.bookmark.defs#bookmarkView@/defs/bookmarkView/properties/item/$variant/app.bsky.feed.defs#notFoundPost",
  "app.bsky.bookmark.defs#bookmarkView@/defs/bookmarkView/properties/item/$variant/app.bsky.feed.defs#notFoundPost/$tag",
  "app.bsky.bookmark.defs#bookmarkView@/defs/bookmarkView/properties/item/$variant/app.bsky.feed.defs#postView",
  "app.bsky.bookmark.defs#bookmarkView@/defs/bookmarkView/properties/item/$variant/app.bsky.feed.defs#postView/$tag",
  "app.bsky.bookmark.defs#bookmarkView@/defs/bookmarkView/properties/subject",
  "app.bsky.bookmark.deleteBookmark@/defs/main/input/schema",
  "app.bsky.bookmark.deleteBookmark@/defs/main/input/schema/$extras",
  "app.bsky.bookmark.deleteBookmark@/defs/main/input/schema/properties/uri",
  "app.bsky.bookmark.deleteBookmark@/defs/main/output",
  "app.bsky.bookmark.deleteBookmark@/defs/main/parameters",
  "app.bsky.bookmark.getBookmarks@/defs/main/input",
  "app.bsky.bookmark.getBookmarks@/defs/main/output/schema",
  "app.bsky.bookmark.getBookmarks@/defs/main/output/schema/$extras",
  "app.bsky.bookmark.getBookmarks@/defs/main/output/schema/properties/bookmarks",
  "app.bsky.bookmark.getBookmarks@/defs/main/output/schema/properties/bookmarks/items",
  "app.bsky.bookmark.getBookmarks@/defs/main/output/schema/properties/cursor",
  "app.bsky.bookmark.getBookmarks@/defs/main/parameters",
  "app.bsky.bookmark.getBookmarks@/defs/main/parameters/$extras",
  "app.bsky.bookmark.getBookmarks@/defs/main/parameters/properties/cursor",
  "app.bsky.bookmark.getBookmarks@/defs/main/parameters/properties/limit",
  "app.bsky.embed.defs#aspectRatio@/defs/aspectRatio",
  "app.bsky.embed.defs#aspectRatio@/defs/aspectRatio/$extras",
  "app.bsky.embed.defs#aspectRatio@/defs/aspectRatio/properties/height",
  "app.bsky.embed.defs#aspectRatio@/defs/aspectRatio/properties/width",
  "app.bsky.embed.external#colorRGB@/defs/colorRGB",
  "app.bsky.embed.external#colorRGB@/defs/colorRGB/$extras",
  "app.bsky.embed.external#colorRGB@/defs/colorRGB/properties/b",
  "app.bsky.embed.external#colorRGB@/defs/colorRGB/properties/g",
  "app.bsky.embed.external#colorRGB@/defs/colorRGB/properties/r",
  "app.bsky.embed.external#external@/defs/external",
  "app.bsky.embed.external#external@/defs/external/$extras",
  "app.bsky.embed.external#external@/defs/external/properties/associatedRefs",
  "app.bsky.embed.external#external@/defs/external/properties/associatedRefs/items",
  "app.bsky.embed.external#external@/defs/external/properties/description",
  "app.bsky.embed.external#external@/defs/external/properties/thumb",
  "app.bsky.embed.external#external@/defs/external/properties/title",
  "app.bsky.embed.external#external@/defs/external/properties/uri",
  "app.bsky.embed.external#view@/defs/view",
  "app.bsky.embed.external#view@/defs/view/$extras",
  "app.bsky.embed.external#view@/defs/view/properties/external",
  "app.bsky.embed.external#viewExternal@/defs/viewExternal",
  "app.bsky.embed.external#viewExternal@/defs/viewExternal/$extras",
  "app.bsky.embed.external#viewExternal@/defs/viewExternal/properties/associatedProfiles",
  "app.bsky.embed.external#viewExternal@/defs/viewExternal/properties/associatedProfiles/items",
  "app.bsky.embed.external#viewExternal@/defs/viewExternal/properties/associatedRefs",
  "app.bsky.embed.external#viewExternal@/defs/viewExternal/properties/associatedRefs/items",
  "app.bsky.embed.external#viewExternal@/defs/viewExternal/properties/createdAt",
  "app.bsky.embed.external#viewExternal@/defs/viewExternal/properties/description",
  "app.bsky.embed.external#viewExternal@/defs/viewExternal/properties/labels",
  "app.bsky.embed.external#viewExternal@/defs/viewExternal/properties/labels/items",
  "app.bsky.embed.external#viewExternal@/defs/viewExternal/properties/readingTime",
  "app.bsky.embed.external#viewExternal@/defs/viewExternal/properties/source",
  "app.bsky.embed.external#viewExternal@/defs/viewExternal/properties/thumb",
  "app.bsky.embed.external#viewExternal@/defs/viewExternal/properties/title",
  "app.bsky.embed.external#viewExternal@/defs/viewExternal/properties/updatedAt",
  "app.bsky.embed.external#viewExternal@/defs/viewExternal/properties/uri",
  "app.bsky.embed.external#viewExternalSource@/defs/viewExternalSource",
  "app.bsky.embed.external#viewExternalSource@/defs/viewExternalSource/$extras",
  "app.bsky.embed.external#viewExternalSource@/defs/viewExternalSource/properties/description",
  "app.bsky.embed.external#viewExternalSource@/defs/viewExternalSource/properties/icon",
  "app.bsky.embed.external#viewExternalSource@/defs/viewExternalSource/properties/theme",
  "app.bsky.embed.external#viewExternalSource@/defs/viewExternalSource/properties/title",
  "app.bsky.embed.external#viewExternalSource@/defs/viewExternalSource/properties/uri",
  "app.bsky.embed.external#viewExternalSourceTheme@/defs/viewExternalSourceTheme",
  "app.bsky.embed.external#viewExternalSourceTheme@/defs/viewExternalSourceTheme/$extras",
  "app.bsky.embed.external#viewExternalSourceTheme@/defs/viewExternalSourceTheme/properties/accentForegroundRGB",
  "app.bsky.embed.external#viewExternalSourceTheme@/defs/viewExternalSourceTheme/properties/accentRGB",
  "app.bsky.embed.external#viewExternalSourceTheme@/defs/viewExternalSourceTheme/properties/backgroundRGB",
  "app.bsky.embed.external#viewExternalSourceTheme@/defs/viewExternalSourceTheme/properties/foregroundRGB",
  "app.bsky.embed.external@/defs/main",
  "app.bsky.embed.external@/defs/main/$extras",
  "app.bsky.embed.external@/defs/main/properties/external",
  "app.bsky.embed.gallery#image@/defs/image",
  "app.bsky.embed.gallery#image@/defs/image/$extras",
  "app.bsky.embed.gallery#image@/defs/image/properties/alt",
  "app.bsky.embed.gallery#image@/defs/image/properties/aspectRatio",
  "app.bsky.embed.gallery#image@/defs/image/properties/image",
  "app.bsky.embed.gallery#view@/defs/view",
  "app.bsky.embed.gallery#view@/defs/view/$extras",
  "app.bsky.embed.gallery#view@/defs/view/properties/items",
  "app.bsky.embed.gallery#view@/defs/view/properties/items/items",
  "app.bsky.embed.gallery#view@/defs/view/properties/items/items/$open-union-value",
  "app.bsky.embed.gallery#view@/defs/view/properties/items/items/$otherwise-extras",
  "app.bsky.embed.gallery#view@/defs/view/properties/items/items/$otherwise-tag",
  "app.bsky.embed.gallery#view@/defs/view/properties/items/items/$variant/app.bsky.embed.gallery#viewImage",
  "app.bsky.embed.gallery#view@/defs/view/properties/items/items/$variant/app.bsky.embed.gallery#viewImage/$tag",
  "app.bsky.embed.gallery#viewImage@/defs/viewImage",
  "app.bsky.embed.gallery#viewImage@/defs/viewImage/$extras",
  "app.bsky.embed.gallery#viewImage@/defs/viewImage/properties/alt",
  "app.bsky.embed.gallery#viewImage@/defs/viewImage/properties/aspectRatio",
  "app.bsky.embed.gallery#viewImage@/defs/viewImage/properties/fullsize",
  "app.bsky.embed.gallery#viewImage@/defs/viewImage/properties/thumbnail",
  "app.bsky.embed.gallery@/defs/main",
  "app.bsky.embed.gallery@/defs/main/$extras",
  "app.bsky.embed.gallery@/defs/main/properties/items",
  "app.bsky.embed.gallery@/defs/main/properties/items/items",
  "app.bsky.embed.gallery@/defs/main/properties/items/items/$open-union-value",
  "app.bsky.embed.gallery@/defs/main/properties/items/items/$otherwise-extras",
  "app.bsky.embed.gallery@/defs/main/properties/items/items/$otherwise-tag",
  "app.bsky.embed.gallery@/defs/main/properties/items/items/$variant/app.bsky.embed.gallery#image",
  "app.bsky.embed.gallery@/defs/main/properties/items/items/$variant/app.bsky.embed.gallery#image/$tag",
  "app.bsky.embed.images#image@/defs/image",
  "app.bsky.embed.images#image@/defs/image/$extras",
  "app.bsky.embed.images#image@/defs/image/properties/alt",
  "app.bsky.embed.images#image@/defs/image/properties/aspectRatio",
  "app.bsky.embed.images#image@/defs/image/properties/image",
  "app.bsky.embed.images#view@/defs/view",
  "app.bsky.embed.images#view@/defs/view/$extras",
  "app.bsky.embed.images#view@/defs/view/properties/images",
  "app.bsky.embed.images#view@/defs/view/properties/images/items",
  "app.bsky.embed.images#viewImage@/defs/viewImage",
  "app.bsky.embed.images#viewImage@/defs/viewImage/$extras",
  "app.bsky.embed.images#viewImage@/defs/viewImage/properties/alt",
  "app.bsky.embed.images#viewImage@/defs/viewImage/properties/aspectRatio",
  "app.bsky.embed.images#viewImage@/defs/viewImage/properties/fullsize",
  "app.bsky.embed.images#viewImage@/defs/viewImage/properties/thumb",
  "app.bsky.embed.images@/defs/main",
  "app.bsky.embed.images@/defs/main/$extras",
  "app.bsky.embed.images@/defs/main/properties/images",
  "app.bsky.embed.images@/defs/main/properties/images/items",
  "app.bsky.embed.record#view@/defs/view",
  "app.bsky.embed.record#view@/defs/view/$extras",
  "app.bsky.embed.record#view@/defs/view/properties/record",
  "app.bsky.embed.record#view@/defs/view/properties/record/$open-union-value",
  "app.bsky.embed.record#view@/defs/view/properties/record/$otherwise-extras",
  "app.bsky.embed.record#view@/defs/view/properties/record/$otherwise-tag",
  "app.bsky.embed.record#view@/defs/view/properties/record/$variant/app.bsky.embed.record#viewBlocked",
  "app.bsky.embed.record#view@/defs/view/properties/record/$variant/app.bsky.embed.record#viewBlocked/$tag",
  "app.bsky.embed.record#view@/defs/view/properties/record/$variant/app.bsky.embed.record#viewDetached",
  "app.bsky.embed.record#view@/defs/view/properties/record/$variant/app.bsky.embed.record#viewDetached/$tag",
  "app.bsky.embed.record#view@/defs/view/properties/record/$variant/app.bsky.embed.record#viewNotFound",
  "app.bsky.embed.record#view@/defs/view/properties/record/$variant/app.bsky.embed.record#viewNotFound/$tag",
  "app.bsky.embed.record#view@/defs/view/properties/record/$variant/app.bsky.embed.record#viewRecord",
  "app.bsky.embed.record#view@/defs/view/properties/record/$variant/app.bsky.embed.record#viewRecord/$tag",
  "app.bsky.embed.record#view@/defs/view/properties/record/$variant/app.bsky.feed.defs#generatorView",
  "app.bsky.embed.record#view@/defs/view/properties/record/$variant/app.bsky.feed.defs#generatorView/$tag",
  "app.bsky.embed.record#view@/defs/view/properties/record/$variant/app.bsky.graph.defs#listView",
  "app.bsky.embed.record#view@/defs/view/properties/record/$variant/app.bsky.graph.defs#listView/$tag",
  "app.bsky.embed.record#view@/defs/view/properties/record/$variant/app.bsky.graph.defs#starterPackViewBasic",
  "app.bsky.embed.record#view@/defs/view/properties/record/$variant/app.bsky.graph.defs#starterPackViewBasic/$tag",
  "app.bsky.embed.record#view@/defs/view/properties/record/$variant/app.bsky.labeler.defs#labelerView",
  "app.bsky.embed.record#view@/defs/view/properties/record/$variant/app.bsky.labeler.defs#labelerView/$tag",
  "app.bsky.embed.record#viewBlocked@/defs/viewBlocked",
  "app.bsky.embed.record#viewBlocked@/defs/viewBlocked/$extras",
  "app.bsky.embed.record#viewBlocked@/defs/viewBlocked/properties/author",
  "app.bsky.embed.record#viewBlocked@/defs/viewBlocked/properties/blocked",
  "app.bsky.embed.record#viewBlocked@/defs/viewBlocked/properties/uri",
  "app.bsky.embed.record#viewDetached@/defs/viewDetached",
  "app.bsky.embed.record#viewDetached@/defs/viewDetached/$extras",
  "app.bsky.embed.record#viewDetached@/defs/viewDetached/properties/detached",
  "app.bsky.embed.record#viewDetached@/defs/viewDetached/properties/uri",
  "app.bsky.embed.record#viewNotFound@/defs/viewNotFound",
  "app.bsky.embed.record#viewNotFound@/defs/viewNotFound/$extras",
  "app.bsky.embed.record#viewNotFound@/defs/viewNotFound/properties/notFound",
  "app.bsky.embed.record#viewNotFound@/defs/viewNotFound/properties/uri",
  "app.bsky.embed.record#viewRecord@/defs/viewRecord",
  "app.bsky.embed.record#viewRecord@/defs/viewRecord/$extras",
  "app.bsky.embed.record#viewRecord@/defs/viewRecord/properties/author",
  "app.bsky.embed.record#viewRecord@/defs/viewRecord/properties/cid",
  "app.bsky.embed.record#viewRecord@/defs/viewRecord/properties/embeds",
  "app.bsky.embed.record#viewRecord@/defs/viewRecord/properties/embeds/items",
  "app.bsky.embed.record#viewRecord@/defs/viewRecord/properties/embeds/items/$open-union-value",
  "app.bsky.embed.record#viewRecord@/defs/viewRecord/properties/embeds/items/$otherwise-extras",
  "app.bsky.embed.record#viewRecord@/defs/viewRecord/properties/embeds/items/$otherwise-tag",
  "app.bsky.embed.record#viewRecord@/defs/viewRecord/properties/embeds/items/$variant/app.bsky.embed.external#view",
  "app.bsky.embed.record#viewRecord@/defs/viewRecord/properties/embeds/items/$variant/app.bsky.embed.external#view/$tag",
  "app.bsky.embed.record#viewRecord@/defs/viewRecord/properties/embeds/items/$variant/app.bsky.embed.gallery#view",
  "app.bsky.embed.record#viewRecord@/defs/viewRecord/properties/embeds/items/$variant/app.bsky.embed.gallery#view/$tag",
  "app.bsky.embed.record#viewRecord@/defs/viewRecord/properties/embeds/items/$variant/app.bsky.embed.images#view",
  "app.bsky.embed.record#viewRecord@/defs/viewRecord/properties/embeds/items/$variant/app.bsky.embed.images#view/$tag",
  "app.bsky.embed.record#viewRecord@/defs/viewRecord/properties/embeds/items/$variant/app.bsky.embed.record#view",
  "app.bsky.embed.record#viewRecord@/defs/viewRecord/properties/embeds/items/$variant/app.bsky.embed.record#view/$tag",
  "app.bsky.embed.record#viewRecord@/defs/viewRecord/properties/embeds/items/$variant/app.bsky.embed.recordWithMedia#view",
  "app.bsky.embed.record#viewRecord@/defs/viewRecord/properties/embeds/items/$variant/app.bsky.embed.recordWithMedia#view/$tag",
  "app.bsky.embed.record#viewRecord@/defs/viewRecord/properties/embeds/items/$variant/app.bsky.embed.video#view",
  "app.bsky.embed.record#viewRecord@/defs/viewRecord/properties/embeds/items/$variant/app.bsky.embed.video#view/$tag",
  "app.bsky.embed.record#viewRecord@/defs/viewRecord/properties/indexedAt",
  "app.bsky.embed.record#viewRecord@/defs/viewRecord/properties/labels",
  "app.bsky.embed.record#viewRecord@/defs/viewRecord/properties/labels/items",
  "app.bsky.embed.record#viewRecord@/defs/viewRecord/properties/likeCount",
  "app.bsky.embed.record#viewRecord@/defs/viewRecord/properties/quoteCount",
  "app.bsky.embed.record#viewRecord@/defs/viewRecord/properties/replyCount",
  "app.bsky.embed.record#viewRecord@/defs/viewRecord/properties/repostCount",
  "app.bsky.embed.record#viewRecord@/defs/viewRecord/properties/uri",
  "app.bsky.embed.record#viewRecord@/defs/viewRecord/properties/value",
  "app.bsky.embed.record@/defs/main",
  "app.bsky.embed.record@/defs/main/$extras",
  "app.bsky.embed.record@/defs/main/properties/record",
  "app.bsky.embed.recordWithMedia#view@/defs/view",
  "app.bsky.embed.recordWithMedia#view@/defs/view/$extras",
  "app.bsky.embed.recordWithMedia#view@/defs/view/properties/media",
  "app.bsky.embed.recordWithMedia#view@/defs/view/properties/media/$open-union-value",
  "app.bsky.embed.recordWithMedia#view@/defs/view/properties/media/$otherwise-extras",
  "app.bsky.embed.recordWithMedia#view@/defs/view/properties/media/$otherwise-tag",
  "app.bsky.embed.recordWithMedia#view@/defs/view/properties/media/$variant/app.bsky.embed.external#view",
  "app.bsky.embed.recordWithMedia#view@/defs/view/properties/media/$variant/app.bsky.embed.external#view/$tag",
  "app.bsky.embed.recordWithMedia#view@/defs/view/properties/media/$variant/app.bsky.embed.gallery#view",
  "app.bsky.embed.recordWithMedia#view@/defs/view/properties/media/$variant/app.bsky.embed.gallery#view/$tag",
  "app.bsky.embed.recordWithMedia#view@/defs/view/properties/media/$variant/app.bsky.embed.images#view",
  "app.bsky.embed.recordWithMedia#view@/defs/view/properties/media/$variant/app.bsky.embed.images#view/$tag",
  "app.bsky.embed.recordWithMedia#view@/defs/view/properties/media/$variant/app.bsky.embed.video#view",
  "app.bsky.embed.recordWithMedia#view@/defs/view/properties/media/$variant/app.bsky.embed.video#view/$tag",
  "app.bsky.embed.recordWithMedia#view@/defs/view/properties/record",
  "app.bsky.embed.recordWithMedia@/defs/main",
  "app.bsky.embed.recordWithMedia@/defs/main/$extras",
  "app.bsky.embed.recordWithMedia@/defs/main/properties/media",
  "app.bsky.embed.recordWithMedia@/defs/main/properties/media/$open-union-value",
  "app.bsky.embed.recordWithMedia@/defs/main/properties/media/$otherwise-extras",
  "app.bsky.embed.recordWithMedia@/defs/main/properties/media/$otherwise-tag",
  "app.bsky.embed.recordWithMedia@/defs/main/properties/media/$variant/app.bsky.embed.external",
  "app.bsky.embed.recordWithMedia@/defs/main/properties/media/$variant/app.bsky.embed.external/$tag",
  "app.bsky.embed.recordWithMedia@/defs/main/properties/media/$variant/app.bsky.embed.gallery",
  "app.bsky.embed.recordWithMedia@/defs/main/properties/media/$variant/app.bsky.embed.gallery/$tag",
  "app.bsky.embed.recordWithMedia@/defs/main/properties/media/$variant/app.bsky.embed.images",
  "app.bsky.embed.recordWithMedia@/defs/main/properties/media/$variant/app.bsky.embed.images/$tag",
  "app.bsky.embed.recordWithMedia@/defs/main/properties/media/$variant/app.bsky.embed.video",
  "app.bsky.embed.recordWithMedia@/defs/main/properties/media/$variant/app.bsky.embed.video/$tag",
  "app.bsky.embed.recordWithMedia@/defs/main/properties/record",
  "app.bsky.embed.video#caption@/defs/caption",
  "app.bsky.embed.video#caption@/defs/caption/$extras",
  "app.bsky.embed.video#caption@/defs/caption/properties/file",
  "app.bsky.embed.video#caption@/defs/caption/properties/lang",
  "app.bsky.embed.video#view@/defs/view",
  "app.bsky.embed.video#view@/defs/view/$extras",
  "app.bsky.embed.video#view@/defs/view/properties/alt",
  "app.bsky.embed.video#view@/defs/view/properties/aspectRatio",
  "app.bsky.embed.video#view@/defs/view/properties/cid",
  "app.bsky.embed.video#view@/defs/view/properties/playlist",
  "app.bsky.embed.video#view@/defs/view/properties/presentation",
  "app.bsky.embed.video#view@/defs/view/properties/thumbnail",
  "app.bsky.embed.video@/defs/main",
  "app.bsky.embed.video@/defs/main/$extras",
  "app.bsky.embed.video@/defs/main/properties/alt",
  "app.bsky.embed.video@/defs/main/properties/aspectRatio",
  "app.bsky.embed.video@/defs/main/properties/captions",
  "app.bsky.embed.video@/defs/main/properties/captions/items",
  "app.bsky.embed.video@/defs/main/properties/presentation",
  "app.bsky.embed.video@/defs/main/properties/video",
  "app.bsky.feed.defs#blockedAuthor@/defs/blockedAuthor",
  "app.bsky.feed.defs#blockedAuthor@/defs/blockedAuthor/$extras",
  "app.bsky.feed.defs#blockedAuthor@/defs/blockedAuthor/properties/did",
  "app.bsky.feed.defs#blockedAuthor@/defs/blockedAuthor/properties/viewer",
  "app.bsky.feed.defs#blockedPost@/defs/blockedPost",
  "app.bsky.feed.defs#blockedPost@/defs/blockedPost/$extras",
  "app.bsky.feed.defs#blockedPost@/defs/blockedPost/properties/author",
  "app.bsky.feed.defs#blockedPost@/defs/blockedPost/properties/blocked",
  "app.bsky.feed.defs#blockedPost@/defs/blockedPost/properties/uri",
  "app.bsky.feed.defs#feedViewPost@/defs/feedViewPost",
  "app.bsky.feed.defs#feedViewPost@/defs/feedViewPost/$extras",
  "app.bsky.feed.defs#feedViewPost@/defs/feedViewPost/properties/feedContext",
  "app.bsky.feed.defs#feedViewPost@/defs/feedViewPost/properties/opThreadPostCount",
  "app.bsky.feed.defs#feedViewPost@/defs/feedViewPost/properties/opThreadPostIndex",
  "app.bsky.feed.defs#feedViewPost@/defs/feedViewPost/properties/post",
  "app.bsky.feed.defs#feedViewPost@/defs/feedViewPost/properties/reason",
  "app.bsky.feed.defs#feedViewPost@/defs/feedViewPost/properties/reason/$open-union-value",
  "app.bsky.feed.defs#feedViewPost@/defs/feedViewPost/properties/reason/$otherwise-extras",
  "app.bsky.feed.defs#feedViewPost@/defs/feedViewPost/properties/reason/$otherwise-tag",
  "app.bsky.feed.defs#feedViewPost@/defs/feedViewPost/properties/reason/$variant/app.bsky.feed.defs#reasonPin",
  "app.bsky.feed.defs#feedViewPost@/defs/feedViewPost/properties/reason/$variant/app.bsky.feed.defs#reasonPin/$tag",
  "app.bsky.feed.defs#feedViewPost@/defs/feedViewPost/properties/reason/$variant/app.bsky.feed.defs#reasonRepost",
  "app.bsky.feed.defs#feedViewPost@/defs/feedViewPost/properties/reason/$variant/app.bsky.feed.defs#reasonRepost/$tag",
  "app.bsky.feed.defs#feedViewPost@/defs/feedViewPost/properties/reply",
  "app.bsky.feed.defs#feedViewPost@/defs/feedViewPost/properties/reqId",
  "app.bsky.feed.defs#generatorView@/defs/generatorView",
  "app.bsky.feed.defs#generatorView@/defs/generatorView/$extras",
  "app.bsky.feed.defs#generatorView@/defs/generatorView/properties/acceptsInteractions",
  "app.bsky.feed.defs#generatorView@/defs/generatorView/properties/avatar",
  "app.bsky.feed.defs#generatorView@/defs/generatorView/properties/cid",
  "app.bsky.feed.defs#generatorView@/defs/generatorView/properties/contentMode",
  "app.bsky.feed.defs#generatorView@/defs/generatorView/properties/creator",
  "app.bsky.feed.defs#generatorView@/defs/generatorView/properties/description",
  "app.bsky.feed.defs#generatorView@/defs/generatorView/properties/descriptionFacets",
  "app.bsky.feed.defs#generatorView@/defs/generatorView/properties/descriptionFacets/items",
  "app.bsky.feed.defs#generatorView@/defs/generatorView/properties/did",
  "app.bsky.feed.defs#generatorView@/defs/generatorView/properties/displayName",
  "app.bsky.feed.defs#generatorView@/defs/generatorView/properties/indexedAt",
  "app.bsky.feed.defs#generatorView@/defs/generatorView/properties/labels",
  "app.bsky.feed.defs#generatorView@/defs/generatorView/properties/labels/items",
  "app.bsky.feed.defs#generatorView@/defs/generatorView/properties/likeCount",
  "app.bsky.feed.defs#generatorView@/defs/generatorView/properties/uri",
  "app.bsky.feed.defs#generatorView@/defs/generatorView/properties/viewer",
  "app.bsky.feed.defs#generatorViewerState@/defs/generatorViewerState",
  "app.bsky.feed.defs#generatorViewerState@/defs/generatorViewerState/$extras",
  "app.bsky.feed.defs#generatorViewerState@/defs/generatorViewerState/properties/like",
  "app.bsky.feed.defs#interaction@/defs/interaction",
  "app.bsky.feed.defs#interaction@/defs/interaction/$extras",
  "app.bsky.feed.defs#interaction@/defs/interaction/properties/event",
  "app.bsky.feed.defs#interaction@/defs/interaction/properties/feedContext",
  "app.bsky.feed.defs#interaction@/defs/interaction/properties/item",
  "app.bsky.feed.defs#interaction@/defs/interaction/properties/reqId",
  "app.bsky.feed.defs#knownLikers@/defs/knownLikers",
  "app.bsky.feed.defs#knownLikers@/defs/knownLikers/$extras",
  "app.bsky.feed.defs#knownLikers@/defs/knownLikers/properties/actors",
  "app.bsky.feed.defs#knownLikers@/defs/knownLikers/properties/actors/items",
  "app.bsky.feed.defs#knownLikers@/defs/knownLikers/properties/count",
  "app.bsky.feed.defs#notFoundPost@/defs/notFoundPost",
  "app.bsky.feed.defs#notFoundPost@/defs/notFoundPost/$extras",
  "app.bsky.feed.defs#notFoundPost@/defs/notFoundPost/properties/notFound",
  "app.bsky.feed.defs#notFoundPost@/defs/notFoundPost/properties/uri",
  "app.bsky.feed.defs#postView@/defs/postView",
  "app.bsky.feed.defs#postView@/defs/postView/$extras",
  "app.bsky.feed.defs#postView@/defs/postView/properties/author",
  "app.bsky.feed.defs#postView@/defs/postView/properties/bookmarkCount",
  "app.bsky.feed.defs#postView@/defs/postView/properties/cid",
  "app.bsky.feed.defs#postView@/defs/postView/properties/debug",
  "app.bsky.feed.defs#postView@/defs/postView/properties/embed",
  "app.bsky.feed.defs#postView@/defs/postView/properties/embed/$open-union-value",
  "app.bsky.feed.defs#postView@/defs/postView/properties/embed/$otherwise-extras",
  "app.bsky.feed.defs#postView@/defs/postView/properties/embed/$otherwise-tag",
  "app.bsky.feed.defs#postView@/defs/postView/properties/embed/$variant/app.bsky.embed.external#view",
  "app.bsky.feed.defs#postView@/defs/postView/properties/embed/$variant/app.bsky.embed.external#view/$tag",
  "app.bsky.feed.defs#postView@/defs/postView/properties/embed/$variant/app.bsky.embed.gallery#view",
  "app.bsky.feed.defs#postView@/defs/postView/properties/embed/$variant/app.bsky.embed.gallery#view/$tag",
  "app.bsky.feed.defs#postView@/defs/postView/properties/embed/$variant/app.bsky.embed.images#view",
  "app.bsky.feed.defs#postView@/defs/postView/properties/embed/$variant/app.bsky.embed.images#view/$tag",
  "app.bsky.feed.defs#postView@/defs/postView/properties/embed/$variant/app.bsky.embed.record#view",
  "app.bsky.feed.defs#postView@/defs/postView/properties/embed/$variant/app.bsky.embed.record#view/$tag",
  "app.bsky.feed.defs#postView@/defs/postView/properties/embed/$variant/app.bsky.embed.recordWithMedia#view",
  "app.bsky.feed.defs#postView@/defs/postView/properties/embed/$variant/app.bsky.embed.recordWithMedia#view/$tag",
  "app.bsky.feed.defs#postView@/defs/postView/properties/embed/$variant/app.bsky.embed.video#view",
  "app.bsky.feed.defs#postView@/defs/postView/properties/embed/$variant/app.bsky.embed.video#view/$tag",
  "app.bsky.feed.defs#postView@/defs/postView/properties/indexedAt",
  "app.bsky.feed.defs#postView@/defs/postView/properties/labels",
  "app.bsky.feed.defs#postView@/defs/postView/properties/labels/items",
  "app.bsky.feed.defs#postView@/defs/postView/properties/likeCount",
  "app.bsky.feed.defs#postView@/defs/postView/properties/quoteCount",
  "app.bsky.feed.defs#postView@/defs/postView/properties/record",
  "app.bsky.feed.defs#postView@/defs/postView/properties/replyCount",
  "app.bsky.feed.defs#postView@/defs/postView/properties/repostCount",
  "app.bsky.feed.defs#postView@/defs/postView/properties/threadgate",
  "app.bsky.feed.defs#postView@/defs/postView/properties/uri",
  "app.bsky.feed.defs#postView@/defs/postView/properties/viewer",
  "app.bsky.feed.defs#reasonPin@/defs/reasonPin",
  "app.bsky.feed.defs#reasonPin@/defs/reasonPin/$extras",
  "app.bsky.feed.defs#reasonRepost@/defs/reasonRepost",
  "app.bsky.feed.defs#reasonRepost@/defs/reasonRepost/$extras",
  "app.bsky.feed.defs#reasonRepost@/defs/reasonRepost/properties/by",
  "app.bsky.feed.defs#reasonRepost@/defs/reasonRepost/properties/cid",
  "app.bsky.feed.defs#reasonRepost@/defs/reasonRepost/properties/indexedAt",
  "app.bsky.feed.defs#reasonRepost@/defs/reasonRepost/properties/uri",
  "app.bsky.feed.defs#replyRef@/defs/replyRef",
  "app.bsky.feed.defs#replyRef@/defs/replyRef/$extras",
  "app.bsky.feed.defs#replyRef@/defs/replyRef/properties/grandparentAuthor",
  "app.bsky.feed.defs#replyRef@/defs/replyRef/properties/parent",
  "app.bsky.feed.defs#replyRef@/defs/replyRef/properties/parent/$open-union-value",
  "app.bsky.feed.defs#replyRef@/defs/replyRef/properties/parent/$otherwise-extras",
  "app.bsky.feed.defs#replyRef@/defs/replyRef/properties/parent/$otherwise-tag",
  "app.bsky.feed.defs#replyRef@/defs/replyRef/properties/parent/$variant/app.bsky.feed.defs#blockedPost",
  "app.bsky.feed.defs#replyRef@/defs/replyRef/properties/parent/$variant/app.bsky.feed.defs#blockedPost/$tag",
  "app.bsky.feed.defs#replyRef@/defs/replyRef/properties/parent/$variant/app.bsky.feed.defs#notFoundPost",
  "app.bsky.feed.defs#replyRef@/defs/replyRef/properties/parent/$variant/app.bsky.feed.defs#notFoundPost/$tag",
  "app.bsky.feed.defs#replyRef@/defs/replyRef/properties/parent/$variant/app.bsky.feed.defs#postView",
  "app.bsky.feed.defs#replyRef@/defs/replyRef/properties/parent/$variant/app.bsky.feed.defs#postView/$tag",
  "app.bsky.feed.defs#replyRef@/defs/replyRef/properties/root",
  "app.bsky.feed.defs#replyRef@/defs/replyRef/properties/root/$open-union-value",
  "app.bsky.feed.defs#replyRef@/defs/replyRef/properties/root/$otherwise-extras",
  "app.bsky.feed.defs#replyRef@/defs/replyRef/properties/root/$otherwise-tag",
  "app.bsky.feed.defs#replyRef@/defs/replyRef/properties/root/$variant/app.bsky.feed.defs#blockedPost",
  "app.bsky.feed.defs#replyRef@/defs/replyRef/properties/root/$variant/app.bsky.feed.defs#blockedPost/$tag",
  "app.bsky.feed.defs#replyRef@/defs/replyRef/properties/root/$variant/app.bsky.feed.defs#notFoundPost",
  "app.bsky.feed.defs#replyRef@/defs/replyRef/properties/root/$variant/app.bsky.feed.defs#notFoundPost/$tag",
  "app.bsky.feed.defs#replyRef@/defs/replyRef/properties/root/$variant/app.bsky.feed.defs#postView",
  "app.bsky.feed.defs#replyRef@/defs/replyRef/properties/root/$variant/app.bsky.feed.defs#postView/$tag",
  "app.bsky.feed.defs#skeletonFeedPost@/defs/skeletonFeedPost",
  "app.bsky.feed.defs#skeletonFeedPost@/defs/skeletonFeedPost/$extras",
  "app.bsky.feed.defs#skeletonFeedPost@/defs/skeletonFeedPost/properties/feedContext",
  "app.bsky.feed.defs#skeletonFeedPost@/defs/skeletonFeedPost/properties/post",
  "app.bsky.feed.defs#skeletonFeedPost@/defs/skeletonFeedPost/properties/reason",
  "app.bsky.feed.defs#skeletonFeedPost@/defs/skeletonFeedPost/properties/reason/$open-union-value",
  "app.bsky.feed.defs#skeletonFeedPost@/defs/skeletonFeedPost/properties/reason/$otherwise-extras",
  "app.bsky.feed.defs#skeletonFeedPost@/defs/skeletonFeedPost/properties/reason/$otherwise-tag",
  "app.bsky.feed.defs#skeletonFeedPost@/defs/skeletonFeedPost/properties/reason/$variant/app.bsky.feed.defs#skeletonReasonPin",
  "app.bsky.feed.defs#skeletonFeedPost@/defs/skeletonFeedPost/properties/reason/$variant/app.bsky.feed.defs#skeletonReasonPin/$tag",
  "app.bsky.feed.defs#skeletonFeedPost@/defs/skeletonFeedPost/properties/reason/$variant/app.bsky.feed.defs#skeletonReasonRepost",
  "app.bsky.feed.defs#skeletonFeedPost@/defs/skeletonFeedPost/properties/reason/$variant/app.bsky.feed.defs#skeletonReasonRepost/$tag",
  "app.bsky.feed.defs#skeletonReasonPin@/defs/skeletonReasonPin",
  "app.bsky.feed.defs#skeletonReasonPin@/defs/skeletonReasonPin/$extras",
  "app.bsky.feed.defs#skeletonReasonRepost@/defs/skeletonReasonRepost",
  "app.bsky.feed.defs#skeletonReasonRepost@/defs/skeletonReasonRepost/$extras",
  "app.bsky.feed.defs#skeletonReasonRepost@/defs/skeletonReasonRepost/properties/repost",
  "app.bsky.feed.defs#threadContext@/defs/threadContext",
  "app.bsky.feed.defs#threadContext@/defs/threadContext/$extras",
  "app.bsky.feed.defs#threadContext@/defs/threadContext/properties/rootAuthorLike",
  "app.bsky.feed.defs#threadViewPost@/defs/threadViewPost",
  "app.bsky.feed.defs#threadViewPost@/defs/threadViewPost/$extras",
  "app.bsky.feed.defs#threadViewPost@/defs/threadViewPost/properties/parent",
  "app.bsky.feed.defs#threadViewPost@/defs/threadViewPost/properties/parent/$open-union-value",
  "app.bsky.feed.defs#threadViewPost@/defs/threadViewPost/properties/parent/$otherwise-extras",
  "app.bsky.feed.defs#threadViewPost@/defs/threadViewPost/properties/parent/$otherwise-tag",
  "app.bsky.feed.defs#threadViewPost@/defs/threadViewPost/properties/parent/$variant/app.bsky.feed.defs#blockedPost",
  "app.bsky.feed.defs#threadViewPost@/defs/threadViewPost/properties/parent/$variant/app.bsky.feed.defs#blockedPost/$tag",
  "app.bsky.feed.defs#threadViewPost@/defs/threadViewPost/properties/parent/$variant/app.bsky.feed.defs#notFoundPost",
  "app.bsky.feed.defs#threadViewPost@/defs/threadViewPost/properties/parent/$variant/app.bsky.feed.defs#notFoundPost/$tag",
  "app.bsky.feed.defs#threadViewPost@/defs/threadViewPost/properties/parent/$variant/app.bsky.feed.defs#threadViewPost",
  "app.bsky.feed.defs#threadViewPost@/defs/threadViewPost/properties/parent/$variant/app.bsky.feed.defs#threadViewPost/$tag",
  "app.bsky.feed.defs#threadViewPost@/defs/threadViewPost/properties/post",
  "app.bsky.feed.defs#threadViewPost@/defs/threadViewPost/properties/replies",
  "app.bsky.feed.defs#threadViewPost@/defs/threadViewPost/properties/replies/items",
  "app.bsky.feed.defs#threadViewPost@/defs/threadViewPost/properties/replies/items/$open-union-value",
  "app.bsky.feed.defs#threadViewPost@/defs/threadViewPost/properties/replies/items/$otherwise-extras",
  "app.bsky.feed.defs#threadViewPost@/defs/threadViewPost/properties/replies/items/$otherwise-tag",
  "app.bsky.feed.defs#threadViewPost@/defs/threadViewPost/properties/replies/items/$variant/app.bsky.feed.defs#blockedPost",
  "app.bsky.feed.defs#threadViewPost@/defs/threadViewPost/properties/replies/items/$variant/app.bsky.feed.defs#blockedPost/$tag",
  "app.bsky.feed.defs#threadViewPost@/defs/threadViewPost/properties/replies/items/$variant/app.bsky.feed.defs#notFoundPost",
  "app.bsky.feed.defs#threadViewPost@/defs/threadViewPost/properties/replies/items/$variant/app.bsky.feed.defs#notFoundPost/$tag",
  "app.bsky.feed.defs#threadViewPost@/defs/threadViewPost/properties/replies/items/$variant/app.bsky.feed.defs#threadViewPost",
  "app.bsky.feed.defs#threadViewPost@/defs/threadViewPost/properties/replies/items/$variant/app.bsky.feed.defs#threadViewPost/$tag",
  "app.bsky.feed.defs#threadViewPost@/defs/threadViewPost/properties/threadContext",
  "app.bsky.feed.defs#threadgateView@/defs/threadgateView",
  "app.bsky.feed.defs#threadgateView@/defs/threadgateView/$extras",
  "app.bsky.feed.defs#threadgateView@/defs/threadgateView/properties/cid",
  "app.bsky.feed.defs#threadgateView@/defs/threadgateView/properties/lists",
  "app.bsky.feed.defs#threadgateView@/defs/threadgateView/properties/lists/items",
  "app.bsky.feed.defs#threadgateView@/defs/threadgateView/properties/record",
  "app.bsky.feed.defs#threadgateView@/defs/threadgateView/properties/uri",
  "app.bsky.feed.defs#viewerState@/defs/viewerState",
  "app.bsky.feed.defs#viewerState@/defs/viewerState/$extras",
  "app.bsky.feed.defs#viewerState@/defs/viewerState/properties/bookmarked",
  "app.bsky.feed.defs#viewerState@/defs/viewerState/properties/embeddingDisabled",
  "app.bsky.feed.defs#viewerState@/defs/viewerState/properties/knownLikers",
  "app.bsky.feed.defs#viewerState@/defs/viewerState/properties/like",
  "app.bsky.feed.defs#viewerState@/defs/viewerState/properties/pinned",
  "app.bsky.feed.defs#viewerState@/defs/viewerState/properties/replyDisabled",
  "app.bsky.feed.defs#viewerState@/defs/viewerState/properties/repost",
  "app.bsky.feed.defs#viewerState@/defs/viewerState/properties/threadMuted",
  "app.bsky.feed.getAuthorFeed@/defs/main/input",
  "app.bsky.feed.getAuthorFeed@/defs/main/output/schema",
  "app.bsky.feed.getAuthorFeed@/defs/main/output/schema/$extras",
  "app.bsky.feed.getAuthorFeed@/defs/main/output/schema/properties/cursor",
  "app.bsky.feed.getAuthorFeed@/defs/main/output/schema/properties/feed",
  "app.bsky.feed.getAuthorFeed@/defs/main/output/schema/properties/feed/items",
  "app.bsky.feed.getAuthorFeed@/defs/main/parameters",
  "app.bsky.feed.getAuthorFeed@/defs/main/parameters/$extras",
  "app.bsky.feed.getAuthorFeed@/defs/main/parameters/properties/actor",
  "app.bsky.feed.getAuthorFeed@/defs/main/parameters/properties/cursor",
  "app.bsky.feed.getAuthorFeed@/defs/main/parameters/properties/filter",
  "app.bsky.feed.getAuthorFeed@/defs/main/parameters/properties/includePins",
  "app.bsky.feed.getAuthorFeed@/defs/main/parameters/properties/limit",
  "app.bsky.feed.getFeed@/defs/main/input",
  "app.bsky.feed.getFeed@/defs/main/output/schema",
  "app.bsky.feed.getFeed@/defs/main/output/schema/$extras",
  "app.bsky.feed.getFeed@/defs/main/output/schema/properties/cursor",
  "app.bsky.feed.getFeed@/defs/main/output/schema/properties/feed",
  "app.bsky.feed.getFeed@/defs/main/output/schema/properties/feed/items",
  "app.bsky.feed.getFeed@/defs/main/parameters",
  "app.bsky.feed.getFeed@/defs/main/parameters/$extras",
  "app.bsky.feed.getFeed@/defs/main/parameters/properties/cursor",
  "app.bsky.feed.getFeed@/defs/main/parameters/properties/feed",
  "app.bsky.feed.getFeed@/defs/main/parameters/properties/limit",
  "app.bsky.feed.getFeedGenerator@/defs/main/input",
  "app.bsky.feed.getFeedGenerator@/defs/main/output/schema",
  "app.bsky.feed.getFeedGenerator@/defs/main/output/schema/$extras",
  "app.bsky.feed.getFeedGenerator@/defs/main/output/schema/properties/isOnline",
  "app.bsky.feed.getFeedGenerator@/defs/main/output/schema/properties/isValid",
  "app.bsky.feed.getFeedGenerator@/defs/main/output/schema/properties/view",
  "app.bsky.feed.getFeedGenerator@/defs/main/parameters",
  "app.bsky.feed.getFeedGenerator@/defs/main/parameters/$extras",
  "app.bsky.feed.getFeedGenerator@/defs/main/parameters/properties/feed",
  "app.bsky.feed.getFeedGenerators@/defs/main/input",
  "app.bsky.feed.getFeedGenerators@/defs/main/output/schema",
  "app.bsky.feed.getFeedGenerators@/defs/main/output/schema/$extras",
  "app.bsky.feed.getFeedGenerators@/defs/main/output/schema/properties/feeds",
  "app.bsky.feed.getFeedGenerators@/defs/main/output/schema/properties/feeds/items",
  "app.bsky.feed.getFeedGenerators@/defs/main/parameters",
  "app.bsky.feed.getFeedGenerators@/defs/main/parameters/$extras",
  "app.bsky.feed.getFeedGenerators@/defs/main/parameters/properties/feeds",
  "app.bsky.feed.getFeedGenerators@/defs/main/parameters/properties/feeds/items",
  "app.bsky.feed.getLikes#like@/defs/like",
  "app.bsky.feed.getLikes#like@/defs/like/$extras",
  "app.bsky.feed.getLikes#like@/defs/like/properties/actor",
  "app.bsky.feed.getLikes#like@/defs/like/properties/createdAt",
  "app.bsky.feed.getLikes#like@/defs/like/properties/indexedAt",
  "app.bsky.feed.getLikes@/defs/main/input",
  "app.bsky.feed.getLikes@/defs/main/output/schema",
  "app.bsky.feed.getLikes@/defs/main/output/schema/$extras",
  "app.bsky.feed.getLikes@/defs/main/output/schema/properties/cid",
  "app.bsky.feed.getLikes@/defs/main/output/schema/properties/cursor",
  "app.bsky.feed.getLikes@/defs/main/output/schema/properties/likes",
  "app.bsky.feed.getLikes@/defs/main/output/schema/properties/likes/items",
  "app.bsky.feed.getLikes@/defs/main/output/schema/properties/uri",
  "app.bsky.feed.getLikes@/defs/main/parameters",
  "app.bsky.feed.getLikes@/defs/main/parameters/$extras",
  "app.bsky.feed.getLikes@/defs/main/parameters/properties/cid",
  "app.bsky.feed.getLikes@/defs/main/parameters/properties/cursor",
  "app.bsky.feed.getLikes@/defs/main/parameters/properties/limit",
  "app.bsky.feed.getLikes@/defs/main/parameters/properties/uri",
  "app.bsky.feed.getListFeed@/defs/main/input",
  "app.bsky.feed.getListFeed@/defs/main/output/schema",
  "app.bsky.feed.getListFeed@/defs/main/output/schema/$extras",
  "app.bsky.feed.getListFeed@/defs/main/output/schema/properties/cursor",
  "app.bsky.feed.getListFeed@/defs/main/output/schema/properties/feed",
  "app.bsky.feed.getListFeed@/defs/main/output/schema/properties/feed/items",
  "app.bsky.feed.getListFeed@/defs/main/parameters",
  "app.bsky.feed.getListFeed@/defs/main/parameters/$extras",
  "app.bsky.feed.getListFeed@/defs/main/parameters/properties/cursor",
  "app.bsky.feed.getListFeed@/defs/main/parameters/properties/limit",
  "app.bsky.feed.getListFeed@/defs/main/parameters/properties/list",
  "app.bsky.feed.getPostThread@/defs/main/input",
  "app.bsky.feed.getPostThread@/defs/main/output/schema",
  "app.bsky.feed.getPostThread@/defs/main/output/schema/$extras",
  "app.bsky.feed.getPostThread@/defs/main/output/schema/properties/thread",
  "app.bsky.feed.getPostThread@/defs/main/output/schema/properties/thread/$open-union-value",
  "app.bsky.feed.getPostThread@/defs/main/output/schema/properties/thread/$otherwise-extras",
  "app.bsky.feed.getPostThread@/defs/main/output/schema/properties/thread/$otherwise-tag",
  "app.bsky.feed.getPostThread@/defs/main/output/schema/properties/thread/$variant/app.bsky.feed.defs#blockedPost",
  "app.bsky.feed.getPostThread@/defs/main/output/schema/properties/thread/$variant/app.bsky.feed.defs#blockedPost/$tag",
  "app.bsky.feed.getPostThread@/defs/main/output/schema/properties/thread/$variant/app.bsky.feed.defs#notFoundPost",
  "app.bsky.feed.getPostThread@/defs/main/output/schema/properties/thread/$variant/app.bsky.feed.defs#notFoundPost/$tag",
  "app.bsky.feed.getPostThread@/defs/main/output/schema/properties/thread/$variant/app.bsky.feed.defs#threadViewPost",
  "app.bsky.feed.getPostThread@/defs/main/output/schema/properties/thread/$variant/app.bsky.feed.defs#threadViewPost/$tag",
  "app.bsky.feed.getPostThread@/defs/main/output/schema/properties/threadgate",
  "app.bsky.feed.getPostThread@/defs/main/parameters",
  "app.bsky.feed.getPostThread@/defs/main/parameters/$extras",
  "app.bsky.feed.getPostThread@/defs/main/parameters/properties/depth",
  "app.bsky.feed.getPostThread@/defs/main/parameters/properties/parentHeight",
  "app.bsky.feed.getPostThread@/defs/main/parameters/properties/uri",
  "app.bsky.feed.getPosts@/defs/main/input",
  "app.bsky.feed.getPosts@/defs/main/output/schema",
  "app.bsky.feed.getPosts@/defs/main/output/schema/$extras",
  "app.bsky.feed.getPosts@/defs/main/output/schema/properties/posts",
  "app.bsky.feed.getPosts@/defs/main/output/schema/properties/posts/items",
  "app.bsky.feed.getPosts@/defs/main/parameters",
  "app.bsky.feed.getPosts@/defs/main/parameters/$extras",
  "app.bsky.feed.getPosts@/defs/main/parameters/properties/uris",
  "app.bsky.feed.getPosts@/defs/main/parameters/properties/uris/items",
  "app.bsky.feed.getQuotes@/defs/main/input",
  "app.bsky.feed.getQuotes@/defs/main/output/schema",
  "app.bsky.feed.getQuotes@/defs/main/output/schema/$extras",
  "app.bsky.feed.getQuotes@/defs/main/output/schema/properties/cid",
  "app.bsky.feed.getQuotes@/defs/main/output/schema/properties/cursor",
  "app.bsky.feed.getQuotes@/defs/main/output/schema/properties/posts",
  "app.bsky.feed.getQuotes@/defs/main/output/schema/properties/posts/items",
  "app.bsky.feed.getQuotes@/defs/main/output/schema/properties/uri",
  "app.bsky.feed.getQuotes@/defs/main/parameters",
  "app.bsky.feed.getQuotes@/defs/main/parameters/$extras",
  "app.bsky.feed.getQuotes@/defs/main/parameters/properties/cid",
  "app.bsky.feed.getQuotes@/defs/main/parameters/properties/cursor",
  "app.bsky.feed.getQuotes@/defs/main/parameters/properties/limit",
  "app.bsky.feed.getQuotes@/defs/main/parameters/properties/uri",
  "app.bsky.feed.getRepostedBy@/defs/main/input",
  "app.bsky.feed.getRepostedBy@/defs/main/output/schema",
  "app.bsky.feed.getRepostedBy@/defs/main/output/schema/$extras",
  "app.bsky.feed.getRepostedBy@/defs/main/output/schema/properties/cid",
  "app.bsky.feed.getRepostedBy@/defs/main/output/schema/properties/cursor",
  "app.bsky.feed.getRepostedBy@/defs/main/output/schema/properties/repostedBy",
  "app.bsky.feed.getRepostedBy@/defs/main/output/schema/properties/repostedBy/items",
  "app.bsky.feed.getRepostedBy@/defs/main/output/schema/properties/uri",
  "app.bsky.feed.getRepostedBy@/defs/main/parameters",
  "app.bsky.feed.getRepostedBy@/defs/main/parameters/$extras",
  "app.bsky.feed.getRepostedBy@/defs/main/parameters/properties/cid",
  "app.bsky.feed.getRepostedBy@/defs/main/parameters/properties/cursor",
  "app.bsky.feed.getRepostedBy@/defs/main/parameters/properties/limit",
  "app.bsky.feed.getRepostedBy@/defs/main/parameters/properties/uri",
  "app.bsky.feed.getSuggestedFeeds@/defs/main/input",
  "app.bsky.feed.getSuggestedFeeds@/defs/main/output/schema",
  "app.bsky.feed.getSuggestedFeeds@/defs/main/output/schema/$extras",
  "app.bsky.feed.getSuggestedFeeds@/defs/main/output/schema/properties/cursor",
  "app.bsky.feed.getSuggestedFeeds@/defs/main/output/schema/properties/feeds",
  "app.bsky.feed.getSuggestedFeeds@/defs/main/output/schema/properties/feeds/items",
  "app.bsky.feed.getSuggestedFeeds@/defs/main/parameters",
  "app.bsky.feed.getSuggestedFeeds@/defs/main/parameters/$extras",
  "app.bsky.feed.getSuggestedFeeds@/defs/main/parameters/properties/cursor",
  "app.bsky.feed.getSuggestedFeeds@/defs/main/parameters/properties/limit",
  "app.bsky.feed.getTimeline@/defs/main/input",
  "app.bsky.feed.getTimeline@/defs/main/output/schema",
  "app.bsky.feed.getTimeline@/defs/main/output/schema/$extras",
  "app.bsky.feed.getTimeline@/defs/main/output/schema/properties/cursor",
  "app.bsky.feed.getTimeline@/defs/main/output/schema/properties/feed",
  "app.bsky.feed.getTimeline@/defs/main/output/schema/properties/feed/items",
  "app.bsky.feed.getTimeline@/defs/main/parameters",
  "app.bsky.feed.getTimeline@/defs/main/parameters/$extras",
  "app.bsky.feed.getTimeline@/defs/main/parameters/properties/algorithm",
  "app.bsky.feed.getTimeline@/defs/main/parameters/properties/cursor",
  "app.bsky.feed.getTimeline@/defs/main/parameters/properties/limit",
  "app.bsky.feed.post#entity@/defs/entity",
  "app.bsky.feed.post#entity@/defs/entity/$extras",
  "app.bsky.feed.post#entity@/defs/entity/properties/index",
  "app.bsky.feed.post#entity@/defs/entity/properties/type",
  "app.bsky.feed.post#entity@/defs/entity/properties/value",
  "app.bsky.feed.post#replyRef@/defs/replyRef",
  "app.bsky.feed.post#replyRef@/defs/replyRef/$extras",
  "app.bsky.feed.post#replyRef@/defs/replyRef/properties/parent",
  "app.bsky.feed.post#replyRef@/defs/replyRef/properties/root",
  "app.bsky.feed.post#textSlice@/defs/textSlice",
  "app.bsky.feed.post#textSlice@/defs/textSlice/$extras",
  "app.bsky.feed.post#textSlice@/defs/textSlice/properties/end",
  "app.bsky.feed.post#textSlice@/defs/textSlice/properties/start",
  "app.bsky.feed.post@/defs/main",
  "app.bsky.feed.post@/defs/main/$tag",
  "app.bsky.feed.post@/defs/main/record",
  "app.bsky.feed.post@/defs/main/record/$extras",
  "app.bsky.feed.post@/defs/main/record/properties/createdAt",
  "app.bsky.feed.post@/defs/main/record/properties/embed",
  "app.bsky.feed.post@/defs/main/record/properties/embed/$open-union-value",
  "app.bsky.feed.post@/defs/main/record/properties/embed/$otherwise-extras",
  "app.bsky.feed.post@/defs/main/record/properties/embed/$otherwise-tag",
  "app.bsky.feed.post@/defs/main/record/properties/embed/$variant/app.bsky.embed.external",
  "app.bsky.feed.post@/defs/main/record/properties/embed/$variant/app.bsky.embed.external/$tag",
  "app.bsky.feed.post@/defs/main/record/properties/embed/$variant/app.bsky.embed.gallery",
  "app.bsky.feed.post@/defs/main/record/properties/embed/$variant/app.bsky.embed.gallery/$tag",
  "app.bsky.feed.post@/defs/main/record/properties/embed/$variant/app.bsky.embed.images",
  "app.bsky.feed.post@/defs/main/record/properties/embed/$variant/app.bsky.embed.images/$tag",
  "app.bsky.feed.post@/defs/main/record/properties/embed/$variant/app.bsky.embed.record",
  "app.bsky.feed.post@/defs/main/record/properties/embed/$variant/app.bsky.embed.record/$tag",
  "app.bsky.feed.post@/defs/main/record/properties/embed/$variant/app.bsky.embed.recordWithMedia",
  "app.bsky.feed.post@/defs/main/record/properties/embed/$variant/app.bsky.embed.recordWithMedia/$tag",
  "app.bsky.feed.post@/defs/main/record/properties/embed/$variant/app.bsky.embed.video",
  "app.bsky.feed.post@/defs/main/record/properties/embed/$variant/app.bsky.embed.video/$tag",
  "app.bsky.feed.post@/defs/main/record/properties/entities",
  "app.bsky.feed.post@/defs/main/record/properties/entities/items",
  "app.bsky.feed.post@/defs/main/record/properties/facets",
  "app.bsky.feed.post@/defs/main/record/properties/facets/items",
  "app.bsky.feed.post@/defs/main/record/properties/labels",
  "app.bsky.feed.post@/defs/main/record/properties/labels/$open-union-value",
  "app.bsky.feed.post@/defs/main/record/properties/labels/$otherwise-extras",
  "app.bsky.feed.post@/defs/main/record/properties/labels/$otherwise-tag",
  "app.bsky.feed.post@/defs/main/record/properties/labels/$variant/com.atproto.label.defs#selfLabels",
  "app.bsky.feed.post@/defs/main/record/properties/labels/$variant/com.atproto.label.defs#selfLabels/$tag",
  "app.bsky.feed.post@/defs/main/record/properties/langs",
  "app.bsky.feed.post@/defs/main/record/properties/langs/items",
  "app.bsky.feed.post@/defs/main/record/properties/reply",
  "app.bsky.feed.post@/defs/main/record/properties/tags",
  "app.bsky.feed.post@/defs/main/record/properties/tags/items",
  "app.bsky.feed.post@/defs/main/record/properties/text",
  "app.bsky.feed.postgate#disableRule@/defs/disableRule",
  "app.bsky.feed.postgate#disableRule@/defs/disableRule/$extras",
  "app.bsky.feed.postgate@/defs/main",
  "app.bsky.feed.postgate@/defs/main/$tag",
  "app.bsky.feed.postgate@/defs/main/record",
  "app.bsky.feed.postgate@/defs/main/record/$extras",
  "app.bsky.feed.postgate@/defs/main/record/properties/createdAt",
  "app.bsky.feed.postgate@/defs/main/record/properties/detachedEmbeddingUris",
  "app.bsky.feed.postgate@/defs/main/record/properties/detachedEmbeddingUris/items",
  "app.bsky.feed.postgate@/defs/main/record/properties/embeddingRules",
  "app.bsky.feed.postgate@/defs/main/record/properties/embeddingRules/items",
  "app.bsky.feed.postgate@/defs/main/record/properties/embeddingRules/items/$open-union-value",
  "app.bsky.feed.postgate@/defs/main/record/properties/embeddingRules/items/$otherwise-extras",
  "app.bsky.feed.postgate@/defs/main/record/properties/embeddingRules/items/$otherwise-tag",
  "app.bsky.feed.postgate@/defs/main/record/properties/embeddingRules/items/$variant/app.bsky.feed.postgate#disableRule",
  "app.bsky.feed.postgate@/defs/main/record/properties/embeddingRules/items/$variant/app.bsky.feed.postgate#disableRule/$tag",
  "app.bsky.feed.postgate@/defs/main/record/properties/post",
  "app.bsky.feed.searchPosts@/defs/main/input",
  "app.bsky.feed.searchPosts@/defs/main/output/schema",
  "app.bsky.feed.searchPosts@/defs/main/output/schema/$extras",
  "app.bsky.feed.searchPosts@/defs/main/output/schema/properties/cursor",
  "app.bsky.feed.searchPosts@/defs/main/output/schema/properties/hitsTotal",
  "app.bsky.feed.searchPosts@/defs/main/output/schema/properties/posts",
  "app.bsky.feed.searchPosts@/defs/main/output/schema/properties/posts/items",
  "app.bsky.feed.searchPosts@/defs/main/parameters",
  "app.bsky.feed.searchPosts@/defs/main/parameters/$extras",
  "app.bsky.feed.searchPosts@/defs/main/parameters/properties/author",
  "app.bsky.feed.searchPosts@/defs/main/parameters/properties/cursor",
  "app.bsky.feed.searchPosts@/defs/main/parameters/properties/domain",
  "app.bsky.feed.searchPosts@/defs/main/parameters/properties/lang",
  "app.bsky.feed.searchPosts@/defs/main/parameters/properties/limit",
  "app.bsky.feed.searchPosts@/defs/main/parameters/properties/mentions",
  "app.bsky.feed.searchPosts@/defs/main/parameters/properties/q",
  "app.bsky.feed.searchPosts@/defs/main/parameters/properties/since",
  "app.bsky.feed.searchPosts@/defs/main/parameters/properties/sort",
  "app.bsky.feed.searchPosts@/defs/main/parameters/properties/tag",
  "app.bsky.feed.searchPosts@/defs/main/parameters/properties/tag/items",
  "app.bsky.feed.searchPosts@/defs/main/parameters/properties/until",
  "app.bsky.feed.searchPosts@/defs/main/parameters/properties/url",
  "app.bsky.feed.sendInteractions@/defs/main/input/schema",
  "app.bsky.feed.sendInteractions@/defs/main/input/schema/$extras",
  "app.bsky.feed.sendInteractions@/defs/main/input/schema/properties/feed",
  "app.bsky.feed.sendInteractions@/defs/main/input/schema/properties/interactions",
  "app.bsky.feed.sendInteractions@/defs/main/input/schema/properties/interactions/items",
  "app.bsky.feed.sendInteractions@/defs/main/output/schema",
  "app.bsky.feed.sendInteractions@/defs/main/output/schema/$extras",
  "app.bsky.feed.sendInteractions@/defs/main/parameters",
  "app.bsky.feed.threadgate#followerRule@/defs/followerRule",
  "app.bsky.feed.threadgate#followerRule@/defs/followerRule/$extras",
  "app.bsky.feed.threadgate#followingRule@/defs/followingRule",
  "app.bsky.feed.threadgate#followingRule@/defs/followingRule/$extras",
  "app.bsky.feed.threadgate#listRule@/defs/listRule",
  "app.bsky.feed.threadgate#listRule@/defs/listRule/$extras",
  "app.bsky.feed.threadgate#listRule@/defs/listRule/properties/list",
  "app.bsky.feed.threadgate#mentionRule@/defs/mentionRule",
  "app.bsky.feed.threadgate#mentionRule@/defs/mentionRule/$extras",
  "app.bsky.feed.threadgate@/defs/main",
  "app.bsky.feed.threadgate@/defs/main/$tag",
  "app.bsky.feed.threadgate@/defs/main/record",
  "app.bsky.feed.threadgate@/defs/main/record/$extras",
  "app.bsky.feed.threadgate@/defs/main/record/properties/allow",
  "app.bsky.feed.threadgate@/defs/main/record/properties/allow/items",
  "app.bsky.feed.threadgate@/defs/main/record/properties/allow/items/$open-union-value",
  "app.bsky.feed.threadgate@/defs/main/record/properties/allow/items/$otherwise-extras",
  "app.bsky.feed.threadgate@/defs/main/record/properties/allow/items/$otherwise-tag",
  "app.bsky.feed.threadgate@/defs/main/record/properties/allow/items/$variant/app.bsky.feed.threadgate#followerRule",
  "app.bsky.feed.threadgate@/defs/main/record/properties/allow/items/$variant/app.bsky.feed.threadgate#followerRule/$tag",
  "app.bsky.feed.threadgate@/defs/main/record/properties/allow/items/$variant/app.bsky.feed.threadgate#followingRule",
  "app.bsky.feed.threadgate@/defs/main/record/properties/allow/items/$variant/app.bsky.feed.threadgate#followingRule/$tag",
  "app.bsky.feed.threadgate@/defs/main/record/properties/allow/items/$variant/app.bsky.feed.threadgate#listRule",
  "app.bsky.feed.threadgate@/defs/main/record/properties/allow/items/$variant/app.bsky.feed.threadgate#listRule/$tag",
  "app.bsky.feed.threadgate@/defs/main/record/properties/allow/items/$variant/app.bsky.feed.threadgate#mentionRule",
  "app.bsky.feed.threadgate@/defs/main/record/properties/allow/items/$variant/app.bsky.feed.threadgate#mentionRule/$tag",
  "app.bsky.feed.threadgate@/defs/main/record/properties/createdAt",
  "app.bsky.feed.threadgate@/defs/main/record/properties/hiddenReplies",
  "app.bsky.feed.threadgate@/defs/main/record/properties/hiddenReplies/items",
  "app.bsky.feed.threadgate@/defs/main/record/properties/post",
  "app.bsky.graph.block@/defs/main",
  "app.bsky.graph.block@/defs/main/$tag",
  "app.bsky.graph.block@/defs/main/record",
  "app.bsky.graph.block@/defs/main/record/$extras",
  "app.bsky.graph.block@/defs/main/record/properties/createdAt",
  "app.bsky.graph.block@/defs/main/record/properties/subject",
  "app.bsky.graph.defs#listItemView@/defs/listItemView",
  "app.bsky.graph.defs#listItemView@/defs/listItemView/$extras",
  "app.bsky.graph.defs#listItemView@/defs/listItemView/properties/subject",
  "app.bsky.graph.defs#listItemView@/defs/listItemView/properties/subjectOptedOut",
  "app.bsky.graph.defs#listItemView@/defs/listItemView/properties/uri",
  "app.bsky.graph.defs#listPurpose@/defs/listPurpose",
  "app.bsky.graph.defs#listView@/defs/listView",
  "app.bsky.graph.defs#listView@/defs/listView/$extras",
  "app.bsky.graph.defs#listView@/defs/listView/properties/avatar",
  "app.bsky.graph.defs#listView@/defs/listView/properties/cid",
  "app.bsky.graph.defs#listView@/defs/listView/properties/creator",
  "app.bsky.graph.defs#listView@/defs/listView/properties/description",
  "app.bsky.graph.defs#listView@/defs/listView/properties/descriptionFacets",
  "app.bsky.graph.defs#listView@/defs/listView/properties/descriptionFacets/items",
  "app.bsky.graph.defs#listView@/defs/listView/properties/indexedAt",
  "app.bsky.graph.defs#listView@/defs/listView/properties/labels",
  "app.bsky.graph.defs#listView@/defs/listView/properties/labels/items",
  "app.bsky.graph.defs#listView@/defs/listView/properties/listItemCount",
  "app.bsky.graph.defs#listView@/defs/listView/properties/name",
  "app.bsky.graph.defs#listView@/defs/listView/properties/purpose",
  "app.bsky.graph.defs#listView@/defs/listView/properties/uri",
  "app.bsky.graph.defs#listView@/defs/listView/properties/viewer",
  "app.bsky.graph.defs#listViewBasic@/defs/listViewBasic",
  "app.bsky.graph.defs#listViewBasic@/defs/listViewBasic/$extras",
  "app.bsky.graph.defs#listViewBasic@/defs/listViewBasic/properties/avatar",
  "app.bsky.graph.defs#listViewBasic@/defs/listViewBasic/properties/cid",
  "app.bsky.graph.defs#listViewBasic@/defs/listViewBasic/properties/indexedAt",
  "app.bsky.graph.defs#listViewBasic@/defs/listViewBasic/properties/labels",
  "app.bsky.graph.defs#listViewBasic@/defs/listViewBasic/properties/labels/items",
  "app.bsky.graph.defs#listViewBasic@/defs/listViewBasic/properties/listItemCount",
  "app.bsky.graph.defs#listViewBasic@/defs/listViewBasic/properties/name",
  "app.bsky.graph.defs#listViewBasic@/defs/listViewBasic/properties/purpose",
  "app.bsky.graph.defs#listViewBasic@/defs/listViewBasic/properties/uri",
  "app.bsky.graph.defs#listViewBasic@/defs/listViewBasic/properties/viewer",
  "app.bsky.graph.defs#listViewerState@/defs/listViewerState",
  "app.bsky.graph.defs#listViewerState@/defs/listViewerState/$extras",
  "app.bsky.graph.defs#listViewerState@/defs/listViewerState/properties/blocked",
  "app.bsky.graph.defs#listViewerState@/defs/listViewerState/properties/muted",
  "app.bsky.graph.defs#listViewerState@/defs/listViewerState/properties/referenceListOptOut",
  "app.bsky.graph.defs#notFoundActor@/defs/notFoundActor",
  "app.bsky.graph.defs#notFoundActor@/defs/notFoundActor/$extras",
  "app.bsky.graph.defs#notFoundActor@/defs/notFoundActor/properties/actor",
  "app.bsky.graph.defs#notFoundActor@/defs/notFoundActor/properties/notFound",
  "app.bsky.graph.defs#relationship@/defs/relationship",
  "app.bsky.graph.defs#relationship@/defs/relationship/$extras",
  "app.bsky.graph.defs#relationship@/defs/relationship/properties/blockedBy",
  "app.bsky.graph.defs#relationship@/defs/relationship/properties/blockedByList",
  "app.bsky.graph.defs#relationship@/defs/relationship/properties/blocking",
  "app.bsky.graph.defs#relationship@/defs/relationship/properties/blockingByList",
  "app.bsky.graph.defs#relationship@/defs/relationship/properties/did",
  "app.bsky.graph.defs#relationship@/defs/relationship/properties/followedBy",
  "app.bsky.graph.defs#relationship@/defs/relationship/properties/following",
  "app.bsky.graph.defs#starterPackView@/defs/starterPackView",
  "app.bsky.graph.defs#starterPackView@/defs/starterPackView/$extras",
  "app.bsky.graph.defs#starterPackView@/defs/starterPackView/properties/cid",
  "app.bsky.graph.defs#starterPackView@/defs/starterPackView/properties/creator",
  "app.bsky.graph.defs#starterPackView@/defs/starterPackView/properties/feeds",
  "app.bsky.graph.defs#starterPackView@/defs/starterPackView/properties/feeds/items",
  "app.bsky.graph.defs#starterPackView@/defs/starterPackView/properties/indexedAt",
  "app.bsky.graph.defs#starterPackView@/defs/starterPackView/properties/joinedAllTimeCount",
  "app.bsky.graph.defs#starterPackView@/defs/starterPackView/properties/joinedWeekCount",
  "app.bsky.graph.defs#starterPackView@/defs/starterPackView/properties/labels",
  "app.bsky.graph.defs#starterPackView@/defs/starterPackView/properties/labels/items",
  "app.bsky.graph.defs#starterPackView@/defs/starterPackView/properties/list",
  "app.bsky.graph.defs#starterPackView@/defs/starterPackView/properties/listItemsSample",
  "app.bsky.graph.defs#starterPackView@/defs/starterPackView/properties/listItemsSample/items",
  "app.bsky.graph.defs#starterPackView@/defs/starterPackView/properties/record",
  "app.bsky.graph.defs#starterPackView@/defs/starterPackView/properties/uri",
  "app.bsky.graph.defs#starterPackViewBasic@/defs/starterPackViewBasic",
  "app.bsky.graph.defs#starterPackViewBasic@/defs/starterPackViewBasic/$extras",
  "app.bsky.graph.defs#starterPackViewBasic@/defs/starterPackViewBasic/properties/cid",
  "app.bsky.graph.defs#starterPackViewBasic@/defs/starterPackViewBasic/properties/creator",
  "app.bsky.graph.defs#starterPackViewBasic@/defs/starterPackViewBasic/properties/indexedAt",
  "app.bsky.graph.defs#starterPackViewBasic@/defs/starterPackViewBasic/properties/joinedAllTimeCount",
  "app.bsky.graph.defs#starterPackViewBasic@/defs/starterPackViewBasic/properties/joinedWeekCount",
  "app.bsky.graph.defs#starterPackViewBasic@/defs/starterPackViewBasic/properties/labels",
  "app.bsky.graph.defs#starterPackViewBasic@/defs/starterPackViewBasic/properties/labels/items",
  "app.bsky.graph.defs#starterPackViewBasic@/defs/starterPackViewBasic/properties/listItemCount",
  "app.bsky.graph.defs#starterPackViewBasic@/defs/starterPackViewBasic/properties/record",
  "app.bsky.graph.defs#starterPackViewBasic@/defs/starterPackViewBasic/properties/uri",
  "app.bsky.graph.follow@/defs/main",
  "app.bsky.graph.follow@/defs/main/$tag",
  "app.bsky.graph.follow@/defs/main/record",
  "app.bsky.graph.follow@/defs/main/record/$extras",
  "app.bsky.graph.follow@/defs/main/record/properties/createdAt",
  "app.bsky.graph.follow@/defs/main/record/properties/subject",
  "app.bsky.graph.follow@/defs/main/record/properties/via",
  "app.bsky.graph.getBlocks@/defs/main/input",
  "app.bsky.graph.getBlocks@/defs/main/output/schema",
  "app.bsky.graph.getBlocks@/defs/main/output/schema/$extras",
  "app.bsky.graph.getBlocks@/defs/main/output/schema/properties/blocks",
  "app.bsky.graph.getBlocks@/defs/main/output/schema/properties/blocks/items",
  "app.bsky.graph.getBlocks@/defs/main/output/schema/properties/cursor",
  "app.bsky.graph.getBlocks@/defs/main/parameters",
  "app.bsky.graph.getBlocks@/defs/main/parameters/$extras",
  "app.bsky.graph.getBlocks@/defs/main/parameters/properties/cursor",
  "app.bsky.graph.getBlocks@/defs/main/parameters/properties/limit",
  "app.bsky.graph.getFollowers@/defs/main/input",
  "app.bsky.graph.getFollowers@/defs/main/output/schema",
  "app.bsky.graph.getFollowers@/defs/main/output/schema/$extras",
  "app.bsky.graph.getFollowers@/defs/main/output/schema/properties/cursor",
  "app.bsky.graph.getFollowers@/defs/main/output/schema/properties/followers",
  "app.bsky.graph.getFollowers@/defs/main/output/schema/properties/followers/items",
  "app.bsky.graph.getFollowers@/defs/main/output/schema/properties/subject",
  "app.bsky.graph.getFollowers@/defs/main/parameters",
  "app.bsky.graph.getFollowers@/defs/main/parameters/$extras",
  "app.bsky.graph.getFollowers@/defs/main/parameters/properties/actor",
  "app.bsky.graph.getFollowers@/defs/main/parameters/properties/cursor",
  "app.bsky.graph.getFollowers@/defs/main/parameters/properties/limit",
  "app.bsky.graph.getFollowers@/defs/main/parameters/properties/sort",
  "app.bsky.graph.getFollows@/defs/main/input",
  "app.bsky.graph.getFollows@/defs/main/output/schema",
  "app.bsky.graph.getFollows@/defs/main/output/schema/$extras",
  "app.bsky.graph.getFollows@/defs/main/output/schema/properties/cursor",
  "app.bsky.graph.getFollows@/defs/main/output/schema/properties/follows",
  "app.bsky.graph.getFollows@/defs/main/output/schema/properties/follows/items",
  "app.bsky.graph.getFollows@/defs/main/output/schema/properties/subject",
  "app.bsky.graph.getFollows@/defs/main/parameters",
  "app.bsky.graph.getFollows@/defs/main/parameters/$extras",
  "app.bsky.graph.getFollows@/defs/main/parameters/properties/actor",
  "app.bsky.graph.getFollows@/defs/main/parameters/properties/cursor",
  "app.bsky.graph.getFollows@/defs/main/parameters/properties/limit",
  "app.bsky.graph.getFollows@/defs/main/parameters/properties/sort",
  "app.bsky.graph.getKnownFollowers@/defs/main/input",
  "app.bsky.graph.getKnownFollowers@/defs/main/output/schema",
  "app.bsky.graph.getKnownFollowers@/defs/main/output/schema/$extras",
  "app.bsky.graph.getKnownFollowers@/defs/main/output/schema/properties/cursor",
  "app.bsky.graph.getKnownFollowers@/defs/main/output/schema/properties/followers",
  "app.bsky.graph.getKnownFollowers@/defs/main/output/schema/properties/followers/items",
  "app.bsky.graph.getKnownFollowers@/defs/main/output/schema/properties/subject",
  "app.bsky.graph.getKnownFollowers@/defs/main/parameters",
  "app.bsky.graph.getKnownFollowers@/defs/main/parameters/$extras",
  "app.bsky.graph.getKnownFollowers@/defs/main/parameters/properties/actor",
  "app.bsky.graph.getKnownFollowers@/defs/main/parameters/properties/cursor",
  "app.bsky.graph.getKnownFollowers@/defs/main/parameters/properties/limit",
  "app.bsky.graph.getList@/defs/main/input",
  "app.bsky.graph.getList@/defs/main/output/schema",
  "app.bsky.graph.getList@/defs/main/output/schema/$extras",
  "app.bsky.graph.getList@/defs/main/output/schema/properties/cursor",
  "app.bsky.graph.getList@/defs/main/output/schema/properties/items",
  "app.bsky.graph.getList@/defs/main/output/schema/properties/items/items",
  "app.bsky.graph.getList@/defs/main/output/schema/properties/list",
  "app.bsky.graph.getList@/defs/main/parameters",
  "app.bsky.graph.getList@/defs/main/parameters/$extras",
  "app.bsky.graph.getList@/defs/main/parameters/properties/cursor",
  "app.bsky.graph.getList@/defs/main/parameters/properties/limit",
  "app.bsky.graph.getList@/defs/main/parameters/properties/list",
  "app.bsky.graph.getLists@/defs/main/input",
  "app.bsky.graph.getLists@/defs/main/output/schema",
  "app.bsky.graph.getLists@/defs/main/output/schema/$extras",
  "app.bsky.graph.getLists@/defs/main/output/schema/properties/cursor",
  "app.bsky.graph.getLists@/defs/main/output/schema/properties/lists",
  "app.bsky.graph.getLists@/defs/main/output/schema/properties/lists/items",
  "app.bsky.graph.getLists@/defs/main/parameters",
  "app.bsky.graph.getLists@/defs/main/parameters/$extras",
  "app.bsky.graph.getLists@/defs/main/parameters/properties/actor",
  "app.bsky.graph.getLists@/defs/main/parameters/properties/cursor",
  "app.bsky.graph.getLists@/defs/main/parameters/properties/limit",
  "app.bsky.graph.getLists@/defs/main/parameters/properties/purposes",
  "app.bsky.graph.getLists@/defs/main/parameters/properties/purposes/items",
  "app.bsky.graph.getMutes@/defs/main/input",
  "app.bsky.graph.getMutes@/defs/main/output/schema",
  "app.bsky.graph.getMutes@/defs/main/output/schema/$extras",
  "app.bsky.graph.getMutes@/defs/main/output/schema/properties/cursor",
  "app.bsky.graph.getMutes@/defs/main/output/schema/properties/mutes",
  "app.bsky.graph.getMutes@/defs/main/output/schema/properties/mutes/items",
  "app.bsky.graph.getMutes@/defs/main/parameters",
  "app.bsky.graph.getMutes@/defs/main/parameters/$extras",
  "app.bsky.graph.getMutes@/defs/main/parameters/properties/cursor",
  "app.bsky.graph.getMutes@/defs/main/parameters/properties/limit",
  "app.bsky.graph.getRelationships@/defs/main/input",
  "app.bsky.graph.getRelationships@/defs/main/output/schema",
  "app.bsky.graph.getRelationships@/defs/main/output/schema/$extras",
  "app.bsky.graph.getRelationships@/defs/main/output/schema/properties/actor",
  "app.bsky.graph.getRelationships@/defs/main/output/schema/properties/relationships",
  "app.bsky.graph.getRelationships@/defs/main/output/schema/properties/relationships/items",
  "app.bsky.graph.getRelationships@/defs/main/output/schema/properties/relationships/items/$open-union-value",
  "app.bsky.graph.getRelationships@/defs/main/output/schema/properties/relationships/items/$otherwise-extras",
  "app.bsky.graph.getRelationships@/defs/main/output/schema/properties/relationships/items/$otherwise-tag",
  "app.bsky.graph.getRelationships@/defs/main/output/schema/properties/relationships/items/$variant/app.bsky.graph.defs#notFoundActor",
  "app.bsky.graph.getRelationships@/defs/main/output/schema/properties/relationships/items/$variant/app.bsky.graph.defs#notFoundActor/$tag",
  "app.bsky.graph.getRelationships@/defs/main/output/schema/properties/relationships/items/$variant/app.bsky.graph.defs#relationship",
  "app.bsky.graph.getRelationships@/defs/main/output/schema/properties/relationships/items/$variant/app.bsky.graph.defs#relationship/$tag",
  "app.bsky.graph.getRelationships@/defs/main/parameters",
  "app.bsky.graph.getRelationships@/defs/main/parameters/$extras",
  "app.bsky.graph.getRelationships@/defs/main/parameters/properties/actor",
  "app.bsky.graph.getRelationships@/defs/main/parameters/properties/others",
  "app.bsky.graph.getRelationships@/defs/main/parameters/properties/others/items",
  "app.bsky.graph.getStarterPack@/defs/main/input",
  "app.bsky.graph.getStarterPack@/defs/main/output/schema",
  "app.bsky.graph.getStarterPack@/defs/main/output/schema/$extras",
  "app.bsky.graph.getStarterPack@/defs/main/output/schema/properties/starterPack",
  "app.bsky.graph.getStarterPack@/defs/main/parameters",
  "app.bsky.graph.getStarterPack@/defs/main/parameters/$extras",
  "app.bsky.graph.getStarterPack@/defs/main/parameters/properties/starterPack",
  "app.bsky.graph.getStarterPacks@/defs/main/input",
  "app.bsky.graph.getStarterPacks@/defs/main/output/schema",
  "app.bsky.graph.getStarterPacks@/defs/main/output/schema/$extras",
  "app.bsky.graph.getStarterPacks@/defs/main/output/schema/properties/starterPacks",
  "app.bsky.graph.getStarterPacks@/defs/main/output/schema/properties/starterPacks/items",
  "app.bsky.graph.getStarterPacks@/defs/main/parameters",
  "app.bsky.graph.getStarterPacks@/defs/main/parameters/$extras",
  "app.bsky.graph.getStarterPacks@/defs/main/parameters/properties/uris",
  "app.bsky.graph.getStarterPacks@/defs/main/parameters/properties/uris/items",
  "app.bsky.graph.muteActor@/defs/main/input/schema",
  "app.bsky.graph.muteActor@/defs/main/input/schema/$extras",
  "app.bsky.graph.muteActor@/defs/main/input/schema/properties/actor",
  "app.bsky.graph.muteActor@/defs/main/input/schema/properties/onlyQuoteposts",
  "app.bsky.graph.muteActor@/defs/main/input/schema/properties/onlyReposts",
  "app.bsky.graph.muteActor@/defs/main/output",
  "app.bsky.graph.muteActor@/defs/main/parameters",
  "app.bsky.graph.unmuteActor@/defs/main/input/schema",
  "app.bsky.graph.unmuteActor@/defs/main/input/schema/$extras",
  "app.bsky.graph.unmuteActor@/defs/main/input/schema/properties/actor",
  "app.bsky.graph.unmuteActor@/defs/main/output",
  "app.bsky.graph.unmuteActor@/defs/main/parameters",
  "app.bsky.labeler.defs#labelerPolicies@/defs/labelerPolicies",
  "app.bsky.labeler.defs#labelerPolicies@/defs/labelerPolicies/$extras",
  "app.bsky.labeler.defs#labelerPolicies@/defs/labelerPolicies/properties/labelValueDefinitions",
  "app.bsky.labeler.defs#labelerPolicies@/defs/labelerPolicies/properties/labelValueDefinitions/items",
  "app.bsky.labeler.defs#labelerPolicies@/defs/labelerPolicies/properties/labelValues",
  "app.bsky.labeler.defs#labelerPolicies@/defs/labelerPolicies/properties/labelValues/items",
  "app.bsky.labeler.defs#labelerView@/defs/labelerView",
  "app.bsky.labeler.defs#labelerView@/defs/labelerView/$extras",
  "app.bsky.labeler.defs#labelerView@/defs/labelerView/properties/cid",
  "app.bsky.labeler.defs#labelerView@/defs/labelerView/properties/creator",
  "app.bsky.labeler.defs#labelerView@/defs/labelerView/properties/indexedAt",
  "app.bsky.labeler.defs#labelerView@/defs/labelerView/properties/labels",
  "app.bsky.labeler.defs#labelerView@/defs/labelerView/properties/labels/items",
  "app.bsky.labeler.defs#labelerView@/defs/labelerView/properties/likeCount",
  "app.bsky.labeler.defs#labelerView@/defs/labelerView/properties/uri",
  "app.bsky.labeler.defs#labelerView@/defs/labelerView/properties/viewer",
  "app.bsky.labeler.defs#labelerViewDetailed@/defs/labelerViewDetailed",
  "app.bsky.labeler.defs#labelerViewDetailed@/defs/labelerViewDetailed/$extras",
  "app.bsky.labeler.defs#labelerViewDetailed@/defs/labelerViewDetailed/properties/cid",
  "app.bsky.labeler.defs#labelerViewDetailed@/defs/labelerViewDetailed/properties/creator",
  "app.bsky.labeler.defs#labelerViewDetailed@/defs/labelerViewDetailed/properties/indexedAt",
  "app.bsky.labeler.defs#labelerViewDetailed@/defs/labelerViewDetailed/properties/labels",
  "app.bsky.labeler.defs#labelerViewDetailed@/defs/labelerViewDetailed/properties/labels/items",
  "app.bsky.labeler.defs#labelerViewDetailed@/defs/labelerViewDetailed/properties/likeCount",
  "app.bsky.labeler.defs#labelerViewDetailed@/defs/labelerViewDetailed/properties/policies",
  "app.bsky.labeler.defs#labelerViewDetailed@/defs/labelerViewDetailed/properties/reasonTypes",
  "app.bsky.labeler.defs#labelerViewDetailed@/defs/labelerViewDetailed/properties/reasonTypes/items",
  "app.bsky.labeler.defs#labelerViewDetailed@/defs/labelerViewDetailed/properties/subjectCollections",
  "app.bsky.labeler.defs#labelerViewDetailed@/defs/labelerViewDetailed/properties/subjectCollections/items",
  "app.bsky.labeler.defs#labelerViewDetailed@/defs/labelerViewDetailed/properties/subjectTypes",
  "app.bsky.labeler.defs#labelerViewDetailed@/defs/labelerViewDetailed/properties/subjectTypes/items",
  "app.bsky.labeler.defs#labelerViewDetailed@/defs/labelerViewDetailed/properties/uri",
  "app.bsky.labeler.defs#labelerViewDetailed@/defs/labelerViewDetailed/properties/viewer",
  "app.bsky.labeler.defs#labelerViewerState@/defs/labelerViewerState",
  "app.bsky.labeler.defs#labelerViewerState@/defs/labelerViewerState/$extras",
  "app.bsky.labeler.defs#labelerViewerState@/defs/labelerViewerState/properties/like",
  "app.bsky.notification.defs#activitySubscription@/defs/activitySubscription",
  "app.bsky.notification.defs#activitySubscription@/defs/activitySubscription/$extras",
  "app.bsky.notification.defs#activitySubscription@/defs/activitySubscription/properties/post",
  "app.bsky.notification.defs#activitySubscription@/defs/activitySubscription/properties/reply",
  "app.bsky.notification.defs#chatPreference@/defs/chatPreference",
  "app.bsky.notification.defs#chatPreference@/defs/chatPreference/$extras",
  "app.bsky.notification.defs#chatPreference@/defs/chatPreference/properties/include",
  "app.bsky.notification.defs#chatPreference@/defs/chatPreference/properties/push",
  "app.bsky.notification.defs#filterablePreference@/defs/filterablePreference",
  "app.bsky.notification.defs#filterablePreference@/defs/filterablePreference/$extras",
  "app.bsky.notification.defs#filterablePreference@/defs/filterablePreference/properties/include",
  "app.bsky.notification.defs#filterablePreference@/defs/filterablePreference/properties/list",
  "app.bsky.notification.defs#filterablePreference@/defs/filterablePreference/properties/push",
  "app.bsky.notification.defs#preference@/defs/preference",
  "app.bsky.notification.defs#preference@/defs/preference/$extras",
  "app.bsky.notification.defs#preference@/defs/preference/properties/list",
  "app.bsky.notification.defs#preference@/defs/preference/properties/push",
  "app.bsky.notification.defs#preferences@/defs/preferences",
  "app.bsky.notification.defs#preferences@/defs/preferences/$extras",
  "app.bsky.notification.defs#preferences@/defs/preferences/properties/chat",
  "app.bsky.notification.defs#preferences@/defs/preferences/properties/follow",
  "app.bsky.notification.defs#preferences@/defs/preferences/properties/like",
  "app.bsky.notification.defs#preferences@/defs/preferences/properties/likeViaRepost",
  "app.bsky.notification.defs#preferences@/defs/preferences/properties/mention",
  "app.bsky.notification.defs#preferences@/defs/preferences/properties/quote",
  "app.bsky.notification.defs#preferences@/defs/preferences/properties/reply",
  "app.bsky.notification.defs#preferences@/defs/preferences/properties/repost",
  "app.bsky.notification.defs#preferences@/defs/preferences/properties/repostViaRepost",
  "app.bsky.notification.defs#preferences@/defs/preferences/properties/starterpackJoined",
  "app.bsky.notification.defs#preferences@/defs/preferences/properties/subscribedPost",
  "app.bsky.notification.defs#preferences@/defs/preferences/properties/unverified",
  "app.bsky.notification.defs#preferences@/defs/preferences/properties/verified",
  "app.bsky.notification.defs#recordDeleted@/defs/recordDeleted",
  "app.bsky.notification.defs#recordDeleted@/defs/recordDeleted/$extras",
  "app.bsky.notification.defs#subjectActivitySubscription@/defs/subjectActivitySubscription",
  "app.bsky.notification.defs#subjectActivitySubscription@/defs/subjectActivitySubscription/$extras",
  "app.bsky.notification.defs#subjectActivitySubscription@/defs/subjectActivitySubscription/properties/activitySubscription",
  "app.bsky.notification.defs#subjectActivitySubscription@/defs/subjectActivitySubscription/properties/subject",
  "app.bsky.notification.getUnreadCount@/defs/main/input",
  "app.bsky.notification.getUnreadCount@/defs/main/output/schema",
  "app.bsky.notification.getUnreadCount@/defs/main/output/schema/$extras",
  "app.bsky.notification.getUnreadCount@/defs/main/output/schema/properties/count",
  "app.bsky.notification.getUnreadCount@/defs/main/parameters",
  "app.bsky.notification.getUnreadCount@/defs/main/parameters/$extras",
  "app.bsky.notification.getUnreadCount@/defs/main/parameters/properties/priority",
  "app.bsky.notification.getUnreadCount@/defs/main/parameters/properties/seenAt",
  "app.bsky.notification.listNotifications#notification@/defs/notification",
  "app.bsky.notification.listNotifications#notification@/defs/notification/$extras",
  "app.bsky.notification.listNotifications#notification@/defs/notification/properties/author",
  "app.bsky.notification.listNotifications#notification@/defs/notification/properties/cid",
  "app.bsky.notification.listNotifications#notification@/defs/notification/properties/indexedAt",
  "app.bsky.notification.listNotifications#notification@/defs/notification/properties/isRead",
  "app.bsky.notification.listNotifications#notification@/defs/notification/properties/labels",
  "app.bsky.notification.listNotifications#notification@/defs/notification/properties/labels/items",
  "app.bsky.notification.listNotifications#notification@/defs/notification/properties/reason",
  "app.bsky.notification.listNotifications#notification@/defs/notification/properties/reasonSubject",
  "app.bsky.notification.listNotifications#notification@/defs/notification/properties/record",
  "app.bsky.notification.listNotifications#notification@/defs/notification/properties/starterPack",
  "app.bsky.notification.listNotifications#notification@/defs/notification/properties/uri",
  "app.bsky.notification.listNotifications@/defs/main/input",
  "app.bsky.notification.listNotifications@/defs/main/output/schema",
  "app.bsky.notification.listNotifications@/defs/main/output/schema/$extras",
  "app.bsky.notification.listNotifications@/defs/main/output/schema/properties/cursor",
  "app.bsky.notification.listNotifications@/defs/main/output/schema/properties/notifications",
  "app.bsky.notification.listNotifications@/defs/main/output/schema/properties/notifications/items",
  "app.bsky.notification.listNotifications@/defs/main/output/schema/properties/priority",
  "app.bsky.notification.listNotifications@/defs/main/output/schema/properties/seenAt",
  "app.bsky.notification.listNotifications@/defs/main/parameters",
  "app.bsky.notification.listNotifications@/defs/main/parameters/$extras",
  "app.bsky.notification.listNotifications@/defs/main/parameters/properties/cursor",
  "app.bsky.notification.listNotifications@/defs/main/parameters/properties/limit",
  "app.bsky.notification.listNotifications@/defs/main/parameters/properties/priority",
  "app.bsky.notification.listNotifications@/defs/main/parameters/properties/reasons",
  "app.bsky.notification.listNotifications@/defs/main/parameters/properties/reasons/items",
  "app.bsky.notification.listNotifications@/defs/main/parameters/properties/seenAt",
  "app.bsky.notification.registerPush@/defs/main/input/schema",
  "app.bsky.notification.registerPush@/defs/main/input/schema/$extras",
  "app.bsky.notification.registerPush@/defs/main/input/schema/properties/ageRestricted",
  "app.bsky.notification.registerPush@/defs/main/input/schema/properties/appId",
  "app.bsky.notification.registerPush@/defs/main/input/schema/properties/platform",
  "app.bsky.notification.registerPush@/defs/main/input/schema/properties/serviceDid",
  "app.bsky.notification.registerPush@/defs/main/input/schema/properties/token",
  "app.bsky.notification.registerPush@/defs/main/output",
  "app.bsky.notification.registerPush@/defs/main/parameters",
  "app.bsky.notification.updateSeen@/defs/main/input/schema",
  "app.bsky.notification.updateSeen@/defs/main/input/schema/$extras",
  "app.bsky.notification.updateSeen@/defs/main/input/schema/properties/seenAt",
  "app.bsky.notification.updateSeen@/defs/main/output",
  "app.bsky.notification.updateSeen@/defs/main/parameters",
  "app.bsky.richtext.facet#byteSlice@/defs/byteSlice",
  "app.bsky.richtext.facet#byteSlice@/defs/byteSlice/$extras",
  "app.bsky.richtext.facet#byteSlice@/defs/byteSlice/properties/byteEnd",
  "app.bsky.richtext.facet#byteSlice@/defs/byteSlice/properties/byteStart",
  "app.bsky.richtext.facet#link@/defs/link",
  "app.bsky.richtext.facet#link@/defs/link/$extras",
  "app.bsky.richtext.facet#link@/defs/link/properties/uri",
  "app.bsky.richtext.facet#mention@/defs/mention",
  "app.bsky.richtext.facet#mention@/defs/mention/$extras",
  "app.bsky.richtext.facet#mention@/defs/mention/properties/did",
  "app.bsky.richtext.facet#tag@/defs/tag",
  "app.bsky.richtext.facet#tag@/defs/tag/$extras",
  "app.bsky.richtext.facet#tag@/defs/tag/properties/tag",
  "app.bsky.richtext.facet@/defs/main",
  "app.bsky.richtext.facet@/defs/main/$extras",
  "app.bsky.richtext.facet@/defs/main/properties/features",
  "app.bsky.richtext.facet@/defs/main/properties/features/items",
  "app.bsky.richtext.facet@/defs/main/properties/features/items/$open-union-value",
  "app.bsky.richtext.facet@/defs/main/properties/features/items/$otherwise-extras",
  "app.bsky.richtext.facet@/defs/main/properties/features/items/$otherwise-tag",
  "app.bsky.richtext.facet@/defs/main/properties/features/items/$variant/app.bsky.richtext.facet#link",
  "app.bsky.richtext.facet@/defs/main/properties/features/items/$variant/app.bsky.richtext.facet#link/$tag",
  "app.bsky.richtext.facet@/defs/main/properties/features/items/$variant/app.bsky.richtext.facet#mention",
  "app.bsky.richtext.facet@/defs/main/properties/features/items/$variant/app.bsky.richtext.facet#mention/$tag",
  "app.bsky.richtext.facet@/defs/main/properties/features/items/$variant/app.bsky.richtext.facet#tag",
  "app.bsky.richtext.facet@/defs/main/properties/features/items/$variant/app.bsky.richtext.facet#tag/$tag",
  "app.bsky.richtext.facet@/defs/main/properties/index",
  "app.bsky.video.defs#jobStatus@/defs/jobStatus",
  "app.bsky.video.defs#jobStatus@/defs/jobStatus/$extras",
  "app.bsky.video.defs#jobStatus@/defs/jobStatus/properties/blob",
  "app.bsky.video.defs#jobStatus@/defs/jobStatus/properties/did",
  "app.bsky.video.defs#jobStatus@/defs/jobStatus/properties/error",
  "app.bsky.video.defs#jobStatus@/defs/jobStatus/properties/jobId",
  "app.bsky.video.defs#jobStatus@/defs/jobStatus/properties/message",
  "app.bsky.video.defs#jobStatus@/defs/jobStatus/properties/progress",
  "app.bsky.video.defs#jobStatus@/defs/jobStatus/properties/state",
  "app.bsky.video.getJobStatus@/defs/main/input",
  "app.bsky.video.getJobStatus@/defs/main/output/schema",
  "app.bsky.video.getJobStatus@/defs/main/output/schema/$extras",
  "app.bsky.video.getJobStatus@/defs/main/output/schema/properties/jobStatus",
  "app.bsky.video.getJobStatus@/defs/main/parameters",
  "app.bsky.video.getJobStatus@/defs/main/parameters/$extras",
  "app.bsky.video.getJobStatus@/defs/main/parameters/properties/jobId",
  "app.bsky.video.getUploadLimits@/defs/main/input",
  "app.bsky.video.getUploadLimits@/defs/main/output/schema",
  "app.bsky.video.getUploadLimits@/defs/main/output/schema/$extras",
  "app.bsky.video.getUploadLimits@/defs/main/output/schema/properties/canUpload",
  "app.bsky.video.getUploadLimits@/defs/main/output/schema/properties/error",
  "app.bsky.video.getUploadLimits@/defs/main/output/schema/properties/message",
  "app.bsky.video.getUploadLimits@/defs/main/output/schema/properties/remainingDailyBytes",
  "app.bsky.video.getUploadLimits@/defs/main/output/schema/properties/remainingDailyVideos",
  "app.bsky.video.getUploadLimits@/defs/main/parameters",
  "app.bsky.video.uploadVideo@/defs/main/input",
  "app.bsky.video.uploadVideo@/defs/main/output/schema",
  "app.bsky.video.uploadVideo@/defs/main/output/schema/$extras",
  "app.bsky.video.uploadVideo@/defs/main/output/schema/properties/jobStatus",
  "app.bsky.video.uploadVideo@/defs/main/parameters",
  "com.atproto.identity.resolveHandle@/defs/main/input",
  "com.atproto.identity.resolveHandle@/defs/main/output/schema",
  "com.atproto.identity.resolveHandle@/defs/main/output/schema/$extras",
  "com.atproto.identity.resolveHandle@/defs/main/output/schema/properties/did",
  "com.atproto.identity.resolveHandle@/defs/main/parameters",
  "com.atproto.identity.resolveHandle@/defs/main/parameters/$extras",
  "com.atproto.identity.resolveHandle@/defs/main/parameters/properties/handle",
  "com.atproto.label.defs#label@/defs/label",
  "com.atproto.label.defs#label@/defs/label/$extras",
  "com.atproto.label.defs#label@/defs/label/properties/cid",
  "com.atproto.label.defs#label@/defs/label/properties/cts",
  "com.atproto.label.defs#label@/defs/label/properties/exp",
  "com.atproto.label.defs#label@/defs/label/properties/neg",
  "com.atproto.label.defs#label@/defs/label/properties/sig",
  "com.atproto.label.defs#label@/defs/label/properties/src",
  "com.atproto.label.defs#label@/defs/label/properties/uri",
  "com.atproto.label.defs#label@/defs/label/properties/val",
  "com.atproto.label.defs#label@/defs/label/properties/ver",
  "com.atproto.label.defs#labelValue@/defs/labelValue",
  "com.atproto.label.defs#labelValueDefinition@/defs/labelValueDefinition",
  "com.atproto.label.defs#labelValueDefinition@/defs/labelValueDefinition/$extras",
  "com.atproto.label.defs#labelValueDefinition@/defs/labelValueDefinition/properties/adultOnly",
  "com.atproto.label.defs#labelValueDefinition@/defs/labelValueDefinition/properties/blurs",
  "com.atproto.label.defs#labelValueDefinition@/defs/labelValueDefinition/properties/defaultSetting",
  "com.atproto.label.defs#labelValueDefinition@/defs/labelValueDefinition/properties/identifier",
  "com.atproto.label.defs#labelValueDefinition@/defs/labelValueDefinition/properties/locales",
  "com.atproto.label.defs#labelValueDefinition@/defs/labelValueDefinition/properties/locales/items",
  "com.atproto.label.defs#labelValueDefinition@/defs/labelValueDefinition/properties/severity",
  "com.atproto.label.defs#labelValueDefinitionStrings@/defs/labelValueDefinitionStrings",
  "com.atproto.label.defs#labelValueDefinitionStrings@/defs/labelValueDefinitionStrings/$extras",
  "com.atproto.label.defs#labelValueDefinitionStrings@/defs/labelValueDefinitionStrings/properties/description",
  "com.atproto.label.defs#labelValueDefinitionStrings@/defs/labelValueDefinitionStrings/properties/lang",
  "com.atproto.label.defs#labelValueDefinitionStrings@/defs/labelValueDefinitionStrings/properties/name",
  "com.atproto.label.defs#selfLabel@/defs/selfLabel",
  "com.atproto.label.defs#selfLabel@/defs/selfLabel/$extras",
  "com.atproto.label.defs#selfLabel@/defs/selfLabel/properties/val",
  "com.atproto.label.defs#selfLabels@/defs/selfLabels",
  "com.atproto.label.defs#selfLabels@/defs/selfLabels/$extras",
  "com.atproto.label.defs#selfLabels@/defs/selfLabels/properties/values",
  "com.atproto.label.defs#selfLabels@/defs/selfLabels/properties/values/items",
  "com.atproto.moderation.defs#reasonType@/defs/reasonType",
  "com.atproto.moderation.defs#subjectType@/defs/subjectType",
  "com.atproto.repo.applyWrites#create@/defs/create",
  "com.atproto.repo.applyWrites#create@/defs/create/$extras",
  "com.atproto.repo.applyWrites#create@/defs/create/properties/collection",
  "com.atproto.repo.applyWrites#create@/defs/create/properties/rkey",
  "com.atproto.repo.applyWrites#create@/defs/create/properties/value",
  "com.atproto.repo.applyWrites#createResult@/defs/createResult",
  "com.atproto.repo.applyWrites#createResult@/defs/createResult/$extras",
  "com.atproto.repo.applyWrites#createResult@/defs/createResult/properties/cid",
  "com.atproto.repo.applyWrites#createResult@/defs/createResult/properties/uri",
  "com.atproto.repo.applyWrites#createResult@/defs/createResult/properties/validationStatus",
  "com.atproto.repo.applyWrites#delete@/defs/delete",
  "com.atproto.repo.applyWrites#delete@/defs/delete/$extras",
  "com.atproto.repo.applyWrites#delete@/defs/delete/properties/collection",
  "com.atproto.repo.applyWrites#delete@/defs/delete/properties/rkey",
  "com.atproto.repo.applyWrites#deleteResult@/defs/deleteResult",
  "com.atproto.repo.applyWrites#deleteResult@/defs/deleteResult/$extras",
  "com.atproto.repo.applyWrites#update@/defs/update",
  "com.atproto.repo.applyWrites#update@/defs/update/$extras",
  "com.atproto.repo.applyWrites#update@/defs/update/properties/collection",
  "com.atproto.repo.applyWrites#update@/defs/update/properties/rkey",
  "com.atproto.repo.applyWrites#update@/defs/update/properties/value",
  "com.atproto.repo.applyWrites#updateResult@/defs/updateResult",
  "com.atproto.repo.applyWrites#updateResult@/defs/updateResult/$extras",
  "com.atproto.repo.applyWrites#updateResult@/defs/updateResult/properties/cid",
  "com.atproto.repo.applyWrites#updateResult@/defs/updateResult/properties/uri",
  "com.atproto.repo.applyWrites#updateResult@/defs/updateResult/properties/validationStatus",
  "com.atproto.repo.applyWrites@/defs/main/input/schema",
  "com.atproto.repo.applyWrites@/defs/main/input/schema/$extras",
  "com.atproto.repo.applyWrites@/defs/main/input/schema/properties/repo",
  "com.atproto.repo.applyWrites@/defs/main/input/schema/properties/swapCommit",
  "com.atproto.repo.applyWrites@/defs/main/input/schema/properties/validate",
  "com.atproto.repo.applyWrites@/defs/main/input/schema/properties/writes",
  "com.atproto.repo.applyWrites@/defs/main/input/schema/properties/writes/items",
  "com.atproto.repo.applyWrites@/defs/main/input/schema/properties/writes/items/$variant/com.atproto.repo.applyWrites#create",
  "com.atproto.repo.applyWrites@/defs/main/input/schema/properties/writes/items/$variant/com.atproto.repo.applyWrites#create/$tag",
  "com.atproto.repo.applyWrites@/defs/main/input/schema/properties/writes/items/$variant/com.atproto.repo.applyWrites#delete",
  "com.atproto.repo.applyWrites@/defs/main/input/schema/properties/writes/items/$variant/com.atproto.repo.applyWrites#delete/$tag",
  "com.atproto.repo.applyWrites@/defs/main/input/schema/properties/writes/items/$variant/com.atproto.repo.applyWrites#update",
  "com.atproto.repo.applyWrites@/defs/main/input/schema/properties/writes/items/$variant/com.atproto.repo.applyWrites#update/$tag",
  "com.atproto.repo.applyWrites@/defs/main/output/schema",
  "com.atproto.repo.applyWrites@/defs/main/output/schema/$extras",
  "com.atproto.repo.applyWrites@/defs/main/output/schema/properties/commit",
  "com.atproto.repo.applyWrites@/defs/main/output/schema/properties/results",
  "com.atproto.repo.applyWrites@/defs/main/output/schema/properties/results/items",
  "com.atproto.repo.applyWrites@/defs/main/output/schema/properties/results/items/$variant/com.atproto.repo.applyWrites#createResult",
  "com.atproto.repo.applyWrites@/defs/main/output/schema/properties/results/items/$variant/com.atproto.repo.applyWrites#createResult/$tag",
  "com.atproto.repo.applyWrites@/defs/main/output/schema/properties/results/items/$variant/com.atproto.repo.applyWrites#deleteResult",
  "com.atproto.repo.applyWrites@/defs/main/output/schema/properties/results/items/$variant/com.atproto.repo.applyWrites#deleteResult/$tag",
  "com.atproto.repo.applyWrites@/defs/main/output/schema/properties/results/items/$variant/com.atproto.repo.applyWrites#updateResult",
  "com.atproto.repo.applyWrites@/defs/main/output/schema/properties/results/items/$variant/com.atproto.repo.applyWrites#updateResult/$tag",
  "com.atproto.repo.applyWrites@/defs/main/parameters",
  "com.atproto.repo.createRecord@/defs/main/input/schema",
  "com.atproto.repo.createRecord@/defs/main/input/schema/$extras",
  "com.atproto.repo.createRecord@/defs/main/input/schema/properties/collection",
  "com.atproto.repo.createRecord@/defs/main/input/schema/properties/record",
  "com.atproto.repo.createRecord@/defs/main/input/schema/properties/repo",
  "com.atproto.repo.createRecord@/defs/main/input/schema/properties/rkey",
  "com.atproto.repo.createRecord@/defs/main/input/schema/properties/swapCommit",
  "com.atproto.repo.createRecord@/defs/main/input/schema/properties/validate",
  "com.atproto.repo.createRecord@/defs/main/output/schema",
  "com.atproto.repo.createRecord@/defs/main/output/schema/$extras",
  "com.atproto.repo.createRecord@/defs/main/output/schema/properties/cid",
  "com.atproto.repo.createRecord@/defs/main/output/schema/properties/commit",
  "com.atproto.repo.createRecord@/defs/main/output/schema/properties/uri",
  "com.atproto.repo.createRecord@/defs/main/output/schema/properties/validationStatus",
  "com.atproto.repo.createRecord@/defs/main/parameters",
  "com.atproto.repo.defs#commitMeta@/defs/commitMeta",
  "com.atproto.repo.defs#commitMeta@/defs/commitMeta/$extras",
  "com.atproto.repo.defs#commitMeta@/defs/commitMeta/properties/cid",
  "com.atproto.repo.defs#commitMeta@/defs/commitMeta/properties/rev",
  "com.atproto.repo.deleteRecord@/defs/main/input/schema",
  "com.atproto.repo.deleteRecord@/defs/main/input/schema/$extras",
  "com.atproto.repo.deleteRecord@/defs/main/input/schema/properties/collection",
  "com.atproto.repo.deleteRecord@/defs/main/input/schema/properties/repo",
  "com.atproto.repo.deleteRecord@/defs/main/input/schema/properties/rkey",
  "com.atproto.repo.deleteRecord@/defs/main/input/schema/properties/swapCommit",
  "com.atproto.repo.deleteRecord@/defs/main/input/schema/properties/swapRecord",
  "com.atproto.repo.deleteRecord@/defs/main/output/schema",
  "com.atproto.repo.deleteRecord@/defs/main/output/schema/$extras",
  "com.atproto.repo.deleteRecord@/defs/main/output/schema/properties/commit",
  "com.atproto.repo.deleteRecord@/defs/main/parameters",
  "com.atproto.repo.describeRepo@/defs/main/input",
  "com.atproto.repo.describeRepo@/defs/main/output/schema",
  "com.atproto.repo.describeRepo@/defs/main/output/schema/$extras",
  "com.atproto.repo.describeRepo@/defs/main/output/schema/properties/collections",
  "com.atproto.repo.describeRepo@/defs/main/output/schema/properties/collections/items",
  "com.atproto.repo.describeRepo@/defs/main/output/schema/properties/did",
  "com.atproto.repo.describeRepo@/defs/main/output/schema/properties/didDoc",
  "com.atproto.repo.describeRepo@/defs/main/output/schema/properties/handle",
  "com.atproto.repo.describeRepo@/defs/main/output/schema/properties/handleIsCorrect",
  "com.atproto.repo.describeRepo@/defs/main/parameters",
  "com.atproto.repo.describeRepo@/defs/main/parameters/$extras",
  "com.atproto.repo.describeRepo@/defs/main/parameters/properties/repo",
  "com.atproto.repo.getRecord@/defs/main/input",
  "com.atproto.repo.getRecord@/defs/main/output/schema",
  "com.atproto.repo.getRecord@/defs/main/output/schema/$extras",
  "com.atproto.repo.getRecord@/defs/main/output/schema/properties/cid",
  "com.atproto.repo.getRecord@/defs/main/output/schema/properties/uri",
  "com.atproto.repo.getRecord@/defs/main/output/schema/properties/value",
  "com.atproto.repo.getRecord@/defs/main/parameters",
  "com.atproto.repo.getRecord@/defs/main/parameters/$extras",
  "com.atproto.repo.getRecord@/defs/main/parameters/properties/cid",
  "com.atproto.repo.getRecord@/defs/main/parameters/properties/collection",
  "com.atproto.repo.getRecord@/defs/main/parameters/properties/repo",
  "com.atproto.repo.getRecord@/defs/main/parameters/properties/rkey",
  "com.atproto.repo.importRepo@/defs/main/input",
  "com.atproto.repo.importRepo@/defs/main/output",
  "com.atproto.repo.importRepo@/defs/main/parameters",
  "com.atproto.repo.listRecords#record@/defs/record",
  "com.atproto.repo.listRecords#record@/defs/record/$extras",
  "com.atproto.repo.listRecords#record@/defs/record/properties/cid",
  "com.atproto.repo.listRecords#record@/defs/record/properties/uri",
  "com.atproto.repo.listRecords#record@/defs/record/properties/value",
  "com.atproto.repo.listRecords@/defs/main/input",
  "com.atproto.repo.listRecords@/defs/main/output/schema",
  "com.atproto.repo.listRecords@/defs/main/output/schema/$extras",
  "com.atproto.repo.listRecords@/defs/main/output/schema/properties/cursor",
  "com.atproto.repo.listRecords@/defs/main/output/schema/properties/records",
  "com.atproto.repo.listRecords@/defs/main/output/schema/properties/records/items",
  "com.atproto.repo.listRecords@/defs/main/parameters",
  "com.atproto.repo.listRecords@/defs/main/parameters/$extras",
  "com.atproto.repo.listRecords@/defs/main/parameters/properties/collection",
  "com.atproto.repo.listRecords@/defs/main/parameters/properties/cursor",
  "com.atproto.repo.listRecords@/defs/main/parameters/properties/limit",
  "com.atproto.repo.listRecords@/defs/main/parameters/properties/repo",
  "com.atproto.repo.listRecords@/defs/main/parameters/properties/reverse",
  "com.atproto.repo.putRecord@/defs/main/input/schema",
  "com.atproto.repo.putRecord@/defs/main/input/schema/$extras",
  "com.atproto.repo.putRecord@/defs/main/input/schema/properties/collection",
  "com.atproto.repo.putRecord@/defs/main/input/schema/properties/record",
  "com.atproto.repo.putRecord@/defs/main/input/schema/properties/repo",
  "com.atproto.repo.putRecord@/defs/main/input/schema/properties/rkey",
  "com.atproto.repo.putRecord@/defs/main/input/schema/properties/swapCommit",
  "com.atproto.repo.putRecord@/defs/main/input/schema/properties/swapRecord",
  "com.atproto.repo.putRecord@/defs/main/input/schema/properties/validate",
  "com.atproto.repo.putRecord@/defs/main/output/schema",
  "com.atproto.repo.putRecord@/defs/main/output/schema/$extras",
  "com.atproto.repo.putRecord@/defs/main/output/schema/properties/cid",
  "com.atproto.repo.putRecord@/defs/main/output/schema/properties/commit",
  "com.atproto.repo.putRecord@/defs/main/output/schema/properties/uri",
  "com.atproto.repo.putRecord@/defs/main/output/schema/properties/validationStatus",
  "com.atproto.repo.putRecord@/defs/main/parameters",
  "com.atproto.repo.strongRef@/defs/main",
  "com.atproto.repo.strongRef@/defs/main/$extras",
  "com.atproto.repo.strongRef@/defs/main/properties/cid",
  "com.atproto.repo.strongRef@/defs/main/properties/uri",
  "com.atproto.repo.uploadBlob@/defs/main/input",
  "com.atproto.repo.uploadBlob@/defs/main/output/schema",
  "com.atproto.repo.uploadBlob@/defs/main/output/schema/$extras",
  "com.atproto.repo.uploadBlob@/defs/main/output/schema/properties/blob",
  "com.atproto.repo.uploadBlob@/defs/main/parameters",
  "com.atproto.server.createAccount@/defs/main/input/schema",
  "com.atproto.server.createAccount@/defs/main/input/schema/$extras",
  "com.atproto.server.createAccount@/defs/main/input/schema/properties/did",
  "com.atproto.server.createAccount@/defs/main/input/schema/properties/email",
  "com.atproto.server.createAccount@/defs/main/input/schema/properties/handle",
  "com.atproto.server.createAccount@/defs/main/input/schema/properties/inviteCode",
  "com.atproto.server.createAccount@/defs/main/input/schema/properties/password",
  "com.atproto.server.createAccount@/defs/main/input/schema/properties/plcOp",
  "com.atproto.server.createAccount@/defs/main/input/schema/properties/recoveryKey",
  "com.atproto.server.createAccount@/defs/main/input/schema/properties/verificationCode",
  "com.atproto.server.createAccount@/defs/main/input/schema/properties/verificationPhone",
  "com.atproto.server.createAccount@/defs/main/output/schema",
  "com.atproto.server.createAccount@/defs/main/output/schema/$extras",
  "com.atproto.server.createAccount@/defs/main/output/schema/properties/accessJwt",
  "com.atproto.server.createAccount@/defs/main/output/schema/properties/did",
  "com.atproto.server.createAccount@/defs/main/output/schema/properties/didDoc",
  "com.atproto.server.createAccount@/defs/main/output/schema/properties/handle",
  "com.atproto.server.createAccount@/defs/main/output/schema/properties/refreshJwt",
  "com.atproto.server.createAccount@/defs/main/parameters",
  "com.atproto.server.createSession@/defs/main/input/schema",
  "com.atproto.server.createSession@/defs/main/input/schema/$extras",
  "com.atproto.server.createSession@/defs/main/input/schema/properties/allowTakendown",
  "com.atproto.server.createSession@/defs/main/input/schema/properties/authFactorToken",
  "com.atproto.server.createSession@/defs/main/input/schema/properties/identifier",
  "com.atproto.server.createSession@/defs/main/input/schema/properties/password",
  "com.atproto.server.createSession@/defs/main/output/schema",
  "com.atproto.server.createSession@/defs/main/output/schema/$extras",
  "com.atproto.server.createSession@/defs/main/output/schema/properties/accessJwt",
  "com.atproto.server.createSession@/defs/main/output/schema/properties/active",
  "com.atproto.server.createSession@/defs/main/output/schema/properties/did",
  "com.atproto.server.createSession@/defs/main/output/schema/properties/didDoc",
  "com.atproto.server.createSession@/defs/main/output/schema/properties/email",
  "com.atproto.server.createSession@/defs/main/output/schema/properties/emailAuthFactor",
  "com.atproto.server.createSession@/defs/main/output/schema/properties/emailConfirmed",
  "com.atproto.server.createSession@/defs/main/output/schema/properties/handle",
  "com.atproto.server.createSession@/defs/main/output/schema/properties/refreshJwt",
  "com.atproto.server.createSession@/defs/main/output/schema/properties/status",
  "com.atproto.server.createSession@/defs/main/parameters",
  "com.atproto.server.deleteSession@/defs/main/input",
  "com.atproto.server.deleteSession@/defs/main/output",
  "com.atproto.server.deleteSession@/defs/main/parameters",
  "com.atproto.server.describeServer#contact@/defs/contact",
  "com.atproto.server.describeServer#contact@/defs/contact/$extras",
  "com.atproto.server.describeServer#contact@/defs/contact/properties/email",
  "com.atproto.server.describeServer#links@/defs/links",
  "com.atproto.server.describeServer#links@/defs/links/$extras",
  "com.atproto.server.describeServer#links@/defs/links/properties/privacyPolicy",
  "com.atproto.server.describeServer#links@/defs/links/properties/termsOfService",
  "com.atproto.server.describeServer@/defs/main/input",
  "com.atproto.server.describeServer@/defs/main/output/schema",
  "com.atproto.server.describeServer@/defs/main/output/schema/$extras",
  "com.atproto.server.describeServer@/defs/main/output/schema/properties/availableUserDomains",
  "com.atproto.server.describeServer@/defs/main/output/schema/properties/availableUserDomains/items",
  "com.atproto.server.describeServer@/defs/main/output/schema/properties/blobUploadLimit",
  "com.atproto.server.describeServer@/defs/main/output/schema/properties/contact",
  "com.atproto.server.describeServer@/defs/main/output/schema/properties/did",
  "com.atproto.server.describeServer@/defs/main/output/schema/properties/inviteCodeRequired",
  "com.atproto.server.describeServer@/defs/main/output/schema/properties/links",
  "com.atproto.server.describeServer@/defs/main/output/schema/properties/phoneVerificationRequired",
  "com.atproto.server.describeServer@/defs/main/parameters",
  "com.atproto.server.getServiceAuth@/defs/main/input",
  "com.atproto.server.getServiceAuth@/defs/main/output/schema",
  "com.atproto.server.getServiceAuth@/defs/main/output/schema/$extras",
  "com.atproto.server.getServiceAuth@/defs/main/output/schema/properties/token",
  "com.atproto.server.getServiceAuth@/defs/main/parameters",
  "com.atproto.server.getServiceAuth@/defs/main/parameters/$extras",
  "com.atproto.server.getServiceAuth@/defs/main/parameters/properties/aud",
  "com.atproto.server.getServiceAuth@/defs/main/parameters/properties/exp",
  "com.atproto.server.getServiceAuth@/defs/main/parameters/properties/lxm",
  "com.atproto.server.getSession@/defs/main/input",
  "com.atproto.server.getSession@/defs/main/output/schema",
  "com.atproto.server.getSession@/defs/main/output/schema/$extras",
  "com.atproto.server.getSession@/defs/main/output/schema/properties/active",
  "com.atproto.server.getSession@/defs/main/output/schema/properties/did",
  "com.atproto.server.getSession@/defs/main/output/schema/properties/didDoc",
  "com.atproto.server.getSession@/defs/main/output/schema/properties/email",
  "com.atproto.server.getSession@/defs/main/output/schema/properties/emailAuthFactor",
  "com.atproto.server.getSession@/defs/main/output/schema/properties/emailConfirmed",
  "com.atproto.server.getSession@/defs/main/output/schema/properties/handle",
  "com.atproto.server.getSession@/defs/main/output/schema/properties/status",
  "com.atproto.server.getSession@/defs/main/parameters",
  "com.atproto.server.refreshSession@/defs/main/input",
  "com.atproto.server.refreshSession@/defs/main/output/schema",
  "com.atproto.server.refreshSession@/defs/main/output/schema/$extras",
  "com.atproto.server.refreshSession@/defs/main/output/schema/properties/accessJwt",
  "com.atproto.server.refreshSession@/defs/main/output/schema/properties/active",
  "com.atproto.server.refreshSession@/defs/main/output/schema/properties/did",
  "com.atproto.server.refreshSession@/defs/main/output/schema/properties/didDoc",
  "com.atproto.server.refreshSession@/defs/main/output/schema/properties/email",
  "com.atproto.server.refreshSession@/defs/main/output/schema/properties/emailAuthFactor",
  "com.atproto.server.refreshSession@/defs/main/output/schema/properties/emailConfirmed",
  "com.atproto.server.refreshSession@/defs/main/output/schema/properties/handle",
  "com.atproto.server.refreshSession@/defs/main/output/schema/properties/refreshJwt",
  "com.atproto.server.refreshSession@/defs/main/output/schema/properties/status",
  "com.atproto.server.refreshSession@/defs/main/parameters",
  "com.atproto.sync.getBlob@/defs/main/input",
  "com.atproto.sync.getBlob@/defs/main/output",
  "com.atproto.sync.getBlob@/defs/main/parameters",
  "com.atproto.sync.getBlob@/defs/main/parameters/$extras",
  "com.atproto.sync.getBlob@/defs/main/parameters/properties/cid",
  "com.atproto.sync.getBlob@/defs/main/parameters/properties/did",
  "com.atproto.sync.getRecord@/defs/main/input",
  "com.atproto.sync.getRecord@/defs/main/output",
  "com.atproto.sync.getRecord@/defs/main/parameters",
  "com.atproto.sync.getRecord@/defs/main/parameters/$extras",
  "com.atproto.sync.getRecord@/defs/main/parameters/properties/collection",
  "com.atproto.sync.getRecord@/defs/main/parameters/properties/did",
  "com.atproto.sync.getRecord@/defs/main/parameters/properties/rkey",
  "com.atproto.sync.getRepo@/defs/main/input",
  "com.atproto.sync.getRepo@/defs/main/output",
  "com.atproto.sync.getRepo@/defs/main/parameters",
  "com.atproto.sync.getRepo@/defs/main/parameters/$extras",
  "com.atproto.sync.getRepo@/defs/main/parameters/properties/did",
  "com.atproto.sync.getRepo@/defs/main/parameters/properties/since",
  "com.atproto.sync.subscribeRepos#account@/defs/account",
  "com.atproto.sync.subscribeRepos#account@/defs/account/$extras",
  "com.atproto.sync.subscribeRepos#account@/defs/account/properties/active",
  "com.atproto.sync.subscribeRepos#account@/defs/account/properties/did",
  "com.atproto.sync.subscribeRepos#account@/defs/account/properties/seq",
  "com.atproto.sync.subscribeRepos#account@/defs/account/properties/status",
  "com.atproto.sync.subscribeRepos#account@/defs/account/properties/time",
  "com.atproto.sync.subscribeRepos#commit@/defs/commit",
  "com.atproto.sync.subscribeRepos#commit@/defs/commit/$extras",
  "com.atproto.sync.subscribeRepos#commit@/defs/commit/properties/blobs",
  "com.atproto.sync.subscribeRepos#commit@/defs/commit/properties/blobs/items",
  "com.atproto.sync.subscribeRepos#commit@/defs/commit/properties/blocks",
  "com.atproto.sync.subscribeRepos#commit@/defs/commit/properties/commit",
  "com.atproto.sync.subscribeRepos#commit@/defs/commit/properties/ops",
  "com.atproto.sync.subscribeRepos#commit@/defs/commit/properties/ops/items",
  "com.atproto.sync.subscribeRepos#commit@/defs/commit/properties/prevData",
  "com.atproto.sync.subscribeRepos#commit@/defs/commit/properties/rebase",
  "com.atproto.sync.subscribeRepos#commit@/defs/commit/properties/repo",
  "com.atproto.sync.subscribeRepos#commit@/defs/commit/properties/rev",
  "com.atproto.sync.subscribeRepos#commit@/defs/commit/properties/seq",
  "com.atproto.sync.subscribeRepos#commit@/defs/commit/properties/since",
  "com.atproto.sync.subscribeRepos#commit@/defs/commit/properties/time",
  "com.atproto.sync.subscribeRepos#commit@/defs/commit/properties/tooBig",
  "com.atproto.sync.subscribeRepos#identity@/defs/identity",
  "com.atproto.sync.subscribeRepos#identity@/defs/identity/$extras",
  "com.atproto.sync.subscribeRepos#identity@/defs/identity/properties/did",
  "com.atproto.sync.subscribeRepos#identity@/defs/identity/properties/handle",
  "com.atproto.sync.subscribeRepos#identity@/defs/identity/properties/seq",
  "com.atproto.sync.subscribeRepos#identity@/defs/identity/properties/time",
  "com.atproto.sync.subscribeRepos#info@/defs/info",
  "com.atproto.sync.subscribeRepos#info@/defs/info/$extras",
  "com.atproto.sync.subscribeRepos#info@/defs/info/properties/message",
  "com.atproto.sync.subscribeRepos#info@/defs/info/properties/name",
  "com.atproto.sync.subscribeRepos#repoOp@/defs/repoOp",
  "com.atproto.sync.subscribeRepos#repoOp@/defs/repoOp/$extras",
  "com.atproto.sync.subscribeRepos#repoOp@/defs/repoOp/properties/action",
  "com.atproto.sync.subscribeRepos#repoOp@/defs/repoOp/properties/cid",
  "com.atproto.sync.subscribeRepos#repoOp@/defs/repoOp/properties/path",
  "com.atproto.sync.subscribeRepos#repoOp@/defs/repoOp/properties/prev",
  "com.atproto.sync.subscribeRepos#sync@/defs/sync",
  "com.atproto.sync.subscribeRepos#sync@/defs/sync/$extras",
  "com.atproto.sync.subscribeRepos#sync@/defs/sync/properties/blocks",
  "com.atproto.sync.subscribeRepos#sync@/defs/sync/properties/did",
  "com.atproto.sync.subscribeRepos#sync@/defs/sync/properties/rev",
  "com.atproto.sync.subscribeRepos#sync@/defs/sync/properties/seq",
  "com.atproto.sync.subscribeRepos#sync@/defs/sync/properties/time",
  "com.atproto.sync.subscribeRepos@/defs/main/message/schema",
  "com.atproto.sync.subscribeRepos@/defs/main/message/schema/$open-union-value",
  "com.atproto.sync.subscribeRepos@/defs/main/message/schema/$otherwise-extras",
  "com.atproto.sync.subscribeRepos@/defs/main/message/schema/$otherwise-tag",
  "com.atproto.sync.subscribeRepos@/defs/main/message/schema/$variant/com.atproto.sync.subscribeRepos#account",
  "com.atproto.sync.subscribeRepos@/defs/main/message/schema/$variant/com.atproto.sync.subscribeRepos#account/$tag",
  "com.atproto.sync.subscribeRepos@/defs/main/message/schema/$variant/com.atproto.sync.subscribeRepos#commit",
  "com.atproto.sync.subscribeRepos@/defs/main/message/schema/$variant/com.atproto.sync.subscribeRepos#commit/$tag",
  "com.atproto.sync.subscribeRepos@/defs/main/message/schema/$variant/com.atproto.sync.subscribeRepos#identity",
  "com.atproto.sync.subscribeRepos@/defs/main/message/schema/$variant/com.atproto.sync.subscribeRepos#identity/$tag",
  "com.atproto.sync.subscribeRepos@/defs/main/message/schema/$variant/com.atproto.sync.subscribeRepos#info",
  "com.atproto.sync.subscribeRepos@/defs/main/message/schema/$variant/com.atproto.sync.subscribeRepos#info/$tag",
  "com.atproto.sync.subscribeRepos@/defs/main/message/schema/$variant/com.atproto.sync.subscribeRepos#sync",
  "com.atproto.sync.subscribeRepos@/defs/main/message/schema/$variant/com.atproto.sync.subscribeRepos#sync/$tag",
  "com.atproto.sync.subscribeRepos@/defs/main/parameters",
  "com.atproto.sync.subscribeRepos@/defs/main/parameters/$extras",
  "com.atproto.sync.subscribeRepos@/defs/main/parameters/properties/cursor",
  "neco.atproto.xrpc#errorBody@/defs/errorBody",
  "neco.atproto.xrpc#errorBody@/defs/errorBody/$extras",
  "neco.atproto.xrpc#errorBody@/defs/errorBody/properties/error",
  "neco.atproto.xrpc#errorBody@/defs/errorBody/properties/message",
]
pub fn definition_type_ids(identity: String) -> List(String) { ffi_definition_type_ids(identity) }

pub type GraphemeComponent { GraphemeComponent(unicode_version: String, uax29_revision: String, cluster_profile: String) }
pub type GraphemeSource { GraphemeSource(role: String, origin: Origin) }
pub type GraphemeProfile { GraphemeProfile(component: GraphemeComponent, table_sha256: String, sources: List(GraphemeSource)) }
pub fn grapheme_profile(context: lexicon.Context) -> Result(GraphemeProfile, signatures.Failure) {
  use wire <- result.try(signatures.encode_library(signatures.checked_library(lexicon.checked_generation(context))))
  use library <- result.try(result.map_error(values.parse_wire(wire), signatures.Json))
  use profile <- result.try(field(library, "profile"))
  use rules <- result.try(field(profile, "grapheme_rules"))
  use component <- result.try(field(rules, "component"))
  use unicode_version <- result.try(text(component, "unicode_version"))
  use uax29_revision <- result.try(text(component, "uax29_revision"))
  use cluster_profile <- result.try(text(component, "cluster_profile"))
  use digest <- result.try(text(rules, "table_sha256"))
  use sources <- result.try(items(rules, "sources"))
  use sources <- result.try(list.try_map(sources, fn(item) {
    use role <- result.try(text(item, "role"))
    use origin <- result.try(field(item, "origin"))
    use source <- result.try(field(origin, "source"))
    use repository <- result.try(text(source, "repository"))
    use revision <- result.try(text(source, "revision"))
    use path <- result.try(text(source, "path"))
    use digest <- result.try(text(source, "content_digest"))
    use locator <- result.try(items(origin, "locator"))
    use locator <- result.try(list.try_map(locator, fn(item) { case item { json.JsonValueStr(value) -> Ok(value) _ -> Error(signatures.syntax("origin locator")) } }))
    Ok(GraphemeSource(role, Origin(SourceIdentity(repository, revision, path, digest), locator)))
  }))
  Ok(GraphemeProfile(GraphemeComponent(unicode_version, uax29_revision, cluster_profile), digest, sources))
}
pub fn format_defined(context: lexicon.Context, name: String) -> Bool {
  let graph = signatures.checked_graph(lexicon.checked_generation(context))
  list.any(graph.profile.format_bindings, fn(binding) { binding.name == name })
}
pub fn recognize_format(context: lexicon.Context, name: String, text: String) -> Option(Bool) {
  let graph = signatures.checked_graph(lexicon.checked_generation(context))
  case list.find(graph.profile.format_bindings, fn(binding) { binding.name == name }) { Ok(binding) -> Some(validation.recognizes(graph.profile.grapheme_rules, binding.rule, text)) Error(_) -> None }
}
pub fn grapheme_count(context: lexicon.Context, text: String) -> Result(Int, signatures.Failure) {
  let graph = signatures.checked_graph(lexicon.checked_generation(context))
  case graph.profile.grapheme_rules { Some(rules) -> Ok(validation.grapheme_count(rules, text)) None -> Error(signatures.syntax("MissingGraphemeRules")) }
}
pub fn validate_record_key(context: lexicon.Context, type_id: String, key: String) -> Result(String, signatures.Failure) {
  use library <- result.try(initialize())
  use records <- result.try(items(library.value, "records"))
  case list.find(records, fn(item) { text(item, "type_id") == Ok(type_id) }) {
    Error(_) -> Error(signatures.syntax("RecordType: " <> type_id))
    Ok(record) -> {
      use rule <- result.try(text(record, "key_rule"))
      let specialized = case rule { "any" -> True "tid" | "nsid" -> recognize_format(context, "key:" <> rule, key) == Some(True) _ -> string.starts_with(rule, "literal:") && string.drop_start(rule, 8) == key }
      case recognize_format(context, "record-key", key) == Some(True) && specialized { True -> Ok(key) False -> Error(signatures.syntax("InvalidRecordKey: " <> type_id)) }
    }
  }
}
pub fn materialization_manifest() -> signatures.MaterializationManifest { lexicon.materialization_manifest() }
pub fn materialization_requirement() -> signatures.MaterializationRequirement { lexicon.materialization_requirement() }
pub fn lookup_definition(target_id: String) -> signatures.MaterializationLookup(signatures.MaterializedDefinition) { lexicon.lookup_definition(target_id) }
pub fn lookup_type(context: lexicon.Context, target_id: String) -> signatures.MaterializationLookup(signatures.MaterializedType) { lexicon.lookup_type(context, target_id) }
pub fn validate_value(context: lexicon.Context, target_id: String, raw: json.JsonValue) -> Result(Nil, lexicon.ValueFailure) { lexicon.validate_value(context, target_id, raw) }
pub fn initialize_with_requirement(checked: signatures.CheckedGeneration, expected: signatures.MaterializationRequirement) -> Result(lexicon.Context, signatures.MaterializationRequirementMismatch) { lexicon.initialize_with_requirement(checked, expected) }

@external(erlang, "adapter_ffi", "lexicon_graph_gz")
fn ffi_lexicon_graph_gz() -> Result(BitArray, String)
pub fn admitted_generation() -> Result(signatures.CheckedGeneration, signatures.CompressedGraphFailure) {
  case ffi_lexicon_graph_gz() {
    Error(reason) -> Error(signatures.Decompression(reason))
    Ok(compressed) -> result.map(lexicon.initialize_from_bytes(compressed), lexicon.checked_generation)
  }
}
