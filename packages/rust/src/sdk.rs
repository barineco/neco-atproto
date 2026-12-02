use crate::{adapter, lexicon, client::{Client, ExecutionContext, OperationInput, InputBody, OperationSelection, TypedOperationResponse, SdkFailure}};
pub fn get_preferences(client: &Client, execution: &mut ExecutionContext<'_>, parameters: lexicon::app_bsky_actor_getPreferences__defs_main_parameters) -> Result<TypedOperationResponse<lexicon::app_bsky_actor_getPreferences__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("app.bsky.actor.getPreferences");
let parameters = client.encode_native("app.bsky.actor.getPreferences", "app.bsky.actor.getPreferences@/defs/main/parameters", &parameters)?;
let response = client.execute(selection, OperationInput { parameters: parameters, body: InputBody::Empty }, execution)?;
client.project(response, adapter::extract_283)
}
pub fn get_profile(client: &Client, execution: &mut ExecutionContext<'_>, parameters: lexicon::app_bsky_actor_getProfile__defs_main_parameters) -> Result<TypedOperationResponse<lexicon::app_bsky_actor_getProfile__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("app.bsky.actor.getProfile");
let parameters = client.encode_native("app.bsky.actor.getProfile", "app.bsky.actor.getProfile@/defs/main/parameters", &parameters)?;
let response = client.execute(selection, OperationInput { parameters: parameters, body: InputBody::Empty }, execution)?;
client.project(response, adapter::extract_289)
}
pub fn get_profiles(client: &Client, execution: &mut ExecutionContext<'_>, parameters: lexicon::app_bsky_actor_getProfiles__defs_main_parameters) -> Result<TypedOperationResponse<lexicon::app_bsky_actor_getProfiles__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("app.bsky.actor.getProfiles");
let parameters = client.encode_native("app.bsky.actor.getProfiles", "app.bsky.actor.getProfiles@/defs/main/parameters", &parameters)?;
let response = client.execute(selection, OperationInput { parameters: parameters, body: InputBody::Empty }, execution)?;
client.project(response, adapter::extract_294)
}
pub fn get_suggestions(client: &Client, execution: &mut ExecutionContext<'_>, parameters: lexicon::app_bsky_actor_getSuggestions__defs_main_parameters) -> Result<TypedOperationResponse<lexicon::app_bsky_actor_getSuggestions__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("app.bsky.actor.getSuggestions");
let parameters = client.encode_native("app.bsky.actor.getSuggestions", "app.bsky.actor.getSuggestions@/defs/main/parameters", &parameters)?;
let response = client.execute(selection, OperationInput { parameters: parameters, body: InputBody::Empty }, execution)?;
client.project(response, adapter::extract_303)
}
pub fn put_preferences(client: &Client, execution: &mut ExecutionContext<'_>, body: lexicon::app_bsky_actor_putPreferences__defs_main_input_schema) -> Result<TypedOperationResponse<()>, SdkFailure> {
let selection = OperationSelection::Lexicon("app.bsky.actor.putPreferences");
let body = client.encode_native("app.bsky.actor.putPreferences", "app.bsky.actor.putPreferences@/defs/main/input/schema", &body)?;
let response = client.execute(selection, OperationInput { parameters: necoherence::exact_json::JsonValue::Obj(Vec::new()), body: InputBody::Json(body) }, execution)?;
client.project_empty(response)
}
pub fn search_actors(client: &Client, execution: &mut ExecutionContext<'_>, parameters: lexicon::app_bsky_actor_searchActors__defs_main_parameters) -> Result<TypedOperationResponse<lexicon::app_bsky_actor_searchActors__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("app.bsky.actor.searchActors");
let parameters = client.encode_native("app.bsky.actor.searchActors", "app.bsky.actor.searchActors@/defs/main/parameters", &parameters)?;
let response = client.execute(selection, OperationInput { parameters: parameters, body: InputBody::Empty }, execution)?;
client.project(response, adapter::extract_320)
}
pub fn search_actors_typeahead(client: &Client, execution: &mut ExecutionContext<'_>, parameters: lexicon::app_bsky_actor_searchActorsTypeahead__defs_main_parameters) -> Result<TypedOperationResponse<lexicon::app_bsky_actor_searchActorsTypeahead__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("app.bsky.actor.searchActorsTypeahead");
let parameters = client.encode_native("app.bsky.actor.searchActorsTypeahead", "app.bsky.actor.searchActorsTypeahead@/defs/main/parameters", &parameters)?;
let response = client.execute(selection, OperationInput { parameters: parameters, body: InputBody::Empty }, execution)?;
client.project(response, adapter::extract_332)
}
pub fn create_bookmark(client: &Client, execution: &mut ExecutionContext<'_>, body: lexicon::app_bsky_bookmark_createBookmark__defs_main_input_schema) -> Result<TypedOperationResponse<()>, SdkFailure> {
let selection = OperationSelection::Lexicon("app.bsky.bookmark.createBookmark");
let body = client.encode_native("app.bsky.bookmark.createBookmark", "app.bsky.bookmark.createBookmark@/defs/main/input/schema", &body)?;
let response = client.execute(selection, OperationInput { parameters: necoherence::exact_json::JsonValue::Obj(Vec::new()), body: InputBody::Json(body) }, execution)?;
client.project_empty(response)
}
pub fn delete_bookmark(client: &Client, execution: &mut ExecutionContext<'_>, body: lexicon::app_bsky_bookmark_deleteBookmark__defs_main_input_schema) -> Result<TypedOperationResponse<()>, SdkFailure> {
let selection = OperationSelection::Lexicon("app.bsky.bookmark.deleteBookmark");
let body = client.encode_native("app.bsky.bookmark.deleteBookmark", "app.bsky.bookmark.deleteBookmark@/defs/main/input/schema", &body)?;
let response = client.execute(selection, OperationInput { parameters: necoherence::exact_json::JsonValue::Obj(Vec::new()), body: InputBody::Json(body) }, execution)?;
client.project_empty(response)
}
pub fn get_bookmarks(client: &Client, execution: &mut ExecutionContext<'_>, parameters: lexicon::app_bsky_bookmark_getBookmarks__defs_main_parameters) -> Result<TypedOperationResponse<lexicon::app_bsky_bookmark_getBookmarks__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("app.bsky.bookmark.getBookmarks");
let parameters = client.encode_native("app.bsky.bookmark.getBookmarks", "app.bsky.bookmark.getBookmarks@/defs/main/parameters", &parameters)?;
let response = client.execute(selection, OperationInput { parameters: parameters, body: InputBody::Empty }, execution)?;
client.project(response, adapter::extract_370)
}
pub fn get_author_feed(client: &Client, execution: &mut ExecutionContext<'_>, parameters: lexicon::app_bsky_feed_getAuthorFeed__defs_main_parameters) -> Result<TypedOperationResponse<lexicon::app_bsky_feed_getAuthorFeed__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("app.bsky.feed.getAuthorFeed");
let parameters = client.encode_native("app.bsky.feed.getAuthorFeed", "app.bsky.feed.getAuthorFeed@/defs/main/parameters", &parameters)?;
let response = client.execute(selection, OperationInput { parameters: parameters, body: InputBody::Empty }, execution)?;
client.project(response, adapter::extract_785)
}
pub fn get_feed(client: &Client, execution: &mut ExecutionContext<'_>, parameters: lexicon::app_bsky_feed_getFeed__defs_main_parameters) -> Result<TypedOperationResponse<lexicon::app_bsky_feed_getFeed__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("app.bsky.feed.getFeed");
let parameters = client.encode_native("app.bsky.feed.getFeed", "app.bsky.feed.getFeed@/defs/main/parameters", &parameters)?;
let response = client.execute(selection, OperationInput { parameters: parameters, body: InputBody::Empty }, execution)?;
client.project(response, adapter::extract_798)
}
pub fn get_feed_generator(client: &Client, execution: &mut ExecutionContext<'_>, parameters: lexicon::app_bsky_feed_getFeedGenerator__defs_main_parameters) -> Result<TypedOperationResponse<lexicon::app_bsky_feed_getFeedGenerator__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("app.bsky.feed.getFeedGenerator");
let parameters = client.encode_native("app.bsky.feed.getFeedGenerator", "app.bsky.feed.getFeedGenerator@/defs/main/parameters", &parameters)?;
let response = client.execute(selection, OperationInput { parameters: parameters, body: InputBody::Empty }, execution)?;
client.project(response, adapter::extract_809)
}
pub fn get_feed_generators(client: &Client, execution: &mut ExecutionContext<'_>, parameters: lexicon::app_bsky_feed_getFeedGenerators__defs_main_parameters) -> Result<TypedOperationResponse<lexicon::app_bsky_feed_getFeedGenerators__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("app.bsky.feed.getFeedGenerators");
let parameters = client.encode_native("app.bsky.feed.getFeedGenerators", "app.bsky.feed.getFeedGenerators@/defs/main/parameters", &parameters)?;
let response = client.execute(selection, OperationInput { parameters: parameters, body: InputBody::Empty }, execution)?;
client.project(response, adapter::extract_818)
}
pub fn get_likes(client: &Client, execution: &mut ExecutionContext<'_>, parameters: lexicon::app_bsky_feed_getLikes__defs_main_parameters) -> Result<TypedOperationResponse<lexicon::app_bsky_feed_getLikes__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("app.bsky.feed.getLikes");
let parameters = client.encode_native("app.bsky.feed.getLikes", "app.bsky.feed.getLikes@/defs/main/parameters", &parameters)?;
let response = client.execute(selection, OperationInput { parameters: parameters, body: InputBody::Empty }, execution)?;
client.project(response, adapter::extract_832)
}
pub fn get_list_feed(client: &Client, execution: &mut ExecutionContext<'_>, parameters: lexicon::app_bsky_feed_getListFeed__defs_main_parameters) -> Result<TypedOperationResponse<lexicon::app_bsky_feed_getListFeed__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("app.bsky.feed.getListFeed");
let parameters = client.encode_native("app.bsky.feed.getListFeed", "app.bsky.feed.getListFeed@/defs/main/parameters", &parameters)?;
let response = client.execute(selection, OperationInput { parameters: parameters, body: InputBody::Empty }, execution)?;
client.project(response, adapter::extract_846)
}
pub fn get_post_thread(client: &Client, execution: &mut ExecutionContext<'_>, parameters: lexicon::app_bsky_feed_getPostThread__defs_main_parameters) -> Result<TypedOperationResponse<lexicon::app_bsky_feed_getPostThread__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("app.bsky.feed.getPostThread");
let parameters = client.encode_native("app.bsky.feed.getPostThread", "app.bsky.feed.getPostThread@/defs/main/parameters", &parameters)?;
let response = client.execute(selection, OperationInput { parameters: parameters, body: InputBody::Empty }, execution)?;
client.project(response, adapter::extract_857)
}
pub fn get_posts(client: &Client, execution: &mut ExecutionContext<'_>, parameters: lexicon::app_bsky_feed_getPosts__defs_main_parameters) -> Result<TypedOperationResponse<lexicon::app_bsky_feed_getPosts__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("app.bsky.feed.getPosts");
let parameters = client.encode_native("app.bsky.feed.getPosts", "app.bsky.feed.getPosts@/defs/main/parameters", &parameters)?;
let response = client.execute(selection, OperationInput { parameters: parameters, body: InputBody::Empty }, execution)?;
client.project(response, adapter::extract_876)
}
pub fn get_quotes(client: &Client, execution: &mut ExecutionContext<'_>, parameters: lexicon::app_bsky_feed_getQuotes__defs_main_parameters) -> Result<TypedOperationResponse<lexicon::app_bsky_feed_getQuotes__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("app.bsky.feed.getQuotes");
let parameters = client.encode_native("app.bsky.feed.getQuotes", "app.bsky.feed.getQuotes@/defs/main/parameters", &parameters)?;
let response = client.execute(selection, OperationInput { parameters: parameters, body: InputBody::Empty }, execution)?;
client.project(response, adapter::extract_885)
}
pub fn get_reposted_by(client: &Client, execution: &mut ExecutionContext<'_>, parameters: lexicon::app_bsky_feed_getRepostedBy__defs_main_parameters) -> Result<TypedOperationResponse<lexicon::app_bsky_feed_getRepostedBy__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("app.bsky.feed.getRepostedBy");
let parameters = client.encode_native("app.bsky.feed.getRepostedBy", "app.bsky.feed.getRepostedBy@/defs/main/parameters", &parameters)?;
let response = client.execute(selection, OperationInput { parameters: parameters, body: InputBody::Empty }, execution)?;
client.project(response, adapter::extract_899)
}
pub fn get_suggested_feeds(client: &Client, execution: &mut ExecutionContext<'_>, parameters: lexicon::app_bsky_feed_getSuggestedFeeds__defs_main_parameters) -> Result<TypedOperationResponse<lexicon::app_bsky_feed_getSuggestedFeeds__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("app.bsky.feed.getSuggestedFeeds");
let parameters = client.encode_native("app.bsky.feed.getSuggestedFeeds", "app.bsky.feed.getSuggestedFeeds@/defs/main/parameters", &parameters)?;
let response = client.execute(selection, OperationInput { parameters: parameters, body: InputBody::Empty }, execution)?;
client.project(response, adapter::extract_913)
}
pub fn get_timeline(client: &Client, execution: &mut ExecutionContext<'_>, parameters: lexicon::app_bsky_feed_getTimeline__defs_main_parameters) -> Result<TypedOperationResponse<lexicon::app_bsky_feed_getTimeline__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("app.bsky.feed.getTimeline");
let parameters = client.encode_native("app.bsky.feed.getTimeline", "app.bsky.feed.getTimeline@/defs/main/parameters", &parameters)?;
let response = client.execute(selection, OperationInput { parameters: parameters, body: InputBody::Empty }, execution)?;
client.project(response, adapter::extract_923)
}
pub fn search_posts(client: &Client, execution: &mut ExecutionContext<'_>, parameters: lexicon::app_bsky_feed_searchPosts__defs_main_parameters) -> Result<TypedOperationResponse<lexicon::app_bsky_feed_searchPosts__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("app.bsky.feed.searchPosts");
let parameters = client.encode_native("app.bsky.feed.searchPosts", "app.bsky.feed.searchPosts@/defs/main/parameters", &parameters)?;
let response = client.execute(selection, OperationInput { parameters: parameters, body: InputBody::Empty }, execution)?;
client.project(response, adapter::extract_1001)
}
pub fn send_interactions(client: &Client, execution: &mut ExecutionContext<'_>, body: lexicon::app_bsky_feed_sendInteractions__defs_main_input_schema) -> Result<TypedOperationResponse<lexicon::app_bsky_feed_sendInteractions__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("app.bsky.feed.sendInteractions");
let body = client.encode_native("app.bsky.feed.sendInteractions", "app.bsky.feed.sendInteractions@/defs/main/input/schema", &body)?;
let response = client.execute(selection, OperationInput { parameters: necoherence::exact_json::JsonValue::Obj(Vec::new()), body: InputBody::Json(body) }, execution)?;
client.project(response, adapter::extract_1027)
}
pub fn get_blocks(client: &Client, execution: &mut ExecutionContext<'_>, parameters: lexicon::app_bsky_graph_getBlocks__defs_main_parameters) -> Result<TypedOperationResponse<lexicon::app_bsky_graph_getBlocks__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("app.bsky.graph.getBlocks");
let parameters = client.encode_native("app.bsky.graph.getBlocks", "app.bsky.graph.getBlocks@/defs/main/parameters", &parameters)?;
let response = client.execute(selection, OperationInput { parameters: parameters, body: InputBody::Empty }, execution)?;
client.project(response, adapter::extract_1154)
}
pub fn get_followers(client: &Client, execution: &mut ExecutionContext<'_>, parameters: lexicon::app_bsky_graph_getFollowers__defs_main_parameters) -> Result<TypedOperationResponse<lexicon::app_bsky_graph_getFollowers__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("app.bsky.graph.getFollowers");
let parameters = client.encode_native("app.bsky.graph.getFollowers", "app.bsky.graph.getFollowers@/defs/main/parameters", &parameters)?;
let response = client.execute(selection, OperationInput { parameters: parameters, body: InputBody::Empty }, execution)?;
client.project(response, adapter::extract_1164)
}
pub fn get_follows(client: &Client, execution: &mut ExecutionContext<'_>, parameters: lexicon::app_bsky_graph_getFollows__defs_main_parameters) -> Result<TypedOperationResponse<lexicon::app_bsky_graph_getFollows__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("app.bsky.graph.getFollows");
let parameters = client.encode_native("app.bsky.graph.getFollows", "app.bsky.graph.getFollows@/defs/main/parameters", &parameters)?;
let response = client.execute(selection, OperationInput { parameters: parameters, body: InputBody::Empty }, execution)?;
client.project(response, adapter::extract_1177)
}
pub fn get_known_followers(client: &Client, execution: &mut ExecutionContext<'_>, parameters: lexicon::app_bsky_graph_getKnownFollowers__defs_main_parameters) -> Result<TypedOperationResponse<lexicon::app_bsky_graph_getKnownFollowers__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("app.bsky.graph.getKnownFollowers");
let parameters = client.encode_native("app.bsky.graph.getKnownFollowers", "app.bsky.graph.getKnownFollowers@/defs/main/parameters", &parameters)?;
let response = client.execute(selection, OperationInput { parameters: parameters, body: InputBody::Empty }, execution)?;
client.project(response, adapter::extract_1190)
}
pub fn get_list(client: &Client, execution: &mut ExecutionContext<'_>, parameters: lexicon::app_bsky_graph_getList__defs_main_parameters) -> Result<TypedOperationResponse<lexicon::app_bsky_graph_getList__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("app.bsky.graph.getList");
let parameters = client.encode_native("app.bsky.graph.getList", "app.bsky.graph.getList@/defs/main/parameters", &parameters)?;
let response = client.execute(selection, OperationInput { parameters: parameters, body: InputBody::Empty }, execution)?;
client.project(response, adapter::extract_1202)
}
pub fn get_lists(client: &Client, execution: &mut ExecutionContext<'_>, parameters: lexicon::app_bsky_graph_getLists__defs_main_parameters) -> Result<TypedOperationResponse<lexicon::app_bsky_graph_getLists__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("app.bsky.graph.getLists");
let parameters = client.encode_native("app.bsky.graph.getLists", "app.bsky.graph.getLists@/defs/main/parameters", &parameters)?;
let response = client.execute(selection, OperationInput { parameters: parameters, body: InputBody::Empty }, execution)?;
client.project(response, adapter::extract_1214)
}
pub fn get_mutes(client: &Client, execution: &mut ExecutionContext<'_>, parameters: lexicon::app_bsky_graph_getMutes__defs_main_parameters) -> Result<TypedOperationResponse<lexicon::app_bsky_graph_getMutes__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("app.bsky.graph.getMutes");
let parameters = client.encode_native("app.bsky.graph.getMutes", "app.bsky.graph.getMutes@/defs/main/parameters", &parameters)?;
let response = client.execute(selection, OperationInput { parameters: parameters, body: InputBody::Empty }, execution)?;
client.project(response, adapter::extract_1227)
}
pub fn get_relationships(client: &Client, execution: &mut ExecutionContext<'_>, parameters: lexicon::app_bsky_graph_getRelationships__defs_main_parameters) -> Result<TypedOperationResponse<lexicon::app_bsky_graph_getRelationships__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("app.bsky.graph.getRelationships");
let parameters = client.encode_native("app.bsky.graph.getRelationships", "app.bsky.graph.getRelationships@/defs/main/parameters", &parameters)?;
let response = client.execute(selection, OperationInput { parameters: parameters, body: InputBody::Empty }, execution)?;
client.project(response, adapter::extract_1237)
}
pub fn get_starter_pack(client: &Client, execution: &mut ExecutionContext<'_>, parameters: lexicon::app_bsky_graph_getStarterPack__defs_main_parameters) -> Result<TypedOperationResponse<lexicon::app_bsky_graph_getStarterPack__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("app.bsky.graph.getStarterPack");
let parameters = client.encode_native("app.bsky.graph.getStarterPack", "app.bsky.graph.getStarterPack@/defs/main/parameters", &parameters)?;
let response = client.execute(selection, OperationInput { parameters: parameters, body: InputBody::Empty }, execution)?;
client.project(response, adapter::extract_1255)
}
pub fn get_starter_packs(client: &Client, execution: &mut ExecutionContext<'_>, parameters: lexicon::app_bsky_graph_getStarterPacks__defs_main_parameters) -> Result<TypedOperationResponse<lexicon::app_bsky_graph_getStarterPacks__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("app.bsky.graph.getStarterPacks");
let parameters = client.encode_native("app.bsky.graph.getStarterPacks", "app.bsky.graph.getStarterPacks@/defs/main/parameters", &parameters)?;
let response = client.execute(selection, OperationInput { parameters: parameters, body: InputBody::Empty }, execution)?;
client.project(response, adapter::extract_1262)
}
pub fn mute_actor(client: &Client, execution: &mut ExecutionContext<'_>, body: lexicon::app_bsky_graph_muteActor__defs_main_input_schema) -> Result<TypedOperationResponse<()>, SdkFailure> {
let selection = OperationSelection::Lexicon("app.bsky.graph.muteActor");
let body = client.encode_native("app.bsky.graph.muteActor", "app.bsky.graph.muteActor@/defs/main/input/schema", &body)?;
let response = client.execute(selection, OperationInput { parameters: necoherence::exact_json::JsonValue::Obj(Vec::new()), body: InputBody::Json(body) }, execution)?;
client.project_empty(response)
}
pub fn unmute_actor(client: &Client, execution: &mut ExecutionContext<'_>, body: lexicon::app_bsky_graph_unmuteActor__defs_main_input_schema) -> Result<TypedOperationResponse<()>, SdkFailure> {
let selection = OperationSelection::Lexicon("app.bsky.graph.unmuteActor");
let body = client.encode_native("app.bsky.graph.unmuteActor", "app.bsky.graph.unmuteActor@/defs/main/input/schema", &body)?;
let response = client.execute(selection, OperationInput { parameters: necoherence::exact_json::JsonValue::Obj(Vec::new()), body: InputBody::Json(body) }, execution)?;
client.project_empty(response)
}
pub fn get_unread_count(client: &Client, execution: &mut ExecutionContext<'_>, parameters: lexicon::app_bsky_notification_getUnreadCount__defs_main_parameters) -> Result<TypedOperationResponse<lexicon::app_bsky_notification_getUnreadCount__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("app.bsky.notification.getUnreadCount");
let parameters = client.encode_native("app.bsky.notification.getUnreadCount", "app.bsky.notification.getUnreadCount@/defs/main/parameters", &parameters)?;
let response = client.execute(selection, OperationInput { parameters: parameters, body: InputBody::Empty }, execution)?;
client.project(response, adapter::extract_1357)
}
pub fn list_notifications(client: &Client, execution: &mut ExecutionContext<'_>, parameters: lexicon::app_bsky_notification_listNotifications__defs_main_parameters) -> Result<TypedOperationResponse<lexicon::app_bsky_notification_listNotifications__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("app.bsky.notification.listNotifications");
let parameters = client.encode_native("app.bsky.notification.listNotifications", "app.bsky.notification.listNotifications@/defs/main/parameters", &parameters)?;
let response = client.execute(selection, OperationInput { parameters: parameters, body: InputBody::Empty }, execution)?;
client.project(response, adapter::extract_1378)
}
pub fn register_push(client: &Client, execution: &mut ExecutionContext<'_>, body: lexicon::app_bsky_notification_registerPush__defs_main_input_schema) -> Result<TypedOperationResponse<()>, SdkFailure> {
let selection = OperationSelection::Lexicon("app.bsky.notification.registerPush");
let body = client.encode_native("app.bsky.notification.registerPush", "app.bsky.notification.registerPush@/defs/main/input/schema", &body)?;
let response = client.execute(selection, OperationInput { parameters: necoherence::exact_json::JsonValue::Obj(Vec::new()), body: InputBody::Json(body) }, execution)?;
client.project_empty(response)
}
pub fn update_seen(client: &Client, execution: &mut ExecutionContext<'_>, body: lexicon::app_bsky_notification_updateSeen__defs_main_input_schema) -> Result<TypedOperationResponse<()>, SdkFailure> {
let selection = OperationSelection::Lexicon("app.bsky.notification.updateSeen");
let body = client.encode_native("app.bsky.notification.updateSeen", "app.bsky.notification.updateSeen@/defs/main/input/schema", &body)?;
let response = client.execute(selection, OperationInput { parameters: necoherence::exact_json::JsonValue::Obj(Vec::new()), body: InputBody::Json(body) }, execution)?;
client.project_empty(response)
}
pub fn get_job_status(client: &Client, execution: &mut ExecutionContext<'_>, parameters: lexicon::app_bsky_video_getJobStatus__defs_main_parameters) -> Result<TypedOperationResponse<lexicon::app_bsky_video_getJobStatus__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("app.bsky.video.getJobStatus");
let parameters = client.encode_native("app.bsky.video.getJobStatus", "app.bsky.video.getJobStatus@/defs/main/parameters", &parameters)?;
let response = client.execute(selection, OperationInput { parameters: parameters, body: InputBody::Empty }, execution)?;
client.project(response, adapter::extract_1444)
}
pub fn get_upload_limits(client: &Client, execution: &mut ExecutionContext<'_>) -> Result<TypedOperationResponse<lexicon::app_bsky_video_getUploadLimits__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("app.bsky.video.getUploadLimits");

let response = client.execute(selection, OperationInput { parameters: necoherence::exact_json::JsonValue::Obj(Vec::new()), body: InputBody::Empty }, execution)?;
client.project(response, adapter::extract_1451)
}
pub fn upload_video(client: &Client, execution: &mut ExecutionContext<'_>, media_type: &str, bytes: &[u8]) -> Result<TypedOperationResponse<lexicon::app_bsky_video_uploadVideo__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("app.bsky.video.uploadVideo");

let response = client.execute(selection, OperationInput { parameters: necoherence::exact_json::JsonValue::Obj(Vec::new()), body: InputBody::Binary { media_type, bytes } }, execution)?;
client.project(response, adapter::extract_1460)
}
pub fn resolve_handle(client: &Client, execution: &mut ExecutionContext<'_>, parameters: lexicon::com_atproto_identity_resolveHandle__defs_main_parameters) -> Result<TypedOperationResponse<lexicon::com_atproto_identity_resolveHandle__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("com.atproto.identity.resolveHandle");
let parameters = client.encode_native("com.atproto.identity.resolveHandle", "com.atproto.identity.resolveHandle@/defs/main/parameters", &parameters)?;
let response = client.execute(selection, OperationInput { parameters: parameters, body: InputBody::Empty }, execution)?;
client.project(response, adapter::extract_1465)
}
pub fn apply_writes(client: &Client, execution: &mut ExecutionContext<'_>, body: lexicon::com_atproto_repo_applyWrites__defs_main_input_schema) -> Result<TypedOperationResponse<lexicon::com_atproto_repo_applyWrites__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("com.atproto.repo.applyWrites");
let body = client.encode_native("com.atproto.repo.applyWrites", "com.atproto.repo.applyWrites@/defs/main/input/schema", &body)?;
let response = client.execute(selection, OperationInput { parameters: necoherence::exact_json::JsonValue::Obj(Vec::new()), body: InputBody::Json(body) }, execution)?;
client.project(response, adapter::extract_1545)
}
pub fn create_record(client: &Client, execution: &mut ExecutionContext<'_>, body: lexicon::com_atproto_repo_createRecord__defs_main_input_schema) -> Result<TypedOperationResponse<lexicon::com_atproto_repo_createRecord__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("com.atproto.repo.createRecord");
let body = client.encode_native("com.atproto.repo.createRecord", "com.atproto.repo.createRecord@/defs/main/input/schema", &body)?;
let response = client.execute(selection, OperationInput { parameters: necoherence::exact_json::JsonValue::Obj(Vec::new()), body: InputBody::Json(body) }, execution)?;
client.project(response, adapter::extract_1565)
}
pub fn delete_record(client: &Client, execution: &mut ExecutionContext<'_>, body: lexicon::com_atproto_repo_deleteRecord__defs_main_input_schema) -> Result<TypedOperationResponse<lexicon::com_atproto_repo_deleteRecord__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("com.atproto.repo.deleteRecord");
let body = client.encode_native("com.atproto.repo.deleteRecord", "com.atproto.repo.deleteRecord@/defs/main/input/schema", &body)?;
let response = client.execute(selection, OperationInput { parameters: necoherence::exact_json::JsonValue::Obj(Vec::new()), body: InputBody::Json(body) }, execution)?;
client.project(response, adapter::extract_1583)
}
pub fn describe_repo(client: &Client, execution: &mut ExecutionContext<'_>, parameters: lexicon::com_atproto_repo_describeRepo__defs_main_parameters) -> Result<TypedOperationResponse<lexicon::com_atproto_repo_describeRepo__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("com.atproto.repo.describeRepo");
let parameters = client.encode_native("com.atproto.repo.describeRepo", "com.atproto.repo.describeRepo@/defs/main/parameters", &parameters)?;
let response = client.execute(selection, OperationInput { parameters: parameters, body: InputBody::Empty }, execution)?;
client.project(response, adapter::extract_1588)
}
pub fn get_record(client: &Client, execution: &mut ExecutionContext<'_>, parameters: lexicon::com_atproto_repo_getRecord__defs_main_parameters) -> Result<TypedOperationResponse<lexicon::com_atproto_repo_getRecord__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("com.atproto.repo.getRecord");
let parameters = client.encode_native("com.atproto.repo.getRecord", "com.atproto.repo.getRecord@/defs/main/parameters", &parameters)?;
let response = client.execute(selection, OperationInput { parameters: parameters, body: InputBody::Empty }, execution)?;
client.project(response, adapter::extract_1600)
}
pub fn import_repo(client: &Client, execution: &mut ExecutionContext<'_>, media_type: &str, bytes: &[u8]) -> Result<TypedOperationResponse<()>, SdkFailure> {
let selection = OperationSelection::Lexicon("com.atproto.repo.importRepo");

let response = client.execute(selection, OperationInput { parameters: necoherence::exact_json::JsonValue::Obj(Vec::new()), body: InputBody::Binary { media_type, bytes } }, execution)?;
client.project_empty(response)
}
pub fn list_records(client: &Client, execution: &mut ExecutionContext<'_>, parameters: lexicon::com_atproto_repo_listRecords__defs_main_parameters) -> Result<TypedOperationResponse<lexicon::com_atproto_repo_listRecords__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("com.atproto.repo.listRecords");
let parameters = client.encode_native("com.atproto.repo.listRecords", "com.atproto.repo.listRecords@/defs/main/parameters", &parameters)?;
let response = client.execute(selection, OperationInput { parameters: parameters, body: InputBody::Empty }, execution)?;
client.project(response, adapter::extract_1620)
}
pub fn put_record(client: &Client, execution: &mut ExecutionContext<'_>, body: lexicon::com_atproto_repo_putRecord__defs_main_input_schema) -> Result<TypedOperationResponse<lexicon::com_atproto_repo_putRecord__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("com.atproto.repo.putRecord");
let body = client.encode_native("com.atproto.repo.putRecord", "com.atproto.repo.putRecord@/defs/main/input/schema", &body)?;
let response = client.execute(selection, OperationInput { parameters: necoherence::exact_json::JsonValue::Obj(Vec::new()), body: InputBody::Json(body) }, execution)?;
client.project(response, adapter::extract_1641)
}
pub fn upload_blob(client: &Client, execution: &mut ExecutionContext<'_>, media_type: &str, bytes: &[u8]) -> Result<TypedOperationResponse<lexicon::com_atproto_repo_uploadBlob__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("com.atproto.repo.uploadBlob");

let response = client.execute(selection, OperationInput { parameters: necoherence::exact_json::JsonValue::Obj(Vec::new()), body: InputBody::Binary { media_type, bytes } }, execution)?;
client.project(response, adapter::extract_1653)
}
pub fn create_account(client: &Client, execution: &mut ExecutionContext<'_>, body: lexicon::com_atproto_server_createAccount__defs_main_input_schema) -> Result<TypedOperationResponse<lexicon::com_atproto_server_createAccount__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("com.atproto.server.createAccount");
let body = client.encode_native("com.atproto.server.createAccount", "com.atproto.server.createAccount@/defs/main/input/schema", &body)?;
let response = client.execute(selection, OperationInput { parameters: necoherence::exact_json::JsonValue::Obj(Vec::new()), body: InputBody::Json(body) }, execution)?;
client.project(response, adapter::extract_1668)
}
pub fn create_session(client: &Client, execution: &mut ExecutionContext<'_>, body: lexicon::com_atproto_server_createSession__defs_main_input_schema) -> Result<TypedOperationResponse<lexicon::com_atproto_server_createSession__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("com.atproto.server.createSession");
let body = client.encode_native("com.atproto.server.createSession", "com.atproto.server.createSession@/defs/main/input/schema", &body)?;
let response = client.execute(selection, OperationInput { parameters: necoherence::exact_json::JsonValue::Obj(Vec::new()), body: InputBody::Json(body) }, execution)?;
client.project(response, adapter::extract_1682)
}
pub fn delete_session(client: &Client, execution: &mut ExecutionContext<'_>) -> Result<TypedOperationResponse<()>, SdkFailure> {
let selection = OperationSelection::Lexicon("com.atproto.server.deleteSession");

let response = client.execute(selection, OperationInput { parameters: necoherence::exact_json::JsonValue::Obj(Vec::new()), body: InputBody::Empty }, execution)?;
client.project_empty(response)
}
pub fn describe_server(client: &Client, execution: &mut ExecutionContext<'_>) -> Result<TypedOperationResponse<lexicon::com_atproto_server_describeServer__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("com.atproto.server.describeServer");

let response = client.execute(selection, OperationInput { parameters: necoherence::exact_json::JsonValue::Obj(Vec::new()), body: InputBody::Empty }, execution)?;
client.project(response, adapter::extract_1706)
}
pub fn get_service_auth(client: &Client, execution: &mut ExecutionContext<'_>, parameters: lexicon::com_atproto_server_getServiceAuth__defs_main_parameters) -> Result<TypedOperationResponse<lexicon::com_atproto_server_getServiceAuth__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("com.atproto.server.getServiceAuth");
let parameters = client.encode_native("com.atproto.server.getServiceAuth", "com.atproto.server.getServiceAuth@/defs/main/parameters", &parameters)?;
let response = client.execute(selection, OperationInput { parameters: parameters, body: InputBody::Empty }, execution)?;
client.project(response, adapter::extract_1718)
}
pub fn get_session(client: &Client, execution: &mut ExecutionContext<'_>) -> Result<TypedOperationResponse<lexicon::com_atproto_server_getSession__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("com.atproto.server.getSession");

let response = client.execute(selection, OperationInput { parameters: necoherence::exact_json::JsonValue::Obj(Vec::new()), body: InputBody::Empty }, execution)?;
client.project(response, adapter::extract_1727)
}
pub fn refresh_session(client: &Client, execution: &mut ExecutionContext<'_>) -> Result<TypedOperationResponse<lexicon::com_atproto_server_refreshSession__defs_main_output_schema>, SdkFailure> {
let selection = OperationSelection::Lexicon("com.atproto.server.refreshSession");

let response = client.execute(selection, OperationInput { parameters: necoherence::exact_json::JsonValue::Obj(Vec::new()), body: InputBody::Empty }, execution)?;
client.project(response, adapter::extract_1739)
}
pub fn get_blob(client: &Client, execution: &mut ExecutionContext<'_>, parameters: lexicon::com_atproto_sync_getBlob__defs_main_parameters) -> Result<TypedOperationResponse<crate::client::BinaryOutput>, SdkFailure> {
let selection = OperationSelection::Lexicon("com.atproto.sync.getBlob");
let parameters = client.encode_native("com.atproto.sync.getBlob", "com.atproto.sync.getBlob@/defs/main/parameters", &parameters)?;
let response = client.execute(selection, OperationInput { parameters: parameters, body: InputBody::Empty }, execution)?;
client.project_binary(response)
}
pub fn sync_get_record(client: &Client, execution: &mut ExecutionContext<'_>, parameters: lexicon::com_atproto_sync_getRecord__defs_main_parameters) -> Result<TypedOperationResponse<crate::client::BinaryOutput>, SdkFailure> {
let selection = OperationSelection::Lexicon("com.atproto.sync.getRecord");
let parameters = client.encode_native("com.atproto.sync.getRecord", "com.atproto.sync.getRecord@/defs/main/parameters", &parameters)?;
let response = client.execute(selection, OperationInput { parameters: parameters, body: InputBody::Empty }, execution)?;
client.project_binary(response)
}
pub fn get_repo(client: &Client, execution: &mut ExecutionContext<'_>, parameters: lexicon::com_atproto_sync_getRepo__defs_main_parameters) -> Result<TypedOperationResponse<crate::client::BinaryOutput>, SdkFailure> {
let selection = OperationSelection::Lexicon("com.atproto.sync.getRepo");
let parameters = client.encode_native("com.atproto.sync.getRepo", "com.atproto.sync.getRepo@/defs/main/parameters", &parameters)?;
let response = client.execute(selection, OperationInput { parameters: parameters, body: InputBody::Empty }, execution)?;
client.project_binary(response)
}
pub fn upload_video_bluesky_provider(client: &Client, execution: &mut ExecutionContext<'_>, did: neco_atproto_core::Did, name: String, bytes: &[u8]) -> Result<TypedOperationResponse<lexicon::app_bsky_video_defs_jobStatus__defs_jobStatus>, SdkFailure> {
let selection = OperationSelection::BlueskyVideoUpload;
let parameters = necoherence::exact_json::JsonValue::Obj(vec![("did".into(), necoherence::exact_json::JsonValue::Str(did.as_str().into())), ("name".into(), necoherence::exact_json::JsonValue::Str(name))]);
let response = client.execute(selection, OperationInput { parameters, body: InputBody::Binary { media_type: "video/mp4", bytes } }, execution)?;
client.project(response, adapter::extract_1434)
}
