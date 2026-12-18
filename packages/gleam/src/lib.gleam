import gleam/option.{type Option}
import neco_atproto/adapter
import neco_atproto/car
import neco_atproto/drisl
import neco_atproto/lexicon
import neco_atproto/permission
import neco_atproto/stream
import neco_atproto/wire
import necoherence/exact_json as json
import network_binding

pub type CarLimits =
  car.CarLimits

pub type CarEnvelope =
  car.CarEnvelope

pub type DecodeFailure =
  drisl.DecodeFailure

pub type RawStreamFrame =
  stream.RawStreamFrame

pub type StreamMessage =
  stream.StreamMessage

pub type MessageFailure =
  stream.MessageFailure

pub type ValueContext =
  lexicon.Context

pub type WireContext =
  wire.Context

pub type AdapterLibrary =
  adapter.Library

pub type SourceEvidence =
  adapter.Origin

pub type TypeDescriptor =
  adapter.TypeDescriptor

pub type ValueFailure =
  lexicon.ValueFailure

pub type RepoAction =
  permission.RepoAction

pub type PermissionDomain =
  permission.PermissionDomain

pub type InterpretationStatus =
  permission.InterpretationStatus

pub type PermissionReason =
  permission.PermissionReason

pub type UnderstoodPermission =
  permission.UnderstoodPermission

pub type AtOperation =
  adapter.Operation

pub type Subscription =
  adapter.Subscription

pub type WireDeclaration =
  wire.Declaration

pub type WireOperation =
  wire.WireOperation

pub type WireFailure =
  wire.WireFailure

pub type ResponseKind =
  wire.ResponseKind

pub type WireBody =
  wire.Body

pub type WireRequest =
  wire.WireRequest

pub type XrpcFailure =
  wire.XrpcFailure

pub type IncludeContext =
  permission.IncludeContext

pub type Authorization =
  permission.Authorization

pub type PermissionRequest =
  permission.PermissionRequest

pub type PermissionInterpretation =
  permission.PermissionInterpretation

pub type PermissionSet =
  adapter.PermissionSet

pub fn initialize_context() {
  wire.initialize()
}

pub fn adapter_library(context: WireContext) {
  wire.adapter_library(context)
}

pub fn initialize_values() {
  wire.initialize_values()
}

pub fn initialize_adapter() {
  adapter.initialize()
}

pub fn execute_network_operation(executor, operation_id, instruction) {
  network_binding.execute(executor, operation_id, instruction)
}

pub fn operation_descriptors(library: AdapterLibrary) {
  adapter.operations(library)
}

pub fn subscription_descriptors(library: AdapterLibrary) {
  adapter.subscriptions(library)
}

pub fn permission_set(library: AdapterLibrary, identity: String) {
  adapter.permission_set(library, identity)
}

pub fn external_catalog(library: AdapterLibrary) {
  adapter.external_catalog(library)
}

pub fn interpret_permission(value: json.JsonValue, context: IncludeContext) {
  permission.interpret(value, context)
}

pub fn interpret_permission_in(
  domain: permission.PermissionDomain,
  value: json.JsonValue,
  context: IncludeContext,
) {
  permission.interpret_in(domain, value, context)
}

pub fn authorize_permission(
  set_nsid: String,
  value: json.JsonValue,
  request: PermissionRequest,
  context: IncludeContext,
) {
  permission.authorize_permission(set_nsid, value, request, context)
}

pub fn authorize_permission_set(
  set: PermissionSet,
  request: PermissionRequest,
  context: IncludeContext,
) {
  permission.authorize_generated_set(set, request, context)
}

pub fn decode_car(
  bytes: BitArray,
  limits: CarLimits,
) -> Result(CarEnvelope, DecodeFailure) {
  car.decode_car(bytes, limits)
}

pub fn decode_frame(bytes: BitArray) -> Result(RawStreamFrame, DecodeFailure) {
  stream.decode_frame(bytes)
}

pub fn decode_message(
  frame: RawStreamFrame,
) -> Result(StreamMessage, MessageFailure) {
  stream.decode_message(frame)
}

pub fn decode_message_with_context(
  context: WireContext,
  frame: RawStreamFrame,
) -> Result(StreamMessage, MessageFailure) {
  stream.decode_message_with_context(context, frame)
}

pub fn normalize_message_failure(value: MessageFailure) -> json.JsonValue {
  stream.normalize_message_failure(value)
}

pub fn normalize_car(value: CarEnvelope) -> json.JsonValue {
  car.normalize_car(value)
}

pub fn normalize_frame(value: RawStreamFrame) -> json.JsonValue {
  stream.normalize_frame(value)
}

pub fn stream_message_seq(value: StreamMessage) -> Option(Int) {
  stream.seq(value)
}

pub fn normalize_message(
  context: WireContext,
  value: StreamMessage,
) -> Result(json.JsonValue, ValueFailure) {
  stream.normalize_message(context, value)
}

pub fn normalize_decode_failure(value: DecodeFailure) -> json.JsonValue {
  drisl.failure_json(value)
}

pub fn normalized_json_string(value: json.JsonValue) -> Result(String, Nil) {
  drisl.json_string(value)
}

pub fn wire_operation(
  context: WireContext,
  identity: String,
) -> Result(WireOperation, WireFailure) {
  wire.operation(context, identity)
}

pub fn wire_declaration(operation: WireOperation) -> WireDeclaration {
  wire.declaration(operation)
}

pub fn wire_operation_value(
  operation: WireOperation,
) -> Result(json.JsonValue, WireFailure) {
  wire.operation_value(operation)
}

pub fn source_evidence(type_id: String) {
  wire.source_evidence(type_id)
}

pub fn decode_value(context: WireContext, type_id: String, text: String) {
  wire.decode_value(context, type_id, text)
}

pub fn encode_query(
  operation: WireOperation,
  params: json.JsonValue,
) -> Result(String, WireFailure) {
  wire.encode_query(operation, params)
}

pub fn encode_request(
  operation: WireOperation,
  params: json.JsonValue,
  body: WireBody,
  content_type,
) -> Result(WireRequest, WireFailure) {
  wire.encode_request(operation, params, body, content_type)
}

pub fn decode_output(
  operation: WireOperation,
  content_type: String,
  body: BitArray,
) -> Result(WireBody, WireFailure) {
  wire.decode_output(operation, content_type, body)
}

pub fn decode_output_typed(
  operation: WireOperation,
  content_type: String,
  body: BitArray,
  from_value: wire.TypedDecoder(a),
) -> Result(a, WireFailure) {
  wire.decode_output_typed(operation, content_type, body, from_value)
}

pub fn wire_response_kind(failure: WireFailure) -> Option(ResponseKind) {
  wire.response_kind(failure)
}

pub fn wire_response_kind_to_string(kind: ResponseKind) -> String {
  wire.response_kind_to_string(kind)
}

pub fn decode_xrpc_error(
  operation: WireOperation,
  status: Int,
  content_type: String,
  body: BitArray,
) -> Result(XrpcFailure, WireFailure) {
  wire.decode_error(operation, status, content_type, body)
}

pub fn normalize_wire_request(request: WireRequest) -> json.JsonValue {
  wire.normalize_request(request)
}

pub fn normalize_xrpc_error(failure: XrpcFailure) -> json.JsonValue {
  wire.normalize_error(failure)
}
