import { semanticValues as V } from 'necoherence';
import * as adapter from './adapter.js';
import { bytesToHex } from './drisl.js';
import type * as lexicon from './lexicon.js';

type ValueInput = unknown;
type Descriptor = adapter.Operation | adapter.Subscription;
type ValueCodec = Extract<ReturnType<typeof adapter.codec>, { readonly tag: 'Codec' }>['codec'];
export interface WireFailure {
  readonly kind: 'failure';
  readonly operation_identity: string;
  readonly phase: string;
  readonly condition: string;
  readonly path: string;
  readonly cause: unknown;
  readonly type_id?: string;
  readonly source_evidence?: readonly adapter.Origin[];
}
export interface OperationValue {
  readonly kind: 'operation';
  readonly operation_identity: string;
  readonly source_revision: string;
  readonly effect_class: 'Q-JSON' | 'P-JSON' | 'P-BINARY' | 'Q-BINARY' | 'S-FRAME';
  readonly input_provenance: readonly { readonly identity: string; readonly repository: string; readonly revision: string; readonly path: string; readonly schema_pointer: string }[];
  readonly input_schema_identity: readonly string[];
  readonly output_schema_identity: string | null;
  readonly failure_phases: readonly string[];
  readonly auth: adapter.AuthBasis['status'];
  readonly descriptor: Descriptor;
}
export interface WireRequest {
  readonly kind: 'request';
  readonly method: string;
  readonly path: string;
  readonly query: string;
  readonly body_encoding: string | null;
  readonly content_type: string | null;
  readonly body: Uint8Array;
}
export type WireError =
  | { readonly kind: 'declared_error'; readonly operation_identity: string; readonly error: string; readonly message: string | null }
  | { readonly kind: 'unknown_error'; readonly operation_identity: string; readonly error: string; readonly message: string | null; readonly status: number; readonly raw_body: Uint8Array }
  | { readonly kind: 'schema_violation'; readonly operation_identity: string; readonly field: string; readonly condition: string; readonly status: number; readonly raw_body: Uint8Array; readonly cause: V.ValueFailure | null; readonly type_id: string; readonly source_evidence: readonly adapter.Origin[] }
  | { readonly kind: 'non_json_failure'; readonly operation_identity: string; readonly status: number; readonly raw_body: Uint8Array; readonly cause: unknown };
export type ResponseKind = 'content_type' | 'utf8' | 'syntax' | 'schema';
export interface ResponseShape {
  readonly kind: ResponseKind;
  readonly operation: string;
  readonly path: string;
  readonly source: unknown;
}
export interface WireOutput<T = unknown> {
  readonly kind: 'output';
  readonly value: T;
  readonly exact: V.ExactJson | Uint8Array | null;
}
const utf8 = new TextEncoder();
const strictUtf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
function pointer(path: readonly (string | bigint)[]): string {
  return path.map(part => '/' + String(part).replace(/~/g, '~0').replace(/\//g, '~1')).join('');
}
function failure(identity: string, phase: string, cause: unknown): WireFailure {
  const descriptor = adapter.operation(identity) ?? adapter.subscription(identity);
  const typeId = phase === 'parameters' ? descriptor?.params
    : phase === 'input' && descriptor && 'input' in descriptor ? descriptor.input.type_id
    : phase === 'output' && descriptor && 'output' in descriptor ? descriptor.output.type_id
    : phase === 'errors' ? adapter.library.values.find(item => item.identity === 'neco.atproto.xrpc#errorBody')?.type_id
    : undefined;
  const evidence = { type_id: typeId, source_evidence: typeId === undefined ? [] : adapter.origins_for(typeId) };
  if (cause instanceof V.SemanticValueError) return { kind: 'failure', operation_identity: identity, phase, condition: cause.failure.condition.tag, path: pointer(cause.failure.path), cause: cause.failure, ...evidence };
  return { kind: 'failure', operation_identity: identity, phase, condition: cause instanceof V.SemanticEvidenceError ? cause.condition : 'invalid_wire_value', path: '', cause, ...evidence };
}
function operation(identity: string): Descriptor | WireFailure {
  return adapter.operation(identity) ?? adapter.subscription(identity) ?? { kind: 'failure', operation_identity: identity, phase: 'operation', condition: 'unknown_operation', path: '', cause: identity };
}
function failed(value: Descriptor | WireFailure): value is WireFailure { return 'kind' in value && value.kind === 'failure'; }
function selectCodec(identity: string, phase: string, typeId: string): ValueCodec | WireFailure {
  const selected = adapter.codec(typeId);
  return selected.tag === 'Codec' ? selected.codec : { kind: 'failure', operation_identity: identity, phase, condition: selected.tag, path: '', cause: selected, type_id: typeId, source_evidence: adapter.origins_for(typeId) };
}
function exact(value: ValueInput): V.ExactJson { return V.toExact(value); }
function mime(value: string | null): string | null { return value?.split(';', 1)[0].trim().toLowerCase() ?? null; }
function mimeMatches(encoding: string | null, contentType: string): boolean {
  const expected = encoding?.toLowerCase().split('/');
  const actual = mime(contentType)?.split('/');
  return expected?.length === 2 && actual?.length === 2 && actual.every(Boolean)
    && expected.every((part, index) => part === '*' || part === actual[index]);
}
function contentTypeMatches(encoding: string | null, contentType: string | null): boolean {
  if (encoding === null || contentType === null) return false;
  const parts = contentType.split(';');
  if (!mimeMatches(encoding, parts[0] ?? '')) return false;
  for (let index = 1; index < parts.length; index += 1) {
    const rawParam = parts[index]!.trim();
    if (rawParam.length === 0) continue;
    const eqIndex = rawParam.indexOf('=');
    if (eqIndex === -1) continue;
    const paramName = rawParam.slice(0, eqIndex).trim().toLowerCase();
    if (paramName !== 'charset') continue;
    let paramValue = rawParam.slice(eqIndex + 1).trim();
    if (paramValue.length >= 2 && paramValue.startsWith('"') && paramValue.endsWith('"')) {
      paramValue = paramValue.slice(1, -1);
    }
    if (paramValue.toLowerCase() !== 'utf-8') return false;
  }
  return true;
}
function schemaIdentity(identity: string, stage: string, body: adapter.Body): string | null {
  return body.encoding === null && stage !== 'message' ? null : identity + '#main/' + stage + (body.encoding === 'application/json' || stage === 'message' ? '/schema' : '');
}
export function operationValue(identity: string): OperationValue | WireFailure {
  const selected = operation(identity);
  if (failed(selected)) return selected;
  const params = selectCodec(identity, 'parameters', selected.params);
  if ('kind' in params) return params;
  const inputs: { stage: string; typeId: string }[] = [];
  if (params.descriptor.kind !== 'Unit') inputs.push({ stage: 'parameters', typeId: selected.params });
  if ('input' in selected && selected.input.encoding !== null) inputs.push({ stage: 'input', typeId: selected.input.type_id });
  const phases = inputs.map(input => input.stage);
  const output = 'message' in selected ? selected.message : selected.output;
  const outputStage = 'message' in selected ? 'message' : 'output';
  if ('message' in selected || output.encoding !== null) phases.push(outputStage);
  if (selected.declared_errors.length !== 0) phases.push('errors');
  const effect = 'message' in selected ? 'S-FRAME' : selected.kind === 'query' ? selected.output.encoding === 'application/json' ? 'Q-JSON' : 'Q-BINARY' : selected.input.encoding !== null && selected.input.encoding !== 'application/json' ? 'P-BINARY' : 'P-JSON';
  const provenance: OperationValue['input_provenance'][number][] = [];
  for (const input of inputs) {
    const codec = selectCodec(identity, input.stage, input.typeId);
    if ('kind' in codec) return codec;
    const origins = adapter.origins_for(input.typeId);
    for (const origin of origins) provenance.push({ identity, repository: origin.source.repository, revision: origin.source.revision, path: origin.source.path, schema_pointer: origin.locator[0] });
  }
  return {
    kind: 'operation', operation_identity: identity, source_revision: selected.source.source.revision, effect_class: effect,
    input_provenance: provenance,
    input_schema_identity: inputs.map(input => identity + '#main/' + input.stage + (input.stage === 'input' && 'input' in selected && selected.input.encoding === 'application/json' ? '/schema' : '')),
    output_schema_identity: schemaIdentity(identity, outputStage, output), failure_phases: phases, auth: selected.auth_basis.status, descriptor: selected,
  };
}
function parameters(codec: ValueCodec, input: unknown): V.ExactJson {
  if (codec.descriptor.kind === 'Unit') return codec.decode('null');
  const value = exact(input);
  const projected: V.ExactJson = codec.descriptor.kind === 'Product' && value.tag === 'Object'
    ? { tag: 'Object', members: value.members.filter(member => codec.descriptor.field_names.includes(member.key)) }
    : value;
  return codec.decode_with_defaults(V.encodeExact(projected));
}
export function encodeRequest(identity: string, params: ValueInput = {}, body: ValueInput = null, contentType: string | null = null): WireRequest | WireFailure {
  const selected = operation(identity);
  if (failed(selected)) return selected;
  const paramCodec = selectCodec(identity, 'parameters', selected.params);
  if ('kind' in paramCodec) return paramCodec;
  const query = new URLSearchParams();
  try {
    const parameterValue = parameters(paramCodec, params);
    if (parameterValue.tag === 'Object') {
      for (const member of parameterValue.members) {
        for (const item of member.value.tag === 'Array' ? member.value.items : [member.value]) {
          if (item.tag === 'String' || item.tag === 'Integer') query.append(member.key, item.value);
          else if (item.tag === 'Bool') query.append(member.key, item.value ? 'true' : 'false');
          else throw new V.SemanticEvidenceError('query_scalar', '/' + member.key);
        }
      }
    }
  } catch (cause) { return failure(identity, 'parameters', cause); }
  const input = 'input' in selected ? selected.input : null;
  const bodyCodec = input === null ? null : selectCodec(identity, 'input', input.type_id);
  if (bodyCodec !== null && 'kind' in bodyCodec) return bodyCodec;
  const encoding = input?.encoding ?? null;
  let bytes: Uint8Array = new Uint8Array();
  let chosenContentType: string | null = null;
  try {
    if (bodyCodec !== null && bodyCodec.descriptor.kind !== 'Unit') {
      if (encoding === null) throw new V.SemanticEvidenceError('body_encoding');
      chosenContentType = contentType ?? (encoding.includes('*') ? null : encoding);
      if (chosenContentType === null || encoding.includes('*') && mime(chosenContentType)?.includes('*')) throw new V.SemanticEvidenceError('content-type-required');
      if (!mimeMatches(encoding, chosenContentType)) throw new V.SemanticEvidenceError('content-type-mismatch');
      if (bodyCodec.descriptor.kind === 'RawBody') {
        if (!(body instanceof Uint8Array)) throw new V.SemanticEvidenceError('body_bytes');
        bytes = body;
      } else bytes = utf8.encode(bodyCodec.encode(bodyCodec.decode(V.encodeExact(exact(body)))));
    }
  } catch (cause) { return failure(identity, 'input', cause); }
  return { kind: 'request', method: selected.method, path: selected.path, query: query.toString(), body_encoding: encoding, content_type: chosenContentType, body: bytes };
}
export function normalizeRequest(value: WireRequest | WireFailure) {
  if (value.kind === 'failure') return { kind: value.kind, operation_identity: value.operation_identity, phase: value.phase, condition: value.condition, path: value.path };
  return { method: value.method, path: value.path, query: value.query, body_encoding: value.body_encoding, content_type: value.content_type, body: { kind: value.body_encoding === null ? 'empty' : value.body_encoding === 'application/json' ? 'json' : 'bytes', hex: bytesToHex(value.body) } };
}
export function decodeError(identity: string, status: number, contentType: string | null, body: Uint8Array): WireError | WireFailure {
  const selected = operation(identity);
  if (failed(selected)) return selected;
  let parsed: V.ExactJson;
  try {
    parsed = V.parseExact(strictUtf8.decode(body));
    if (parsed.tag !== 'Object') throw new V.SemanticEvidenceError('error_object');
  } catch (cause) { return { kind: 'non_json_failure', operation_identity: identity, status, raw_body: body, cause }; }
  const typeId = adapter.library.values.find(item => item.identity === 'neco.atproto.xrpc#errorBody')?.type_id;
  if (typeId === undefined) return failure(identity, 'errors', new V.SemanticEvidenceError('UnknownType'));
  const codec = selectCodec(identity, 'errors', typeId);
  if ('kind' in codec) return codec;
  const evidence = { type_id: typeId, source_evidence: adapter.origins_for(typeId) };
  let decoded: V.ExactJson;
  try { decoded = codec.decode(V.encodeExact(parsed)); }
  catch (cause) {
    if (!(cause instanceof V.SemanticValueError)) return failure(identity, 'errors', cause);
    return { kind: 'schema_violation', operation_identity: identity, field: pointer(cause.failure.path), condition: cause.failure.condition.tag === 'MissingRequired' ? 'required' : 'type', status, raw_body: body, cause: cause.failure, ...evidence };
  }
  if (decoded.tag !== 'Object') return failure(identity, 'errors', new V.SemanticEvidenceError('error_object'));
  const error = decoded.members.find(member => member.key === 'error')?.value;
  const messageValue = decoded.members.find(member => member.key === 'message')?.value;
  if (error?.tag !== 'String') return failure(identity, 'errors', new V.SemanticEvidenceError('error_string'));
  if (/\s/.test(error.value)) return { kind: 'schema_violation', operation_identity: identity, field: '/error', condition: 'no_whitespace', status, raw_body: body, cause: null, ...evidence };
  if (/[^\x00-\x7f]/.test(error.value)) return { kind: 'schema_violation', operation_identity: identity, field: '/error', condition: 'ascii', status, raw_body: body, cause: null, ...evidence };
  const message = messageValue?.tag === 'String' ? messageValue.value : null;
  if (selected.declared_errors.some(item => item.name === error.value)) return { kind: 'declared_error', operation_identity: identity, error: error.value, message };
  return { kind: 'unknown_error', operation_identity: identity, error: error.value, message, status, raw_body: body };
}
export function normalizeError(value: WireError | WireFailure) {
  if (value.kind === 'failure' || value.kind === 'declared_error') return value;
  const { raw_body, ...fields } = value;
  if ('cause' in fields) {
    const { cause, ...normalized } = fields;
    return { ...normalized, raw_body: bytesToHex(raw_body) };
  }
  return { ...fields, raw_body: bytesToHex(raw_body) };
}
export function decodeOutput(identity: string, contentType: string | null, body: Uint8Array): WireOutput<unknown> | ResponseShape;
export function decodeOutput<K extends keyof lexicon.TypeMap>(identity: string, contentType: string | null, body: Uint8Array, projection: K): WireOutput<lexicon.TypeMap[K]> | ResponseShape;
export function decodeOutput(identity: string, contentType: string | null, body: Uint8Array, projection?: 'json' | keyof lexicon.TypeMap): WireOutput<unknown> | ResponseShape {
  const selected = adapter.operation(identity);
  if (selected === undefined) {
    return { kind: 'schema', operation: identity, path: '', source: new V.SemanticEvidenceError('unknown_operation', identity) };
  }
  const output = selected.output;
  const codecLookup = adapter.codec(output.type_id);
  if (codecLookup.tag !== 'Codec') {
    return { kind: 'schema', operation: identity, path: '', source: new V.SemanticEvidenceError(codecLookup.tag, output.type_id) };
  }
  const codec = codecLookup.codec;
  if (codec.descriptor.kind === 'Unit' || output.encoding === null) {
    if (body.length !== 0) {
      return { kind: 'schema', operation: identity, path: '', source: new V.SemanticEvidenceError('unexpected_body') };
    }
    return { kind: 'output', value: null, exact: null };
  }
  if (codec.descriptor.kind === 'RawBody') {
    if (!contentTypeMatches(output.encoding, contentType)) {
      return { kind: 'content_type', operation: identity, path: '', source: new V.SemanticEvidenceError('content_type_mismatch') };
    }
    return { kind: 'output', value: body, exact: body };
  }
  if (!contentTypeMatches(output.encoding, contentType)) {
    return { kind: 'content_type', operation: identity, path: '', source: new V.SemanticEvidenceError('content_type_mismatch') };
  }
  let text: string;
  try {
    text = strictUtf8.decode(body);
  } catch (error) {
    if (error instanceof TypeError) {
      return { kind: 'utf8', operation: identity, path: '', source: error };
    }
    throw error;
  }
  let exactValue: V.ExactJson;
  try {
    exactValue = V.boundedParseExact(text);
  } catch (error) {
    if (error instanceof V.WireError || error instanceof V.SemanticEvidenceError) {
      return { kind: 'syntax', operation: identity, path: '', source: error };
    }
    throw error;
  }
  if (projection !== undefined && projection !== 'json' && projection !== output.type_id) {
    return { kind: 'schema', operation: identity, path: '', source: new V.SemanticEvidenceError('output_type_mismatch', String(projection)) };
  }
  const targetTypeId = (projection !== undefined && projection !== 'json' ? projection : output.type_id) as keyof lexicon.TypeMap;
  let typedValue: unknown;
  try {
    typedValue = adapter.lexiconRuntime.decode(targetTypeId, exactValue);
  } catch (error) {
    if (error instanceof V.SemanticValueError) {
      return { kind: 'schema', operation: identity, path: pointer(error.failure.path), source: error };
    }
    if (error instanceof V.SemanticEvidenceError || error instanceof V.WireError) {
      return { kind: 'schema', operation: identity, path: '', source: error };
    }
    throw error;
  }
  if (projection !== undefined && projection !== 'json') {
    return { kind: 'output', value: typedValue, exact: exactValue };
  }
  return { kind: 'output', value: V.fromExact(exactValue), exact: exactValue };
}
