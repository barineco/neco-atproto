import { bytesToHex, decodeDrisl, decodeDrislPrefix, decodeFailure, normalizeFailure, type DecodeContext, type DecodeFailure, type DrislValue, type NormalizedJson } from './drisl.js';
import { semanticValues as V } from 'necoherence';
import * as adapter from './adapter.js';
import type * as lexicon from './lexicon.js';

export type SubscribeReposMessage = lexicon.TypeMap['com.atproto.sync.subscribeRepos@/defs/main/message/schema'];

export interface RawStreamFrame {
  readonly kind: 'frame';
  readonly op: number | bigint;
  readonly t: string | null;
  readonly payload: Uint8Array;
}
export type StreamVariant = `#${string}`;
export type StreamMessage =
  | { readonly kind: 'message'; readonly variant: StreamVariant; readonly value: SubscribeReposMessage; readonly originalType?: string }
  | { readonly kind: 'error'; readonly error: string; readonly message: string | null }
  | { readonly kind: 'ignored'; readonly op: number | bigint; readonly t: string | null };
export type MessageFailure =
  | { readonly kind: 'failure'; readonly tag: 'Structural'; readonly failure: DecodeFailure }
  | { readonly kind: 'failure'; readonly tag: 'SchemaFailure'; readonly operation: string; readonly path: string; readonly condition: 'schema_violation'; readonly type_id: string; readonly source_evidence: readonly adapter.Origin[]; readonly failure: V.ValueFailure }
  | { readonly kind: 'failure'; readonly tag: 'CodecFailure'; readonly operation: string; readonly path: ''; readonly condition: 'UnknownSubscription' | 'NonCodec' | 'UnknownType'; readonly failure: unknown };
function structuralFailure(failure: DecodeFailure): MessageFailure {
  return { kind: 'failure', tag: 'Structural', failure };
}
const operation = 'com.atproto.sync.subscribeRepos';
const streamSource = 'src/app/[locale]/specs/event-stream/en.mdx';
const ATPROTO_BYTES_POLICY: V.BytesPolicy = {
  reference: {
    identity: 'atproto-data-model',
    revision: '1',
    content_digest: 'fd9932c6520dec75975131d25ad0d5624c4f8979e035ee15eee9381008c95af2',
  },
  padding_optional: true,
  alphabet: { tag: 'Standard' },
  strict_pad_bits: true,
  wrapper: 'binary',
};
export class NormalizedBytesError extends Error {
  constructor(readonly path: string, readonly cause: V.BytesCodecFailure) {
    super(cause.message);
  }
}
function escapePointerPart(part: string | number | bigint): string {
  return String(part).replace(/~/g, '~0').replace(/\//g, '~1');
}
function safeInteger(value: bigint): number | bigint {
  return value >= BigInt(Number.MIN_SAFE_INTEGER) && value <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(value) : value;
}
export function decodeFrame(bytes: Uint8Array): RawStreamFrame | DecodeFailure {
  const context: DecodeContext = { operation, phase: 'frame_header', profile: 'drisl' };
  const header = decodeDrislPrefix(bytes, 0, bytes.length, context);
  if (header.kind === 'failure') return header;
  if (header.value.kind !== 'map') return decodeFailure(context, 'invalid_frame_header', null, streamSource, [52, 57]);
  const op = header.value.value.get('op');
  const t = header.value.value.get('t');
  if (op?.kind !== 'integer' || (t !== undefined && t.kind !== 'string')) return decodeFailure(context, 'invalid_frame_header', null, streamSource, [52, 57]);
  if (op.value === 1n && t === undefined) return decodeFailure(context, 'missing_type', null, streamSource, [57, 57]);
  const payloadContext: DecodeContext = { operation, phase: 'frame_payload', profile: 'drisl' };
  const payload = decodeDrislPrefix(bytes, header.end, bytes.length, payloadContext);
  if (payload.kind === 'failure') return payload;
  if (payload.end !== bytes.length) return decodeFailure(payloadContext, 'trailing_bytes', payload.end, streamSource, [50, 59]);
  return { kind: 'frame', op: safeInteger(op.value), t: t?.kind === 'string' ? t.value : null, payload: bytes.subarray(header.end) };
}
function baseEncode(bytes: Uint8Array, alphabet: string, bits: number): string {
  let accumulator = 0;
  let available = 0;
  let result = '';
  for (const byte of bytes) {
    accumulator = (accumulator << 8) | byte;
    available += 8;
    while (available >= bits) {
      available -= bits;
      result += alphabet[(accumulator >>> available) & ((1 << bits) - 1)];
    }
    accumulator &= (1 << available) - 1;
  }
  if (available !== 0) result += alphabet[(accumulator << (bits - available)) & ((1 << bits) - 1)];
  return result;
}
export interface AtDataModelValue { readonly kind: 'model'; readonly value: NormalizedJson }
export function toAtDataModel(value: DrislValue): AtDataModelValue | DecodeFailure {
  const context = { operation, phase: 'message' } as const;
  const fail = (condition: string, lines: readonly [number, number]) => decodeFailure(context, condition, null, 'src/app/[locale]/specs/data-model/en.mdx', lines);
  const output: { value: NormalizedJson } = { value: null };
  type Work = { value: DrislValue; assign: (value: NormalizedJson) => void };
  const pending: Work[] = [{ value, assign: item => { output.value = item; } }];
  while (pending.length !== 0) {
    const item = pending.pop()!;
    const node = item.value;
    switch (node.kind) {
      case 'null': item.assign(null); break;
      case 'boolean': case 'string': item.assign(node.value); break;
      case 'integer':
        if (node.value < -(1n << 63n) || node.value >= 1n << 63n) return fail('integer_range', [35, 46]);
        item.assign(safeInteger(node.value));
        break;
      case 'float': return fail('float_not_allowed', [60, 66]);
      case 'bytes': item.assign({ $bytes: V.base64Encode(node.value, ATPROTO_BYTES_POLICY) }); break;
      case 'link':
        if (node.value.length !== 36 || node.value[0] !== 1 || (node.value[1] !== 0x71 && node.value[1] !== 0x55) || node.value[2] !== 0x12 || node.value[3] !== 0x20) return fail('cid_profile', [134, 145]);
        item.assign({ $link: 'b' + baseEncode(node.value, 'abcdefghijklmnopqrstuvwxyz234567', 5) });
        break;
      case 'list': {
        const array: NormalizedJson[] = new Array(node.value.length);
        item.assign(array);
        for (let index = node.value.length - 1; index >= 0; index--) pending.push({ value: node.value[index], assign: child => { array[index] = child; } });
        break;
      }
      case 'map': {
        const object: { [key: string]: NormalizedJson } = Object.create(null);
        item.assign(object);
        const entries = Array.from(node.value.entries());
        for (let index = entries.length - 1; index >= 0; index--) {
          const [key, child] = entries[index];
          object[key] = null;
          pending.push({ value: child, assign: result => { object[key] = result; } });
        }
        break;
      }
    }
  }
  return { kind: 'model', value: output.value };
}
export function decodeMessage(frame: RawStreamFrame): StreamMessage | MessageFailure {
  const message = frame.op === 1 || frame.op === 1n;
  if (!message && frame.op !== -1 && frame.op !== -1n) return { kind: 'ignored', op: frame.op, t: frame.t };
  const subscription = adapter.subscription(operation);
  const selected = subscription === undefined ? null : adapter.codec(subscription.message.type_id);
  if (message) {
    if (subscription === undefined || selected === null) return { kind: 'failure', tag: 'CodecFailure', operation, path: '', condition: 'UnknownSubscription', failure: operation };
    if (selected.tag !== 'Codec') return { kind: 'failure', tag: 'CodecFailure', operation, path: '', condition: selected.tag, failure: selected };
    if (frame.t === null || !selected.codec.descriptor.wire_tags.includes(operation + frame.t)) return { kind: 'ignored', op: frame.op, t: frame.t };
  }
  const context: DecodeContext = { operation, phase: 'message', profile: 'drisl' };
  const payload = decodeDrisl(frame.payload, context);
  if (payload.kind === 'failure') return structuralFailure(payload);
  const converted = toAtDataModel(payload);
  if (converted.kind === 'failure') return structuralFailure(converted);
  if (payload.kind !== 'map') return structuralFailure(decodeFailure(context, 'invalid_payload', null, streamSource, [61, 68]));
  if (frame.op === -1 || frame.op === -1n) {
    const error = payload.value.get('error');
    const message = payload.value.get('message');
    if (error?.kind !== 'string' || (message !== undefined && message.kind !== 'string')) return structuralFailure(decodeFailure(context, 'invalid_error', null, streamSource, [61, 64]));
    return { kind: 'error', error: error.value, message: message?.kind === 'string' ? message.value : null };
  }
  if (subscription === undefined || selected === null) return { kind: 'failure', tag: 'CodecFailure', operation, path: '', condition: 'UnknownSubscription', failure: operation };
  if (selected.tag !== 'Codec') return { kind: 'failure', tag: 'CodecFailure', operation, path: '', condition: selected.tag, failure: selected };
  const record = converted.value as { readonly [key: string]: NormalizedJson };
  const hasType = Object.prototype.hasOwnProperty.call(record, '$type');
  let originalType: string | undefined;
  if (hasType) {
    const rawType = record['$type'];
    if (typeof rawType !== 'string') {
      const typeRef = adapter.lexiconRuntime.checked.signatures.refs.get(subscription.message.type_id)!;
      const condition: V.ValueCondition = rawType === null ? { tag: 'NullNotAllowed' } : { tag: 'WrongValueKind', value: 'string' };
      const valueFailure = V.valueFailure(typeRef, ['$type'], condition, { tag: 'Present', value: V.toExact(rawType) }, []);
      return {
        kind: 'failure',
        tag: 'SchemaFailure',
        operation,
        path: '/$type',
        condition: 'schema_violation',
        type_id: subscription.message.type_id,
        source_evidence: adapter.origins_for(subscription.message.type_id),
        failure: valueFailure,
      };
    }
    originalType = rawType;
  }
  const tagged: { [key: string]: NormalizedJson } = Object.create(null);
  for (const [key, entry] of Object.entries(record)) tagged[key] = entry;
  tagged['$type'] = operation + frame.t;
  let typed: SubscribeReposMessage;
  try {
    typed = adapter.lexiconRuntime.decode(
      subscription.message.type_id as 'com.atproto.sync.subscribeRepos@/defs/main/message/schema',
      V.toExact(tagged),
    );
  } catch (error) {
    if (!(error instanceof V.SemanticValueError)) throw error;
    const path = error.failure.path.map(part => '/' + String(part).replace(/~/g, '~0').replace(/\//g, '~1')).join('');
    return { kind: 'failure', tag: 'SchemaFailure', operation, path, condition: 'schema_violation', type_id: subscription.message.type_id, source_evidence: adapter.origins_for(subscription.message.type_id), failure: error.failure };
  }
  return originalType === undefined
    ? { kind: 'message', variant: frame.t as StreamVariant, value: typed }
    : { kind: 'message', variant: frame.t as StreamVariant, value: typed, originalType };
}
export function exactToNormalized(node: V.ExactJson, isRoot: boolean, originalType: string | undefined, path = ''): NormalizedJson {
  switch (node.tag) {
    case 'Null': return null;
    case 'Bool': return node.value;
    case 'Integer': return safeInteger(BigInt(node.value));
    case 'Decimal': return Number(node.text);
    case 'String': return node.value;
    case 'Array': return node.items.map((item, index) => exactToNormalized(item, false, undefined, `${path}/${index}`));
    case 'Object': {
      if (!isRoot && node.members.length === 1 && node.members[0].key === '$bytes' && node.members[0].value.tag === 'String') {
        const bytesObject: { [key: string]: NormalizedJson } = Object.create(null);
        let decoded: Uint8Array;
        try {
          decoded = V.base64DecodeChecked(node.members[0].value.value, ATPROTO_BYTES_POLICY);
        } catch (error) {
          if (error instanceof V.BytesCodecFailure) {
            throw new NormalizedBytesError(`${path}/$bytes`, error);
          }
          throw error;
        }
        bytesObject['$bytes'] = V.base64Encode(decoded, ATPROTO_BYTES_POLICY);
        return bytesObject;
      }
      const object: { [key: string]: NormalizedJson } = Object.create(null);
      for (const member of node.members) {
        if (isRoot && member.key === '$type') continue;
        object[member.key] = exactToNormalized(member.value, false, undefined, `${path}/${escapePointerPart(member.key)}`);
      }
      if (isRoot && originalType !== undefined) object['$type'] = originalType;
      return object;
    }
  }
}
export function normalizeFrame(value: RawStreamFrame | DecodeFailure): NormalizedJson {
  if (value.kind === 'failure') return normalizeFailure(value);
  return { kind: 'frame', op: value.op, t: value.t, payload: bytesToHex(value.payload) };
}
export function normalizeMessage(value: StreamMessage | MessageFailure): NormalizedJson {
  if (value.kind === 'failure') {
    if (value.tag === 'Structural') return normalizeFailure(value.failure);
    return { kind: 'failure', operation, phase: 'message', condition: value.condition, offset: null, path: value.path };
  }
  switch (value.kind) {
    case 'message': {
      const subscription = adapter.subscription(operation);
      const selected = subscription === undefined ? null : adapter.codec(subscription.message.type_id);
      if (subscription === undefined || selected === null) {
        return { kind: 'failure', operation, phase: 'message', condition: 'UnknownSubscription', offset: null, path: '' };
      }
      if (selected.tag !== 'Codec') {
        return { kind: 'failure', operation, phase: 'message', condition: selected.tag, offset: null, path: '' };
      }
      try {
        const encoded = adapter.lexiconRuntime.encode(
          subscription.message.type_id as 'com.atproto.sync.subscribeRepos@/defs/main/message/schema',
          value.value,
        );
        return { kind: 'message', variant: value.variant, value: exactToNormalized(encoded, true, value.originalType) };
      } catch (error) {
        if (error instanceof V.SemanticValueError) {
          const path = error.failure.path.map(part => '/' + escapePointerPart(part)).join('');
          return { kind: 'failure', operation, phase: 'message', condition: 'schema_violation', offset: null, path };
        }
        if (error instanceof V.SemanticEvidenceError) {
          return { kind: 'failure', operation, phase: 'message', condition: error.condition, offset: null, path: error.path };
        }
        if (error instanceof V.WireError) {
          return { kind: 'failure', operation, phase: 'message', condition: error.failure.tag, offset: null, path: error.failure.path };
        }
        if (error instanceof NormalizedBytesError) {
          return { kind: 'failure', operation, phase: 'message', condition: error.cause.condition.tag, offset: null, path: error.path };
        }
        if (error instanceof V.BytesCodecFailure) {
          return { kind: 'failure', operation, phase: 'message', condition: error.condition.tag, offset: null, path: '' };
        }
        throw error;
      }
    }
    case 'error': return { kind: 'error', error: value.error, message: value.message };
    case 'ignored': return { kind: 'ignored', op: value.op, t: value.t };
  }
}
