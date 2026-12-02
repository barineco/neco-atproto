export type DecodeOperation = 'com.atproto.sync.getRepo' | 'com.atproto.sync.subscribeRepos';
export interface SourceEvidence {
  readonly repository: string;
  readonly revision: string;
  readonly path: string;
  readonly lines: readonly [number, number];
}
export interface DecodeFailure {
  readonly kind: 'failure';
  readonly operation: DecodeOperation;
  readonly phase: string;
  readonly condition: string;
  readonly offset: number | null;
  readonly sourceEvidence: readonly SourceEvidence[];
}
export type DrislValue =
  | { readonly kind: 'null'; readonly offset: number }
  | { readonly kind: 'boolean'; readonly value: boolean; readonly offset: number }
  | { readonly kind: 'integer'; readonly value: bigint; readonly offset: number }
  | { readonly kind: 'float'; readonly value: number; readonly offset: number }
  | { readonly kind: 'string'; readonly value: string; readonly offset: number }
  | { readonly kind: 'bytes' | 'link'; readonly value: Uint8Array; readonly offset: number }
  | { readonly kind: 'list'; readonly value: readonly DrislValue[]; readonly offset: number }
  | { readonly kind: 'map'; readonly value: ReadonlyMap<string, DrislValue>; readonly offset: number };
export interface DecodeContext {
  readonly operation: DecodeOperation;
  readonly phase: string;
  readonly profile: 'drisl' | 'dag-cbor';
}
export interface DrislItem {
  readonly kind: 'item';
  readonly value: DrislValue;
  readonly end: number;
}
const dagSource = 'specs/codecs/dag-cbor/spec.md';
const drislSource = 'drisl.md';
export function decodeFailure(context: Pick<DecodeContext, 'operation' | 'phase'>, condition: string, offset: number | null, source: string = dagSource, lines: readonly [number, number] = [49, 66]): DecodeFailure {
  const [repository, revision] = source.startsWith('src/app/')
    ? ['bluesky-social/atproto-website', 'ad5b0c7e299ac5f749f656d02f5a3e66895e6e15']
    : source === drislSource
      ? ['dasl.ing/dasl.ing', '74f3673af6fcee7610a23c6741523ca5a467a958']
      : ['ipld/ipld', 'ed4042af4548aa925fa2831a4cf608029a6f8673'];
  return { kind: 'failure', operation: context.operation, phase: context.phase, condition, offset, sourceEvidence: [{ repository, revision, path: source, lines }] };
}
export function bytesToHex(bytes: Uint8Array): string {
  let result = '';
  for (const byte of bytes) result += byte.toString(16).padStart(2, '0');
  return result;
}
export interface VarintValue { readonly kind: 'varint'; readonly value: bigint; readonly end: number }
export function readUnsignedVarint(bytes: Uint8Array, start: number, end: number, context: Pick<DecodeContext, 'operation' | 'phase'>): VarintValue | DecodeFailure {
  let value = 0n;
  for (let position = start; position < end; position++) {
    const byte = bytes[position];
    value |= BigInt(byte & 127) << BigInt((position - start) * 7);
    if ((byte & 128) === 0) return { kind: 'varint', value, end: position + 1 };
  }
  return decodeFailure(context, 'truncated_varint', start, 'specs/transport/car/carv1/index.md', [54, 56]);
}
export interface CidBytes { readonly kind: 'cid'; readonly bytes: Uint8Array; readonly end: number }
export function readCid(bytes: Uint8Array, start: number, end: number, context: Pick<DecodeContext, 'operation' | 'phase'>): CidBytes | DecodeFailure {
  const fail = (condition: string, offset: number) => decodeFailure(context, condition, offset, 'specs/transport/car/carv1/index.md', [94, 116]);
  if (start >= end) return fail('truncated_cid', start);
  if (bytes[start] === 0x12 && start + 1 < end && bytes[start + 1] === 0x20) {
    if (end - start < 34) return fail('truncated_cid', start);
    return { kind: 'cid', bytes: bytes.subarray(start, start + 34), end: start + 34 };
  }
  let position = start;
  for (let field = 0; field < 4; field++) {
    const decoded = readUnsignedVarint(bytes, position, end, context);
    if (decoded.kind === 'failure') return fail('truncated_cid', start);
    if (field === 0 && decoded.value !== 1n) return fail('invalid_cid_version', start);
    position = decoded.end;
    if (field === 3) {
      if (decoded.value > BigInt(end - position)) return fail('truncated_cid', start);
      const cidEnd = position + Number(decoded.value);
      return { kind: 'cid', bytes: bytes.subarray(start, cidEnd), end: cidEnd };
    }
  }
  return fail('truncated_cid', start);
}
type Container =
  | { kind: 'list'; offset: number; remaining: bigint; value: DrislValue[] }
  | { kind: 'map'; offset: number; remaining: bigint; value: Map<string, DrislValue>; key: string | null; previous: Uint8Array | null };
function compareKeys(left: Uint8Array, right: Uint8Array): number {
  if (left.length !== right.length) return left.length - right.length;
  for (let i = 0; i < left.length; i++) if (left[i] !== right[i]) return left[i] - right[i];
  return 0;
}
export function decodeDrislPrefix(bytes: Uint8Array, start: number, end: number, context: DecodeContext): DrislItem | DecodeFailure {
  let position = start;
  const containers: Container[] = [];
  const textDecoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
  const fail = (condition: string, offset: number) => decodeFailure(context, condition, offset);
  function argument(minor: number, offset: number): bigint | DecodeFailure {
    if (minor < 24) return BigInt(minor);
    if (minor === 31) return fail('indefinite_length', offset);
    if (minor > 27) return decodeFailure(context, 'invalid_cbor_argument', offset, dagSource, [21, 23]);
    const count = 1 << (minor - 24);
    if (end - position < count) return fail('truncated_cbor', offset);
    let value = 0n;
    for (let index = 0; index < count; index++) value = (value << 8n) | BigInt(bytes[position++]);
    const minimum = minor === 24 ? 24n : 1n << BigInt((count / 2) * 8);
    if (value < minimum) return fail('non_minimal', offset);
    return value;
  }
  function text(minor: number, offset: number): { value: string; raw: Uint8Array } | DecodeFailure {
    const length = argument(minor, offset);
    if (typeof length !== 'bigint') return length;
    if (length > BigInt(end - position)) return fail('truncated_cbor', offset);
    const raw = bytes.subarray(position, position + Number(length));
    position += Number(length);
    try { return { value: textDecoder.decode(raw), raw }; }
    catch { return fail('invalid_utf8', offset); }
  }
  for (;;) {
    const parent = containers[containers.length - 1];
    if (parent?.kind === 'map' && parent.key === null) {
      const keyOffset = position;
      if (position >= end) return fail('truncated_cbor', position);
      const token = bytes[position++];
      if (token >> 5 !== 3) return fail('invalid_map_key', keyOffset);
      const key = text(token & 31, keyOffset);
      if ('kind' in key) return key;
      if (parent.value.has(key.value)) return fail('duplicate_map_key', keyOffset);
      if (parent.previous !== null && compareKeys(parent.previous, key.raw) >= 0) return fail('map_key_order', keyOffset);
      parent.key = key.value;
      parent.previous = key.raw;
    }
    const offset = position;
    if (position >= end) return fail('truncated_cbor', position);
    const token = bytes[position++];
    const major = token >> 5;
    const minor = token & 31;
    if (minor >= 28 && minor <= 30) return decodeFailure(context, 'invalid_cbor_argument', offset, dagSource, [21, 23]);
    let value: DrislValue;
    if (major === 7) {
      if (minor === 20 || minor === 21) value = { kind: 'boolean', value: minor === 21, offset };
      else if (minor === 22) value = { kind: 'null', offset };
      else if (minor === 25 || minor === 26) return fail('invalid_float_width', offset);
      else if (minor === 27) {
        if (end - position < 8) return fail('truncated_cbor', offset);
        const number = new DataView(bytes.buffer, bytes.byteOffset + position, 8).getFloat64(0, false);
        position += 8;
        if (!Number.isFinite(number)) return fail('non_finite_float', offset);
        if (context.profile === 'drisl' && Object.is(number, -0)) return decodeFailure(context, 'negative_zero', offset, drislSource, [18, 20]);
        value = { kind: 'float', value: number, offset };
      } else return fail(minor === 31 ? 'indefinite_length' : 'invalid_simple', offset);
    } else if (major === 3) {
      const decoded = text(minor, offset);
      if ('kind' in decoded) return decoded;
      value = { kind: 'string', value: decoded.value, offset };
    } else {
      const decoded = argument(minor, offset);
      if (typeof decoded !== 'bigint') return decoded;
      if (major === 0 || major === 1) value = { kind: 'integer', value: major === 0 ? decoded : -1n - decoded, offset };
      else if (major === 2) {
        if (decoded > BigInt(end - position)) return fail('truncated_cbor', offset);
        const data = bytes.subarray(position, position + Number(decoded));
        position += Number(decoded);
        value = { kind: 'bytes', value: data, offset };
      } else if (major === 4 || major === 5) {
        if (decoded !== 0n) {
          containers.push(major === 4 ? { kind: 'list', offset, remaining: decoded, value: [] } : { kind: 'map', offset, remaining: decoded, value: new Map(), key: null, previous: null });
          continue;
        }
        value = major === 4 ? { kind: 'list', value: [], offset } : { kind: 'map', value: new Map(), offset };
      } else {
        if (decoded !== 42n) return fail('invalid_tag', offset);
        if (position >= end) return fail('truncated_cbor', offset);
        const linkToken = bytes[position++];
        if (linkToken >> 5 !== 2) return fail('invalid_cid', offset);
        const length = argument(linkToken & 31, position - 1);
        if (typeof length !== 'bigint') return length;
        if (length > BigInt(end - position)) return fail('truncated_cbor', offset);
        const linkEnd = position + Number(length);
        if (length < 2n || bytes[position] !== 0) return fail('invalid_cid', offset);
        const cid = readCid(bytes, position + 1, linkEnd, context);
        if (cid.kind === 'failure') return { ...cid, offset };
        if (cid.end !== linkEnd) return fail('invalid_cid', offset);
        position = linkEnd;
        value = { kind: 'link', value: cid.bytes, offset };
      }
    }
    for (;;) {
      const container = containers[containers.length - 1];
      if (container === undefined) return { kind: 'item', value, end: position };
      if (container.kind === 'list') container.value.push(value);
      else { container.value.set(container.key!, value); container.key = null; }
      container.remaining--;
      if (container.remaining !== 0n) break;
      containers.pop();
      value = container.kind === 'list' ? { kind: 'list', value: container.value, offset: container.offset } : { kind: 'map', value: container.value, offset: container.offset };
    }
  }
}
export function decodeDrisl(bytes: Uint8Array, context: DecodeContext = { operation: 'com.atproto.sync.subscribeRepos', phase: 'message', profile: 'drisl' }): DrislValue | DecodeFailure {
  const decoded = decodeDrislPrefix(bytes, 0, bytes.length, context);
  if (decoded.kind === 'failure') return decoded;
  if (decoded.end !== bytes.length) return decodeFailure(context, 'trailing_bytes', decoded.end);
  return decoded.value;
}
export type NormalizedJson = null | boolean | number | bigint | string | readonly NormalizedJson[] | { readonly [key: string]: NormalizedJson };
export function normalizedJsonString(value: NormalizedJson): string {
  type Token = { kind: 'value'; value: NormalizedJson } | { kind: 'text'; value: string };
  const pending: Token[] = [{ kind: 'value', value }];
  const output: string[] = [];
  while (pending.length !== 0) {
    const token = pending.pop()!;
    if (token.kind === 'text') { output.push(token.value); continue; }
    const item = token.value;
    if (typeof item === 'bigint') { output.push(item.toString()); continue; }
    if (item === null || typeof item !== 'object') { output.push(JSON.stringify(item)); continue; }
    if (Array.isArray(item)) {
      output.push('[');
      pending.push({ kind: 'text', value: ']' });
      for (let index = item.length - 1; index >= 0; index--) {
        pending.push({ kind: 'value', value: item[index] });
        if (index !== 0) pending.push({ kind: 'text', value: ',' });
      }
    } else {
      output.push('{');
      pending.push({ kind: 'text', value: '}' });
      const entries = Object.entries(item);
      for (let index = entries.length - 1; index >= 0; index--) {
        const [key, child] = entries[index];
        pending.push({ kind: 'value', value: child });
        pending.push({ kind: 'text', value: JSON.stringify(key) + ':' });
        if (index !== 0) pending.push({ kind: 'text', value: ',' });
      }
    }
  }
  return output.join('');
}
export function normalizeFailure(failure: DecodeFailure): NormalizedJson {
  return { kind: failure.kind, operation: failure.operation, phase: failure.phase, condition: failure.condition, offset: failure.offset };
}
