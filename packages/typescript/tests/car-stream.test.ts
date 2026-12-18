import { existsSync, readFileSync } from 'node:fs';
import { describe, expect, test } from 'vitest';
import { bytesToHex, decodeCar, decodeDrisl, decodeFrame, decodeMessage, normalizeCar, normalizeFrame, normalizeMessage, normalizedJsonString, toAtDataModel, type DecodeFailure, type MessageFailure, type RawStreamFrame } from '../dist/lib.js';

const utf8 = new TextEncoder();
const cid = Uint8Array.from([1, 0x71, 0x12, 0x20, ...new Array(32).fill(0)]);
const cidv0 = cid.subarray(2);
const limits = { max_bytes: 10000, max_blocks: 10, max_block_bytes: 1000 };
function join(...parts: Uint8Array[]): Uint8Array {
  const output = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
  let offset = 0;
  for (const part of parts) { output.set(part, offset); offset += part.length; }
  return output;
}
function argument(major: number, integer: bigint): Uint8Array {
  if (integer < 24n) return Uint8Array.of((major << 5) | Number(integer));
  const count = integer <= 255n ? 1 : integer <= 65535n ? 2 : integer <= 4294967295n ? 4 : 8;
  const output = new Uint8Array(count + 1);
  output[0] = (major << 5) | (count === 1 ? 24 : count === 2 ? 25 : count === 4 ? 26 : 27);
  for (let index = count; index > 0; index--) { output[index] = Number(integer & 255n); integer >>= 8n; }
  return output;
}
function cbor(value: unknown): Uint8Array {
  if (value === null) return Uint8Array.of(0xf6);
  if (typeof value === 'boolean') return Uint8Array.of(value ? 0xf5 : 0xf4);
  if (typeof value === 'number' || typeof value === 'bigint') {
    const integer = BigInt(value);
    return argument(integer < 0n ? 1 : 0, integer < 0n ? -1n - integer : integer);
  }
  if (typeof value === 'string') {
    const bytes = utf8.encode(value);
    return join(argument(3, BigInt(bytes.length)), bytes);
  }
  if (value instanceof Uint8Array) return join(argument(2, BigInt(value.length)), value);
  if (Array.isArray(value)) return join(argument(4, BigInt(value.length)), ...value.map(cbor));
  if (typeof value === 'object' && value !== null) {
    const entries = Object.entries(value).sort(([left], [right]) => {
      const a = utf8.encode(left); const b = utf8.encode(right);
      if (a.length !== b.length) return a.length - b.length;
      for (let index = 0; index < a.length; index++) if (a[index] !== b[index]) return a[index] - b[index];
      return 0;
    });
    return join(argument(5, BigInt(entries.length)), ...entries.flatMap(([key, child]) => [cbor(key), cbor(child)]));
  }
  throw new Error('Unsupported test value');
}
function link(value: Uint8Array): Uint8Array { return join(Uint8Array.of(0xd8, 0x2a), cbor(join(Uint8Array.of(0), value))); }
function varint(value: number): Uint8Array {
  const bytes: number[] = [];
  do { const byte = value % 128; value = Math.floor(value / 128); bytes.push(byte | (value > 0 ? 128 : 0)); } while (value > 0);
  return Uint8Array.from(bytes);
}
function header(roots: Uint8Array[] = [cid]): Uint8Array {
  return join(Uint8Array.of(0xa2), cbor('roots'), argument(4, BigInt(roots.length)), ...roots.map(link), cbor('version'), cbor(1));
}
function car(data = Uint8Array.of(0xff), root = cid, blockCid = cid): Uint8Array {
  const h = header([root]); const block = join(blockCid, data);
  return join(varint(h.length), h, varint(block.length), block);
}
function frame(op: number | bigint, t: string | null, payload: Uint8Array): RawStreamFrame {
  const decoded = decodeFrame(join(cbor(t === null ? { op } : { op, t }), payload));
  if (decoded.kind === 'failure') throw new Error(normalizedJsonString(normalizeFrame(decoded)));
  return decoded;
}
function failure(actual: unknown, phase: string, condition: string, offset: number | null): void {
  const decoded = (actual as MessageFailure).tag === 'Structural' ? (actual as Extract<MessageFailure, { tag: 'Structural' }>).failure : actual as DecodeFailure;
  expect(decoded).toMatchObject({ kind: 'failure', phase, condition, offset });
}

describe('CAR section boundaries and resource limits', () => {
  test('preserves root order, duplicate blocks and opaque data', () => {
    const h = header([cid, cidv0]);
    const block = join(varint(cid.length + 2), cid, Uint8Array.of(0xff, 0x00));
    const input = join(varint(h.length), h, block, block);
    expect(normalizeCar(decodeCar(input, limits))).toEqual({ kind: 'car', version: 1, roots: [bytesToHex(cid), bytesToHex(cidv0)], blocks: [
      { offset: h.length + 1, length: block.length, cid: bytesToHex(cid), data: 'ff00' },
      { offset: h.length + 1 + block.length, length: block.length, cid: bytesToHex(cid), data: 'ff00' },
    ] });
  });
  test('accepts exact bounds and measures only opaque block bytes', () => {
    const input = car(Uint8Array.of(0x00, 0xff));
    expect(decodeCar(input, { max_bytes: input.length, max_blocks: 1, max_block_bytes: 2 }).kind).toBe('car');
    failure(decodeCar(input, { ...limits, max_bytes: input.length - 1 }), 'limits', 'max_bytes', null);
    failure(decodeCar(input, { ...limits, max_blocks: 0 }), 'limits', 'max_blocks', null);
    failure(decodeCar(input, { ...limits, max_block_bytes: 1 }), 'limits', 'max_block_bytes', null);
  });
  test('reports header, varint, section and CID truncation at their boundaries', () => {
    failure(decodeCar(Uint8Array.of(0x80), limits), 'car_header_varint', 'truncated_varint', 0);
    failure(decodeCar(Uint8Array.of(0x02, 0xa0), limits), 'car_header', 'truncated_header', 1);
    const h = header(); const prefix = join(varint(h.length), h);
    failure(decodeCar(join(prefix, Uint8Array.of(0x80)), limits), 'car_section_varint', 'truncated_varint', prefix.length);
    failure(decodeCar(join(prefix, Uint8Array.of(4, 1)), { ...limits, max_blocks: 0 }), 'car_section', 'truncated_section', prefix.length);
    failure(decodeCar(join(prefix, Uint8Array.of(1, 1)), limits), 'car_cid', 'truncated_cid', prefix.length + 1);
  });
  test('rejects a CID root crossing its tagged byte string', () => {
    const h = join(Uint8Array.of(0xa2), cbor('roots'), Uint8Array.of(0x81, 0xd8, 0x2a), cbor(join(Uint8Array.of(0), cid.subarray(0, 5))), cbor('version'), cbor(1));
    failure(decodeCar(join(varint(h.length), h), limits), 'car_header', 'truncated_cid', 9);
  });
  test('requires nonempty roots and distinguishes shape from version', () => {
    const h = header([]);
    failure(decodeCar(join(varint(h.length), h), limits), 'car_header', 'invalid_roots', null);
    const missing = cbor({ version: 1 });
    failure(decodeCar(join(varint(missing.length), missing), limits), 'car_header', 'invalid_header', null);
    const invalid = join(Uint8Array.of(0xa2), cbor('roots'), Uint8Array.of(0x81), link(cid), cbor('version'), cbor(2));
    failure(decodeCar(join(varint(invalid.length), invalid), limits), 'car_header', 'invalid_version', null);
  });
  test('supports CIDv0 sections and does not require root presence', () => {
    const value = decodeCar(car(Uint8Array.of(0xff), cid, cidv0), limits);
    expect(normalizeCar(value)).toMatchObject({ roots: [bytesToHex(cid)], blocks: [{ cid: bytesToHex(cidv0), data: 'ff' }] });
  });
  test('unsigned LEB128 has no additional minimality or uint64 constraint', () => {
    const h = header();
    const redundant = join(Uint8Array.of(h.length | 128, 0), h);
    expect(decodeCar(redundant, limits).kind).toBe('car');
    failure(decodeCar(Uint8Array.from([...new Array(12).fill(0xff), 0x01]), limits), 'car_header', 'truncated_header', 13);
  });
});

describe('strict DRISL encoding and frame fields', () => {
  test.each([
    [[0x18, 0x01], 'non_minimal', 0],
    [[0x5f, 0xff], 'indefinite_length', 0],
    [[0xa1, 0x01, 0x01], 'invalid_map_key', 1],
    [[0xa2, 0x61, 0x62, 0, 0x61, 0x61, 0], 'map_key_order', 4],
    [[0xa2, 0x61, 0x61, 0, 0x61, 0x61, 0], 'duplicate_map_key', 4],
    [[0xa3, 0x61, 0x61, 0, 0x61, 0x62, 0, 0x61, 0x61, 0], 'duplicate_map_key', 7],
    [[0xc1, 0], 'invalid_tag', 0],
    [[0x61, 0xff], 'invalid_utf8', 0],
    [[0xf7], 'invalid_simple', 0],
    [[0xf9, 0x3c, 0], 'invalid_float_width', 0],
    [[0xfb, 0x7f, 0xf0, 0, 0, 0, 0, 0, 0], 'non_finite_float', 0],
    [[0xfb, 0x80, 0, 0, 0, 0, 0, 0, 0], 'negative_zero', 0],
    [[0x1c], 'invalid_cbor_argument', 0],
    [[0x7d], 'invalid_cbor_argument', 0],
    [[0xfe], 'invalid_cbor_argument', 0],
    [[0x82, 0], 'truncated_cbor', 2],
    [[0xa1, 0x61, 0x61], 'truncated_cbor', 3],
  ] as const)('rejects invalid bytes %j', (bytes, condition, offset) => {
    failure(decodeDrisl(Uint8Array.from(bytes)), 'message', condition, offset);
  });
  test('rejects missing op, missing type and nonstring type before payload syntax', () => {
    failure(decodeFrame(cbor({ t: '#commit' })), 'frame_header', 'invalid_frame_header', null);
    failure(decodeFrame(cbor({ op: 1 })), 'frame_header', 'missing_type', null);
    failure(decodeFrame(cbor({ op: 1, t: null })), 'frame_header', 'invalid_frame_header', null);
  });
  test('requires exactly two objects with absolute payload syntax offsets', () => {
    const h = cbor({ op: 1, t: '#info' });
    failure(decodeFrame(h), 'frame_payload', 'truncated_cbor', h.length);
    failure(decodeFrame(join(h, Uint8Array.of(0x18))), 'frame_payload', 'truncated_cbor', h.length);
    failure(decodeFrame(join(h, cbor({}), Uint8Array.of(0))), 'frame_payload', 'trailing_bytes', h.length + 1);
    expect(normalizeFrame(frame(1, '#info', cbor({ name: 'OutdatedCursor' })))).toMatchObject({ kind: 'frame', op: 1, t: '#info' });
  });
  test('preserves UTF-8 BOM characters and dangerous object keys as data', () => {
    const payload = cbor(Object.fromEntries([['__proto__', 'safe'], ['a', '\ufeffok'], ['name', 'FutureInfo']]));
    const result = decodeMessage(frame(1, '#info', payload));
    expect(normalizedJsonString(normalizeMessage(result))).toContain('"__proto__":"safe"');
    expect(normalizedJsonString(normalizeMessage(result))).toContain('"a":"\ufeffok"');
  });
});

describe('stream dispatch and AT data model', () => {
  test('converts bytes and blessed CID links to AT JSON', () => {
    const payload = join(Uint8Array.of(0xa4), cbor('blob'), cbor(Uint8Array.of(0xfb, 0xff, 0x00)), cbor('link'), link(cid), cbor('name'), cbor('FutureInfo'), cbor('short'), cbor(Uint8Array.of(0xff, 0x00)));
    const decoded = decodeMessage(frame(1, '#info', payload));
    expect(decoded.kind).toBe('message');
    if (decoded.kind === 'message') {
      expect(decoded.value.branch).toBe('com.atproto.sync.subscribeRepos#info');
      if (decoded.value.branch === 'com.atproto.sync.subscribeRepos#info') {
        expect(decoded.value.value.name).toBe('FutureInfo');
      }
    }
    expect(normalizeMessage(decoded)).toEqual({ kind: 'message', variant: '#info', value: {
      blob: { $bytes: '+/8A' }, link: { $link: 'bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' }, name: 'FutureInfo', short: { $bytes: '/wA' },
    } });
  });
  test('restores original $type when present and omits when absent', () => {
    const tagged = decodeMessage(frame(1, '#info', cbor({ $type: 'custom.original#tag', name: 'FutureInfo' })));
    expect(normalizeMessage(tagged)).toEqual({ kind: 'message', variant: '#info', value: { $type: 'custom.original#tag', name: 'FutureInfo' } });
  });
  test('preserves signed64 integers without floating-point rounding', () => {
    const payload = cbor({ name: 'FutureInfo', low: -(1n << 63n), high: (1n << 63n) - 1n });
    const normalized = normalizeMessage(decodeMessage(frame(1, '#info', payload)));
    expect(normalized).toEqual({ kind: 'message', variant: '#info', value: { name: 'FutureInfo', low: -(1n << 63n), high: (1n << 63n) - 1n } });
    expect(normalizedJsonString(normalized)).toContain('9223372036854775807');
    expect(normalizedJsonString(normalized)).toContain('-9223372036854775808');
    failure(decodeMessage(frame(1, '#info', cbor({ value: 1n << 63n }))), 'message', 'integer_range', null);
  });
  test('ignores unknown op/type before checking AT model values', () => {
    const floating = Uint8Array.of(0xfb, 0x3f, 0xf0, 0, 0, 0, 0, 0, 0);
    expect(normalizeMessage(decodeMessage(frame(2, null, floating)))).toEqual({ kind: 'ignored', op: 2, t: null });
    expect(normalizeMessage(decodeMessage(frame(1, '#future', floating)))).toEqual({ kind: 'ignored', op: 1, t: '#future' });
    failure(decodeMessage(frame(1, '#info', floating)), 'message', 'float_not_allowed', null);
    failure(decodeFrame(join(cbor({ op: 2 }), Uint8Array.of(0xff))), 'frame_payload', 'indefinite_length', cbor({ op: 2 }).length);
  });
  test('converts known payloads before checking shape and error fields', () => {
    failure(decodeMessage(frame(1, '#info', cbor([]))), 'message', 'invalid_payload', null);
    failure(decodeMessage(frame(-1, null, cbor({ message: 'missing error' }))), 'message', 'invalid_error', null);
    failure(decodeMessage(frame(-1, null, cbor({ error: 'FutureCursor', message: null }))), 'message', 'invalid_error', null);
    const invalidCid = join(Uint8Array.of(0xa1), cbor('link'), link(cidv0));
    failure(decodeMessage(frame(-1, null, invalidCid)), 'message', 'cid_profile', null);
    expect(normalizeMessage(decodeMessage(frame(-1, null, cbor({ error: 'FutureCursor', message: 'later', extra: true }))))).toEqual({ kind: 'error', error: 'FutureCursor', message: 'later' });
    expect(normalizeMessage(decodeMessage(frame(-1, null, cbor({ error: 'UnknownFutureError' }))))).toEqual({ kind: 'error', error: 'UnknownFutureError', message: null });
  });
  test('untrusted payload kind fields remain data', () => {
    expect(normalizeMessage(decodeMessage(frame(1, '#info', cbor({ name: 'FutureInfo', kind: 'failure', sourceEvidence: [] }))))).toEqual({ kind: 'message', variant: '#info', value: { name: 'FutureInfo', kind: 'failure', sourceEvidence: [] } });
  });
  test('nested collections decode and normalize without recursive call-stack limits', () => {
    const depth = 20000;
    const payload = Uint8Array.from([...new Array(depth).fill(0x81), 0xf6]);
    failure(decodeMessage(frame(1, '#info', payload)), 'message', 'invalid_payload', null);
    const value = decodeDrisl(payload);
    expect(value.kind).toBe('list');
    const objectPayload = join(Uint8Array.of(0xa1), cbor('value'), payload);
    const objectValue = decodeDrisl(objectPayload);
    if (objectValue.kind === 'failure') throw new Error(objectValue.condition);
    const converted = toAtDataModel(objectValue);
    if (converted.kind === 'failure') throw new Error(converted.condition);
    expect(normalizedJsonString(converted.value)).toBe('{"value":' + '['.repeat(depth) + 'null' + ']'.repeat(depth) + '}');
  });
});

describe('CAR vector fixture verification (FI-8 Vector)', () => {
  test('decodes external carv1-basic fixture and fails non-zero when missing', () => {
    const fixtureDir = new URL('../../../codegen/inputs/protocol/sources/ipld/specs/transport/car/fixture/carv1-basic/', import.meta.url);
    const carUrl = new URL('carv1-basic.car', fixtureDir);
    const jsonUrl = new URL('carv1-basic.json', fixtureDir);
    if (!existsSync(carUrl) || !existsSync(jsonUrl)) {
      throw new Error('carv1-basic fixture missing; run python3 codegen/scripts/fetch-sources.py --group car-fixture');
    }
    const carBytes = new Uint8Array(readFileSync(carUrl));
    const metadata = JSON.parse(readFileSync(jsonUrl, 'utf8')) as {
      readonly header: { readonly roots: readonly { readonly '/': string }[] };
      readonly blocks: readonly { readonly offset: number; readonly length: number; readonly blockOffset: number; readonly blockLength: number }[];
    };
    const decoded = decodeCar(carBytes, limits);
    expect(decoded.kind).toBe('car');
    if (decoded.kind !== 'car') throw new Error('expected CAR envelope');
    expect(decoded.roots.length).toBe(metadata.header.roots.length);
    expect(decoded.blocks.length).toBe(metadata.blocks.length);
    for (let i = 0; i < metadata.blocks.length; i += 1) {
      const actual = decoded.blocks[i]!;
      const expected = metadata.blocks[i]!;
      expect(actual.offset).toBe(expected.offset);
      expect(actual.length).toBe(expected.length);
      expect(actual.data).toEqual(carBytes.subarray(expected.blockOffset, expected.blockOffset + expected.blockLength));
    }
  });
});
