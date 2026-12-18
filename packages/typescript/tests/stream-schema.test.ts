import { describe, expect, test } from 'vitest';
import { decodeMessage, normalizeMessage, type StreamMessage, type StreamVariant } from '../dist/lib.js';

const utf8 = new TextEncoder();
function join(...parts: Uint8Array[]): Uint8Array {
  const result = new Uint8Array(parts.reduce((size, part) => size + part.length, 0));
  let offset = 0;
  for (const part of parts) { result.set(part, offset); offset += part.length; }
  return result;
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
  if (typeof value === 'string') { const bytes = utf8.encode(value); return join(argument(3, BigInt(bytes.length)), bytes); }
  if (value instanceof Uint8Array) return join(argument(2, BigInt(value.length)), value);
  if (Array.isArray(value)) return join(argument(4, BigInt(value.length)), ...value.map(cbor));
  if (value && typeof value === 'object') {
    const entries = Object.entries(value).sort(([a], [b]) => utf8.encode(a).length - utf8.encode(b).length || (a < b ? -1 : a > b ? 1 : 0));
    return join(argument(5, BigInt(entries.length)), ...entries.flatMap(([key, child]) => [cbor(key), cbor(child)]));
  }
  throw new Error('Unsupported test value');
}
function decode(variant: StreamVariant, value: unknown) {
  return decodeMessage({ kind: 'frame', op: 1, t: variant, payload: cbor(value) });
}
const time = '2026-10-04T00:00:00Z';
const identity = { seq: 1, did: 'did:plc:abcdefghijklmnopqrstuvwx', time };
const commit = {
  seq: 1, rebase: false, tooBig: false, repo: identity.did,
  commit: { $link: 'bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' },
  rev: '2222222222222', since: null, blocks: new Uint8Array(), ops: [], blobs: [], time,
};

describe('subscribeRepos message constraints', () => {
  test.each([
    ['#identity', identity],
    ['#account', { ...identity, active: false, status: 'FutureStatus' }],
    ['#info', { name: 'FutureInfo', extra: { nested: true } }],
    ['#sync', { ...identity, blocks: new Uint8Array(), rev: 'future' }],
    ['#commit', commit],
  ] as const)('accepts declared variant %s and preserves payload values', (variant, value) => {
    const decoded = decode(variant, value);
    expect(decoded.kind).toBe('message');
    if (decoded.kind === 'message') {
      expect(decoded.value.branch).toBe(`com.atproto.sync.subscribeRepos${variant}`);
      if (decoded.value.branch === 'com.atproto.sync.subscribeRepos#commit') {
        expect(decoded.value.value.repo).toBe(identity.did);
        expect(decoded.value.value.seq).toBe(1n);
      }
    }
    const actual = normalizeMessage(decoded);
    expect(actual).toEqual({ kind: 'message', variant, value: 'blocks' in value ? { ...value, blocks: { $bytes: '' } } : value });
  });

  test.each([
    ['#identity', { seq: 1, time }, '/did', { tag: 'MissingRequired' }],
    ['#identity', { ...identity, did: 1 }, '/did', { tag: 'WrongValueKind', value: 'string' }],
    ['#identity', { ...identity, did: 'invalid' }, '/did', { tag: 'Format', value: 'did' }],
    ['#identity', { ...identity, time: 'invalid' }, '/time', { tag: 'Format', value: 'datetime' }],
    ['#account', { ...identity, active: null }, '/active', { tag: 'NullNotAllowed' }],
    ['#info', { name: 'FutureInfo', message: false }, '/message', { tag: 'WrongValueKind', value: 'string' }],
    ['#commit', { ...commit, ops: [{ action: 'FutureAction', path: 'collection/key', cid: 1 }] }, '/ops/0/cid', { tag: 'WrongValueKind', value: 'string wrapper' }],
  ] as const)('returns schema provenance for %s at %s', (variant, value, path, condition) => {
    const actual = decode(variant, value);
    expect(normalizeMessage(actual)).toEqual({ kind: 'failure', operation: 'com.atproto.sync.subscribeRepos', phase: 'message', condition: 'schema_violation', offset: null, path });
    expect(actual).toMatchObject({ kind: 'failure', tag: 'SchemaFailure', path, type_id: 'com.atproto.sync.subscribeRepos@/defs/main/message/schema', source_evidence: [{ source: { repository: 'bluesky-social/atproto', path: 'lexicons/com/atproto/sync/subscribeRepos.json' }, locator: ['/defs/main/message/schema'] }], failure: { condition } });
  });

  test('distinguishes structural failures from schema failures', () => {
    const actual = decodeMessage({ kind: 'frame', op: 1, t: '#identity', payload: Uint8Array.of(0xfb, 0x3f, 0xf0, 0, 0, 0, 0, 0, 0) });
    expect(actual).toMatchObject({ kind: 'failure', tag: 'Structural', failure: { condition: 'float_not_allowed' } });
    expect(normalizeMessage(actual)).toEqual({ kind: 'failure', operation: 'com.atproto.sync.subscribeRepos', phase: 'message', condition: 'float_not_allowed', offset: null });
  });

  test('accepts nullable fields and unknown operation actions', () => {
    expect(normalizeMessage(decode('#commit', { ...commit, ops: [{ action: 'FutureAction', path: 'collection/key', cid: null }] }))).toMatchObject({ kind: 'message', value: { since: null, ops: [{ action: 'FutureAction', cid: null }] } });
  });

  test.each([
    ['#identity', { ...identity, $type: 123 }],
    ['#info', { name: 'FutureInfo', $type: null }],
    ['#commit', { ...commit, $type: true }],
  ] as const)('FI-2: rejects non-string $type before rewrite as schema failure for %s', (variant, payload) => {
    const actual = decode(variant, payload);
    expect(actual).toMatchObject({
      kind: 'failure',
      tag: 'SchemaFailure',
      operation: 'com.atproto.sync.subscribeRepos',
      path: '/$type',
      type_id: 'com.atproto.sync.subscribeRepos@/defs/main/message/schema',
    });
    expect(normalizeMessage(actual)).toEqual({
      kind: 'failure',
      operation: 'com.atproto.sync.subscribeRepos',
      phase: 'message',
      condition: 'schema_violation',
      offset: null,
      path: '/$type',
    });
  });

  test('FI-3 & FI-4: preserves originalType only when present and reads seq from typed value', () => {
    const withType = decode('#info', { $type: 'custom.tag#v1', name: 'FutureInfo' });
    expect(withType.kind).toBe('message');
    if (withType.kind !== 'message') throw new Error('expected message');
    expect(withType.originalType).toBe('custom.tag#v1');
    expect(normalizeMessage(withType)).toEqual({
      kind: 'message',
      variant: '#info',
      value: { $type: 'custom.tag#v1', name: 'FutureInfo' },
    });

    const withoutType = decode('#identity', { ...identity, seq: 42 });
    expect(withoutType.kind).toBe('message');
    if (withoutType.kind !== 'message') throw new Error('expected message');
    expect(withoutType.originalType).toBeUndefined();
    if (withoutType.value.branch === 'com.atproto.sync.subscribeRepos#identity') {
      expect(withoutType.value.value.seq).toBe(42n);
    }
    const normalizedWithoutType = normalizeMessage(withoutType) as { value: Record<string, unknown> };
    expect('$type' in normalizedWithoutType.value).toBe(false);
  });

  test('FI-5: preserves exact signed 64-bit min and max values', () => {
    const minVal = -(1n << 63n);
    const maxVal = (1n << 63n) - 1n;
    const decoded = decode('#info', { name: 'FutureInfo', min: minVal, max: maxVal });
    expect(decoded.kind).toBe('message');
    const normalized = normalizeMessage(decoded) as { kind: string; variant: string; value: Record<string, unknown> };
    expect(normalized.value['min']).toBe(minVal);
    expect(normalized.value['max']).toBe(maxVal);
  });

  test('FI-7: invalid frame failure exposes operation and type_id', () => {
    const failed = decode('#identity', { seq: 1, time });
    expect(failed).toMatchObject({
      kind: 'failure',
      tag: 'SchemaFailure',
      operation: 'com.atproto.sync.subscribeRepos',
      type_id: 'com.atproto.sync.subscribeRepos@/defs/main/message/schema',
    });
  });

  test('FI-9: normalizeMessage rethrows exceptions outside the enumerated list with exact identity', () => {
    class CustomEncodeError extends Error {}
    const sentinel = new CustomEncodeError('unexpected encode failure');
    const faultyPayload = { name: 'FutureInfo' };
    Object.defineProperty(faultyPayload, 'name', {
      enumerable: true,
      get() {
        throw sentinel;
      },
    });
    const fakeMessage: StreamMessage = {
      kind: 'message',
      variant: '#info',
      value: {
        branch: 'com.atproto.sync.subscribeRepos#info',
        value: faultyPayload as unknown as { readonly name: string },
      },
    };
    let caught: unknown;
    try {
      normalizeMessage(fakeMessage);
      expect.unreachable('expected sentinel exception to be rethrown');
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(CustomEncodeError);
    expect(caught).toBe(sentinel);
  });
});
