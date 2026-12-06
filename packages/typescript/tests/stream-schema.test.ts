import { describe, expect, test } from 'vitest';
import { decodeMessage, normalizeMessage, type StreamVariant } from '../dist/lib.js';

const utf8 = new TextEncoder();
function join(...parts: Uint8Array[]): Uint8Array {
  const result = new Uint8Array(parts.reduce((size, part) => size + part.length, 0));
  let offset = 0;
  for (const part of parts) { result.set(part, offset); offset += part.length; }
  return result;
}
function size(major: number, value: number): Uint8Array {
  if (value < 24) return Uint8Array.of(major * 32 + value);
  if (value <= 255) return Uint8Array.of(major * 32 + 24, value);
  return Uint8Array.of(major * 32 + 25, value >>> 8, value & 255);
}
function cbor(value: unknown): Uint8Array {
  if (value === null) return Uint8Array.of(0xf6);
  if (typeof value === 'boolean') return Uint8Array.of(value ? 0xf5 : 0xf4);
  if (typeof value === 'number') return size(value < 0 ? 1 : 0, value < 0 ? -1 - value : value);
  if (typeof value === 'string') { const bytes = utf8.encode(value); return join(size(3, bytes.length), bytes); }
  if (value instanceof Uint8Array) return join(size(2, value.length), value);
  if (Array.isArray(value)) return join(size(4, value.length), ...value.map(cbor));
  if (value && typeof value === 'object') {
    const entries = Object.entries(value).sort(([a], [b]) => utf8.encode(a).length - utf8.encode(b).length || (a < b ? -1 : a > b ? 1 : 0));
    return join(size(5, entries.length), ...entries.flatMap(([key, child]) => [cbor(key), cbor(child)]));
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
});
