import { describe, expect, test } from 'vitest';
import { adapter, operationValue, encodeRequest, decodeMessage } from '../dist/lib.js';

const descriptors = [...adapter.operations.values(), ...adapter.subscriptions.values()];
describe('generated adapter dispatch and declarations', () => {
  test('publishes exactly 64 operation and subscription descriptors', () => {
    expect(descriptors).toHaveLength(64);
    expect(adapter.operations.size).toBe(63);
    expect(adapter.subscriptions.size).toBe(1);
  });
  test.each(descriptors)('selects $identity with declared evidence and codec identities', descriptor => {
    const value = operationValue(descriptor.identity);
    expect(value).toMatchObject({ kind: 'operation', operation_identity: descriptor.identity, source_revision: descriptor.source.source.revision, auth: descriptor.auth_basis.status, descriptor });
    expect(adapter.codec(descriptor.params).tag).toBe('Codec');
    const bodies = 'message' in descriptor ? [descriptor.message] : [descriptor.input, descriptor.output];
    for (const body of bodies) {
      expect(adapter.codec(body.type_id).tag).toBe('Codec');
      expect(adapter.type_descriptor(body.type_id)).toBeDefined();
      expect(adapter.origins_for(body.type_id)).toEqual(expect.arrayContaining([{ source: descriptor.source.source, locator: expect.any(Array) }]));
    }
  });
  test('publishes parameter defaults and opaque body metadata through dispatch', () => {
    const timeline = adapter.operation('app.bsky.feed.getTimeline')!;
    const params = adapter.codec(timeline.params);
    if (params.tag !== 'Codec') throw new Error('Expected parameters codec');
    expect(params.codec.descriptor).toMatchObject({ kind: 'Product', field_names: expect.arrayContaining(['algorithm', 'cursor', 'limit']) });
    expect(params.codec.descriptor.field_names).toHaveLength(3);
    expect(params.codec.decode_with_defaults('{}')).toMatchObject({ tag: 'Object', members: expect.arrayContaining([{ key: 'limit', value: { tag: 'Integer', value: '50' } }]) });
    expect(adapter.type_descriptor(timeline.input.type_id)).toMatchObject({ kind: 'Unit' });
    const upload = adapter.operation('com.atproto.repo.uploadBlob')!;
    expect(adapter.type_descriptor(upload.input.type_id)).toMatchObject({ kind: 'RawBody', encoding: '*/*' });
    expect(adapter.type_descriptor('unknown:type')).toBeUndefined();
    expect(adapter.origins_for('unknown:type')).toEqual([]);
  });
  test('keeps unknown TypeId and non-codec lookup as typed request failures', () => {
    const original = adapter.operations.get('app.bsky.feed.getTimeline')!;
    adapter.operations.set(original.identity, { ...original, params: 'unknown:type' });
    try {
      expect(encodeRequest(original.identity)).toMatchObject({ kind: 'failure', phase: 'parameters', condition: 'UnknownType', cause: { tag: 'UnknownType', typeId: 'unknown:type' } });
      expect(operationValue(original.identity)).toMatchObject({ kind: 'failure', condition: 'UnknownType' });
    } finally { adapter.operations.set(original.identity, original); }
    const nonCodecs = adapter.NON_CODECS as Map<string, string>;
    nonCodecs.set('symbol:test', 'Symbol');
    adapter.operations.set(original.identity, { ...original, params: 'symbol:test' });
    try {
      expect(encodeRequest(original.identity)).toMatchObject({ kind: 'failure', condition: 'NonCodec', cause: { tag: 'NonCodec', reason: 'Symbol' } });
    } finally {
      adapter.operations.set(original.identity, original);
      nonCodecs.delete('symbol:test');
    }
  });
  test('returns typed codec failure for a missing subscription message TypeId', () => {
    const original = adapter.subscriptions.get('com.atproto.sync.subscribeRepos')!;
    adapter.subscriptions.set(original.identity, { ...original, message: { ...original.message, type_id: 'unknown:message' } });
    try {
      expect(decodeMessage({ kind: 'frame', op: 1, t: '#info', payload: Uint8Array.of(0xa1, 0x64, 0x6e, 0x61, 0x6d, 0x65, 0x64, 0x74, 0x65, 0x73, 0x74) })).toMatchObject({ kind: 'failure', tag: 'CodecFailure', condition: 'UnknownType' });
    } finally { adapter.subscriptions.set(original.identity, original); }
  });
  test('exposes external conditions as values with no operation bindings', () => {
    expect(adapter.authBasis.size).toBe(64);
    for (const [identity, status] of [['app.bsky.feed.getTimeline', 'required'], ['app.bsky.actor.getProfile', 'optional'], ['com.atproto.identity.resolveHandle', 'none'], ['com.atproto.sync.subscribeRepos', 'none']]) {
      expect(adapter.authBasis.get(identity)).toMatchObject({ status, owner: 'SDK route policy' });
    }
    expect(adapter.externalCatalog.conditions).toHaveLength(12);
    expect(adapter.externalCatalog.bindings).toHaveLength(0);
    for (const condition of adapter.externalCatalog.conditions) {
      expect(condition.specification.source).toMatchObject({ repository: 'bluesky-social/atproto-website', revision: 'ad5b0c7e299ac5f749f656d02f5a3e66895e6e15', path: 'src/app/[locale]/specs/xrpc/en.mdx' });
      expect(condition.specification.locator).toHaveLength(5);
      expect(Object.values(condition).every(value => typeof value !== 'function')).toBe(true);
    }
  });
});
