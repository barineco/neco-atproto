import { describe, expect, test } from 'vitest';
import { semanticValues as V } from 'necoherence';
import { adapter, admitPermissionSetDocument, authorizePermission, authorizePermissionSet, generatedPermission, interpretPermission, resolvePermission } from '../dist/lib.js';
import { readFileSync } from 'node:fs';
import { canonicalExact } from './canonical-exact.js';

const setNsid = 'app.bsky.authCreatePosts';
const method = 'app.bsky.feed.getFeed';
const service = 'did:web:api.example.com#svc_appview';
const unavailable = { tag: 'Unavailable' } as const;
const repoRequest = { resource: 'repo', collection: 'app.bsky.feed.post', action: 'create' } as const;
const rpcRequest = { resource: 'rpc', lxm: method, aud: service } as const;
const permission = { type: 'permission', resource: 'repo', collection: [repoRequest.collection], action: ['create'] };
const main = { type: 'permission-set', permissions: [permission] };
const document = (extra: object = {}, mainExtra: object = {}, named: object = {}) => V.toExact({ lexicon: 1, id: setNsid, ...extra, defs: { main: { ...main, ...mainExtra }, ...named } });

describe('generated permission ExactJson connection', () => {
  test('a generated permission set authorizes its declared record without reencoding ExactJson', () => {
    const set: adapter.PermissionSet = JSON.parse(readFileSync(new URL('./fixtures/auth-create-posts.json', import.meta.url), 'utf8'));
    const declaration = V.toExact({ type: 'permission', resource: 'repo', action: ['create'], collection: ['app.bsky.feed.post', 'app.bsky.feed.postgate', 'app.bsky.feed.threadgate'] });
    const previous = adapter.permissionSets.get(set.identity);
    adapter.permissionSets.set(set.identity, set);
    try {
      const decoded = generatedPermission(set.permissions[1]);
      expect(decoded.declaration).toEqual(declaration);
      const interpreted = interpretPermission(decoded.declaration);
      expect(interpreted.tag).toBe('Understood');
      expect(authorizePermission(set.identity, interpreted, repoRequest, unavailable)).toEqual({ tag: 'Allowed' });
      const rpc = interpretPermission(generatedPermission(set.permissions[0]).declaration, { tag: 'Resolved', audience: service });
      expect(authorizePermission(set.identity, rpc, { ...rpcRequest, lxm: 'app.bsky.video.uploadVideo' }, { tag: 'Resolved', audience: service })).toEqual({ tag: 'Allowed' });
      expect(authorizePermissionSet(set.identity, repoRequest, unavailable)).toEqual({ tag: 'Allowed' });
      expect(authorizePermissionSet(adapter.permissionSet(set.identity)!, { ...repoRequest, action: 'delete' }, unavailable)).toEqual({ tag: 'Denied' });
    } finally {
      if (previous === undefined) adapter.permissionSets.delete(set.identity);
      else adapter.permissionSets.set(set.identity, previous);
    }
  });
  test('keeps exact unknown data and reason detail with large integers and decimals', () => {
    const future = V.parseExact('{"number":9007199254740993,"decimal":2.500,"nested":[null,true]}');
    const declaration = V.parseExact('{"type":"permission","resource":"repo","collection":["app.bsky.feed.post"],"future":{"number":9007199254740993,"decimal":2.500,"nested":[null,true]}}');
    const interpreted = generatedPermission({ status: 'pending', reason: { reason: 'unknown-fields', detail: ['future'] }, declaration: canonicalExact(declaration), unknown: { future: canonicalExact(future) }, understood: null });
    expect(interpreted.declaration).toEqual(declaration);
    expect(interpreted.unknown.future).toEqual(future);
    expect(V.encodeExact(interpreted.unknown.future)).toContain('9007199254740993');
    expect(V.encodeExact(interpreted.unknown.future)).toContain('2.5');
    expect(interpreted.reason.detail).toEqual(V.toExact(['future']));
  });
  test('preserves numeric member order through generated permission admission', () => {
    const declaration: V.ExactJson = { tag: 'Object', members: [{ key: '2', value: { tag: 'Null' } }, { key: '1', value: { tag: 'Bool', value: true } }] };
    const interpreted = generatedPermission({ status: 'declared-data', reason: { reason: 'outside-grammar' }, declaration: canonicalExact(declaration), unknown: {}, understood: null });
    expect(interpreted.declaration).toEqual(declaration);
    expect(V.encodeExact(interpreted.declaration)).toBe('{"2":null,"1":true}');
  });
  test.each([
    { kind: 'object', value: [{ key: 'number', value: { kind: 'integer', value: '01' } }] },
    { kind: 'object', value: [{ key: 'number', value: { kind: 'integer', value: '-0' } }] },
    { kind: 'integer', value: '9007199254740993', extra: true },
    { kind: 'object', value: [{ key: 'x', value: { kind: 'null' } }, { key: 'x', value: { kind: 'null' } }] },
    { kind: 'string', value: '\ud800' },
    { kind: 'object', value: [{ key: '\udfff', value: { kind: 'null' } }] },
    { kind: 'decimal', value: 'NaN' },
    { kind: 'decimal', value: '01' },
    { kind: 'unknown' },
    { tag: 'Object', members: [] },
    { type: 'permission', resource: 'repo', collection: ['app.bsky.feed.post'] },
  ])('rejects malformed or noncanonical adapter ExactJson', declaration => {
    expect(() => generatedPermission({ status: 'pending', reason: { reason: 'unknown-fields' }, declaration, unknown: {}, understood: null })).toThrow();
  });
  test('description is a known optional string on individual permission declarations', () => {
    const declaration = V.toExact({ ...permission, description: 'Create posts' });
    const interpreted = interpretPermission(declaration);
    expect(interpreted).toMatchObject({ tag: 'Understood', declaration, unknown: {} });
    expect(authorizePermission(setNsid, interpreted, repoRequest, unavailable)).toEqual({ tag: 'Allowed' });
    expect(interpretPermission(V.toExact({ ...permission, description: 17 }))).toMatchObject({ tag: 'Ignored', reason: { reason: 'invalid-description' } });
  });
});

describe('DID service audiences follow DID and URI fragment grammars', () => {
  test.each([
    'did:1:x#svc', 'did:m1:x#svc', 'did:1m:x#svc', 'did:WEB:x#svc', 'DID:web:x#svc',
    'did:web:a/b#svc', 'did:web:a?b#svc', 'did:web:x:#svc', 'did:web:x%#svc', 'did:web:#svc',
    'did:web:x#', 'did:web:x#svc#other', 'did:web:x#svc space', 'did:web:x#svc%GG', 'did:web:x#svc%',
    'did:web:x#svc[', 'did:web:é#svc', 'did:web:x#svc\n', `did:web:${'x'.repeat(2041)}#svc`,
    'did:method:val%GG#svc', 'did:method:val%2#svc', 'did:web:x%ZZy#service%20type', 'did:web:%#svc',
  ])('invalid audience %s is ignored for inheritance and denied in requests', audience => {
    const declaration = V.toExact({ type: 'permission', resource: 'rpc', lxm: [method], inheritAud: true });
    const context = { tag: 'Resolved', audience } as const;
    expect(interpretPermission(declaration, context)).toMatchObject({ tag: 'Ignored' });
    expect(resolvePermission(interpretPermission(declaration), context)).toMatchObject({ tag: 'Ignored' });
    expect(authorizePermission(setNsid, interpretPermission(V.toExact({ type: 'permission', resource: 'rpc', lxm: [method], aud: '*' })), { ...rpcRequest, aud: audience }, unavailable)).toEqual({ tag: 'Denied' });
    expect(interpretPermission(V.toExact({ type: 'permission', resource: 'rpc', lxm: [method], aud: audience }), unavailable, 'Granular')).toMatchObject({ tag: 'Ignored' });
  });
  test.each([
    service, 'did:m:v#svc', 'did:method:val:two#svc', 'did:method::::val#svc', 'did:method:-:_:.#svc',
    'did:web:x%2Fy#service%20type', 'did:web:x#service/path?param=value', "did:web:x#svc!$&'()*+,;=:@?/_~-",
    `did:web:${'x'.repeat(2040)}#svc`,
    'did:method:val%2F#svc', 'did:method:%2f%3Avalue#svc',
  ])('valid audience %s is accepted without restricting service fragment names', audience => {
    const context = { tag: 'Resolved', audience } as const;
    const declaration = V.toExact({ type: 'permission', resource: 'rpc', lxm: [method], inheritAud: true });
    const interpreted = interpretPermission(declaration, context);
    expect(interpreted.tag).toBe('Understood');
    expect(authorizePermission(setNsid, interpreted, { ...rpcRequest, aud: audience }, context)).toEqual({ tag: 'Allowed' });
    expect(interpretPermission(V.toExact({ type: 'permission', resource: 'rpc', lxm: [method], aud: audience }), unavailable, 'Granular').tag).toBe('Understood');
  });
});

describe('permission document metadata and definition placement', () => {
  test.each([service, 'did:method:val%GG#svc', 'did:method:val%2#svc', '', 'invalid', 'did:web:x#'])('admits fixed rpc audience as document data and ignores it in a set: %s', aud => {
    const raw = { type: 'permission', resource: 'rpc', lxm: [method], aud };
    const input = document({}, { permissions: [raw, permission] });
    const admitted = admitPermissionSetDocument(input);
    expect(admitted).toMatchObject({ tag: 'Admitted', document: input, set: { permissions: [{ tag: 'Ignored', declaration: V.toExact(raw) }, { tag: 'Understood' }] } });
    if (admitted.tag !== 'Admitted') throw new Error('Expected admitted document');
    expect(authorizePermissionSet(admitted.set, repoRequest, unavailable)).toEqual({ tag: 'Allowed' });
    expect(authorizePermissionSet(admitted.set, rpcRequest, { tag: 'Resolved', audience: service })).toEqual({ tag: 'Denied' });
  });
  test.each(['description', 'title', 'detail'])('validates %s strings on document, main, named definition, and permission', key => {
    for (const [input, path] of [
      [document({ [key]: 17 }), `/${key}`],
      [document({}, { [key]: 17 }), `/defs/main/${key}`],
      [document({}, {}, { value: { type: 'string', [key]: 17 } }), `/defs/value/${key}`],
      [document({}, { permissions: [{ ...permission, [key]: 17 }] }), `/defs/main/permissions/0/${key}`],
    ] as const) expect(admitPermissionSetDocument(input)).toEqual({ tag: 'Failed', failure: { path, condition: path.startsWith('/defs/value/') ? 'AttributeType' : 'string' } });
  });
  test.each(['title:lang', 'detail:lang'])('validates %s language maps at each metadata location', key => {
    for (const [input, path] of [
      [document({ [key]: { en_US: 'Text' } }), `/${key}/en_US`],
      [document({}, { [key]: { en_US: 'Text' } }), `/defs/main/${key}/en_US`],
      [document({}, {}, { value: { type: 'string', [key]: { en_US: 'Text' } } }), `/defs/value/${key}/en_US`],
      [document({}, { permissions: [{ ...permission, [key]: { en_US: 'Text' } }] }), `/defs/main/permissions/0/${key}/en_US`],
    ] as const) expect(admitPermissionSetDocument(input)).toEqual({ tag: 'Failed', failure: { path, condition: path.startsWith('/defs/value/') ? 'InvalidIdentity' : 'language-tag' } });
    expect(admitPermissionSetDocument(document({}, { [key]: [] }))).toEqual({ tag: 'Failed', failure: { path: `/defs/main/${key}`, condition: 'language-map' } });
    expect(admitPermissionSetDocument(document({}, { [key]: { ja: 17 } }))).toEqual({ tag: 'Failed', failure: { path: `/defs/main/${key}/ja`, condition: 'string' } });
  });
  test.each(['ja', 'zh-Hant-TW', 'en-GB-oed', 'i-klingon', 'x-private', 'de-DE-u-co-phonebk'])('accepts language key %s', language => {
    expect(admitPermissionSetDocument(document({}, { 'title:lang': { [language]: 'Text' } })).tag).toBe('Admitted');
  });
  test.each(['', 'en_US', 'en--US', 'de-1901-1901', 'en-u-ca-u-nu', 'x', 'é'])('rejects language key %s', language => {
    expect(admitPermissionSetDocument(document({}, { 'detail:lang': { [language]: 'Text' } }))).toMatchObject({ tag: 'Failed', failure: { path: `/defs/main/detail:lang/${language}`, condition: 'language-tag' } });
  });
  test.each(['query', 'procedure', 'subscription', 'record', 'permission-set'])('primary %s belongs to main', type => {
    expect(admitPermissionSetDocument(document({}, {}, { other: { type } }))).toEqual({ tag: 'Failed', failure: { path: '/defs/other', condition: 'MainPlacement' } });
  });
  test.each(['permission', 'params', 'unknown', 'ref', 'union', 'future'])('rejects named definition kind %s', type => {
    expect(admitPermissionSetDocument(document({}, {}, { other: { type } }))).toMatchObject({ tag: 'Failed', failure: { path: '/defs/other/type', condition: type === 'future' ? 'UnknownType' : 'TypeContext' } });
  });
  test.each(['', 'bad#name', 'bad@name', 'bad name'])('rejects definition name %s', name => {
    expect(admitPermissionSetDocument(document({}, {}, { [name]: { type: 'string' } }))).toEqual({ tag: 'Failed', failure: { path: `/defs/${name}`, condition: 'InvalidIdentity' } });
  });
  test('admits valid auxiliary definitions and retains unknown exact metadata', () => {
    const input = document({ description: 'Overview', revision: 2, future: { large: 9007199254740993n } }, { description: 'Permissions', title: 'Create posts', detail: 'Only posts', permissions: [{ ...permission, description: 'Create posts' }] }, {
      label: { type: 'string', description: 'Label' },
      list: { type: 'array', items: { type: 'ref', ref: '#label' } },
      object: { type: 'object', properties: { name: { type: 'string' } }, required: ['name'] },
    });
    expect(admitPermissionSetDocument(input)).toMatchObject({ tag: 'Admitted', document: input, set: { permissions: [{ tag: 'Understood' }] } });
  });
  test.each([
    [{ type: 'object' }, '/defs/other/properties', 'MissingRequiredAttribute'],
    [{ type: 'object', properties: {}, required: ['absent'] }, '/defs/other/required', 'PresenceName'],
    [{ type: 'array' }, '/defs/other/items', 'MissingAttribute'],
    [{ type: 'boolean', default: true, const: true }, '/defs/other/default', 'ExclusiveAttributes'],
    [{ type: 'string', enum: ['a', 'a'] }, '/defs/other/enum', 'DuplicateName'],
  ])('checks auxiliary definition grammar', (definition, path, condition) => {
    expect(admitPermissionSetDocument(document({}, {}, { other: definition }))).toEqual({ tag: 'Failed', failure: { path, condition } });
  });
  test.each([
    [{ lexicon: 1, id: setNsid, defs: {} }, '/defs', 'empty-definitions'],
    [{ lexicon: 1, id: setNsid, defs: { main: { type: 'string' } } }, '/defs/main/type', 'permission-set-main'],
    [{ lexicon: 1, id: setNsid, defs: { main: { type: 'permission-set' } } }, '/defs/main/permissions', 'required'],
    [{ lexicon: 1, id: setNsid, defs: { main: { type: 'permission-set', permissions: {} } } }, '/defs/main/permissions', 'array'],
  ])('checks the permission-set main and permissions grammar', (input, path, condition) => {
    expect(admitPermissionSetDocument(V.toExact(input))).toEqual({ tag: 'Failed', failure: { path, condition } });
  });
  test.each([
    [{ ...permission, collection: [17] }, 'collection', 'string-array'],
    [{ ...permission, action: true }, 'action', 'string-array'],
    [{ ...permission, lxm: [17] }, 'lxm', 'string-array'],
    [{ ...permission, accept: [17] }, 'accept', 'string-array'],
    [{ ...permission, attr: [17] }, 'attr', 'string-array'],
    [{ ...permission, aud: true }, 'aud', 'string'],
    [{ ...permission, inheritAud: 1 }, 'inheritAud', 'boolean'],
    [{ ...permission, resource: 17 }, 'resource', 'required-string'],
    [{ ...permission, type: 'unknown' }, 'type', 'permission-type'],
  ])('checks optional and required permission fields independently of interpretation', (declaration, key, condition) => {
    expect(admitPermissionSetDocument(document({}, { permissions: [declaration] }))).toEqual({ tag: 'Failed', failure: { path: `/defs/main/permissions/0/${key}`, condition } });
  });
  test.each([
    { tag: 'Object', members: [{ key: 'lexicon', value: { tag: 'Integer', value: '01' } }] },
    { tag: 'Integer', value: '-0' },
    { tag: 'Integer', value: '+1' },
    { tag: 'Decimal', text: 'NaN' },
    { tag: 'Decimal', text: '1' },
    { tag: 'Decimal', text: '-0' },
    { tag: 'Decimal', text: '01' },
    { tag: 'String', value: '\ud800' },
    { tag: 'Object', members: [{ key: '\udfff', value: { tag: 'Null' } }] },
    { tag: 'Null', extra: true },
    { tag: 'Bool', value: 'true' },
    { tag: 'Array', items: [], extra: true },
    { tag: 'Object', members: [{ key: 'x', value: { tag: 'Null' }, extra: true }] },
    { tag: 'Object', members: [{ key: 'x', value: { tag: 'Null' } }, { key: 'x', value: { tag: 'Null' } }] },
  ])('keeps typed failures for malformed tagged document values %j', value => {
    expect(admitPermissionSetDocument(value as V.ExactJson)).toEqual({ tag: 'Failed', failure: { path: '', condition: 'invalid-exact-json' } });
  });
  test('retains the original exact document with decimal text and large integer declarations', () => {
    const input = V.parseExact('{"lexicon":1,"id":"app.bsky.authCreatePosts","defs":{"main":{"type":"permission-set","permissions":[]}},"future":{"decimal":2.500,"integer":9007199254740993,"nested":[null,true]}}');
    const admitted = admitPermissionSetDocument(input);
    expect(admitted.tag).toBe('Admitted');
    if (admitted.tag !== 'Admitted') throw new Error('Expected admitted document');
    expect(admitted.document).toBe(input);
    expect(V.encodeExact(admitted.document)).toContain('"decimal":2.5,"integer":9007199254740993');
  });
  test('preserves numeric member order in original permission documents', () => {
    const future: V.ExactJson = { tag: 'Object', members: [{ key: '2', value: { tag: 'Null' } }, { key: '1', value: { tag: 'Bool', value: true } }] };
    const input: V.ExactJson = { tag: 'Object', members: [
      { key: 'lexicon', value: { tag: 'Integer', value: '1' } },
      { key: 'id', value: { tag: 'String', value: 'app.bsky.authCreatePosts' } },
      { key: 'defs', value: V.toExact({ main: { type: 'permission-set', permissions: [] } }) },
      { key: 'future', value: future },
    ] };
    const admitted = admitPermissionSetDocument(input);
    expect(admitted.tag).toBe('Admitted');
    if (admitted.tag !== 'Admitted') throw new Error('Expected admitted document');
    expect(admitted.document).toBe(input);
    expect(V.encodeExact(admitted.document)).toContain('"future":{"2":null,"1":true}');
  });
  test('validates document revision independently from authorization', () => {
    expect(admitPermissionSetDocument(document({ revision: '1' }))).toEqual({ tag: 'Failed', failure: { path: '/revision', condition: 'integer' } });
  });
});
