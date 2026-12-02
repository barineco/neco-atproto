import { describe, expect, test } from 'vitest';
import { semanticValues as V } from 'necoherence';
import { adapter, admitPermissionSetDocument, authorizePermission, authorizePermissionSet, generatedPermission, interpretPermission, namespaceAuthority, resolvePermission, type IncludeContext, type PermissionRequest } from '../dist/lib.js';
import { canonicalExact } from './canonical-exact.js';

const unavailable: IncludeContext = { tag: 'Unavailable' };
const service = 'did:web:api.example.com#svc_appview';
const resolved: IncludeContext = { tag: 'Resolved', audience: service };
const absent: IncludeContext = { tag: 'Resolved', audience: null };
const setNsid = 'app.example.feed.authOnlyPost';
const repoRequest: PermissionRequest = { resource: 'repo', collection: 'app.example.feed.post', action: 'create' };
const rpcRequest: PermissionRequest = { resource: 'rpc', lxm: 'app.example.feed.getFeed', aud: service };
const repo = (collection: readonly string[] = [repoRequest.collection], extra: object = {}) => interpretPermission(V.toExact({ type: 'permission', resource: 'repo', collection, ...extra }));
const rpc = (extra: object = {}) => interpretPermission(V.toExact({ type: 'permission', resource: 'rpc', lxm: [rpcRequest.lxm], aud: '*', ...extra }));
const inherit = () => interpretPermission(V.toExact({ type: 'permission', resource: 'rpc', lxm: [rpcRequest.lxm], inheritAud: true }));
const document = (permissions: unknown, extra: object = {}) => V.toExact({ lexicon: 1, id: setNsid, defs: { main: { type: 'permission-set', permissions, ...extra } } });

describe('permission interpretation and exact declarations', () => {
  test.each([{ aud: '*' }, { inheritAud: true }])('repeated rpc methods are understood with exact declarations %j', audience => {
    const raw = { type: 'permission', resource: 'rpc', lxm: [rpcRequest.lxm, rpcRequest.lxm], ...audience };
    const declaration = V.toExact(raw);
    const permission = interpretPermission(declaration, resolved);
    expect(permission).toMatchObject({ tag: 'Understood', declaration, understood: { methods: [rpcRequest.lxm] } });
    expect(permission.declaration).toBe(declaration);
    expect(authorizePermission(setNsid, permission, rpcRequest, resolved)).toEqual({ tag: 'Allowed' });
    expect(authorizePermissionSet({ identity: setNsid, permissions: [permission] }, rpcRequest, resolved)).toEqual({ tag: 'Allowed' });
    const admitted = admitPermissionSetDocument(document([raw]));
    expect(admitted).toMatchObject({ tag: 'Admitted', set: { permissions: [{ tag: 'Understood', declaration, understood: { methods: [rpcRequest.lxm] } }] } });
  });
  test.each([
    [{ collection: [repoRequest.collection, repoRequest.collection] }, '/defs/main/permissions/0/collection', 'unique'],
    [{ collection: [repoRequest.collection], action: ['delete', 'delete'] }, '/defs/main/permissions/0/action', 'repo-actions'],
  ] as const)('repeated repo members retain the declaration and are rejected', (fields, path, condition) => {
    const raw = { type: 'permission', resource: 'repo', ...fields };
    const declaration = V.toExact(raw);
    const permission = interpretPermission(declaration);
    expect(permission).toMatchObject({ tag: 'Ignored', declaration, understood: null });
    expect(authorizePermission(setNsid, permission, { ...repoRequest, action: 'delete' }, resolved)).toEqual({ tag: 'Denied' });
    expect(admitPermissionSetDocument(document([raw]))).toEqual({ tag: 'Failed', failure: { path, condition } });
  });
  test.each(['*', 'app.example.feed.*'])('repeated wildcard methods remain invalid within a set: %s', wildcard => {
    const declaration = V.toExact({ type: 'permission', resource: 'rpc', lxm: [wildcard, wildcard], aud: '*' });
    expect(interpretPermission(declaration)).toMatchObject({ tag: 'Ignored', declaration, understood: null });
    expect(admitPermissionSetDocument(document([{ type: 'permission', resource: 'rpc', lxm: [wildcard, wildcard], aud: '*' }]))).toEqual({ tag: 'Failed', failure: { path: '/defs/main/permissions/0/lxm', condition: 'target-nsids' } });
  });
  test('repeated granular wildcards are deduplicated while unrestricted rpc remains invalid', () => {
    const declaration = V.toExact({ type: 'permission', resource: 'rpc', lxm: ['*', '*'], aud: service });
    expect(interpretPermission(declaration, unavailable, 'Granular')).toMatchObject({ tag: 'Understood', declaration, understood: { methods: ['*'], audience: { kind: 'service', value: service } } });
    const unrestricted = V.toExact({ type: 'permission', resource: 'rpc', lxm: ['*', '*'], aud: '*' });
    expect(interpretPermission(unrestricted, unavailable, 'Granular')).toMatchObject({ tag: 'Ignored', reason: { reason: 'unrestricted-rpc-wildcards' }, declaration: unrestricted });
  });
  test.each(['create', 'update', 'delete'] as const)('omitted repo action grants %s', action => {
    expect(repo()).toMatchObject({ tag: 'Understood', understood: { resource: 'repo', actions: ['create', 'update', 'delete'] } });
    expect(authorizePermission(setNsid, repo(), { ...repoRequest, action }, unavailable)).toEqual({ tag: 'Allowed' });
  });
  test.each(['create', 'update', 'delete'] as const)('explicit repo action attenuates %s', action => {
    expect(authorizePermission(setNsid, repo(undefined, { action: ['delete'] }), { ...repoRequest, action }, unavailable)).toEqual({ tag: action === 'delete' ? 'Allowed' : 'Denied' });
  });
  test.each([{ action: ['future'] }, { action: ['delete', 'delete'] }, { collection: ['*'] }, { collection: ['app.example.*'] }, { collection: [repoRequest.collection, repoRequest.collection] }])('ignores invalid set permission %j', extra => {
    expect(repo(undefined, extra)).toMatchObject({ tag: 'Ignored', understood: null });
  });
  test('keeps unknown fields and large integers as exact Pending data', () => {
    const future = V.parseExact('{"integer":9007199254740993,"nested":[null,true]}');
    const permission = interpretPermission({ tag: 'Object', members: [
      { key: 'type', value: { tag: 'String', value: 'permission' } },
      { key: 'resource', value: { tag: 'String', value: 'repo' } },
      { key: 'collection', value: V.toExact([repoRequest.collection]) },
      { key: 'future', value: future },
    ] });
    expect(permission).toMatchObject({ tag: 'Pending', reason: { reason: 'unknown-permission-fields' }, unknown: { future } });
    expect(authorizePermission(setNsid, permission, repoRequest, resolved)).toEqual({ tag: 'Denied' });
  });
  test.each(['blob', 'account', 'identity', 'future'])('ignores resource %s within a set', resource => {
    const permission = interpretPermission(V.toExact({ type: 'permission', resource, future: { nested: [] } }));
    expect(permission).toMatchObject({ tag: 'Ignored', reason: { reason: 'resource-not-allowed-in-set' }, declaration: V.toExact({ type: 'permission', resource, future: { nested: [] } }) });
  });
  test.each([null, [], { type: 'future', resource: 'repo' }, { type: 'permission' }])('retains declarations outside permission grammar', value => {
    expect(interpretPermission(V.toExact(value), unavailable, 'DeclaredData')).toMatchObject({ tag: 'DeclaredData', declaration: V.toExact(value), understood: null });
    expect(interpretPermission(V.toExact(value))).toMatchObject({ tag: 'Ignored', declaration: V.toExact(value), understood: null });
  });
  test('an empty action set is understood and grants no repository action', () => {
    const permission = repo(undefined, { action: [] });
    expect(permission).toMatchObject({ tag: 'Understood', understood: { actions: [] } });
    expect(authorizePermission(setNsid, permission, repoRequest, unavailable)).toEqual({ tag: 'Denied' });
  });
  test('unknown fields take precedence over unsupported known values', () => {
    expect(repo(undefined, { action: ['future'], future: 17 })).toMatchObject({ tag: 'Pending', unknown: { future: V.toExact(17) } });
  });
  test('granular interpretation supports method wildcards and service audiences', () => {
    const permission = (extra: object) => interpretPermission(V.toExact({ type: 'permission', resource: 'rpc', lxm: ['*'], aud: service, ...extra }), unavailable, 'Granular');
    expect(permission({})).toMatchObject({ tag: 'Understood', understood: { methods: ['*'], audience: { kind: 'service', value: service } } });
    expect(permission({ aud: '*' })).toMatchObject({ tag: 'Ignored' });
    expect(permission({ inheritAud: false })).toMatchObject({ tag: 'Ignored' });
  });
  test('granular declarations grant no additional authority through a set', () => {
    const servicePermission = interpretPermission(V.toExact({ type: 'permission', resource: 'rpc', lxm: [rpcRequest.lxm], aud: service }), unavailable, 'Granular');
    expect(authorizePermissionSet({ identity: setNsid, permissions: [servicePermission] }, rpcRequest, resolved)).toEqual({ tag: 'Denied' });
    const wildcardPermission = interpretPermission(V.toExact({ type: 'permission', resource: 'repo', collection: ['*'] }), unavailable, 'Granular');
    expect(authorizePermissionSet({ identity: setNsid, permissions: [wildcardPermission] }, repoRequest, resolved)).toEqual({ tag: 'Denied' });
  });
  test('resolved inheritance supports a wildcard and ignores invalid or absent audiences', () => {
    const declaration = V.toExact({ type: 'permission', resource: 'rpc', lxm: [rpcRequest.lxm], inheritAud: true });
    expect(interpretPermission(declaration, absent)).toMatchObject({ tag: 'Ignored' });
    expect(interpretPermission(declaration, { tag: 'Resolved', audience: 'invalid' })).toMatchObject({ tag: 'Ignored' });
    expect(authorizePermission(setNsid, interpretPermission(declaration, { tag: 'Resolved', audience: '*' }), rpcRequest, { tag: 'Resolved', audience: '*' })).toEqual({ tag: 'Allowed' });
  });
});

describe('namespace authority by NSID segments', () => {
  test.each([
    ['app.example.feed.post', true],
    ['app.example.feed.child.post', true],
    ['app.example.feed.child.deep.post', true],
    ['app.example.post', false],
    ['app.example.actor.post', false],
    ['app.example.feeder.post', false],
    ['app.example.feed', false],
  ] as const)('checks %s', (collection, allowed) => {
    expect(namespaceAuthority(setNsid, collection)).toBe(allowed);
    expect(authorizePermission(setNsid, repo([collection]), { ...repoRequest, collection }, resolved)).toEqual({ tag: allowed ? 'Allowed' : 'Denied' });
    expect(authorizePermission(setNsid, rpc({ lxm: [collection] }), { ...rpcRequest, lxm: collection }, resolved)).toEqual({ tag: allowed ? 'Allowed' : 'Denied' });
  });
});

describe('rpc audience and include context', () => {
  test.each([unavailable, resolved, absent])('wildcard audience is independent of include context %j', context => {
    expect(authorizePermission(setNsid, rpc(), rpcRequest, context)).toEqual({ tag: 'Allowed' });
  });
  test('distinguishes unavailable context, resolved absence and inherited audience', () => {
    expect(authorizePermission(setNsid, inherit(), rpcRequest, unavailable)).toEqual({ tag: 'Unresolved' });
    expect(authorizePermission(setNsid, inherit(), rpcRequest, resolved)).toEqual({ tag: 'Allowed' });
    expect(resolvePermission(inherit(), absent)).toMatchObject({ tag: 'Ignored', reason: { reason: 'include-audience-absent' } });
    expect(authorizePermission(setNsid, resolvePermission(inherit(), absent), rpcRequest, absent)).toEqual({ tag: 'Denied' });
    expect(authorizePermission(setNsid, inherit(), { ...rpcRequest, aud: 'did:web:other.example.com#svc_appview' }, resolved)).toEqual({ tag: 'Denied' });
  });
  test.each([
    { aud: '*', inheritAud: true },
    { aud: service },
    { aud: 'invalid' },
    { aud: '*', inheritAud: 'true' },
    { aud: '*', lxm: ['*'] },
    { aud: '*', lxm: ['app.example.feed.*'] },
  ])('ignores invalid rpc declaration %j', extra => {
    expect(rpc(extra)).toMatchObject({ tag: 'Ignored', understood: null });
  });
  test('audience inheritance needs only a context for a matching endpoint', () => {
    expect(authorizePermission(setNsid, inherit(), { ...rpcRequest, lxm: 'app.example.feed.other' }, unavailable)).toEqual({ tag: 'Denied' });
  });
});

describe('permission document admission and set union', () => {
  test('admits a document independently of invalid authorization declarations', () => {
    const input = document([{ type: 'permission', resource: 'rpc', aud: '*', inheritAud: true, lxm: [rpcRequest.lxm] }], { title: 'Title', 'title:lang': { ja: '名前' }, future: { exact: 17 } });
    const result = admitPermissionSetDocument(input);
    expect(result).toMatchObject({ tag: 'Admitted', document: input, set: { permissions: [{ tag: 'Ignored' }] } });
  });
  test.each([
    [V.toExact({ lexicon: 1, id: setNsid, defs: { main: { type: 'permission-set' } } }), '/defs/main/permissions', 'required'],
    [document(null), '/defs/main/permissions', 'array'],
    [document([{ type: 'permission' }]), '/defs/main/permissions/0/resource', 'required-string'],
    [document([{ type: 'permission', resource: 'repo', collection: true }]), '/defs/main/permissions/0/collection', 'string-array'],
    [document([{ type: 'permission', resource: 'repo' }]), '/defs/main/permissions/0/collection', 'required'],
    [document([{ type: 'permission', resource: 'repo', collection: ['*'] }]), '/defs/main/permissions/0/collection', 'target-nsids'],
    [document([{ type: 'permission', resource: 'repo', collection: [repoRequest.collection], action: ['future'] }]), '/defs/main/permissions/0/action', 'repo-actions'],
    [document([{ type: 'permission', resource: 'rpc', lxm: [rpcRequest.lxm] }]), '/defs/main/permissions/0/aud', 'wildcard-or-inherit'],
    [document([] , { title: 17 }), '/defs/main/title', 'string'],
    [V.toExact({ lexicon: 2, id: setNsid, defs: {} }), '/lexicon', 'lexicon-version'],
  ])('returns admission path and condition', (input, path, condition) => {
    expect(admitPermissionSetDocument(input)).toEqual({ tag: 'Failed', failure: { path, condition } });
  });
  test('evaluates understood declarations after pending and ignored members', () => {
    const set = { identity: setNsid, permissions: [repo(undefined, { future: true }), rpc({ inheritAud: true }), inherit(), repo(undefined, { action: ['delete'] }), repo()] };
    expect(authorizePermissionSet(set, repoRequest, unavailable)).toEqual({ tag: 'Allowed' });
    expect(authorizePermissionSet(set, rpcRequest, unavailable)).toEqual({ tag: 'Unresolved' });
    expect(authorizePermissionSet(set, rpcRequest, absent)).toEqual({ tag: 'Denied' });
    expect(authorizePermissionSet({ ...set, permissions: [...set.permissions, rpc()] }, rpcRequest, unavailable)).toEqual({ tag: 'Allowed' });
  });
  test('uses generated permission exact values and permission-set lookup', () => {
    const raw: adapter.PermissionInterpretation = { status: 'pending', declaration: canonicalExact(V.toExact({ type: 'permission', resource: 'repo', collection: [repoRequest.collection], future: { version: 2 } })), reason: { reason: 'unknown', detail: { key: 'future' } }, unknown: { future: canonicalExact(V.toExact({ version: 2 })) }, understood: null };
    expect(generatedPermission(raw)).toMatchObject({ tag: 'Pending', unknown: { future: V.toExact({ version: 2 }) }, reason: { detail: V.toExact({ key: 'future' }) } });
    const understood: adapter.PermissionInterpretation = { status: 'understood', declaration: canonicalExact(V.toExact({ type: 'permission', resource: 'repo', collection: [repoRequest.collection] })), reason: { reason: 'known' }, unknown: {}, understood: { resource: 'repo', collections: [repoRequest.collection], actions: ['create', 'update', 'delete'] } };
    expect(authorizePermissionSet({ identity: setNsid, marker_type: 'unit', permissions: [raw, understood] }, repoRequest, resolved)).toEqual({ tag: 'Allowed' });
    expect(authorizePermissionSet('app.example.unknownSet', repoRequest, resolved)).toEqual({ tag: 'Unresolved' });
  });
});
