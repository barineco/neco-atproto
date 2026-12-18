import { semanticValues as V } from 'necoherence';
import { describe, expect, test } from 'vitest';
import { adapter, decodeError, decodeOutput, encodeRequest, normalizeError, normalizeRequest, operationValue, type WireRequest } from '../dist/lib.js';

const utf8 = new TextEncoder();
const session = 'com.atproto.server.createSession';
function request(identity: string, params: unknown = {}, body: unknown = null, contentType: string | null = null): WireRequest {
  const result = encodeRequest(identity, params, body, contentType);
  if (result.kind === 'failure') throw new Error(result.condition);
  return result;
}

describe('XRPC requests from generated declarations', () => {
  test('includes parameter defaults and preserves explicit values', () => {
    const defaults = request('app.bsky.feed.getTimeline');
    expect(defaults.method).toBe('GET');
    expect(defaults.path).toBe('/xrpc/app.bsky.feed.getTimeline');
    expect(new URLSearchParams(defaults.query).get('limit')).toBe('50');
    const explicit = request('app.bsky.feed.getTimeline', { limit: 7, cursor: 'a & + / é' });
    expect(Object.fromEntries(new URLSearchParams(explicit.query))).toEqual({ limit: '7', cursor: 'a & + / é' });
    expect(normalizeRequest(defaults)).toMatchObject({ body_encoding: null, content_type: null, body: { kind: 'empty', hex: '' } });
  });
  test('keeps repeated parameter order and UTF-8 values', () => {
    const actual = request('app.bsky.feed.searchPosts', { q: 'a & + / é', tag: ['first & +', 'second é'] });
    const query = new URLSearchParams(actual.query);
    expect(query.get('q')).toBe('a & + / é');
    expect(query.getAll('tag')).toEqual(['first & +', 'second é']);
    expect(query.get('limit')).toBe('25');
  });
  test('encodes subscription connection parameters without a body', () => {
    const actual = request('com.atproto.sync.subscribeRepos', { cursor: 9007199254740993n });
    expect(normalizeRequest(actual)).toEqual({ method: 'GET', path: '/xrpc/com.atproto.sync.subscribeRepos', query: 'cursor=9007199254740993', body_encoding: null, content_type: null, body: { kind: 'empty', hex: '' } });
  });
  test('serializes procedure input with its declared encoding', () => {
    const body = { identifier: 'example.test', password: 'example password é' };
    const actual = request(session, {}, body);
    expect(actual.method).toBe('POST');
    expect(actual.content_type).toBe('application/json');
    expect(JSON.parse(new TextDecoder().decode(actual.body))).toEqual(body);
    expect(encodeRequest(session, {}, { identifier: 1, password: 'example' })).toMatchObject({ kind: 'failure', phase: 'input', path: '/identifier', cause: { condition: { tag: 'WrongValueKind', value: 'string' } } });
  });
  test('preserves opaque bytes and selects a wildcard content type', () => {
    const body = Uint8Array.of(0, 128, 255);
    const actual = request('com.atproto.repo.uploadBlob', {}, body, 'application/octet-stream');
    expect(actual.body).toBe(body);
    expect(normalizeRequest(actual)).toMatchObject({ body_encoding: '*/*', content_type: 'application/octet-stream', body: { kind: 'bytes', hex: '0080ff' } });
    expect(encodeRequest('com.atproto.repo.uploadBlob', {}, body)).toMatchObject({ kind: 'failure', phase: 'input', condition: 'content-type-required' });
  });
  test('retains parameter failures and unknown operation identities', () => {
    expect(encodeRequest('app.bsky.feed.getTimeline', { limit: 101 })).toMatchObject({ kind: 'failure', operation_identity: 'app.bsky.feed.getTimeline', phase: 'parameters', path: '/limit', cause: { condition: { tag: 'AboveMaximum' } } });
    expect(operationValue('com.example.unknown')).toMatchObject({ kind: 'failure', phase: 'operation', condition: 'unknown_operation', operation_identity: 'com.example.unknown' });
  });
});

describe('XRPC error restoration', () => {
  test('distinguishes declared errors and unknown errors with original evidence', () => {
    const declared = utf8.encode('{"error":"AccountTakedown","message":"failure é"}');
    expect(normalizeError(decodeError(session, 403, 'Application/JSON; charset=utf-8', declared))).toEqual({ kind: 'declared_error', operation_identity: session, error: 'AccountTakedown', message: 'failure é' });
    const raw = utf8.encode(' {"error":"FutureError"} ');
    const actual = decodeError(session, 503, 'application/json', raw);
    expect(actual).toMatchObject({ kind: 'unknown_error', error: 'FutureError', message: null, status: 503 });
    if (actual.kind !== 'unknown_error') throw new Error('Expected unknown error');
    expect(actual.raw_body).toBe(raw);
    expect(normalizeError(actual)).toMatchObject({ raw_body: '207b226572726f72223a224675747572654572726f72227d20' });
  });
  test.each([
    [{}, '/error', 'required'],
    [{ error: null }, '/error', 'type'],
    [{ error: 17 }, '/error', 'type'],
    [{ error: 'Known', message: null }, '/message', 'type'],
    [{ error: 'Known', message: 17 }, '/message', 'type'],
    [{ error: 'Bad Name' }, '/error', 'no_whitespace'],
    [{ error: 'Bad\tName' }, '/error', 'no_whitespace'],
    [{ error: 'Érror' }, '/error', 'ascii'],
  ])('keeps the violated error field and condition', (body, field, condition) => {
    const raw = utf8.encode(JSON.stringify(body));
    const actual = decodeError(session, 400, 'application/json', raw);
    expect(actual).toMatchObject({ kind: 'schema_violation', field, condition, status: 400, raw_body: raw });
    if (actual.kind !== 'schema_violation') throw new Error('Expected schema violation');
    expect(actual.raw_body).toBe(raw);
    const typeId = adapter.library.values.find(value => value.identity === 'neco.atproto.xrpc#errorBody')!.type_id;
    expect(actual.type_id).toBe(typeId);
    expect(actual.source_evidence).toEqual(adapter.origins_for(typeId));
    expect(actual.source_evidence.length).toBeGreaterThan(0);
    if (condition === 'required') expect(actual.cause?.condition).toEqual({ tag: 'MissingRequired' });
    if (condition === 'type') expect(actual.cause?.condition).toEqual((body as Record<string, unknown>)[field.slice(1)] === null ? { tag: 'NullNotAllowed' } : { tag: 'WrongValueKind', value: 'string' });
  });
  test.each([
    ['text/html', utf8.encode('<html>failure</html>')],
    ['application/json', utf8.encode('{"error":')],
    ['application/json', Uint8Array.of(255)],
    ['application/json', utf8.encode('[]')],
    ['application/json', utf8.encode('null')],
    ['application/json', utf8.encode('"failure"')],
  ])('retains status and bytes for non-object JSON or non-JSON', (contentType, raw) => {
    const actual = decodeError(session, 502, contentType, raw);
    expect(actual).toMatchObject({ kind: 'non_json_failure', status: 502, raw_body: raw });
    if (actual.kind !== 'non_json_failure') throw new Error('Expected non-JSON failure');
    expect(actual.raw_body).toBe(raw);
  });
});

describe('response decoding and operation values', () => {
  test('decodes typed successful output and preserves knownValues extensions', () => {
    const body = utf8.encode(JSON.stringify({ accessJwt: 'access', refreshJwt: 'refresh', handle: 'example.test', did: 'did:plc:abcdefghijklmnopqrstuvwx', status: 'FutureStatus' }));
    const actual = decodeOutput(session, 'application/json', body);
    expect(actual.kind).toBe('output');
    if (actual.kind !== 'output' || actual.exact === null || actual.exact instanceof Uint8Array) throw new Error('Expected typed output');
    expect(actual.exact).toMatchObject({ tag: 'Object', members: expect.arrayContaining([{ key: 'status', value: { tag: 'String', value: 'FutureStatus' } }]) });
    expect(actual.value).toMatchObject({ status: 'FutureStatus' });

    const typed = decodeOutput('app.bsky.actor.getProfile', 'application/json', utf8.encode('{"did":"did:plc:abcdefghijklmnopqrstuvwx","handle":"example.test"}'), 'app.bsky.actor.getProfile@/defs/main/output/schema');
    expect(typed.kind).toBe('output');
    if (typed.kind !== 'output') throw new Error('Expected typed profile');
    expect(typed.value.did).toBe('did:plc:abcdefghijklmnopqrstuvwx');

    const missingField = decodeOutput(session, 'application/json', utf8.encode('{}'));
    expect(missingField).toMatchObject({ kind: 'schema', operation: session });
    if (missingField.kind !== 'schema') throw new Error('Expected schema failure');
    expect(missingField.source).toBeInstanceOf(V.SemanticValueError);
  });
  test('keeps binary outputs opaque and validates Unit, syntax, UTF-8, and content-type', () => {
    const bytes = Uint8Array.of(255, 0, 128);
    expect(decodeOutput('com.atproto.sync.getRepo', 'application/vnd.ipld.car', bytes)).toEqual({ kind: 'output', value: bytes, exact: bytes });
    expect(decodeOutput('com.atproto.sync.getRepo', 'text/plain', bytes)).toMatchObject({ kind: 'content_type', operation: 'com.atproto.sync.getRepo' });
    expect(decodeOutput('com.atproto.server.deleteSession', null, new Uint8Array())).toEqual({ kind: 'output', value: null, exact: null });
    expect(decodeOutput('com.atproto.server.deleteSession', 'application/json', utf8.encode('{}'))).toMatchObject({ kind: 'schema', operation: 'com.atproto.server.deleteSession' });
    expect(decodeOutput(session, 'text/html', bytes)).toMatchObject({ kind: 'content_type', operation: session });
    expect(decodeOutput(session, 'Application/JSON; Charset=UTF-8', utf8.encode(JSON.stringify({ accessJwt: 'a', refreshJwt: 'r', handle: 'a.test', did: 'did:plc:abcdefghijklmnopqrstuvwx' }))).kind).toBe('output');
    expect(decodeOutput(session, 'application/json; foo=bar; charset=utf-8', utf8.encode(JSON.stringify({ accessJwt: 'a', refreshJwt: 'r', handle: 'a.test', did: 'did:plc:abcdefghijklmnopqrstuvwx' }))).kind).toBe('output');
    expect(decodeOutput(session, 'application/json; charset=latin1', utf8.encode('{}'))).toMatchObject({ kind: 'content_type', operation: session });
    expect(decodeOutput(session, 'application/json', Uint8Array.of(0xff))).toMatchObject({ kind: 'utf8', operation: session });
    expect(decodeOutput(session, 'application/json', new Uint8Array())).toMatchObject({ kind: 'syntax', operation: session });
    expect(decodeOutput(session, 'application/json', utf8.encode('{"did":'))).toMatchObject({ kind: 'syntax', operation: session });
    expect(decodeOutput(session, 'application/json', utf8.encode('{"did":"a","did":"b"}'))).toMatchObject({ kind: 'syntax', operation: session });
    expect(decodeError(session, 403, 'application/json', utf8.encode('{"error":"AccountTakedown"}'))).toMatchObject({ kind: 'declared_error', error: 'AccountTakedown' });
  });
  test('exposes effect classification, source identities and stage provenance', () => {
    expect(operationValue(session)).toMatchObject({ operation_identity: session, source_revision: '7a857989751ae31518509d69ab7194a922064f3d', effect_class: 'P-JSON', auth: 'none', input_schema_identity: [session + '#main/input/schema'], output_schema_identity: session + '#main/output/schema', failure_phases: ['input', 'output', 'errors'], input_provenance: [{ identity: session, path: 'lexicons/com/atproto/server/createSession.json', schema_pointer: '/defs/main/input/schema' }] });
    expect(operationValue('com.atproto.repo.uploadBlob')).toMatchObject({ effect_class: 'P-BINARY', input_schema_identity: ['com.atproto.repo.uploadBlob#main/input'] });
    expect(operationValue('com.atproto.sync.getRepo')).toMatchObject({ effect_class: 'Q-BINARY', output_schema_identity: 'com.atproto.sync.getRepo#main/output' });
    expect(operationValue('app.bsky.feed.getTimeline')).toMatchObject({ effect_class: 'Q-JSON', failure_phases: ['parameters', 'output'] });
    expect(operationValue('com.atproto.sync.subscribeRepos')).toMatchObject({ effect_class: 'S-FRAME', output_schema_identity: 'com.atproto.sync.subscribeRepos#main/message/schema', failure_phases: ['parameters', 'message', 'errors'] });
  });
});

test.each([true, null, { nested: [] }, [null]])('ignores unknown query fields and preserves defaults', future => {
  const actual = request('app.bsky.feed.getTimeline', { future, cursor: 'next' });
  expect(Object.fromEntries(new URLSearchParams(actual.query))).toEqual({ limit: '50', cursor: 'next' });
});

test.each(['text/plain', '', null])('classifies JSON error bodies independently of Content-Type', contentType => {
  expect(decodeError(session, 400, contentType, utf8.encode('{"error":"AccountTakedown"}'))).toMatchObject({ kind: 'declared_error', error: 'AccountTakedown' });
  expect(decodeError(session, 503, contentType, utf8.encode('{"error":"FutureError"}'))).toMatchObject({ kind: 'unknown_error', status: 503 });
  expect(decodeError(session, 400, contentType, utf8.encode('{"error":17}'))).toMatchObject({ kind: 'schema_violation', field: '/error', condition: 'type', status: 400 });
});

test('checks request Content-Type against encoding and preserves concrete MIME', () => {
  const body = { identifier: 'alice.test', password: 'secret' };
  expect(encodeRequest(session, {}, body, 'text/plain')).toMatchObject({ kind: 'failure', phase: 'input', condition: 'content-type-mismatch' });
  expect(request(session, {}, body, 'Application/JSON; charset=utf-8').content_type).toBe('Application/JSON; charset=utf-8');
  expect(encodeRequest('com.atproto.repo.uploadBlob', {}, Uint8Array.of(1), '*/*')).toMatchObject({ kind: 'failure', condition: 'content-type-required' });
});

test('output operation identity selects its own generated schema', () => {
  const raw = utf8.encode('{"preferences":[],"did":"did:plc:abcdefghijklmnopqrstuvwx"}');
  expect(decodeOutput('app.bsky.actor.getPreferences', 'application/json', raw).kind).toBe('output');
  expect(decodeOutput('com.atproto.server.getSession', 'application/json', raw)).toMatchObject({ kind: 'schema', operation: 'com.atproto.server.getSession', path: '/handle' });
});
