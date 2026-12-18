import { describe, expect, test } from 'vitest';
import { semanticValues as V } from 'necoherence';
import { adapter, admitPermissionSetDocument, generatedPermission } from '../dist/lib.js';
import { canonicalExact } from './canonical-exact.js';

const input = (helper: unknown) => V.toExact({ lexicon: 1, id: 'app.example.auth', defs: { main: { type: 'permission-set', permissions: [] }, helper } });
const reject = (helper: unknown, path: string, condition: string) => expect(admitPermissionSetDocument(input(helper))).toEqual({ tag: 'Failed', failure: { path: `/defs/helper${path}`, condition } });
const accept = (helper: unknown) => expect(admitPermissionSetDocument(input(helper)).tag).toBe('Admitted');

describe('auxiliary definitions follow adapter document grammar', () => {
  test.each([
    [{ type: 'object' }, '/properties', 'MissingRequiredAttribute'],
    [{ type: 'array' }, '/items', 'MissingAttribute'],
    [{ type: 'ref', ref: '#other' }, '/type', 'TypeContext'],
    [{ type: 'integer', minimum: '2' }, '/minimum', 'AttributeType'],
    [{ type: 'integer', minimum: 2, default: 1 }, '/default', 'InvalidDefault'],
    [{ type: 'string', format: 'did', default: 'wrong' }, '/default', 'InvalidDefault'],
  ])('rejects invalid auxiliary schema attributes and defaults', reject);
  test.each([
    [null, '', 'AttributeType'],
    [{}, '/type', 'MissingAttribute'],
    [{ type: 17 }, '/type', 'AttributeType'],
    [{ type: 'future' }, '/type', 'UnknownType'],
    [{ type: 'object', properties: false }, '/properties', 'AttributeType'],
    [{ type: 'object', properties: { name: { type: 'string' } }, required: [17] }, '/required/0', 'AttributeType'],
    [{ type: 'object', properties: {}, nullable: true }, '/nullable', 'AttributeType'],
    [{ type: 'object', properties: {}, required: ['absent'] }, '/required', 'PresenceName'],
    [{ type: 'object', properties: { name: { type: 'string' } }, nullable: ['name', 'name'] }, '/nullable', 'DuplicateName'],
    [{ type: 'object', properties: { 'a/b': { type: 'object', properties: {} } } }, '/properties/a~1b/type', 'TypeContext'],
    [{ type: 'array', items: { type: 'object', properties: {} } }, '/items/type', 'TypeContext'],
    [{ type: 'array', items: { type: 'token' } }, '/items/type', 'TypeContext'],
    [{ type: 'array', items: null }, '/items', 'AttributeType'],
    [{ type: 'array', items: { type: 'ref' } }, '/items/ref', 'MissingAttribute'],
    [{ type: 'array', items: { type: 'ref', ref: 17 } }, '/items/ref', 'AttributeType'],
    [{ type: 'array', items: { type: 'union' } }, '/items/refs', 'MissingAttribute'],
    [{ type: 'array', items: { type: 'union', refs: [17] } }, '/items/refs/0', 'AttributeType'],
    [{ type: 'array', items: { type: 'union', refs: ['#name', '#name'] } }, '/items/refs', 'DuplicateName'],
    [{ type: 'array', items: { type: 'union', refs: [], closed: true } }, '/items/refs', 'EmptyClosedUnion'],
    [{ type: 'array', items: { type: 'union', refs: [], closed: 17 } }, '/items/closed', 'AttributeType'],
    [{ type: 'boolean', const: true, default: false }, '/default', 'ExclusiveAttributes'],
    [{ type: 'boolean', default: 'true' }, '/default', 'AttributeType'],
    [{ type: 'integer', enum: [1, 1] }, '/enum', 'DuplicateName'],
    [{ type: 'integer', enum: [1, '2'] }, '/enum/1', 'AttributeType'],
    [{ type: 'integer', maximum: 2, const: 3 }, '/const', 'InvalidDefault'],
    [{ type: 'integer', enum: [2, 3], default: 1 }, '/default', 'InvalidDefault'],
    [{ type: 'integer', minimum: 2, maximum: 1 }, '', 'InvalidConstraintRange'],
    [{ type: 'string', knownValues: [17] }, '/knownValues/0', 'AttributeType'],
    [{ type: 'string', format: 17 }, '/format', 'AttributeType'],
    [{ type: 'string', enum: ['a', 'a'] }, '/enum', 'DuplicateName'],
    [{ type: 'string', enum: ['a'], default: 'b' }, '/default', 'InvalidDefault'],
    [{ type: 'string', minLength: 3, default: 'é' }, '/default', 'InvalidDefault'],
    [{ type: 'string', maxLength: 1, const: 'é' }, '/const', 'InvalidDefault'],
    [{ type: 'string', minGraphemes: 2, default: 'e\u0301' }, '/default', 'InvalidDefault'],
    [{ type: 'string', maxGraphemes: 1, default: 'e\u0301b' }, '/default', 'InvalidDefault'],
    [{ type: 'string', minGraphemes: 2, default: '👨‍👩‍👧‍👦' }, '/default', 'InvalidDefault'],
    [{ type: 'bytes', minLength: -1 }, '/minLength', 'InvalidConstraintRange'],
    [{ type: 'bytes', maxLength: '1' }, '/maxLength', 'AttributeType'],
    [{ type: 'array', minLength: 2, maxLength: 1, items: { type: 'string' } }, '', 'InvalidConstraintRange'],
    [{ type: 'blob', maxSize: true }, '/maxSize', 'AttributeType'],
    [{ type: 'blob', maxSize: -1 }, '/maxSize', 'InvalidConstraintRange'],
    [{ type: 'blob', accept: [17] }, '/accept/0', 'AttributeType'],
    [{ type: 'blob', accept: ['*/plain'] }, '/accept', 'InvalidConstraintRange'],
    [{ type: 'blob', accept: ['text/plain; charset=utf8'] }, '/accept', 'InvalidConstraintRange'],
  ])('preserves the exact auxiliary failure pointer and condition', reject);
  test.each([
    { type: 'object', properties: {} },
    { type: 'object', properties: { name: { type: 'string' } }, required: ['name'], nullable: ['name'] },
    { type: 'array', items: { type: 'unknown' }, minLength: 0, maxLength: 10 },
    { type: 'array', items: { type: 'union', refs: [], closed: false } },
    { type: 'array', items: { type: 'ref', ref: '#name' } },
    { type: 'integer', minimum: -2, maximum: 2, enum: [-1, 1], default: 1 },
    { type: 'integer', minimum: -9007199254740993n, default: -9007199254740993n },
    { type: 'string', format: 'future-format', default: 'wrong' },
    { type: 'string', maxLength: 2, default: 'é' },
    { type: 'string', maxGraphemes: 1, default: 'e\u0301' },
    { type: 'string', maxGraphemes: 1, default: '👨‍👩‍👧‍👦' },
    { type: 'string', knownValues: ['a', 'a'], default: 'b' },
    { type: 'bytes', minLength: 0, maxLength: 10 },
    { type: 'blob', maxSize: 0, accept: ['*/*', 'image/*', 'application/x-test', "application/a!#$%&'+-.^_`|~"] },
    { type: 'cid-link' },
    { type: 'token' },
    { type: 'boolean', default: false },
  ])('admits valid auxiliary schemas', accept);
  test.each(['did', 'handle', 'nsid', 'tid', 'record-key', 'at-uri', 'cid', 'datetime', 'uri', 'language', 'at-identifier'])('validates a declared %s string default through the generated profile API', format => {
    expect(adapter.format_defined(format)).toBe(true);
    reject({ type: 'string', format, default: ' ' }, '/default', 'InvalidDefault');
  });
  test('unknown formats are outside the declared profile and leave defaults uninterpreted', () => {
    expect(adapter.format_defined('future-format')).toBe(false);
    expect(adapter.recognize_format('future-format', 'wrong')).toBeUndefined();
    accept({ type: 'string', format: 'future-format', default: 'wrong' });
  });
});

describe('normalized adapter ExactJson scalars and containers', () => {
  test.each(['null', 'true', 'false', '9007199254740993', '-9007199254740993', '2.500', '1e2', '"text"', '[null,true,1]', '{"kind":"Object","tag":"String","value":null}'])('decodes normalized data %s without treating data fields as shape alternatives', text => {
    const declaration = V.parseExact(text);
    const result = generatedPermission({ status: 'declared-data', reason: { reason: 'outside-grammar' }, declaration: canonicalExact(declaration), unknown: {}, understood: null });
    expect(result.declaration).toEqual(declaration);
    expect(V.encodeExact(result.declaration)).toBe(V.encodeExact(declaration));
  });
});
