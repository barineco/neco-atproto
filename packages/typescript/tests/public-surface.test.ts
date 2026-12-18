import { readFileSync } from 'node:fs';
import { expect, test } from 'vitest';
import * as lib from '../dist/lib.js';

const EXPECTED_LIB_EXPORTS = [
  'AtprotoClient',
  'BinaryOutput',
  'CLIENT_SESSION_FAILURE_KINDS',
  'ClientError',
  'DirectAuth',
  'FetchNetworkExecutor',
  'NetworkBindingError',
  'NetworkOperationFailure',
  'NetworkOperationResult',
  'PRODUCTION_RETRY_RULES',
  'RETRY_RULE_SET',
  'RefreshCredential',
  'absoluteTarget',
  'adapter',
  'admitPermissionSetDocument',
  'authorizePermission',
  'authorizePermissionSet',
  'bytesToHex',
  'classifyNetworkOutcome',
  'decodeCar',
  'decodeDrisl',
  'decodeDrislPrefix',
  'decodeError',
  'decodeFailure',
  'decodeFrame',
  'decodeMessage',
  'decodeOutput',
  'encodeRequest',
  'exchangeDeleteSession',
  'exchangeRefreshSession',
  'executeNetworkOperation',
  'generatedPermission',
  'goals',
  'instructionDigest',
  'interpretPermission',
  'lexicon',
  'namespaceAuthority',
  'normalizeCar',
  'normalizeError',
  'normalizeFailure',
  'normalizeFrame',
  'normalizeMessage',
  'normalizeRequest',
  'normalizedJsonString',
  'operationDescriptor',
  'operationValue',
  'readCid',
  'readUnsignedVarint',
  'resolvePermission',
  'retryPermission',
  'toAtDataModel',
] as const;

const modules = ['wire', 'stream', 'permission', 'lib', 'car', 'drisl'];
test.each(modules)('hand-written %s uses adapter dispatch without declaration compatibility', name => {
  const source = readFileSync(new URL(`../src/${name}.ts`, import.meta.url), 'utf8');
  expect(source).not.toMatch(/\b(?:OperationDeclaration|BodySpec|TypeRef|PermissionDeclaration|entrypoints|roundtrip)\b|checked\.library|\bT_[0-9a-f]+\b/);
});
test.each(['wire', 'stream', 'permission'])('%s exposes pure protocol decisions', name => {
  const source = readFileSync(new URL(`../src/${name}.ts`, import.meta.url), 'utf8');
  expect(source).not.toMatch(/\bfetch\s*\(|\bXMLHttpRequest\b|https?\.request\s*\(|verifyToken\s*\(|node:fs|node:net/);
});
test('lib export surface matches expected public list and omits decodeResponse', () => {
  const actual = Object.keys(lib).sort();
  const expected = [...EXPECTED_LIB_EXPORTS].sort();
  expect(actual).toEqual(expected);
  expect('decodeResponse' in lib).toBe(false);
  expect('decodeOutput' in lib).toBe(true);
});
