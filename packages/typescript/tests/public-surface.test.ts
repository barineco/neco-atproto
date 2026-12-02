import { readFileSync } from 'node:fs';
import { expect, test } from 'vitest';

const modules = ['wire', 'stream', 'permission', 'lib', 'car', 'drisl'];
test.each(modules)('hand-written %s uses adapter dispatch without declaration compatibility', name => {
  const source = readFileSync(new URL(`../src/${name}.ts`, import.meta.url), 'utf8');
  expect(source).not.toMatch(/\b(?:OperationDeclaration|BodySpec|TypeRef|PermissionDeclaration|entrypoints|roundtrip)\b|checked\.library|\bT_[0-9a-f]+\b/);
});
test.each(['wire', 'stream', 'permission'])('%s exposes pure protocol decisions', name => {
  const source = readFileSync(new URL(`../src/${name}.ts`, import.meta.url), 'utf8');
  expect(source).not.toMatch(/\bfetch\s*\(|\bXMLHttpRequest\b|https?\.request\s*\(|verifyToken\s*\(|node:fs|node:net/);
});
