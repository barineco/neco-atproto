import { semanticValues as V } from 'necoherence';
import * as adapter from './adapter.js';

export type IncludeContext = { readonly tag: 'Unavailable' } | { readonly tag: 'Resolved'; readonly audience: string | null };
export type Authorization = { readonly tag: 'Allowed' | 'Denied' | 'Unresolved' };
export type PermissionDomain = 'PermissionSet' | 'Granular' | 'DeclaredData';
export type PermissionRequest =
  | { readonly resource: 'repo'; readonly collection: string; readonly action: 'create' | 'update' | 'delete' }
  | { readonly resource: 'rpc'; readonly lxm: string; readonly aud: string };
export interface PermissionInterpretation {
  readonly tag: 'Understood' | 'Pending' | 'Ignored' | 'DeclaredData';
  readonly reason: { readonly reason: string; readonly detail?: V.ExactJson };
  readonly declaration: V.ExactJson;
  readonly unknown: Readonly<Record<string, V.ExactJson>>;
  readonly understood: adapter.UnderstoodPermission | null;
}
export interface PermissionSetValue { readonly identity: string; readonly permissions: readonly PermissionInterpretation[] }
export type PermissionAdmission =
  | { readonly tag: 'Admitted'; readonly document: V.ExactJson; readonly set: PermissionSetValue }
  | { readonly tag: 'Failed'; readonly failure: { readonly path: string; readonly condition: string } };
const actions = ['create', 'update', 'delete'] as const;
function members(value: V.ExactJson): ReadonlyMap<string, V.ExactJson> | null {
  return value.tag === 'Object' ? new Map(value.members.map(member => [member.key, member.value])) : null;
}
function string(value: V.ExactJson | undefined): string | null { return value?.tag === 'String' ? value.value : null; }
function strings(value: V.ExactJson | undefined): readonly string[] | null {
  return value?.tag === 'Array' && value.items.every(item => item.tag === 'String') ? value.items.map(item => (item as { readonly tag: 'String'; readonly value: string }).value) : null;
}
function nsid(value: string): boolean {
  const segments = value.split('.');
  const authority = segments.slice(0, -1);
  return value.length <= 317 && segments.length >= 3 && authority.join('.').length <= 253 && /^[a-zA-Z]/.test(authority[0]) && authority.every(segment => segment.length <= 63 && /^(?:[a-zA-Z0-9][a-zA-Z0-9-]*[a-zA-Z0-9]|[a-zA-Z0-9])$/.test(segment)) && /^[a-zA-Z][a-zA-Z0-9]*$/.test(segments.at(-1)!) && segments.at(-1)!.length <= 63;
}
function audience(value: string): boolean {
  const parts = value.split('#');
  return !/[\x00-\x20\x7f-\uffff]/.test(value) && parts.length === 2 && parts[0].length <= 2048 && /^did:[a-z]+:(?:[a-zA-Z0-9._:-]|%[0-9a-fA-F]{2})+$/.test(parts[0]) && !parts[0].endsWith(':')
    && /^(?:[a-zA-Z0-9._~!$&'()*+,;=:@/?-]|%[0-9a-fA-F]{2})+$/.test(parts[1]);
}
function interpretation(tag: PermissionInterpretation['tag'], declaration: V.ExactJson, reason: string, unknown: Readonly<Record<string, V.ExactJson>> = {}, understood: adapter.UnderstoodPermission | null = null): PermissionInterpretation {
  return { tag, declaration, reason: { reason }, unknown, understood };
}
export function interpretPermission(declaration: V.ExactJson, context: IncludeContext = { tag: 'Unavailable' }, domain: PermissionDomain = 'PermissionSet'): PermissionInterpretation {
  if (domain === 'DeclaredData') return interpretation('DeclaredData', declaration, 'outside-permission-grammar');
  const fields = members(declaration);
  if (fields === null || string(fields.get('type')) !== 'permission' || string(fields.get('resource')) === null) return interpretation('Ignored', declaration, 'invalid-permission-object');
  const resource = string(fields.get('resource'));
  if (resource !== 'repo' && resource !== 'rpc') return interpretation('Ignored', declaration, 'resource-not-allowed-in-set', Object.fromEntries(fields));
  if (fields.has('description') && string(fields.get('description')) === null) return interpretation('Ignored', declaration, 'invalid-description');
  const known = resource === 'repo' ? ['type', 'description', 'resource', 'collection', 'action'] : ['type', 'description', 'resource', 'lxm', 'aud', 'inheritAud'];
  const unknown = Object.fromEntries([...fields].filter(([key]) => !known.includes(key)));
  if (Object.keys(unknown).length !== 0) return interpretation('Pending', declaration, 'unknown-permission-fields', unknown);
  const targets = strings(fields.get(resource === 'repo' ? 'collection' : 'lxm'));
  if (targets === null || targets.length === 0 || resource === 'repo' && new Set(targets).size !== targets.length || targets.some(value => !nsid(value) && !(domain === 'Granular' && value === '*'))) return interpretation('Ignored', declaration, 'invalid-targets', unknown);
  let understood: adapter.UnderstoodPermission;
  if (resource === 'repo') {
    const selectedActions = fields.has('action') ? strings(fields.get('action')) : actions;
    if (selectedActions === null || new Set(selectedActions).size !== selectedActions.length || selectedActions.some(action => !actions.includes(action as typeof actions[number]))) return interpretation('Ignored', declaration, 'invalid-repo-actions', unknown);
    understood = { resource: 'repo', collections: targets, actions: selectedActions as readonly typeof actions[number][] };
  } else {
    const inherited = fields.get('inheritAud');
    if (domain === 'Granular' && inherited !== undefined) return interpretation('Ignored', declaration, 'inherit-audience-outside-set', unknown);
    if (inherited !== undefined && inherited.tag !== 'Bool') return interpretation('Ignored', declaration, 'invalid-inherit-audience', unknown);
    const inherit = inherited?.tag === 'Bool' && inherited.value;
    if (inherit && fields.has('aud')) return interpretation('Ignored', declaration, 'aud-with-inherit-audience', unknown);
    const aud = string(fields.get('aud'));
    if (inherit && context.tag === 'Resolved' && (context.audience === null || context.audience !== '*' && !audience(context.audience))) return interpretation('Ignored', declaration, 'invalid-include-audience', unknown);
    if (!inherit && aud !== '*' && !(domain === 'Granular' && aud !== null && audience(aud))) return interpretation('Ignored', declaration, 'invalid-audience', unknown);
    const selectedAudience: adapter.UnderstoodPermission & { readonly resource: 'rpc' } = { resource: 'rpc', methods: [...new Set(targets)].sort(), audience: inherit ? { kind: 'inherit' } : aud === '*' ? { kind: 'any' } : { kind: 'service', value: aud! } };
    if (targets.includes('*') && selectedAudience.audience.kind === 'any') return interpretation('Ignored', declaration, 'unrestricted-rpc-wildcards', unknown);
    understood = selectedAudience;
  }
  return interpretation('Understood', declaration, 'known-permission', unknown, understood);
}
function validateExact(value: V.ExactJson): V.ExactJson {
  V.requireEvidence(value !== null && typeof value === 'object' && !Array.isArray(value), 'normalized ExactJson');
  const node = value as unknown as Record<string, unknown>;
  const keys = Object.keys(node);
  switch (node.tag) {
    case 'Null':
      V.requireEvidence(keys.length === 1, 'normalized ExactJson');
      break;
    case 'Bool':
      V.requireEvidence(keys.length === 2 && typeof node.value === 'boolean', 'normalized ExactJson');
      break;
    case 'Integer':
      V.requireEvidence(keys.length === 2 && typeof node.value === 'string' && /^(?:0|-?[1-9][0-9]*)$/.test(node.value), 'normalized ExactJson');
      break;
    case 'Decimal':
      V.requireEvidence(keys.length === 2 && typeof node.text === 'string' && V.parseExact(node.text).tag === 'Decimal', 'normalized ExactJson');
      break;
    case 'String':
      V.requireEvidence(keys.length === 2 && typeof node.value === 'string' && V.unicodeValid(node.value), 'normalized ExactJson');
      break;
    case 'Array':
      V.requireEvidence(keys.length === 2 && Array.isArray(node.items), 'normalized ExactJson');
      for (const item of node.items as V.ExactJson[]) validateExact(item);
      break;
    case 'Object': {
      V.requireEvidence(keys.length === 2 && Array.isArray(node.members), 'normalized ExactJson');
      const seen = new Set<string>();
      for (const entry of node.members as unknown[]) {
        V.requireEvidence(entry !== null && typeof entry === 'object' && !Array.isArray(entry), 'normalized ExactJson');
        const member = entry as Record<string, unknown>;
        V.requireEvidence(Object.keys(member).length === 2 && typeof member.key === 'string' && V.unicodeValid(member.key) && Object.hasOwn(member, 'value') && !seen.has(member.key), 'normalized ExactJson');
        seen.add(member.key);
        validateExact(member.value as V.ExactJson);
      }
      break;
    }
    default:
      throw new V.SemanticEvidenceError('normalized ExactJson');
  }
  return value;
}
function generatedExact(value: unknown): V.ExactJson {
  V.requireEvidence(value !== null && typeof value === 'object' && !Array.isArray(value), 'adapter ExactJson object');
  const fields = value as Record<string, unknown>;
  V.requireEvidence(typeof fields.kind === 'string' && Object.keys(fields).length === (fields.kind === 'null' ? 1 : 2) && (fields.kind === 'null' || Object.hasOwn(fields, 'value')), 'adapter ExactJson closed fields');
  let decoded: V.ExactJson;
  switch (fields.kind) {
    case 'null': decoded = { tag: 'Null' }; break;
    case 'boolean':
      V.requireEvidence(typeof fields.value === 'boolean', 'adapter ExactJson boolean');
      decoded = { tag: 'Bool', value: fields.value };
      break;
    case 'integer':
      V.requireEvidence(typeof fields.value === 'string' && /^(?:0|-?[1-9][0-9]*)$/.test(fields.value), 'adapter ExactJson normalized integer');
      decoded = { tag: 'Integer', value: fields.value };
      break;
    case 'decimal':
      V.requireEvidence(typeof fields.value === 'string' && V.parseExact(fields.value).tag === 'Decimal', 'adapter ExactJson decimal');
      decoded = { tag: 'Decimal', text: fields.value };
      break;
    case 'string':
      V.requireEvidence(typeof fields.value === 'string', 'adapter ExactJson string');
      decoded = { tag: 'String', value: fields.value };
      break;
    case 'array':
      V.requireEvidence(Array.isArray(fields.value), 'adapter ExactJson array');
      decoded = { tag: 'Array', items: fields.value.map(generatedExact) };
      break;
    case 'object': {
      V.requireEvidence(Array.isArray(fields.value), 'adapter ExactJson object members');
      const members = fields.value.map((member: unknown) => {
        V.requireEvidence(member !== null && typeof member === 'object' && !Array.isArray(member), 'adapter ExactJson member');
        const pair = member as Record<string, unknown>;
        V.requireEvidence(Object.keys(pair).length === 2 && typeof pair.key === 'string' && Object.hasOwn(pair, 'value'), 'adapter ExactJson member fields');
        return { key: pair.key, value: generatedExact(pair.value) };
      });
      V.requireEvidence(new Set(members.map(member => member.key)).size === members.length, 'adapter ExactJson unique members');
      decoded = { tag: 'Object', members };
      break;
    }
    default: throw new V.SemanticEvidenceError('adapter ExactJson kind');
  }
  return validateExact(decoded);
}
export function generatedPermission(value: adapter.PermissionInterpretation): PermissionInterpretation {
  return {
    tag: value.status === 'understood' ? 'Understood' : value.status === 'pending' ? 'Pending' : value.status === 'ignored' ? 'Ignored' : 'DeclaredData',
    declaration: generatedExact(value.declaration),
    reason: value.reason.detail === undefined ? { reason: value.reason.reason } : { reason: value.reason.reason, detail: V.toExact(value.reason.detail) },
    unknown: Object.fromEntries(Object.entries(value.unknown).map(([key, item]) => [key, generatedExact(item)])),
    understood: value.understood,
  };
}
type AdmissionFailure = Extract<PermissionAdmission, { readonly tag: 'Failed' }>;
function admissionFailure(path: string, condition: string): AdmissionFailure { return { tag: 'Failed', failure: { path, condition } }; }
function child(path: string, key: string): string { return path + '/' + key.replace(/~/g, '~0').replace(/\//g, '~1'); }
function metadataFailure(fields: ReadonlyMap<string, V.ExactJson>, path: string): AdmissionFailure | null {
  for (const key of ['description', 'title', 'detail']) if (fields.has(key) && string(fields.get(key)) === null) return admissionFailure(child(path, key), 'string');
  for (const key of ['title:lang', 'detail:lang']) {
    if (!fields.has(key)) continue;
    const translations = members(fields.get(key)!);
    if (translations === null) return admissionFailure(child(path, key), 'language-map');
    for (const [language, text] of translations) {
      const pointer = child(child(path, key), language);
      if (text.tag !== 'String') return admissionFailure(pointer, 'string');
      if (adapter.recognize_format('language', language) !== true) return admissionFailure(pointer, 'language-tag');
    }
  }
  return null;
}
function arrayAttributeFailure(fields: ReadonlyMap<string, V.ExactJson>, key: string, tag: V.ExactJson['tag'], path: string, required = false): AdmissionFailure | null {
  const value = fields.get(key);
  const pointer = child(path, key);
  if (value === undefined) return required ? admissionFailure(pointer, 'MissingAttribute') : null;
  if (value.tag !== 'Array') return admissionFailure(pointer, 'AttributeType');
  const index = value.items.findIndex(item => item.tag !== tag);
  return index >= 0 ? admissionFailure(child(pointer, String(index)), 'AttributeType') : null;
}
function definitionFailure(value: V.ExactJson, path: string, named: boolean): AdmissionFailure | null {
  const fields = members(value);
  if (fields === null) return admissionFailure(path, 'AttributeType');
  const kind = string(fields.get('type'));
  if (kind === null) return admissionFailure(child(path, 'type'), fields.has('type') ? 'AttributeType' : 'MissingAttribute');
  const permitted = named ? ['boolean', 'integer', 'string', 'bytes', 'cid-link', 'blob', 'object', 'array', 'token'] : ['boolean', 'integer', 'string', 'bytes', 'cid-link', 'blob', 'array', 'ref', 'union', 'unknown'];
  const kinds = ['boolean', 'integer', 'string', 'bytes', 'cid-link', 'blob', 'object', 'params', 'array', 'ref', 'union', 'record', 'unknown', 'token', 'query', 'procedure', 'subscription', 'permission-set', 'permission'];
  if (!permitted.includes(kind)) return admissionFailure(child(path, 'type'), kinds.includes(kind) ? 'TypeContext' : 'UnknownType');
  const metadata = metadataFailure(fields, path);
  if (metadata !== null) return admissionFailure(metadata.failure.path, metadata.failure.condition === 'language-tag' ? 'InvalidIdentity' : 'AttributeType');
  if (['boolean', 'integer', 'string'].includes(kind) && fields.has('const') && fields.has('default')) return admissionFailure(child(path, 'default'), 'ExclusiveAttributes');
  const scalar = kind === 'boolean' ? 'Bool' : kind === 'integer' ? 'Integer' : 'String';
  for (const key of ['const', 'default']) if (['boolean', 'integer', 'string'].includes(kind) && fields.has(key) && fields.get(key)?.tag !== scalar) return admissionFailure(child(path, key), 'AttributeType');
  const ranges = kind === 'integer' ? [['minimum', 'maximum']] : kind === 'string' ? [['minLength', 'maxLength'], ['minGraphemes', 'maxGraphemes']] : kind === 'bytes' || kind === 'array' ? [['minLength', 'maxLength']] : kind === 'blob' ? [['maxSize', 'maxSize']] : [];
  for (const [minimum, maximum] of ranges) {
    for (const key of new Set([minimum, maximum])) {
      const attribute = fields.get(key);
      if (attribute === undefined) continue;
      if (attribute.tag !== 'Integer') return admissionFailure(child(path, key), 'AttributeType');
      if (kind !== 'integer' && BigInt(attribute.value) < 0n) return admissionFailure(child(path, key), 'InvalidConstraintRange');
    }
    const min = fields.get(minimum), max = fields.get(maximum);
    if (min?.tag === 'Integer' && max?.tag === 'Integer' && BigInt(min.value) > BigInt(max.value)) return admissionFailure(path, 'InvalidConstraintRange');
  }
  for (const key of kind === 'string' ? ['enum', 'knownValues'] : kind === 'integer' ? ['enum'] : []) {
    const failure = arrayAttributeFailure(fields, key, kind === 'string' ? 'String' : 'Integer', path);
    if (failure !== null) return failure;
    const array = fields.get(key);
    if (key === 'enum' && array?.tag === 'Array' && new Set(array.items.map(V.encodeExact)).size !== array.items.length) return admissionFailure(child(path, key), 'DuplicateName');
  }
  if (kind === 'string' && fields.has('format') && string(fields.get('format')) === null) return admissionFailure(child(path, 'format'), 'AttributeType');
  if (kind === 'integer' || kind === 'string') {
    const enumeration = fields.get('enum');
    for (const key of ['const', 'default']) {
      const candidate = fields.get(key);
      if (candidate === undefined) continue;
      if (enumeration?.tag === 'Array' && !enumeration.items.some(item => V.encodeExact(item) === V.encodeExact(candidate))) return admissionFailure(child(path, key), 'InvalidDefault');
      if (candidate.tag === 'Integer') {
        const minimum = fields.get('minimum'), maximum = fields.get('maximum');
        if (minimum?.tag === 'Integer' && BigInt(candidate.value) < BigInt(minimum.value) || maximum?.tag === 'Integer' && BigInt(candidate.value) > BigInt(maximum.value)) return admissionFailure(child(path, key), 'InvalidDefault');
      } else if (candidate.tag === 'String') {
        const size = BigInt(new TextEncoder().encode(candidate.value).length);
        const minimum = fields.get('minLength'), maximum = fields.get('maxLength');
        if (minimum?.tag === 'Integer' && size < BigInt(minimum.value) || maximum?.tag === 'Integer' && size > BigInt(maximum.value)) return admissionFailure(child(path, key), 'InvalidDefault');
        const format = string(fields.get('format'));
        if (format !== null && adapter.format_defined(format) && !adapter.recognize_format(format, candidate.value)) return admissionFailure(child(path, key), 'InvalidDefault');
        const minimumGraphemes = fields.get('minGraphemes'), maximumGraphemes = fields.get('maxGraphemes');
        if (minimumGraphemes?.tag === 'Integer' || maximumGraphemes?.tag === 'Integer') {
          const count = adapter.grapheme_count(candidate.value);
          if (minimumGraphemes?.tag === 'Integer' && count < BigInt(minimumGraphemes.value) || maximumGraphemes?.tag === 'Integer' && count > BigInt(maximumGraphemes.value)) return admissionFailure(child(path, key), 'InvalidDefault');
        }
      }
    }
  }
  if (kind === 'object') {
    const properties = members(fields.get('properties') ?? { tag: 'Null' });
    if (properties === null) return admissionFailure(child(path, 'properties'), fields.has('properties') ? 'AttributeType' : 'MissingRequiredAttribute');
    for (const key of ['required', 'nullable']) {
      const failure = arrayAttributeFailure(fields, key, 'String', path);
      if (failure !== null) return failure;
      const names = strings(fields.get(key));
      if (names === null) continue;
      if (new Set(names).size !== names.length) return admissionFailure(child(path, key), 'DuplicateName');
      if (names.some(name => !properties.has(name))) return admissionFailure(child(path, key), 'PresenceName');
    }
    for (const [name, schema] of properties) {
      const failure = definitionFailure(schema, child(child(path, 'properties'), name), false);
      if (failure !== null) return failure;
    }
  }
  if (kind === 'array') return fields.has('items') ? definitionFailure(fields.get('items')!, child(path, 'items'), false) : admissionFailure(child(path, 'items'), 'MissingAttribute');
  if (kind === 'ref' && string(fields.get('ref')) === null) return admissionFailure(child(path, 'ref'), fields.has('ref') ? 'AttributeType' : 'MissingAttribute');
  if (kind === 'union') {
    const failure = arrayAttributeFailure(fields, 'refs', 'String', path, true);
    if (failure !== null) return failure;
    const refs = strings(fields.get('refs'))!;
    if (new Set(refs).size !== refs.length) return admissionFailure(child(path, 'refs'), 'DuplicateName');
    if (fields.has('closed') && fields.get('closed')?.tag !== 'Bool') return admissionFailure(child(path, 'closed'), 'AttributeType');
    if (fields.get('closed')?.tag === 'Bool' && (fields.get('closed') as { value: boolean }).value && refs.length === 0) return admissionFailure(child(path, 'refs'), 'EmptyClosedUnion');
  }
  if (kind === 'blob') {
    const failure = arrayAttributeFailure(fields, 'accept', 'String', path);
    if (failure !== null) return failure;
    const accepted = strings(fields.get('accept'));
    const mimeToken = /^[a-zA-Z0-9!#$%&'+.\-^_`|~]+$/;
    if (accepted !== null && accepted.some(pattern => {
      if (pattern === '*/*') return false;
      const parts = pattern.split('/');
      return parts.length !== 2 || !mimeToken.test(parts[0]) || parts[1] !== '*' && !mimeToken.test(parts[1]);
    })) return admissionFailure(child(path, 'accept'), 'InvalidConstraintRange');
  }
  return null;
}
export function admitPermissionSetDocument(document: V.ExactJson): PermissionAdmission {
  const fail = (path: string, condition: string): PermissionAdmission => ({ tag: 'Failed', failure: { path, condition } });
  try { validateExact(document); }
  catch { return fail('', 'invalid-exact-json'); }
  const fields = members(document);
  if (fields === null) return fail('', 'document-object');
  if (fields.get('lexicon')?.tag !== 'Integer' || (fields.get('lexicon') as { readonly value: string }).value !== '1') return fail('/lexicon', 'lexicon-version');
  const documentMetadata = metadataFailure(fields, '');
  if (documentMetadata !== null) return documentMetadata;
  if (fields.has('revision') && fields.get('revision')?.tag !== 'Integer') return fail('/revision', 'integer');
  const id = string(fields.get('id'));
  if (id === null || !nsid(id)) return fail('/id', 'document-nsid');
  const defs = members(fields.get('defs') ?? { tag: 'Null' });
  if (defs === null) return fail('/defs', 'definitions-object');
  if (defs.size === 0) return fail('/defs', 'empty-definitions');
  const main = members(defs.get('main') ?? { tag: 'Null' });
  if (main === null || string(main.get('type')) !== 'permission-set') return fail('/defs/main/type', 'permission-set-main');
  for (const [name, definition] of defs) {
    const pointer = child('/defs', name);
    if (name.length === 0 || /[#@\s]/u.test(name)) return fail(pointer, 'InvalidIdentity');
    const definitionFields = members(definition);
    if (definitionFields === null) return fail(pointer, 'AttributeType');
    const kind = string(definitionFields.get('type'));
    if (name !== 'main' && kind !== null && ['query', 'procedure', 'subscription', 'record', 'permission-set'].includes(kind)) return fail(pointer, 'MainPlacement');
    const metadata = metadataFailure(definitionFields, pointer);
    if (metadata !== null) return name === 'main' ? metadata : admissionFailure(metadata.failure.path, metadata.failure.condition === 'language-tag' ? 'InvalidIdentity' : 'AttributeType');
    if (name !== 'main') {
      const failure = definitionFailure(definition, pointer, true);
      if (failure !== null) return failure;
    }
  }
  const permissions = main.get('permissions');
  if (permissions === undefined) return fail('/defs/main/permissions', 'required');
  if (permissions.tag !== 'Array') return fail('/defs/main/permissions', 'array');
  for (let index = 0; index < permissions.items.length; index++) {
    const permission = members(permissions.items[index]);
    const path = '/defs/main/permissions/' + index;
    if (permission === null) return fail(path, 'permission-object');
    const metadata = metadataFailure(permission, path);
    if (metadata !== null) return metadata;
    if (string(permission.get('type')) !== 'permission') return fail(path + '/type', 'permission-type');
    if (string(permission.get('resource')) === null) return fail(path + '/resource', 'required-string');
    for (const key of ['collection', 'action', 'lxm', 'accept', 'attr']) if (permission.has(key) && strings(permission.get(key)) === null) return fail(path + '/' + key, 'string-array');
    if (permission.has('aud') && string(permission.get('aud')) === null) return fail(path + '/aud', 'string');
    if (permission.has('inheritAud') && permission.get('inheritAud')?.tag !== 'Bool') return fail(path + '/inheritAud', 'boolean');
    const resource = string(permission.get('resource'));
    if (resource === 'repo' || resource === 'rpc') {
      const key = resource === 'repo' ? 'collection' : 'lxm';
      const targets = strings(permission.get(key));
      if (targets === null) return fail(path + '/' + key, 'required');
      if (targets.length === 0 || targets.some(target => !nsid(target))) return fail(path + '/' + key, 'target-nsids');
      if (resource === 'repo' && new Set(targets).size !== targets.length) return fail(path + '/' + key, 'unique');
      const selectedActions = strings(permission.get('action'));
      if (resource === 'repo' && selectedActions !== null && (new Set(selectedActions).size !== selectedActions.length || selectedActions.some(action => !actions.includes(action as typeof actions[number])))) return fail(path + '/action', 'repo-actions');
      const inherited = permission.get('inheritAud');
      if (resource === 'rpc' && !permission.has('aud') && (inherited?.tag !== 'Bool' || !inherited.value)) return fail(path + '/aud', 'wildcard-or-inherit');
    }
  }
  return { tag: 'Admitted', document, set: { identity: id, permissions: permissions.items.map(permission => interpretPermission(permission)) } };
}
export function namespaceAuthority(setNsid: string, target: string): boolean {
  if (!nsid(setNsid) || !nsid(target)) return false;
  const group = setNsid.split('.').slice(0, -1);
  const resource = target.split('.');
  return resource.length > group.length && group.every((segment, index) => segment === resource[index]);
}
export function authorizePermission(setNsid: string, permission: PermissionInterpretation, request: PermissionRequest, context: IncludeContext): Authorization {
  const value = permission.understood;
  if (permission.tag !== 'Understood' || value === null || value.resource !== request.resource) return { tag: 'Denied' };
  const target = request.resource === 'repo' ? request.collection : request.lxm;
  if (!namespaceAuthority(setNsid, target)) return { tag: 'Denied' };
  if (value.resource === 'repo' && request.resource === 'repo') return { tag: value.collections.includes(request.collection) && !value.collections.includes('*') && value.actions.includes(request.action) ? 'Allowed' : 'Denied' };
  if (value.resource !== 'rpc' || request.resource !== 'rpc' || !audience(request.aud)) return { tag: 'Denied' };
  const methods = new Set(value.methods);
  if (!methods.has(request.lxm) || methods.has('*')) return { tag: 'Denied' };
  if (value.audience.kind === 'any') return { tag: 'Allowed' };
  if (value.audience.kind === 'service') return { tag: 'Denied' };
  if (context.tag === 'Unavailable') return { tag: 'Unresolved' };
  return { tag: context.audience === '*' || context.audience !== null && context.audience === request.aud && audience(context.audience) ? 'Allowed' : 'Denied' };
}
export function resolvePermission(permission: PermissionInterpretation, context: IncludeContext): PermissionInterpretation {
  if (permission.tag === 'Understood' && permission.understood?.resource === 'rpc' && permission.understood.audience.kind === 'inherit' && context.tag === 'Resolved' && context.audience === null) return { ...permission, tag: 'Ignored', reason: { reason: 'include-audience-absent' }, understood: null };
  if (permission.tag === 'Understood' && permission.understood?.resource === 'rpc' && permission.understood.audience.kind === 'inherit' && context.tag === 'Resolved' && context.audience !== '*' && !audience(context.audience!)) return { ...permission, tag: 'Ignored', reason: { reason: 'invalid-include-audience' }, understood: null };
  return permission;
}
export function authorizePermissionSet(set: PermissionSetValue | adapter.PermissionSet | string, request: PermissionRequest, context: IncludeContext): Authorization {
  const selected = typeof set === 'string' ? adapter.permissionSet(set) : set;
  if (selected === undefined) return { tag: 'Unresolved' };
  const permissions = 'marker_type' in selected ? selected.permissions.map(generatedPermission) : selected.permissions;
  let unresolved = false;
  for (const permission of permissions) {
    const result = authorizePermission(selected.identity, resolvePermission(permission, context), request, context);
    if (result.tag === 'Allowed') return result;
    if (result.tag === 'Unresolved') unresolved = true;
  }
  return { tag: unresolved ? 'Unresolved' : 'Denied' };
}
