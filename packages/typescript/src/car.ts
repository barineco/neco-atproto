import { bytesToHex, decodeDrislPrefix, decodeFailure, normalizeFailure, readCid, readUnsignedVarint, type DecodeContext, type DecodeFailure, type NormalizedJson } from './drisl.js';

export interface CarLimits {
  readonly max_bytes: number;
  readonly max_blocks: number;
  readonly max_block_bytes: number;
}
export interface CarBlock {
  readonly offset: number;
  readonly length: number;
  readonly cid: Uint8Array;
  readonly data: Uint8Array;
}
export interface CarEnvelope {
  readonly kind: 'car';
  readonly version: 1;
  readonly roots: readonly Uint8Array[];
  readonly blocks: readonly CarBlock[];
}
const operation = 'com.atproto.sync.getRepo';
const source = 'specs/transport/car/carv1/index.md';
export function decodeCar(bytes: Uint8Array, limits: CarLimits): CarEnvelope | DecodeFailure {
  const limitContext = { operation, phase: 'limits' } as const;
  if (bytes.length > limits.max_bytes) return decodeFailure(limitContext, 'max_bytes', null, 'src/app/[locale]/specs/repository/en.mdx', [161, 167]);
  const headerContext: DecodeContext = { operation, phase: 'car_header', profile: 'dag-cbor' };
  const headerLength = readUnsignedVarint(bytes, 0, bytes.length, { operation, phase: 'car_header_varint' });
  if (headerLength.kind === 'failure') return headerLength;
  if (headerLength.value > BigInt(bytes.length - headerLength.end)) return decodeFailure(headerContext, 'truncated_header', headerLength.end, source, [64, 78]);
  const headerEnd = headerLength.end + Number(headerLength.value);
  const header = decodeDrislPrefix(bytes, headerLength.end, headerEnd, headerContext);
  if (header.kind === 'failure') return header;
  if (header.end !== headerEnd) return decodeFailure(headerContext, 'trailing_bytes', header.end);
  if (header.value.kind !== 'map' || !header.value.value.has('version') || !header.value.value.has('roots')) return decodeFailure(headerContext, 'invalid_header', null, source, [64, 73]);
  const version = header.value.value.get('version');
  if (version?.kind !== 'integer' || version.value !== 1n) return decodeFailure(headerContext, 'invalid_version', null, source, [75, 78]);
  const rootValues = header.value.value.get('roots');
  if (rootValues?.kind !== 'list' || rootValues.value.length === 0) return decodeFailure(headerContext, 'invalid_roots', null, source, [66, 78]);
  const roots: Uint8Array[] = [];
  for (const root of rootValues.value) {
    if (root.kind !== 'link') return decodeFailure(headerContext, 'invalid_roots', null, source, [66, 78]);
    roots.push(root.value);
  }
  const blocks: CarBlock[] = [];
  let position = headerEnd;
  while (position < bytes.length) {
    const offset = position;
    const length = readUnsignedVarint(bytes, position, bytes.length, { operation, phase: 'car_section_varint' });
    if (length.kind === 'failure') return length;
    if (length.value > BigInt(bytes.length - length.end)) return decodeFailure({ operation, phase: 'car_section' }, 'truncated_section', offset, source, [82, 96]);
    if (blocks.length >= limits.max_blocks) return decodeFailure(limitContext, 'max_blocks', null, 'src/app/[locale]/specs/repository/en.mdx', [163, 167]);
    const sectionEnd = length.end + Number(length.value);
    const cid = readCid(bytes, length.end, sectionEnd, { operation, phase: 'car_cid' });
    if (cid.kind === 'failure') return cid;
    if (sectionEnd - cid.end > limits.max_block_bytes) return decodeFailure(limitContext, 'max_block_bytes', null, 'src/app/[locale]/specs/repository/en.mdx', [163, 167]);
    blocks.push({ offset, length: sectionEnd - offset, cid: cid.bytes, data: bytes.subarray(cid.end, sectionEnd) });
    position = sectionEnd;
  }
  return { kind: 'car', version: 1, roots, blocks };
}
export function normalizeCar(value: CarEnvelope | DecodeFailure): NormalizedJson {
  if (value.kind === 'failure') return normalizeFailure(value);
  return { kind: 'car', version: value.version, roots: value.roots.map(bytesToHex), blocks: value.blocks.map(block => ({ offset: block.offset, length: block.length, cid: bytesToHex(block.cid), data: bytesToHex(block.data) })) };
}
