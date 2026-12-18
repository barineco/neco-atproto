// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

import { describe, expect, test } from 'vitest';
import { semanticValues as V } from 'necoherence';
import {
  adapter,
  decodeMessage,
  normalizeMessage,
  toAtDataModel,
  type StreamMessage,
} from '../dist/lib.js';
import { exactToNormalized, NormalizedBytesError } from '../dist/stream.js';

const ATPROTO_BYTES_POLICY: V.BytesPolicy = {
  reference: {
    identity: 'atproto-data-model',
    revision: '1',
    content_digest: 'fd9932c6520dec75975131d25ad0d5624c4f8979e035ee15eee9381008c95af2',
  },
  padding_optional: true,
  alphabet: { tag: 'Standard' },
  strict_pad_bits: true,
  wrapper: 'binary',
};

function referenceUnpaddedStandardBase64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64').replace(/=+$/, '');
}

function deterministicInputs(): Uint8Array[] {
  const lengths: number[] = [];
  for (let len = 0; len <= 64; len += 1) lengths.push(len);
  lengths.push(192, 193, 256);
  const cases: Uint8Array[] = [];
  for (const len of lengths) {
    cases.push(new Uint8Array(len));
    cases.push(new Uint8Array(len).fill(0xff));
    const seq = new Uint8Array(len);
    for (let i = 0; i < len; i += 1) seq[i] = i % 256;
    cases.push(seq);
  }
  return cases;
}

describe('atproto $bytes JSON codec and entry points', () => {
  test('deterministic vectors match official unpadded standard base64 and roundtrip across entries', () => {
    for (const input of deterministicInputs()) {
      const expected = referenceUnpaddedStandardBase64(input);
      const encoded = V.base64Encode(input, ATPROTO_BYTES_POLICY);
      expect(encoded).toBe(expected);
      expect(encoded).not.toContain('=');
      expect(encoded).toMatch(/^[A-Za-z0-9+/]*$/);

      const decoded = V.base64DecodeChecked(encoded, ATPROTO_BYTES_POLICY);
      expect(decoded).toEqual(input);
      expect(V.base64Encode(decoded, ATPROTO_BYTES_POLICY)).toBe(encoded);

      const model = toAtDataModel({ kind: 'bytes', value: input });
      expect(model).toEqual({ kind: 'model', value: { $bytes: expected } });

      const syncMessage: StreamMessage = {
        kind: 'message',
        variant: '#sync',
        value: {
          branch: 'com.atproto.sync.subscribeRepos#sync',
          value: {
            $type: 'com.atproto.sync.subscribeRepos#sync',
            blocks: input,
            did: 'did:plc:ewvi7nxzyoun6zhxrhs64oiz',
            rev: '3jzfcijpj2z2a',
            seq: 1n,
            time: '2026-10-05T00:00:00.000Z',
          },
        },
      };
      expect(normalizeMessage(syncMessage)).toEqual({
        kind: 'message',
        variant: '#sync',
        value: {
          blocks: { $bytes: expected },
          did: 'did:plc:ewvi7nxzyoun6zhxrhs64oiz',
          rev: '3jzfcijpj2z2a',
          seq: 1,
          time: '2026-10-05T00:00:00.000Z',
        },
      });
    }

    const len192 = V.base64Encode(new Uint8Array(192).fill(0xab), ATPROTO_BYTES_POLICY);
    expect(len192.length).toBe(256);
    expect(V.base64DecodeChecked(len192, ATPROTO_BYTES_POLICY)).toEqual(new Uint8Array(192).fill(0xab));

    const len193Unpadded = V.base64Encode(new Uint8Array(193).fill(0xab), ATPROTO_BYTES_POLICY);
    expect(len193Unpadded.length).toBe(258);
    const len193Padded = `${len193Unpadded}==`;
    expect(len193Padded.length).toBe(260);
    expect(V.base64DecodeChecked(len193Unpadded, ATPROTO_BYTES_POLICY)).toEqual(new Uint8Array(193).fill(0xab));
    expect(V.base64DecodeChecked(len193Padded, ATPROTO_BYTES_POLICY)).toEqual(new Uint8Array(193).fill(0xab));

    const len256 = V.base64Encode(new Uint8Array(256).fill(0xcd), ATPROTO_BYTES_POLICY);
    expect(len256.length).toBe(342);
    expect(V.base64DecodeChecked(len256, ATPROTO_BYTES_POLICY)).toEqual(new Uint8Array(256).fill(0xcd));
  });

  test('RFC 4648 section 10 vectors and optional padding acceptance', () => {
    const vectors: readonly [string, string][] = [
      ['', ''],
      ['f', 'Zg=='],
      ['fo', 'Zm8='],
      ['foo', 'Zm9v'],
      ['foob', 'Zm9vYg=='],
      ['fooba', 'Zm9vYmE='],
      ['foobar', 'Zm9vYmFy'],
    ];
    const utf8 = new TextEncoder();
    for (const [plain, padded] of vectors) {
      const raw = utf8.encode(plain);
      expect(V.base64DecodeChecked(padded, ATPROTO_BYTES_POLICY)).toEqual(raw);
      const unpadded = V.base64Encode(raw, ATPROTO_BYTES_POLICY);
      expect(unpadded).toBe(padded.replace(/=+$/, ''));
      expect(V.base64DecodeChecked(unpadded, ATPROTO_BYTES_POLICY)).toEqual(raw);
    }

    for (const accepted of ['AQ', 'AQ==']) {
      expect(V.base64DecodeChecked(accepted, ATPROTO_BYTES_POLICY)).toEqual(Uint8Array.of(0x01));
    }
  });

  test('rejects all five invalid BytesCodecCondition cases', () => {
    const invalidCases: readonly [string, V.BytesCodecCondition][] = [
      ['-_8=', { tag: 'InvalidCharacter', offset: 0, byte: 0x2d }],
      ['AQ=', { tag: 'PaddingCount', expected: 2, found: 1 }],
      ['AQ===', { tag: 'PaddingCount', expected: 2, found: 3 }],
      ['AQ=ID', { tag: 'PaddingPosition', offset: 2 }],
      ['A', { tag: 'InvalidLength' }],
      ['AQIDB', { tag: 'InvalidLength' }],
      ['=', { tag: 'PaddingCount', expected: 0, found: 1 }],
      ['==', { tag: 'PaddingCount', expected: 0, found: 2 }],
      ['AR', { tag: 'NonZeroPaddingBits', offset: 1 }],
      ['AR==', { tag: 'NonZeroPaddingBits', offset: 1 }],
    ];
    for (const [text, expected] of invalidCases) {
      let caught: unknown;
      try {
        V.base64DecodeChecked(text, ATPROTO_BYTES_POLICY);
      } catch (error) {
        caught = error;
      }
      expect(caught).toBeInstanceOf(V.BytesCodecFailure);
      expect((caught as V.BytesCodecFailure).condition).toEqual(expected);
    }
  });

  test('enforces policy and normalization across stream and lexicon entries', () => {
    const profilePolicy = adapter.profileSignatures.library.profile.bytes_policy;
    expect(profilePolicy).toEqual(ATPROTO_BYTES_POLICY);

    const paddedInfo: StreamMessage = {
      kind: 'message',
      variant: '#info',
      value: {
        branch: 'com.atproto.sync.subscribeRepos#info',
        value: {
          $type: 'com.atproto.sync.subscribeRepos#info',
          name: 'FutureInfo',
          extra: { $bytes: 'AQ==' },
        },
      },
    };
    expect(normalizeMessage(paddedInfo)).toEqual({
      kind: 'message',
      variant: '#info',
      value: {
        name: 'FutureInfo',
        extra: { $bytes: 'AQ' },
      },
    });

    for (const invalidText of ['-_8=', 'AR', 'AR==', 'AQ=', 'AQ=ID', 'A', '=']) {
      const invalidInfo: StreamMessage = {
        kind: 'message',
        variant: '#info',
        value: {
          branch: 'com.atproto.sync.subscribeRepos#info',
          value: {
            $type: 'com.atproto.sync.subscribeRepos#info',
            name: 'FutureInfo',
            extra: { $bytes: invalidText },
          },
        },
      };
      expect(normalizeMessage(invalidInfo)).toEqual({
        kind: 'failure',
        operation: 'com.atproto.sync.subscribeRepos',
        phase: 'message',
        condition: 'schema_violation',
        offset: null,
        path: '/extra',
      });
    }

    const decodedFrame = decodeMessage({
      kind: 'frame',
      op: 1,
      t: '#info',
      payload: Uint8Array.of(0xa2, 0x61, 0x62, 0x41, 0x01, 0x64, 0x6e, 0x61, 0x6d, 0x65, 0x61, 0x78),
    });
    expect(normalizeMessage(decodedFrame)).toEqual({
      kind: 'message',
      variant: '#info',
      value: { name: 'x', b: { $bytes: 'AQ' } },
    });

    const syncCodecLookup = adapter.codec('com.atproto.sync.subscribeRepos#sync@/defs/sync');
    expect(syncCodecLookup.tag).toBe('Codec');
    if (syncCodecLookup.tag !== 'Codec') throw new Error('expected sync codec');

    const decodedPadded = adapter.lexiconRuntime.decode(
      'com.atproto.sync.subscribeRepos#sync@/defs/sync',
      V.toExact({
        blocks: { $bytes: 'AQ==' },
        did: 'did:plc:ewvi7nxzyoun6zhxrhs64oiz',
        rev: '3jzfcijpj2z2a',
        seq: 1,
        time: '2026-10-05T00:00:00.000Z',
      }),
    );
    expect(decodedPadded.blocks).toEqual(Uint8Array.of(0x01));
    expect(
      V.fromExact(
        adapter.lexiconRuntime.encode(
          'com.atproto.sync.subscribeRepos#sync@/defs/sync',
          decodedPadded,
        ),
      ),
    ).toEqual({
      blocks: { $bytes: 'AQ' },
      did: 'did:plc:ewvi7nxzyoun6zhxrhs64oiz',
      rev: '3jzfcijpj2z2a',
      seq: 1n,
      time: '2026-10-05T00:00:00.000Z',
    });

    for (const rejected of ['-_8=', 'AR', 'AR==', 'AQ=', 'AQ=ID', 'A', '=']) {
      expect(() =>
        syncCodecLookup.decode(
          JSON.stringify({
            blocks: { $bytes: rejected },
            did: 'did:plc:ewvi7nxzyoun6zhxrhs64oiz',
            rev: '3jzfcijpj2z2a',
            seq: 1,
            time: '2026-10-05T00:00:00.000Z',
          }),
        ),
      ).toThrow();
    }

    const linkBytes = Uint8Array.of(1, 0x71, 0x12, 0x20, ...new Array<number>(32).fill(0));
    expect(toAtDataModel({ kind: 'link', value: linkBytes })).toEqual({
      kind: 'model',
      value: { $link: 'bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' },
    });
  });

  test('exactToNormalized throws NormalizedBytesError with condition tag and path across all five conditions', () => {
    const cases: readonly [string, V.BytesCodecCondition][] = [
      ['-_8=', { tag: 'InvalidCharacter', offset: 0, byte: 0x2d }],
      ['AQ=', { tag: 'PaddingCount', expected: 2, found: 1 }],
      ['AQ===', { tag: 'PaddingCount', expected: 2, found: 3 }],
      ['AQ=ID', { tag: 'PaddingPosition', offset: 2 }],
      ['A', { tag: 'InvalidLength' }],
      ['AQIDB', { tag: 'InvalidLength' }],
      ['=', { tag: 'PaddingCount', expected: 0, found: 1 }],
      ['==', { tag: 'PaddingCount', expected: 0, found: 2 }],
      ['AR', { tag: 'NonZeroPaddingBits', offset: 1 }],
      ['AR==', { tag: 'NonZeroPaddingBits', offset: 1 }],
    ];
    for (const [invalidText, expected] of cases) {
      let caught: unknown;
      try {
        exactToNormalized(
          V.toExact({ name: 'FutureInfo', extra: { $bytes: invalidText } }),
          true,
          undefined,
        );
      } catch (error) {
        caught = error;
      }
      expect(caught).toBeInstanceOf(NormalizedBytesError);
      const err = caught as NormalizedBytesError;
      expect(err.path).toBe('/extra/$bytes');
      expect(err.cause).toBeInstanceOf(V.BytesCodecFailure);
      expect(err.cause.condition).toEqual(expected);
      expect(err.cause.condition.tag).toBe(expected.tag);

      let nestedCaught: unknown;
      try {
        exactToNormalized(
          V.toExact({ name: 'FutureInfo', items: [{ $bytes: invalidText }] }),
          true,
          undefined,
        );
      } catch (error) {
        nestedCaught = error;
      }
      expect(nestedCaught).toBeInstanceOf(NormalizedBytesError);
      const nestedErr = nestedCaught as NormalizedBytesError;
      expect(nestedErr.path).toBe('/items/0/$bytes');
      expect(nestedErr.cause.condition.tag).toBe(expected.tag);
    }
  });
});
