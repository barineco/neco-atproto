// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

import { describe, expectTypeOf, test } from 'vitest';
import {
  type AtprotoClient,
  type CreatePostOutput,
  type GetPostThreadOutput,
  type GetProfileOutput,
  type GetTimelineOutput,
  type MessageFailure,
  type RawStreamFrame,
  type StreamMessage,
  type SubscribeReposMessage,
  type decodeMessage,
  type lexicon,
} from '../dist/lib.js';

describe('FI-6 static type preservation', () => {
  test('decodeMessage produces generated SubscribeReposMessage type', () => {
    expectTypeOf<ReturnType<typeof decodeMessage>>().toEqualTypeOf<StreamMessage | MessageFailure>();
    type MessageBranch = Extract<StreamMessage, { readonly kind: 'message' }>;
    expectTypeOf<MessageBranch['value']>().toEqualTypeOf<SubscribeReposMessage>();
    expectTypeOf<SubscribeReposMessage>().toEqualTypeOf<
      lexicon.TypeMap['com.atproto.sync.subscribeRepos@/defs/main/message/schema']
    >();
    expectTypeOf<Parameters<typeof decodeMessage>>().toEqualTypeOf<[frame: RawStreamFrame]>();
  });

  test('typed client operations return generated Lexicon output types', () => {
    expectTypeOf<Awaited<ReturnType<AtprotoClient['getProfile']>>>().toEqualTypeOf<GetProfileOutput>();
    expectTypeOf<Awaited<ReturnType<AtprotoClient['getTimeline']>>>().toEqualTypeOf<GetTimelineOutput>();
    expectTypeOf<Awaited<ReturnType<AtprotoClient['createPost']>>>().toEqualTypeOf<CreatePostOutput>();
    expectTypeOf<Awaited<ReturnType<AtprotoClient['getPostThread']>>>().toEqualTypeOf<GetPostThreadOutput>();
  });
});
