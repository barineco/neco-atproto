# SPDX-FileCopyrightText: 2026 barineco
# SPDX-License-Identifier: MIT

from __future__ import annotations

from typing import assert_type

from neco_atproto import adapter
from neco_atproto.client import (
    _CREATE_POST_OUTPUT_TYPE,
    _GET_POST_THREAD_OUTPUT_TYPE,
    _GET_PROFILE_OUTPUT_TYPE,
    _GET_TIMELINE_OUTPUT_TYPE,
    AtprotoClient,
    CreatePostOutput,
    GetPostThreadOutput,
    GetProfileOutput,
    GetTimelineOutput,
)
from neco_atproto.stream import (
    ErrorFrame,
    IgnoredFrame,
    MessageFailure,
    RawStreamFrame,
    SubscribeReposMessage,
    SubscribeReposPayload,
    decode_message,
)


def _check_static_types(client: AtprotoClient, frame: RawStreamFrame) -> None:
    assert_type(client.get_profile("alice.test"), GetProfileOutput)
    assert_type(client.get_timeline(), GetTimelineOutput)
    assert_type(client.create_post("hello"), CreatePostOutput)
    assert_type(client.get_post_thread("at://did:plc:alice/app.bsky.feed.post/1"), GetPostThreadOutput)

    assert_type(adapter.LEXICON_RUNTIME.decode_exact(_GET_PROFILE_OUTPUT_TYPE, {}), GetProfileOutput)
    assert_type(adapter.LEXICON_RUNTIME.decode_exact(_GET_TIMELINE_OUTPUT_TYPE, {}), GetTimelineOutput)
    assert_type(adapter.LEXICON_RUNTIME.decode_exact(_CREATE_POST_OUTPUT_TYPE, {}), CreatePostOutput)
    assert_type(adapter.LEXICON_RUNTIME.decode_exact(_GET_POST_THREAD_OUTPUT_TYPE, {}), GetPostThreadOutput)

    assert_type(
        decode_message(frame),
        SubscribeReposMessage[SubscribeReposPayload] | ErrorFrame | IgnoredFrame | MessageFailure,
    )


def test_static_types_module_loads() -> None:
    assert callable(_check_static_types)
