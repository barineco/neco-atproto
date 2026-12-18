# SPDX-FileCopyrightText: 2026 barineco
# SPDX-License-Identifier: MIT

from neco_atproto.client import ValueFailure  # type: ignore[attr-defined]
from neco_atproto.stream import ABSENT, SubscribeReposMessage  # type: ignore[attr-defined]

_unused = (ValueFailure, ABSENT)


def _check_removed_discriminator(msg: SubscribeReposMessage[object]) -> object:
    return msg.discriminator  # type: ignore[attr-defined]
