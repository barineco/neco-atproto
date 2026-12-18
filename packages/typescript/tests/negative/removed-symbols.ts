// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

// @ts-expect-error decodeResponse was removed from the public API
import { decodeResponse as _libDecodeResponse } from '../../dist/lib.js';
// @ts-expect-error decodeResponse was removed from wire
import { decodeResponse as _wireDecodeResponse } from '../../dist/wire.js';
// @ts-expect-error originalTypes WeakMap was removed from stream
import { originalTypes as _originalTypes } from '../../dist/stream.js';
// @ts-expect-error messageTypeId separate declaration was removed from stream
import { messageTypeId as _messageTypeId } from '../../dist/stream.js';
import type { AtprotoClient } from '../../dist/lib.js';

declare const client: AtprotoClient;
// @ts-expect-error callTyped is not exposed on AtprotoClient
void client.callTyped;
