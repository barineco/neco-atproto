// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

import type { RefreshCredential } from "../src/lib.js";

export function readPrivateToken(credential: RefreshCredential): string {
  return credential.#token;
}
