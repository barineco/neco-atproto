// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

import neco_atproto/refresh_exchange

pub fn construct_opaque_credential() -> refresh_exchange.RefreshCredential {
  refresh_exchange.RefreshCredential("forged-refresh-token")
}
