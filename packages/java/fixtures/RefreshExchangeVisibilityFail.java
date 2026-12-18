// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

package neco.atproto.client;

public final class RefreshExchangeVisibilityFail {
    private RefreshExchangeVisibilityFail() {}

    public static String readPrivateToken(RefreshExchange.RefreshCredential credential) {
        return credential.token;
    }
}
