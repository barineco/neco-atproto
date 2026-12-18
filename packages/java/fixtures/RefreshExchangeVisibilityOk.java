// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

package neco.atproto.client;

public final class RefreshExchangeVisibilityOk {
    private RefreshExchangeVisibilityOk() {}

    public static boolean checkPublicSurface(AtprotoClient client, AtprotoClient.Session session) {
        RefreshExchange.RefreshCredential cred = session.refreshCredential();
        AtprotoClient restored = client.restoreSession(
                new AtprotoClient.SavedSession("did:plc:alice", "alice.test", "access-tok", "refresh-tok"));
        RefreshExchange<AtprotoClient.Session> refreshResult = restored.refreshSessionExchange();
        RefreshExchange<Void> deleteResult = client.deleteSessionExchange();
        return cred == null && refreshResult != null && deleteResult != null;
    }
}
