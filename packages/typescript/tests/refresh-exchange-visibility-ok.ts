// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

import {
  AtprotoClient,
  type RefreshCredential,
  type RefreshExchange,
  type RestoreSessionInput,
  type Session,
  exchangeDeleteSession,
  exchangeRefreshSession,
} from "../src/lib.js";

export async function usePublicRefreshSurface(
  client: AtprotoClient,
  credential: RefreshCredential | null,
  session: Session,
  saved: RestoreSessionInput,
): Promise<{
  readonly hasCredential: boolean;
  readonly hasAccess: boolean;
  readonly restored: AtprotoClient;
  readonly clientExchange: RefreshExchange<unknown>;
  readonly deleteResult: RefreshExchange<void>;
}> {
  const hasCredential = credential !== null;
  const hasAccess = session.accessJwt.length > 0;
  const restored = client.restoreSession(saved);
  const clientExchange = await restored.refreshSessionExchange();
  const deleteResult = await exchangeDeleteSession(credential, {
    endpoint: client.endpoint,
    execute: async () => {
      throw new Error("unused");
    },
  });
  void exchangeRefreshSession;
  return { hasCredential, hasAccess, restored, clientExchange, deleteResult };
}
