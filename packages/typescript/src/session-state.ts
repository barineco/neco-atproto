// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

import type { RefreshCredential } from "./refresh-exchange.js";

const INSPECT_CUSTOM = Symbol.for("nodejs.util.inspect.custom");

export interface AccessSession {
  readonly did: string;
  readonly handle: string;
  readonly accessJwt: string;
}

export type RefreshState =
  | { readonly tag: "Unavailable" }
  | { readonly tag: "Available"; readonly credential: RefreshCredential }
  | { readonly tag: "Consumed" };

export type HolderState =
  | { readonly tag: "Absent"; readonly revision: number }
  | {
      readonly tag: "Present";
      readonly revision: number;
      readonly refresh: RefreshState;
      readonly access: AccessSession;
    };

export type CompareAndSetResult =
  | { readonly ok: true; readonly revision: number }
  | { readonly ok: false; readonly currentRevision: number };

export function unavailableRefresh(): RefreshState {
  return { tag: "Unavailable" };
}

export function availableRefresh(credential: RefreshCredential): RefreshState {
  return { tag: "Available", credential };
}

export function consumedRefresh(): RefreshState {
  return { tag: "Consumed" };
}

export class SessionHolder {
  #revision: number;
  #refresh: RefreshState;
  #access: AccessSession | null;

  public constructor(
    access: AccessSession | null = null,
    refresh: RefreshState = { tag: "Unavailable" },
  ) {
    this.#revision = 0;
    if (access === null) {
      this.#access = null;
      this.#refresh = { tag: "Unavailable" };
    } else {
      this.#access = {
        did: access.did,
        handle: access.handle,
        accessJwt: access.accessJwt,
      };
      this.#refresh = refresh;
    }
  }

  public snapshot(): HolderState {
    if (this.#access === null) {
      return { tag: "Absent", revision: this.#revision };
    }
    return {
      tag: "Present",
      revision: this.#revision,
      refresh: this.#refresh,
      access: this.#access,
    };
  }

  public compareAndSet(
    expectedRevision: number,
    nextAccess: AccessSession | null,
    nextRefresh: RefreshState,
  ): CompareAndSetResult {
    if (this.#revision !== expectedRevision) {
      return { ok: false, currentRevision: this.#revision };
    }
    const nextRevision = expectedRevision + 1;
    this.#revision = nextRevision;
    if (nextAccess === null) {
      this.#access = null;
      this.#refresh = { tag: "Unavailable" };
    } else {
      this.#access = {
        did: nextAccess.did,
        handle: nextAccess.handle,
        accessJwt: nextAccess.accessJwt,
      };
      this.#refresh = nextRefresh;
    }
    return { ok: true, revision: nextRevision };
  }

  public toString(): string {
    return `SessionHolder(revision=${String(this.#revision)}, present=${String(this.#access !== null)}, refresh=${this.#refresh.tag})`;
  }

  public toJSON(): Record<string, unknown> {
    return {
      revision: this.#revision,
      present: this.#access !== null,
      refresh: this.#refresh.tag,
    };
  }

  public [INSPECT_CUSTOM](): string {
    return this.toString();
  }
}
