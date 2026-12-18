// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

import util from "node:util";
import { networkEffect, semanticValues as V } from "necoherence";
import { describe, expect, test } from "vitest";
import {
  AtprotoClient,
  CLIENT_SESSION_FAILURE_KINDS,
  ClientError,
  type OperationExecution,
  type OperationExecutor,
  goals,
} from "../dist/lib.js";
import { SessionHolder, availableRefresh, consumedRefresh, unavailableRefresh } from "../dist/session-state.js";

function makeExecution(
  operationId: string,
  outcome: networkEffect.NetworkOutcome,
  handle: string | null,
): OperationExecution {
  return {
    state: networkEffect.emptyNetworkState(),
    terminal: {
      outcome,
      effect: networkEffect.effectUnknown("HostFailure"),
    },
    ledgerRecordCount: 1,
    issuedCommandCount: 1,
    causalIdentity: {
      attempt: {
        logical: { kind: operationId, provenance: "session-state-test@1", revision: 0n },
        ordinal: 0n,
      },
      instructionDigest: "00",
      handle: handle === null ? null : { value: handle },
    },
  };
}

function jsonOutcome(status: number, bodyObj: unknown): networkEffect.NetworkOutcome {
  const body =
    bodyObj === null
      ? new Uint8Array()
      : new TextEncoder().encode(typeof bodyObj === "string" ? bodyObj : JSON.stringify(bodyObj));
  return {
    tag: "Response",
    response: {
      status,
      headers: [{ name: "content-type", value: new TextEncoder().encode("application/json") }],
      body,
    },
    provenance: "LibraryNormalized",
  };
}

function textOutcome(status: number, text: string): networkEffect.NetworkOutcome {
  return {
    tag: "Response",
    response: {
      status,
      headers: [{ name: "content-type", value: new TextEncoder().encode("text/plain") }],
      body: new TextEncoder().encode(text),
    },
    provenance: "LibraryNormalized",
  };
}

function startFailedOutcome(op: string): OperationExecution {
  return makeExecution(
    op,
    {
      tag: "Failed",
      failure: {
        attempt: { logical: { kind: op, provenance: "t", revision: 0n }, ordinal: 0n },
        stage: "Start",
        configuration: {
          requestBodyLimit: 1024n,
          responseBodyLimit: 1024n,
          cancellation: null,
          monotonicClock: null,
        },
        cause: { tag: "ExecutionStartFailed" },
      },
    },
    null,
  );
}

function authorizationHeader(instruction: networkEffect.HttpWireInstruction): string | undefined {
  const field = instruction.headers.find((h) => h.name.toLowerCase() === "authorization");
  return field === undefined ? undefined : new TextDecoder().decode(field.value);
}

function makeScriptedExecutor(
  handler: (
    operationId: string,
    instruction: networkEffect.HttpWireInstruction,
    index: number,
  ) => Promise<OperationExecution> | OperationExecution,
): {
  executor: OperationExecutor;
  requests: { operationId: string; authorization: string | undefined }[];
} {
  const requests: { operationId: string; authorization: string | undefined }[] = [];
  const executor: OperationExecutor = {
    endpoint: "https://pds.example",
    async execute(operationId, instruction) {
      const idx = requests.length;
      requests.push({ operationId, authorization: authorizationHeader(instruction) });
      return handler(operationId, instruction, idx);
    },
  };
  return { executor, requests };
}

describe("TypeScript session state", () => {
  test("transitions", async () => {
    const noop = makeScriptedExecutor(() => {
      throw new Error("must not execute");
    });
    const client = new AtprotoClient("https://pds.example", { executor: noop.executor });
    expect(await client.refreshSessionExchange()).toEqual({
      tag: "NotSent",
      failure: { operation: "com.atproto.server.refreshSession", cause: "MissingCredential" },
    });
    expect(await client.deleteSessionExchange()).toEqual({
      tag: "NotSent",
      failure: { operation: "com.atproto.server.deleteSession", cause: "MissingCredential" },
    });
    const absentRecipe = await client.runRecipe("session.current.refresh", {});
    expect(absentRecipe.tag).toBe("ExecutionFailure");
    if (absentRecipe.tag === "ExecutionFailure") {
      expect((absentRecipe.cause as ClientError).kind).toBe("missing_session");
    }
    expect(noop.requests.length).toBe(0);

    const bearer = client.withBearer("did:plc:alice", "alice.test", "acc-secret");
    expect(bearer.session).toEqual({ did: "did:plc:alice", handle: "alice.test", accessJwt: "acc-secret" });
    expect(await bearer.refreshSessionExchange()).toEqual({
      tag: "NotSent",
      failure: { operation: "com.atproto.server.refreshSession", cause: "MissingCredential" },
    });
    expect(await bearer.deleteSessionExchange()).toEqual({
      tag: "NotSent",
      failure: { operation: "com.atproto.server.deleteSession", cause: "MissingCredential" },
    });
    expect(noop.requests.length).toBe(0);

    const cleared = bearer.withoutSession();
    expect(cleared.session).toBeNull();

    const seq = makeScriptedExecutor((op, _inst, idx) => {
      if (idx === 0) {
        return makeExecution(
          op,
          jsonOutcome(200, {
            did: "did:plc:alice",
            handle: "alice.test",
            accessJwt: "acc-2",
            refreshJwt: "ref-2",
          }),
          "h0",
        );
      }
      return makeExecution(op, jsonOutcome(400, { error: "ExpiredToken" }), "h1");
    });
    const restored = new AtprotoClient("https://pds.example", { executor: seq.executor }).restoreSession({
      did: "did:plc:alice",
      handle: "alice.test",
      accessJwt: "acc-1",
      refreshToken: "ref-1",
    });
    const accRes = await restored.refreshSessionExchange();
    expect(accRes.tag).toBe("Accepted");
    if (accRes.tag === "Accepted") {
      expect(accRes.value.client).toBe(restored);
      expect(accRes.value.session.accessJwt).toBe("acc-2");
      expect("refreshCredential" in accRes.value.session).toBe(false);
    }

    const rejRes = await restored.refreshSessionExchange();
    expect(rejRes).toEqual({
      tag: "Rejected",
      rejection: { status: 400, error: "ExpiredToken" },
    });
    expect(seq.requests[1]?.authorization).toBe("Bearer ref-2");

    expect(await restored.refreshSessionExchange()).toEqual({
      tag: "NotSent",
      failure: { operation: "com.atproto.server.refreshSession", cause: "RefreshConsumed" },
    });
    expect(await restored.deleteSessionExchange()).toEqual({
      tag: "NotSent",
      failure: { operation: "com.atproto.server.deleteSession", cause: "RefreshConsumed" },
    });
    expect(seq.requests.length).toBe(2);

    const delExec = makeScriptedExecutor((op) => makeExecution(op, jsonOutcome(200, null), "del-1"));
    const delClient = new AtprotoClient("https://pds.example", { executor: delExec.executor }).restoreSession({
      did: "did:plc:alice",
      handle: "alice.test",
      accessJwt: "acc-3",
      refreshToken: "ref-3",
    });
    expect(await delClient.deleteSessionExchange()).toEqual({ tag: "Accepted", value: undefined });
    expect(delClient.session).toBeNull();
    expect(delExec.requests[0]?.authorization).toBe("Bearer ref-3");

    const unknownExec = makeScriptedExecutor((op) =>
      makeExecution(op, jsonOutcome(502, { error: "BadGateway" }), "u-1"),
    );
    const unknownClient = new AtprotoClient("https://pds.example", { executor: unknownExec.executor }).restoreSession({
      did: "did:plc:alice",
      handle: "alice.test",
      accessJwt: "acc-u",
      refreshToken: "ref-u",
    });
    expect((await unknownClient.refreshSessionExchange()).tag).toBe("Unknown");
    expect(await unknownClient.refreshSessionExchange()).toEqual({
      tag: "NotSent",
      failure: { operation: "com.atproto.server.refreshSession", cause: "RefreshConsumed" },
    });

    const loginResponses = [
      (op: string) => makeExecution(op, jsonOutcome(400, { error: "AccountTakedown" }), "l0"),
      (op: string) => makeExecution(op, textOutcome(502, "bad gateway"), "l1"),
      (op: string) => makeExecution(op, jsonOutcome(200, { did: "did:plc:alice" }), "l2"),
      (op: string) => startFailedOutcome(op),
    ];
    let loginIdx = 0;
    const loginErrExec = makeScriptedExecutor((op) => loginResponses[loginIdx++]!(op));
    const loginClient = new AtprotoClient("https://pds.example", { executor: loginErrExec.executor });
    for (const expectedKind of ["xrpc_error", "status", "response_shape", "transport"]) {
      let caught: unknown;
      try {
        await loginClient.login("alice.test", "pw");
        expect.unreachable("expected login failure");
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(ClientError);
      const clientErr = caught as ClientError;
      expect(clientErr.kind).toBe(expectedKind);
      if (expectedKind === "response_shape") {
        expect(clientErr.sessionKind()).toBe("schema");
        expect(clientErr.detail).toMatchObject({ kind: "schema", operation: "com.atproto.server.createSession" });
      }
      expect(loginClient.session).toBeNull();
    }
  });

  test("send_time", async () => {
    let clientRef!: AtprotoClient;
    let sendTimeResult: unknown = null;
    let sendTimeRecipeResult: unknown = null;
    const exec = makeScriptedExecutor(async (op, _inst, idx) => {
      if (idx === 0) {
        sendTimeResult = await clientRef.refreshSessionExchange();
        sendTimeRecipeResult = await clientRef.runRecipe("session.current.refresh", {});
        return makeExecution(
          op,
          jsonOutcome(200, {
            did: "did:plc:alice",
            handle: "alice.test",
            accessJwt: "acc-next",
            refreshJwt: "ref-next",
          }),
          "h0",
        );
      }
      return startFailedOutcome(op);
    });
    clientRef = new AtprotoClient("https://pds.example", { executor: exec.executor }).restoreSession({
      did: "did:plc:alice",
      handle: "alice.test",
      accessJwt: "acc-1",
      refreshToken: "ref-1",
    });

    const res = await clientRef.refreshSessionExchange();
    expect(res.tag).toBe("Accepted");
    expect(sendTimeResult).toEqual({
      tag: "NotSent",
      failure: { operation: "com.atproto.server.refreshSession", cause: "RefreshConsumed" },
    });
    expect(sendTimeRecipeResult).toMatchObject({
      tag: "ExecutionFailure",
      cause: { kind: "refresh_consumed" },
    });
    expect(exec.requests.length).toBe(1);

    const notSentFirst = await clientRef.refreshSessionExchange();
    expect(notSentFirst).toEqual({
      tag: "NotSent",
      failure: { operation: "com.atproto.server.refreshSession", cause: "ExecutionStartFailed" },
    });
    const retryExec = makeScriptedExecutor((op) =>
      makeExecution(
        op,
        jsonOutcome(200, {
          did: "did:plc:alice",
          handle: "alice.test",
          accessJwt: "acc-after-restore",
          refreshJwt: "ref-after-restore",
        }),
        "h2",
      ),
    );
    const notSentRestored = new AtprotoClient("https://pds.example", {
      executor: {
        endpoint: "https://pds.example",
        async execute(op, inst) {
          if (retryExec.requests.length === 0) {
            retryExec.requests.push({ operationId: op, authorization: authorizationHeader(inst) });
            return startFailedOutcome(op);
          }
          return retryExec.executor.execute(op, inst);
        },
      },
    }).restoreSession({
      did: "did:plc:alice",
      handle: "alice.test",
      accessJwt: "acc-r",
      refreshToken: "ref-r",
    });
    expect((await notSentRestored.refreshSessionExchange()).tag).toBe("NotSent");
    const afterRestore = await notSentRestored.refreshSessionExchange();
    expect(afterRestore.tag).toBe("Accepted");
    expect(retryExec.requests[1]?.authorization).toBe("Bearer ref-r");
  });

  test("fallback", async () => {
    const exec = makeScriptedExecutor((op) =>
      makeExecution(op, jsonOutcome(500, { error: "ServerError" }), "s1"),
    );
    const bearer = new AtprotoClient("https://pds.example", { executor: exec.executor }).withBearer(
      "did:plc:alice",
      "alice.test",
      "access-only-secret",
    );
    const bearerRecipe = await bearer.runRecipe("session.current.refresh", {});
    expect(bearerRecipe).toMatchObject({
      tag: "ExecutionFailure",
      cause: { kind: "missing_refresh_token" },
    });
    expect(exec.requests.length).toBe(0);

    const consumed = new AtprotoClient("https://pds.example", { executor: exec.executor }).restoreSession({
      did: "did:plc:alice",
      handle: "alice.test",
      accessJwt: "access-consumed-secret",
      refreshToken: "refresh-consumed-secret",
    });
    expect((await consumed.refreshSessionExchange()).tag).toBe("Unknown");
    const consumedRecipe = await consumed.runRecipe("session.current.refresh", {});
    expect(consumedRecipe).toMatchObject({
      tag: "ExecutionFailure",
      cause: { kind: "refresh_consumed" },
    });
    expect(exec.requests.filter((r) => r.authorization === "Bearer access-only-secret").length).toBe(0);
    expect(exec.requests.filter((r) => r.authorization === "Bearer access-consumed-secret").length).toBe(0);
    expect(exec.requests.length).toBe(1);
  });

  test("concurrent", async () => {
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    let entered!: () => void;
    const enteredPromise = new Promise<void>((resolve) => {
      entered = resolve;
    });
    const exec = makeScriptedExecutor(async (op) => {
      entered();
      await Promise.race([
        gate,
        new Promise<never>((_, reject) => setTimeout(() => reject(new Error("timeout")), 5000)),
      ]);
      return makeExecution(
        op,
        jsonOutcome(200, {
          did: "did:plc:alice",
          handle: "alice.test",
          accessJwt: "acc-new",
          refreshJwt: "ref-new",
        }),
        "c-1",
      );
    });
    const client = new AtprotoClient("https://pds.example", { executor: exec.executor }).restoreSession({
      did: "did:plc:alice",
      handle: "alice.test",
      accessJwt: "acc-1",
      refreshToken: "ref-1",
    });
    const firstPromise = client.refreshSessionExchange();
    await enteredPromise;
    const second = await client.refreshSessionExchange();
    expect(second).toEqual({
      tag: "NotSent",
      failure: { operation: "com.atproto.server.refreshSession", cause: "RefreshConsumed" },
    });
    release();
    const first = await firstPromise;
    expect(first.tag).toBe("Accepted");
    expect(exec.requests.length).toBe(1);

    let releaseCas!: () => void;
    const gateCas = new Promise<void>((resolve) => {
      releaseCas = resolve;
    });
    let enteredCas!: () => void;
    const enteredCasPromise = new Promise<void>((resolve) => {
      enteredCas = resolve;
    });
    const casExec = makeScriptedExecutor(async (op) => {
      if (op === "com.atproto.server.refreshSession") {
        enteredCas();
        await Promise.race([
          gateCas,
          new Promise<never>((_, reject) => setTimeout(() => reject(new Error("timeout")), 5000)),
        ]);
        return makeExecution(
          op,
          jsonOutcome(200, {
            did: "did:plc:alice",
            handle: "alice.test",
            accessJwt: "acc-refresh",
            refreshJwt: "ref-refresh",
          }),
          "cas-ref",
        );
      }
      return makeExecution(
        op,
        jsonOutcome(200, {
          did: "did:plc:bob",
          handle: "bob.test",
          accessJwt: "acc-login",
          refreshJwt: "ref-login",
        }),
        "cas-login",
      );
    });
    const shared = new AtprotoClient("https://pds.example", { executor: casExec.executor }).restoreSession({
      did: "did:plc:alice",
      handle: "alice.test",
      accessJwt: "acc-init",
      refreshToken: "ref-init",
    });
    const refreshInFlight = shared.refreshSessionExchange();
    await enteredCasPromise;
    await shared.login("bob.test", "pw");
    releaseCas();
    await expect(refreshInFlight).rejects.toMatchObject({ kind: "session_superseded" });
    expect(shared.session?.did).toBe("did:plc:bob");
  });

  test("login_receiver", async () => {
    const exec = makeScriptedExecutor((op) => {
      if (op === "com.atproto.server.createSession") {
        return makeExecution(
          op,
          jsonOutcome(200, {
            did: "did:plc:alice",
            handle: "alice.test",
            accessJwt: "acc-login",
            refreshJwt: "ref-login",
          }),
          "l1",
        );
      }
      return makeExecution(op, jsonOutcome(200, { did: "did:plc:alice", handle: "alice.test" }), "p1");
    });
    const receiver = new AtprotoClient("https://pds.example", { executor: exec.executor });
    const isolated = receiver.withoutSession();
    const { client: returned, session } = await receiver.login("alice.test", "secret");
    expect(returned).toBe(receiver);
    expect(receiver.session).toEqual(session);
    expect(isolated.session).toBeNull();

    const recipeClient = new AtprotoClient("https://pds.example", { executor: exec.executor });
    const recipeResult = await recipeClient.runRecipe("profile.current.with-login", {
      "login.input": { identifier: "alice.test", password: "secret" },
    });
    expect(recipeResult.tag).toBe("Success");
    expect(recipeClient.session?.accessJwt).toBe("acc-login");
    expect("refreshCredential" in (recipeClient.session ?? {})).toBe(false);
  });

  test("closed_failure_kinds", async () => {
    expect([...CLIENT_SESSION_FAILURE_KINDS]).toEqual([
      "missing_session",
      "missing_refresh_token",
      "refresh_consumed",
      "session_superseded",
      "refresh_via_recipe_only",
      "status",
      "schema",
      "transport",
    ]);

    const anon = new AtprotoClient("https://pds.example");
    await expect(anon.createPost("hi")).rejects.toMatchObject({ kind: "missing_session" });
    await expect(anon.call("com.atproto.server.refreshSession")).rejects.toMatchObject({
      kind: "refresh_via_recipe_only",
    });

    const bearer = anon.withBearer("did:plc:alice", "alice.test", "acc-only");
    const bearerRes = await bearer.runRecipe("session.current.refresh", {});
    expect(bearerRes).toMatchObject({
      tag: "ExecutionFailure",
      cause: { kind: "missing_refresh_token" },
    });
    expect((new ClientError("missing_session", "m")).sessionKind()).toBe("missing_session");
    expect((new ClientError("session_superseded", "m")).sessionKind()).toBe("session_superseded");
    expect((new ClientError("response_shape", "m")).sessionKind()).toBe("schema");
    expect((new ClientError("invalid_endpoint", "m")).sessionKind()).toBeNull();

    const err = new ClientError("transport", "transport failure", { secret: "<redacted>" });
    expect(JSON.stringify(err)).not.toContain("ref-secret");
    expect(util.inspect(err)).not.toContain("ref-secret");
  });

  test("completed_result", async () => {
    const exec = makeScriptedExecutor((op) => {
      if (op === "com.atproto.server.createSession") {
        return makeExecution(
          op,
          jsonOutcome(200, {
            did: "did:plc:alice",
            handle: "alice.test",
            accessJwt: "acc-secret-token",
            refreshJwt: "ref-secret-token",
          }),
          "s1",
        );
      }
      return makeExecution(
        op,
        jsonOutcome(200, {
          did: "did:plc:alice",
          handle: "alice.test",
          accessJwt: "acc-2",
          refreshJwt: "ref-2",
        }),
        "s2",
      );
    });
    const client = new AtprotoClient("https://pds.example", { executor: exec.executor });
    const inner = client.httpDispatcher();
    const res = await goals.executeRecipeAsync(
      "profile.current.with-login",
      { "login.input": { identifier: "alice.test", password: "pw" } },
      async (call) => {
        if (call.siteId === "login") {
          return inner(call);
        }
        await client.login("bob.test", "pw2");
        return inner({
          ...call,
          operation: "com.atproto.server.refreshSession",
          effect: "refresh-session",
          params: null,
          body: null,
        });
      },
    );
    expect(res.tag).toBe("ExecutionFailure");
    if (res.tag !== "ExecutionFailure") throw new Error("unreachable");
    expect((res.cause as ClientError).kind).toBe("session_superseded");
    const detail = res.detail as { completedResults: goals.GoalResult[] };
    expect(detail.completedResults.length).toBe(1);
    expect(detail.completedResults[0]).toMatchObject({
      tag: "Success",
      recipeId: "profile.current.with-login",
      goalId: "login",
    });
    const causeDetail = (res.cause as ClientError).detail as { completedResults: goals.GoalResult[] };
    expect(causeDetail.completedResults.length).toBe(1);
    expect(JSON.stringify(res)).not.toContain("acc-secret-token");
    expect(JSON.stringify(res)).not.toContain("ref-secret-token");
  });

  test("generic_call", async () => {
    const exec = makeScriptedExecutor(() => {
      throw new Error("must not send");
    });
    const client = new AtprotoClient("https://pds.example", { executor: exec.executor }).restoreSession({
      did: "did:plc:alice",
      handle: "alice.test",
      accessJwt: "acc-1",
      refreshToken: "ref-1",
    });
    for (const op of ["com.atproto.server.refreshSession", "com.atproto.server.deleteSession"]) {
      await expect(client.call(op)).rejects.toMatchObject({ kind: "refresh_via_recipe_only" });
    }
    expect(exec.requests.length).toBe(0);
  });

  test("work_revision", async () => {
    const exec = makeScriptedExecutor((op, _inst, idx) => {
      if (op === "com.atproto.server.createSession") {
        return makeExecution(
          op,
          jsonOutcome(200, {
            did: "did:plc:alice",
            handle: "alice.test",
            accessJwt: "acc-1",
            refreshJwt: "ref-1",
          }),
          `w-${idx}`,
        );
      }
      if (op === "com.atproto.server.refreshSession") {
        return makeExecution(
          op,
          jsonOutcome(200, {
            did: "did:plc:alice",
            handle: "alice.test",
            accessJwt: "acc-2",
            refreshJwt: "ref-2",
          }),
          `w-${idx}`,
        );
      }
      return makeExecution(op, jsonOutcome(200, null), `w-${idx}`);
    });
    const client = new AtprotoClient("https://pds.example", { executor: exec.executor });
    const dispatch = client.httpDispatcher();
    const out1 = await dispatch({
      recipeId: "r",
      siteId: "login",
      operation: "com.atproto.server.createSession",
      effect: "install-session",
      params: null,
      body: V.toExact({ identifier: "alice.test", password: "pw" }),
    });
    expect(out1.outcomeId).toBe("success");
    expect(client.session?.accessJwt).toBe("acc-1");

    const out2 = await dispatch({
      recipeId: "r",
      siteId: "refresh",
      operation: "com.atproto.server.refreshSession",
      effect: "refresh-session",
      params: null,
      body: null,
    });
    expect(out2.outcomeId).toBe("success");
    expect(client.session?.accessJwt).toBe("acc-2");

    const out3 = await dispatch({
      recipeId: "r",
      siteId: "logout",
      operation: "com.atproto.server.deleteSession",
      effect: "clear-session",
      params: null,
      body: null,
    });
    expect(out3.outcomeId).toBe("success");
    expect(client.session).toBeNull();
    expect(exec.requests[1]?.authorization).toBe("Bearer ref-1");
    expect(exec.requests[2]?.authorization).toBe("Bearer ref-2");

    const holder = new SessionHolder(
      { did: "did:plc:alice", handle: "alice.test", accessJwt: "a1" },
      unavailableRefresh(),
    );
    expect(holder.compareAndSet(0, { did: "did:plc:alice", handle: "alice.test", accessJwt: "a2" }, consumedRefresh())).toEqual({
      ok: true,
      revision: 1,
    });
    expect(holder.compareAndSet(0, null, unavailableRefresh())).toEqual({
      ok: false,
      currentRevision: 1,
    });
    void availableRefresh;
  });

  test("successors", async () => {
    const exec = makeScriptedExecutor((op) =>
      makeExecution(
        op,
        jsonOutcome(200, {
          did: "did:plc:alice",
          handle: "alice.test",
          accessJwt: "acc-next",
          refreshJwt: "ref-next",
        }),
        "s1",
      ),
    );
    const base = new AtprotoClient("https://pds.example", { executor: exec.executor });
    const bearer = base.withBearer("did:plc:alice", "alice.test", "acc-bearer");
    expect(await bearer.refreshSessionExchange()).toEqual({
      tag: "NotSent",
      failure: { operation: "com.atproto.server.refreshSession", cause: "MissingCredential" },
    });

    const restoredNoRefresh = base.restoreSession({
      did: "did:plc:alice",
      handle: "alice.test",
      accessJwt: "acc-no-ref",
      refreshToken: null,
    });
    expect(await restoredNoRefresh.refreshSessionExchange()).toEqual({
      tag: "NotSent",
      failure: { operation: "com.atproto.server.refreshSession", cause: "MissingCredential" },
    });

    const restoredWithRefresh = base.restoreSession({
      did: "did:plc:alice",
      handle: "alice.test",
      accessJwt: "acc-restored",
      refreshToken: "ref-restored",
    });
    const view = restoredWithRefresh.session!;
    expect(view.did).toBe("did:plc:alice");
    expect(view.accessJwt).toBe("acc-restored");
    expect("refreshCredential" in view).toBe(false);
    expect("refreshJwt" in view).toBe(false);

    const refreshed = await restoredWithRefresh.refreshSessionExchange();
    expect(refreshed.tag).toBe("Accepted");
    expect(exec.requests.length).toBe(1);
    expect(exec.requests[0]?.authorization).toBe("Bearer ref-restored");

    const absent = restoredWithRefresh.withoutSession();
    expect(absent.session).toBeNull();
    expect(restoredWithRefresh.session?.accessJwt).toBe("acc-next");
  });
});
