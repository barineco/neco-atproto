// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

import { execFileSync } from "node:child_process";
import http from "node:http";
import net from "node:net";
import type { AddressInfo } from "node:net";
import util from "node:util";
import { networkEffect } from "necoherence";
import { describe, expect, test } from "vitest";
import {
  AtprotoClient,
  ClientError,
  FetchNetworkExecutor,
  type OperationExecution,
  type OperationExecutor,
  classifyNetworkOutcome,
  exchangeDeleteSession,
  exchangeRefreshSession,
} from "../dist/lib.js";
import * as libNamespace from "../dist/lib.js";
import { credentialFromResponseToken } from "../dist/refresh-exchange.js";

function sampleExecution(
  outcome: networkEffect.NetworkOutcome,
  handle: string | null,
): OperationExecution {
  const attempt: networkEffect.AttemptIdentity = {
    logical: {
      kind: "com.atproto.server.refreshSession",
      provenance: "test@1",
      revision: 0n,
    },
    ordinal: 0n,
  };
  const instruction: networkEffect.HttpWireInstruction = {
    method: "POST",
    target: "http://127.0.0.1:1/xrpc/com.atproto.server.refreshSession",
    headers: [],
    body: new Uint8Array(),
  };
  return {
    state: networkEffect.emptyNetworkState(),
    terminal: {
      outcome,
      effect: networkEffect.effectUnknown("HostFailure"),
    },
    ledgerRecordCount: 1,
    issuedCommandCount: 1,
    causalIdentity: {
      attempt,
      instructionDigest: "00",
      handle: handle === null ? null : { value: handle },
    },
  };
}

function jsonResponseOutcome(status: number, bodyObj: unknown): networkEffect.NetworkOutcome {
  const body =
    bodyObj === null
      ? new Uint8Array()
      : new TextEncoder().encode(typeof bodyObj === "string" ? bodyObj : JSON.stringify(bodyObj));
  return {
    tag: "Response",
    response: {
      status,
      headers: [
        { name: "content-type", value: new TextEncoder().encode("application/json") },
      ],
      body,
    },
    provenance: "LibraryNormalized",
  };
}

function makeFakeExecutor(
  handler: (operationId: string, instruction: networkEffect.HttpWireInstruction) => OperationExecution,
): { executor: OperationExecutor; calls: { operationId: string; instruction: networkEffect.HttpWireInstruction }[] } {
  const calls: { operationId: string; instruction: networkEffect.HttpWireInstruction }[] = [];
  const executor: OperationExecutor = {
    endpoint: "http://127.0.0.1:1",
    async execute(operationId, instruction) {
      calls.push({ operationId, instruction });
      return handler(operationId, instruction);
    },
  };
  return { executor, calls };
}

async function startScriptedHttpServer(
  handler: (req: http.IncomingMessage, body: string, res: http.ServerResponse, index: number) => void,
): Promise<{ endpoint: string; requests: { method: string; url: string; authorization: string | undefined }[]; close: () => Promise<void> }> {
  const requests: { method: string; url: string; authorization: string | undefined }[] = [];
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      const body = Buffer.concat(chunks).toString("utf8");
      const index = requests.length;
      requests.push({
        method: req.method ?? "",
        url: req.url ?? "",
        authorization: req.headers.authorization,
      });
      handler(req, body, res, index);
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  const addr = server.address() as AddressInfo;
  return {
    endpoint: `http://127.0.0.1:${addr.port}`,
    requests,
    close: () => new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve()))),
  };
}

describe("TypeScript refresh exchange", () => {
  test("ts_exchange_outcomes: classifies NotSent, Unknown, Rejected, Accepted and tracks send counts", async () => {
    const cred = credentialFromResponseToken("refresh-tok")!;

    const missingFake = makeFakeExecutor(() => {
      throw new Error("must not execute");
    });
    const missingResult = await exchangeRefreshSession(null, missingFake.executor);
    expect(missingResult).toEqual({
      tag: "NotSent",
      failure: {
        operation: "com.atproto.server.refreshSession",
        cause: "MissingCredential",
      },
    });
    expect(missingFake.calls.length).toBe(0);

    const startFailedFake = makeFakeExecutor(() =>
      sampleExecution(
        {
          tag: "Failed",
          failure: {
            attempt: {
              logical: { kind: "com.atproto.server.refreshSession", provenance: "t", revision: 0n },
              ordinal: 0n,
            },
            stage: "Start",
            configuration: {
              requestBodyLimit: 1024n,
              responseBodyLimit: 1024n,
              cancellation: null,
              monotonicClock: null,
            },
            cause: { tag: "UnsupportedUriScheme" },
          },
        },
        null,
      ),
    );
    const startFailedResult = await exchangeRefreshSession(cred, startFailedFake.executor);
    expect(startFailedResult).toEqual({
      tag: "NotSent",
      failure: {
        operation: "com.atproto.server.refreshSession",
        cause: "UnsupportedUriScheme",
      },
    });
    expect(startFailedFake.calls.length).toBe(1);

    const afterSendFake = makeFakeExecutor(() =>
      sampleExecution(
        {
          tag: "Failed",
          failure: {
            attempt: {
              logical: { kind: "com.atproto.server.refreshSession", provenance: "t", revision: 0n },
              ordinal: 0n,
            },
            stage: "ResponseHeaders",
            configuration: {
              requestBodyLimit: 1024n,
              responseBodyLimit: 1024n,
              cancellation: null,
              monotonicClock: null,
            },
            cause: { tag: "ResponseHeadersFailed" },
          },
        },
        "h1",
      ),
    );
    const afterSendResult = await exchangeRefreshSession(cred, afterSendFake.executor);
    expect(afterSendResult).toEqual({
      tag: "Unknown",
      failure: {
        operation: "com.atproto.server.refreshSession",
        cause: { tag: "TransportFailed" },
      },
    });
    expect(afterSendFake.calls.length).toBe(1);

    const rejectedFake = makeFakeExecutor(() =>
      sampleExecution(jsonResponseOutcome(400, { error: "ExpiredToken", message: "expired" }), "h2"),
    );
    const rejectedResult = await exchangeRefreshSession(cred, rejectedFake.executor);
    expect(rejectedResult).toEqual({
      tag: "Rejected",
      rejection: {
        status: 400,
        error: "ExpiredToken",
      },
    });
    expect(rejectedFake.calls.length).toBe(1);

    const redirectFake = makeFakeExecutor(() =>
      sampleExecution(jsonResponseOutcome(302, {}), "h3"),
    );
    const redirectResult = await exchangeRefreshSession(cred, redirectFake.executor);
    expect(redirectResult).toEqual({
      tag: "Unknown",
      failure: {
        operation: "com.atproto.server.refreshSession",
        cause: { tag: "UnexpectedStatus", status: 302 },
      },
    });

    const invalid2xxFake = makeFakeExecutor(() =>
      sampleExecution(jsonResponseOutcome(200, { did: "did:plc:alice" }), "h4"),
    );
    const invalid2xxResult = await exchangeRefreshSession(cred, invalid2xxFake.executor);
    expect(invalid2xxResult).toEqual({
      tag: "Unknown",
      failure: {
        operation: "com.atproto.server.refreshSession",
        cause: { tag: "InvalidResponseSchema" },
      },
    });

    const acceptedFake = makeFakeExecutor(() =>
      sampleExecution(
        jsonResponseOutcome(200, {
          did: "did:plc:alice",
          handle: "alice.test",
          accessJwt: "access-2",
          refreshJwt: "refresh-2",
        }),
        "h5",
      ),
    );
    const acceptedResult = await exchangeRefreshSession(cred, acceptedFake.executor);
    expect(acceptedResult.tag).toBe("Accepted");
    expect(acceptedFake.calls.length).toBe(1);

    const deleteNonEmptyFake = makeFakeExecutor(() =>
      sampleExecution(jsonResponseOutcome(200, { unexpected: true }), "h6"),
    );
    const deleteInvalidResult = await exchangeDeleteSession(cred, deleteNonEmptyFake.executor);
    expect(deleteInvalidResult).toEqual({
      tag: "Unknown",
      failure: {
        operation: "com.atproto.server.deleteSession",
        cause: { tag: "InvalidResponseSchema" },
      },
    });

    const deleteOkFake = makeFakeExecutor(() =>
      sampleExecution(jsonResponseOutcome(200, null), "h7"),
    );
    const deleteOkResult = await exchangeDeleteSession(cred, deleteOkFake.executor);
    expect(deleteOkResult).toEqual({ tag: "Accepted", value: undefined });
    expect(deleteOkFake.calls.length).toBe(1);
  });

  test("ts_connect_branch: StartFailed and Start stage causes map to NotSent, SocketReported Timeout maps to Unknown", async () => {
    const cred = credentialFromResponseToken("refresh-tok")!;

    const baseConfig: networkEffect.HostConfiguration = {
      requestBodyLimit: 1024n * 1024n,
      responseBodyLimit: 1024n * 1024n,
      cancellation: null,
      monotonicClock: null,
    };

    const badDeadlineExecutor = new FetchNetworkExecutor(
      "http://127.0.0.1:1",
      "test@1",
      {
        ...baseConfig,
        cancellation: { identity: { value: "unregistered-cap" } },
      },
    );
    const startFailedResult = await exchangeRefreshSession(cred, badDeadlineExecutor);
    expect(startFailedResult).toEqual({
      tag: "NotSent",
      failure: {
        operation: "com.atproto.server.refreshSession",
        cause: "InvalidHostConfiguration",
      },
    });

    const rejectWithCode = (code: string) =>
      new FetchNetworkExecutor("http://127.0.0.1:1", "test@1", baseConfig, {
        fetch: async () => {
          throw Object.assign(new TypeError("fetch failed"), { cause: { code } });
        },
      });

    const dnsResult = await exchangeRefreshSession(cred, rejectWithCode("ENOTFOUND"));
    expect(dnsResult).toEqual({
      tag: "NotSent",
      failure: {
        operation: "com.atproto.server.refreshSession",
        cause: "NameResolutionFailed",
      },
    });

    const refusedResult = await exchangeRefreshSession(cred, rejectWithCode("ECONNREFUSED"));
    expect(refusedResult).toEqual({
      tag: "NotSent",
      failure: {
        operation: "com.atproto.server.refreshSession",
        cause: "ConnectionRefused",
      },
    });

    const connectTimeoutResult = await exchangeRefreshSession(
      cred,
      rejectWithCode("UND_ERR_CONNECT_TIMEOUT"),
    );
    expect(connectTimeoutResult).toEqual({
      tag: "NotSent",
      failure: {
        operation: "com.atproto.server.refreshSession",
        cause: "ConnectTimeout",
      },
    });

    const socketTimeoutResult = await exchangeRefreshSession(cred, rejectWithCode("ETIMEDOUT"));
    expect(socketTimeoutResult).toEqual({
      tag: "Unknown",
      failure: {
        operation: "com.atproto.server.refreshSession",
        cause: { tag: "TimeoutAfterSend" },
      },
    });

    const directSocketOutcome: networkEffect.NetworkOutcome = {
      tag: "Failed",
      failure: {
        attempt: {
          logical: { kind: "com.atproto.server.refreshSession", provenance: "t", revision: 0n },
          ordinal: 0n,
        },
        stage: "Start",
        configuration: baseConfig,
        cause: { tag: "Timeout", stage: "Start", cause: "SocketReported" },
      },
    };
    const directMapped: RefreshExchange<void> = classifyNetworkOutcome(
      "com.atproto.server.refreshSession",
      directSocketOutcome,
      true,
      () => ({ tag: "Accepted", value: undefined }),
    );
    expect(directMapped.tag).toBe("Unknown");
  });

  test("generic_delete_refresh_credential & generic_missing_refresh_credential", async () => {
    const server = await startScriptedHttpServer((req, _body, res) => {
      if (req.url === "/xrpc/com.atproto.server.createSession") {
        const payload = JSON.stringify({
          did: "did:plc:alice",
          handle: "alice.test",
          accessJwt: "access-tok",
          refreshJwt: "refresh-tok",
        });
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(payload);
        return;
      }
      if (req.url === "/xrpc/com.atproto.server.deleteSession") {
        res.writeHead(200);
        res.end();
        return;
      }
      res.writeHead(404);
      res.end();
    });
    try {
      const baseClient = new AtprotoClient(server.endpoint);
      const { client: authed } = await baseClient.login("alice.test", "app-password");
      await expect(authed.call("com.atproto.server.deleteSession")).rejects.toMatchObject({
        kind: "refresh_via_recipe_only",
      });
      await expect(authed.call("com.atproto.server.refreshSession")).rejects.toMatchObject({
        kind: "refresh_via_recipe_only",
      });
      expect(server.requests.length).toBe(1);

      const deleteExchangeResult = await authed.deleteSessionExchange();
      expect(deleteExchangeResult).toEqual({ tag: "Accepted", value: undefined });
      expect(authed.session).toBeNull();
      expect(server.requests.length).toBe(2);
      expect(server.requests[1]?.url).toBe("/xrpc/com.atproto.server.deleteSession");
      expect(server.requests[1]?.authorization).toBe("Bearer refresh-tok");

      const accessOnly = baseClient
        .withoutSession()
        .withBearer("did:plc:alice", "alice.test", "access-tok");
      await expect(accessOnly.call("com.atproto.server.deleteSession")).rejects.toMatchObject({
        kind: "refresh_via_recipe_only",
      });
      await expect(accessOnly.call("com.atproto.server.refreshSession")).rejects.toMatchObject({
        kind: "refresh_via_recipe_only",
      });
      const anonClient = baseClient.withoutSession();
      await expect(anonClient.call("com.atproto.server.deleteSession")).rejects.toMatchObject({
        kind: "refresh_via_recipe_only",
      });
      await expect(anonClient.call("com.atproto.server.refreshSession")).rejects.toMatchObject({
        kind: "refresh_via_recipe_only",
      });
      expect(await accessOnly.deleteSessionExchange()).toEqual({
        tag: "NotSent",
        failure: {
          operation: "com.atproto.server.deleteSession",
          cause: "MissingCredential",
        },
      });
      expect(await accessOnly.refreshSessionExchange()).toEqual({
        tag: "NotSent",
        failure: {
          operation: "com.atproto.server.refreshSession",
          cause: "MissingCredential",
        },
      });
      expect(server.requests.length).toBe(2);
    } finally {
      await server.close();
    }
  });

  test("ts_no_transport_resend (503 Retry-After and drop on reused keep-alive) & ts_exchange_server_5xx", async () => {
    const server503 = await startScriptedHttpServer((req, _body, res) => {
      if (req.url === "/xrpc/com.atproto.server.createSession") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            did: "did:plc:alice",
            handle: "alice.test",
            accessJwt: "access-tok",
            refreshJwt: "refresh-tok",
          }),
        );
        return;
      }
      if (req.url === "/xrpc/com.atproto.server.refreshSession") {
        res.writeHead(503, { "Retry-After": "0", "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "UpstreamUnavailable" }));
        return;
      }
      res.writeHead(404);
      res.end();
    });
    try {
      const { client: authed } = await new AtprotoClient(server503.endpoint).login("a", "b");
      const before = server503.requests.length;
      const res503 = await authed.refreshSessionExchange();
      expect(res503).toEqual({
        tag: "Unknown",
        failure: {
          operation: "com.atproto.server.refreshSession",
          cause: { tag: "ServerErrorStatus", status: 503 },
        },
      });
      expect(server503.requests.length - before).toBe(1);
    } finally {
      await server503.close();
    }

    let refreshCount = 0;
    const rawServer = net.createServer((socket) => {
      socket.on("data", (chunk) => {
        const text = chunk.toString("utf8");
        if (text.includes("com.atproto.server.createSession")) {
          const body = JSON.stringify({
            did: "did:plc:alice",
            handle: "alice.test",
            accessJwt: "access-tok",
            refreshJwt: "refresh-tok",
          });
          socket.write(
            `HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ${body.length}\r\nConnection: keep-alive\r\n\r\n${body}`,
          );
          return;
        }
        if (text.includes("com.atproto.server.refreshSession")) {
          refreshCount += 1;
          socket.destroy();
        }
      });
    });
    await new Promise<void>((resolve) => rawServer.listen(0, "127.0.0.1", () => resolve()));
    const rawAddr = rawServer.address() as AddressInfo;
    const rawEndpoint = `http://127.0.0.1:${rawAddr.port}`;
    try {
      const { client: authed } = await new AtprotoClient(rawEndpoint).login("a", "b");
      const dropped = await authed.refreshSessionExchange();
      expect(dropped.tag).toBe("Unknown");
      expect(refreshCount).toBe(1);
    } finally {
      await new Promise<void>((resolve) => rawServer.close(() => resolve()));
    }

    for (const status of [500, 502]) {
      const server5xx = await startScriptedHttpServer((req, _body, res) => {
        if (req.url === "/xrpc/com.atproto.server.createSession") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              did: "did:plc:alice",
              handle: "alice.test",
              accessJwt: "access-tok",
              refreshJwt: "refresh-tok",
            }),
          );
          return;
        }
        res.writeHead(status, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "InternalError" }));
      });
      try {
        const { client: authed } = await new AtprotoClient(server5xx.endpoint).login("a", "b");
        const before = server5xx.requests.length;
        const result = await authed.refreshSessionExchange();
        expect(result).toEqual({
          tag: "Unknown",
          failure: {
            operation: "com.atproto.server.refreshSession",
            cause: { tag: "ServerErrorStatus", status },
          },
        });
        expect(server5xx.requests.length - before).toBe(1);
      } finally {
        await server5xx.close();
      }
    }
  });

  test("ts_refresh_visibility (TS18013 + positive control) & sdk_refresh_string_unexposed", async () => {
    const tscPath = new URL("../node_modules/.bin/tsc", import.meta.url).pathname;
    const pkgDir = new URL("..", import.meta.url).pathname;

    execFileSync(
      tscPath,
      [
        "--noEmit",
        "--target",
        "ES2022",
        "--module",
        "NodeNext",
        "--moduleResolution",
        "NodeNext",
        "--strict",
        "tests/refresh-exchange-visibility-ok.ts",
      ],
      { cwd: pkgDir, stdio: "pipe" },
    );

    let failOutput = "";
    let failed = false;
    try {
      execFileSync(
        tscPath,
        [
          "--noEmit",
          "--target",
          "ES2022",
          "--module",
          "NodeNext",
          "--moduleResolution",
          "NodeNext",
          "--strict",
          "tests/refresh-exchange-visibility-fail.ts",
        ],
        { cwd: pkgDir, stdio: "pipe" },
      );
    } catch (error) {
      failed = true;
      const err = error as { stdout?: Buffer; stderr?: Buffer };
      failOutput = `${err.stdout?.toString("utf8") ?? ""}${err.stderr?.toString("utf8") ?? ""}`;
    }
    expect(failed).toBe(true);
    expect(failOutput).toContain("TS18013");

    expect("credentialFromResponseToken" in libNamespace).toBe(false);
    expect("executeRefreshOperation" in libNamespace).toBe(false);

    const server = await startScriptedHttpServer((req, _body, res) => {
      if (req.url === "/xrpc/com.atproto.server.createSession") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            did: "did:plc:alice",
            handle: "alice.test",
            accessJwt: "access-secret-1",
            refreshJwt: "refresh-secret-1",
          }),
        );
        return;
      }
      if (req.url === "/xrpc/com.atproto.server.refreshSession") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            did: "did:plc:alice",
            handle: "alice.test",
            accessJwt: "access-secret-2",
            refreshJwt: "refresh-secret-2",
          }),
        );
        return;
      }
      res.writeHead(404);
      res.end();
    });
    try {
      const base = new AtprotoClient(server.endpoint);
      const { client: authed, session } = await base.login("alice.test", "app-password");
      expect("refreshJwt" in session).toBe(false);
      expect("refreshCredential" in session).toBe(false);
      expect(JSON.stringify(session)).not.toContain("refresh-secret-1");
      expect(JSON.stringify(session)).not.toContain("access-secret-1");
      expect(util.inspect(session)).not.toContain("refresh-secret-1");
      expect(util.inspect(session)).not.toContain("access-secret-1");

      const restored = base.withoutSession().restoreSession({
        did: session.did,
        handle: session.handle,
        accessJwt: session.accessJwt,
        refreshToken: "refresh-secret-1",
      });
      expect("refreshJwt" in (restored.session ?? {})).toBe(false);
      expect("refreshCredential" in (restored.session ?? {})).toBe(false);
      expect(JSON.stringify(restored.session)).not.toContain("refresh-secret-1");
      expect(util.inspect(restored.session)).not.toContain("refresh-secret-1");

      const refreshed = await authed.refreshSessionExchange();
      expect(refreshed.tag).toBe("Accepted");
      if (refreshed.tag !== "Accepted") throw new Error("unreachable");
      const nextSession = refreshed.value.session;
      expect("refreshJwt" in nextSession).toBe(false);
      expect("refreshCredential" in nextSession).toBe(false);
      expect(JSON.stringify(nextSession)).not.toContain("refresh-secret-2");
      expect(JSON.stringify(nextSession)).not.toContain("access-secret-2");
      expect(util.inspect(nextSession)).not.toContain("refresh-secret-2");
      expect(util.inspect(nextSession)).not.toContain("access-secret-2");

      await expect(refreshed.value.client.call("com.atproto.server.refreshSession")).rejects.toMatchObject({
        kind: "refresh_via_recipe_only",
      });
    } finally {
      await server.close();
    }
  });
});
