import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, test } from "vitest";
import { semanticValues as V } from "necoherence";
import {
  AtprotoClient,
  ClientError,
  type OperationExecution,
  type OperationExecutor,
  decodeOutput,
  goals,
} from "../dist/lib.js";

interface Observed {
  readonly method: string;
  readonly url: string;
  readonly authorization: string | undefined;
  readonly body: string;
}

describe("AtprotoClient thin HTTP entry layer", () => {
  const observed: Observed[] = [];
  let server: http.Server;
  let endpoint: string;

  beforeAll(async () => {
    server = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (chunk: Buffer) => chunks.push(chunk));
      req.on("end", () => {
        const body = Buffer.concat(chunks).toString("utf8");
        const url = req.url ?? "";
        observed.push({
          method: req.method ?? "",
          url,
          authorization: req.headers.authorization,
          body,
        });
        const send = (status: number, payload: unknown) => {
          const raw = Buffer.from(JSON.stringify(payload), "utf8");
          res.writeHead(status, {
            "Content-Type": "application/json",
            "Content-Length": String(raw.length),
          });
          res.end(raw);
        };
        if (url === "/xrpc/com.atproto.server.createSession") {
          if (body.includes("bad-password")) {
            send(400, { error: "AccountTakedown", message: "taken down" });
          } else {
            send(200, {
              did: "did:plc:alice",
              handle: "alice.test",
              accessJwt: "access-tok",
              refreshJwt: "refresh-tok",
            });
          }
        } else if (url.startsWith("/xrpc/app.bsky.actor.getProfile?")) {
          if (url.includes("actor=invalid-profile.test")) {
            send(200, { handle: "alice.test" });
          } else if (url.includes("actor=missing-profile.test")) {
            send(400, { error: "InvalidRequest", message: "profile not found" });
          } else {
            send(200, { did: "did:plc:alice", handle: "alice.test", displayName: "Alice" });
          }
        } else if (url.startsWith("/xrpc/app.bsky.feed.getTimeline")) {
          send(200, { feed: [] });
        } else if (url === "/xrpc/com.atproto.repo.createRecord") {
          send(200, {
            uri: "at://did:plc:alice/app.bsky.feed.post/3k2post",
            cid: "bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          });
        } else if (url.startsWith("/xrpc/app.bsky.feed.getPostThread?")) {
          send(200, {
            thread: {
              $type: "app.bsky.feed.defs#notFoundPost",
              uri: "at://did:plc:alice/app.bsky.feed.post/3k2post",
              notFound: true,
            },
          });
        } else if (url.startsWith("/xrpc/com.atproto.identity.resolveHandle?")) {
          send(200, { did: "did:plc:alice" });
        } else {
          send(404, { error: "NotFound", message: "unknown" });
        }
      });
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const address = server.address() as AddressInfo;
    endpoint = `http://127.0.0.1:${address.port}`;
  });

  afterAll(async () => {
    await new Promise<void>((resolve, reject) =>
      server.close((err) => (err ? reject(err) : resolve())),
    );
  });

  test("login, helpers, generic call, multi-site recipe, immutability, and errors", async () => {
    expect(() => new AtprotoClient("ftp://invalid")).toThrow(ClientError);

    const client = new AtprotoClient(endpoint);
    expect(client.session).toBeNull();

    await expect(client.createPost("blocked")).rejects.toMatchObject({ kind: "missing_session" });
    expect(observed.length).toBe(0);

    const { client: authed, session } = await client.login("alice.test", "app-password");
    expect(authed).toBe(client);
    expect(session.did).toBe("did:plc:alice");
    expect(authed.session).toEqual(session);
    expect("refreshCredential" in session).toBe(false);

    const profile = await authed.getProfile("alice.test");
    expect(profile.did).toBe("did:plc:alice");
    expect(profile.handle).toBe("alice.test");
    expect(profile.displayName).toBe("Alice");

    const timeline = await authed.getTimeline({ limit: 10 });
    expect(timeline.feed).toEqual([]);

    const post = await authed.createPost("Hello AT Protocol!", {
      createdAt: "2026-12-04T00:00:00Z",
    });
    expect(post.uri).toBe("at://did:plc:alice/app.bsky.feed.post/3k2post");
    expect(post.cid).toBe("bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");

    const thread = await authed.getPostThread("at://did:plc:alice/app.bsky.feed.post/3k2post", {
      depth: 3,
    });
    expect(thread.thread.branch).toBe("app.bsky.feed.defs#notFoundPost");
    if (thread.thread.branch === "app.bsky.feed.defs#notFoundPost") {
      expect(thread.thread.value.notFound).toBe(true);
      expect(thread.thread.value.uri).toBe("at://did:plc:alice/app.bsky.feed.post/3k2post");
    }

    const anon = client.withoutSession();
    const resolved = await anon.call("com.atproto.identity.resolveHandle", {
      params: { handle: "alice.test" },
    });
    expect(resolved).toEqual({ did: "did:plc:alice" });

    const recipe = await anon.runRecipe("profile.current.with-login", {
      "login.input": { identifier: "alice.test", password: "app-password" },
    });
    expect(recipe.tag).toBe("Success");
    if (recipe.tag === "Success") {
      expect(V.fromExact(recipe.value!)).toMatchObject({ handle: "alice.test" });
    }
    expect(anon.session?.did).toBe("did:plc:alice");

    await expect(anon.login("alice.test", "bad-password")).rejects.toMatchObject({
      kind: "xrpc_error",
      detail: { kind: "declared_error", error: "AccountTakedown" },
    });
    expect(anon.session?.did).toBe("did:plc:alice");

    expect(observed[0]?.authorization).toBeUndefined();
    expect(observed[1]?.authorization).toBe("Bearer access-tok");
    expect(observed[2]?.authorization).toBe("Bearer access-tok");
    expect(observed[2]?.url).toContain("limit=10");
    expect(observed[3]?.authorization).toBe("Bearer access-tok");
    expect(observed[3]?.body).toContain("Hello AT Protocol!");
    expect(observed[6]?.authorization).toBeUndefined();
    expect(observed[7]?.authorization).toBe("Bearer access-tok");
    expect(JSON.stringify(authed.session)).not.toContain("access-tok");
    expect(JSON.stringify(authed.session)).not.toContain("refresh-tok");

    await expect(authed.getProfile("invalid-profile.test")).rejects.toMatchObject({
      kind: "response_shape",
    });

    try {
      await anon.login("alice.test", "bad-password");
      expect.unreachable("expected ClientError on bad-password");
    } catch (err) {
      expect(err).toBeInstanceOf(ClientError);
      expect((err as ClientError).kind).toBe("xrpc_error");
      expect((err as ClientError).cause).toBeInstanceOf(Error);
    }

    try {
      await authed.getProfile("invalid-profile.test");
      expect.unreachable("expected ClientError on invalid profile");
    } catch (err) {
      expect(err).toBeInstanceOf(ClientError);
      expect((err as ClientError).kind).toBe("response_shape");
      expect((err as ClientError).cause).toBeInstanceOf(Error);
    }

    try {
      await authed.getProfile("missing-profile.test");
      expect.unreachable("expected ClientError on missing profile");
    } catch (err) {
      expect(err).toBeInstanceOf(ClientError);
      const clientErr = err as ClientError;
      expect(clientErr.kind).toBe("xrpc_error");
      expect(clientErr.cause).toBeInstanceOf(Error);
    }
  });

  test("RI-1 to RI-12 invariants across unified response decoding", async () => {
    type ScriptedResponse = {
      readonly status: number;
      readonly contentType?: string | null;
      readonly body: Uint8Array;
    };
    let nextResponse: ScriptedResponse = {
      status: 200,
      contentType: "application/json",
      body: Buffer.from("{}", "utf8"),
    };
    const scriptedExecutor: OperationExecutor = {
      endpoint: "https://pds.example",
      async execute(operationId) {
        const headers =
          nextResponse.contentType === null || nextResponse.contentType === undefined
            ? []
            : [{ name: "content-type", value: new TextEncoder().encode(nextResponse.contentType) }];
        const execution: OperationExecution = {
          state: (await import("necoherence")).networkEffect.emptyNetworkState(),
          terminal: {
            outcome: {
              tag: "Response",
              response: {
                status: nextResponse.status,
                headers,
                body: nextResponse.body,
              },
              provenance: "LibraryNormalized",
            },
            effect: (await import("necoherence")).networkEffect.effectUnknown("HostFailure"),
          },
          ledgerRecordCount: 1,
          issuedCommandCount: 1,
          causalIdentity: {
            attempt: {
              logical: { kind: operationId, provenance: "ri-test@1", revision: 0n },
              ordinal: 0n,
            },
            instructionDigest: "00",
            handle: { value: "h" },
          },
        };
        return execution;
      },
    };
    const client = new AtprotoClient("https://pds.example", { executor: scriptedExecutor }).withBearer(
      "did:plc:alice",
      "alice.test",
      "access-tok",
    );
    const utf8 = new TextEncoder();

    const invokeTyped = async (op: "getProfile" | "getTimeline" | "createPost" | "getPostThread") => {
      if (op === "getProfile") return client.getProfile("alice.test");
      if (op === "getTimeline") return client.getTimeline();
      if (op === "createPost") return client.createPost("hello", { createdAt: "2026-12-04T00:00:00Z" });
      return client.getPostThread("at://did:plc:alice/app.bsky.feed.post/3k2post");
    };

    const opIds = {
      getProfile: "app.bsky.actor.getProfile",
      getTimeline: "app.bsky.feed.getTimeline",
      createPost: "com.atproto.repo.createRecord",
      getPostThread: "app.bsky.feed.getPostThread",
    } as const;

    for (const op of ["getProfile", "getTimeline", "createPost", "getPostThread"] as const) {
      const nsid = opIds[op];

      nextResponse = { status: 200, contentType: "application/json", body: utf8.encode("{}") };
      await expect(invokeTyped(op)).rejects.toMatchObject({
        kind: "response_shape",
        detail: { kind: "schema", operation: nsid },
      });

      for (const badBody of [utf8.encode("{bad"), new Uint8Array()]) {
        nextResponse = { status: 200, contentType: "application/json", body: badBody };
        await expect(invokeTyped(op)).rejects.toMatchObject({
          kind: "response_shape",
          detail: { kind: "syntax", operation: nsid },
        });
      }

      nextResponse = { status: 200, contentType: "application/json", body: Uint8Array.of(0xff, 0xfe) };
      await expect(invokeTyped(op)).rejects.toMatchObject({
        kind: "response_shape",
        detail: { kind: "utf8", operation: nsid },
      });

      for (const badCt of ["text/html", "application/json; charset=latin1"]) {
        nextResponse = { status: 200, contentType: badCt, body: utf8.encode("{}") };
        await expect(invokeTyped(op)).rejects.toMatchObject({
          kind: "response_shape",
          detail: { kind: "content_type", operation: nsid },
        });
      }

      nextResponse = { status: 200, contentType: "application/json", body: utf8.encode('{"k":1,"k":2}') };
      await expect(invokeTyped(op)).rejects.toMatchObject({
        kind: "response_shape",
        detail: { kind: "syntax", operation: nsid },
      });
    }

    const profilePayload = {
      did: "did:plc:alice",
      handle: "alice.test",
      followersCount: 9007199254740993n,
    };
    const profileJson = '{"did":"did:plc:alice","handle":"alice.test","followersCount":9007199254740993}';
    nextResponse = { status: 200, contentType: "Application/JSON; Charset=UTF-8", body: utf8.encode(profileJson) };
    const typedProfile = await client.getProfile("alice.test");
    expect(typedProfile.followersCount).toBe(9007199254740993n);

    const genericProfile = await client.call("app.bsky.actor.getProfile", { params: { actor: "alice.test" } });
    expect(genericProfile).toEqual(profilePayload);

    const wireProfile = decodeOutput(
      "app.bsky.actor.getProfile",
      "Application/JSON; Charset=UTF-8",
      utf8.encode(profileJson),
      "app.bsky.actor.getProfile@/defs/main/output/schema",
    );
    expect(wireProfile.kind).toBe("output");
    if (wireProfile.kind === "output") {
      expect(wireProfile.value).toEqual(typedProfile);
    }

    const recipeOut = await client.runRecipe("profile.current.with-session", {
      "selected-did": "did:plc:alice",
    });
    expect(recipeOut.tag).toBe("Success");
    if (recipeOut.tag === "Success") {
      expect(V.fromExact(recipeOut.value!)).toEqual(genericProfile);
    }

    const bigLike = 9007199254740993n;
    // Build raw JSON text directly so JS number rounding never touches 9007199254740993
    const postJsonText = `{"uri":"at://did:plc:alice/app.bsky.feed.post/3k2post","cid":"bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","author":{"did":"did:plc:alice","handle":"alice.test"},"record":{"$type":"app.bsky.feed.post","text":"hi","createdAt":"2026-12-04T00:00:00Z"},"indexedAt":"2026-12-04T00:00:00Z","likeCount":9007199254740993}`;
    nextResponse = { status: 200, contentType: "application/json; charset=utf-8", body: utf8.encode(`{"feed":[{"post":${postJsonText}}]}`) };
    const timelineOut = await client.getTimeline();
    expect(timelineOut.feed[0]?.post.likeCount).toBe(bigLike);

    nextResponse = {
      status: 200,
      contentType: "application/json; charset=utf-8",
      body: utf8.encode(`{"thread":{"$type":"app.bsky.feed.defs#threadViewPost","post":${postJsonText}}}`),
    };
    const threadOut = await client.getPostThread("at://did:plc:alice/app.bsky.feed.post/3k2post");
    expect(threadOut.thread.branch).toBe("app.bsky.feed.defs#threadViewPost");
    if (threadOut.thread.branch === "app.bsky.feed.defs#threadViewPost") {
      expect(threadOut.thread.value.post.likeCount).toBe(bigLike);
    }

    class CustomTransportDefect extends Error {}
    const sentinel = new CustomTransportDefect("non-enumerated failure");
    const originalDecode = TextDecoder.prototype.decode;
    TextDecoder.prototype.decode = function () {
      throw sentinel;
    };
    try {
      nextResponse = { status: 200, contentType: "application/json", body: utf8.encode(profileJson) };
      let caught: unknown;
      try {
        await client.getProfile("alice.test");
        expect.unreachable("expected sentinel error");
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(CustomTransportDefect);
      expect(caught).toBe(sentinel);
    } finally {
      TextDecoder.prototype.decode = originalDecode;
    }

    nextResponse = { status: 400, contentType: "application/json", body: utf8.encode('{"error":"NotFound","message":"missing thread"}') };
    await expect(client.getPostThread("at://did:plc:alice/app.bsky.feed.post/3k2post")).rejects.toMatchObject({
      kind: "xrpc_error",
      detail: { kind: "declared_error", error: "NotFound", message: "missing thread" },
    });
    nextResponse = { status: 503, contentType: "application/json", body: utf8.encode('{"error":"FutureError","message":"bad"}') };
    await expect(client.getProfile("alice.test")).rejects.toMatchObject({
      kind: "xrpc_error",
      detail: { kind: "unknown_error", error: "FutureError", message: "bad", status: 503 },
    });

    expect(decodeOutput("com.atproto.server.deleteSession", "application/json", utf8.encode("{}"))).toMatchObject({
      kind: "schema",
      operation: "com.atproto.server.deleteSession",
    });
    expect(decodeOutput("com.atproto.server.deleteSession", null, new Uint8Array())).toEqual({
      kind: "output",
      value: null,
      exact: null,
    });
    nextResponse = { status: 200, contentType: "application/json", body: utf8.encode("{}") };
    await expect(client.call("app.bsky.actor.putPreferences", { body: { preferences: [] } })).rejects.toMatchObject({
      kind: "response_shape",
      detail: { kind: "schema", operation: "app.bsky.actor.putPreferences" },
    });
    nextResponse = { status: 200, contentType: null, body: new Uint8Array() };
    expect(await client.call("app.bsky.actor.putPreferences", { body: { preferences: [] } })).toBeNull();

    const carBytes = Uint8Array.of(0x01, 0x02, 0xff);
    nextResponse = { status: 200, contentType: "text/plain", body: carBytes };
    await expect(client.call("com.atproto.sync.getRepo", { params: { did: "did:plc:alice" } })).rejects.toMatchObject({
      kind: "response_shape",
      detail: { kind: "content_type", operation: "com.atproto.sync.getRepo" },
    });
    nextResponse = { status: 200, contentType: "application/vnd.ipld.car", body: carBytes };
    expect(await client.call("com.atproto.sync.getRepo", { params: { did: "did:plc:alice" } })).toEqual(carBytes);

    const sessionBefore = client.session;
    nextResponse = {
      status: 200,
      contentType: "text/html",
      body: utf8.encode(JSON.stringify({ did: "did:plc:bob", handle: "bob.test", accessJwt: "a", refreshJwt: "r" })),
    };
    await expect(client.login("bob.test", "pw")).rejects.toMatchObject({
      kind: "response_shape",
      detail: { kind: "content_type", operation: "com.atproto.server.createSession" },
    });
    expect(client.session).toEqual(sessionBefore);

    nextResponse = {
      status: 200,
      contentType: "application/json",
      body: utf8.encode(JSON.stringify({ preferences: [{ $type: "app.bsky.actor.defs#adultContentPref" }] })),
    };
    await expect(client.call("app.bsky.actor.getPreferences")).rejects.toMatchObject({
      kind: "response_shape",
      detail: { kind: "schema", operation: "app.bsky.actor.getPreferences", path: "/preferences/0/enabled" },
    });
    nextResponse = {
      status: 200,
      contentType: "application/json",
      body: utf8.encode(JSON.stringify({
        preferences: [{
          $type: "app.bsky.actor.defs#bskyAppStatePref",
          nuxs: [{ id: "nux-1" }],
        }],
      })),
    };
    await expect(client.call("app.bsky.actor.getPreferences")).rejects.toMatchObject({
      kind: "response_shape",
      detail: { kind: "schema", operation: "app.bsky.actor.getPreferences", path: "/preferences/0/nuxs/0/completed" },
    });

    nextResponse = {
      status: 200,
      contentType: "application/json",
      body: utf8.encode(JSON.stringify({
        preferences: [
          { $type: "app.bsky.actor.defs#feedViewPref", feed: "home" },
          { $type: "app.bsky.actor.defs#mutedWordsPref", items: [{ targets: ["content"], value: "spam" }] },
          { $type: "app.bsky.actor.defs#verificationPrefs" },
          { $type: "app.bsky.actor.defs#liveEventPreferences" },
        ],
      })),
    };
    const prefs = (await client.call("app.bsky.actor.getPreferences")) as {
      readonly preferences: readonly Record<string, unknown>[];
    };
    expect("hideRepliesByUnfollowed" in prefs.preferences[0]!).toBe(false);
    expect("actorTarget" in ((prefs.preferences[1]!["items"] as readonly Record<string, unknown>[])[0]!)).toBe(false);
    expect("hideBadges" in prefs.preferences[2]!).toBe(false);
    expect("hideAllFeeds" in prefs.preferences[3]!).toBe(false);
  });
});
