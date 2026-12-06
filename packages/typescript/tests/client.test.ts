import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, test } from "vitest";
import { semanticValues as V } from "necoherence";
import { AtprotoClient, ClientError } from "../dist/lib.js";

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
    expect(client.session).toBeNull();
    expect(session.did).toBe("did:plc:alice");
    expect(authed.session).toEqual(session);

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

    const resolved = await client.call("com.atproto.identity.resolveHandle", {
      params: { handle: "alice.test" },
    });
    expect(resolved).toEqual({ did: "did:plc:alice" });

    const recipe = await client.runRecipe("profile.current.with-login", {
      "login.input": { identifier: "alice.test", password: "app-password" },
    });
    expect(recipe.tag).toBe("Success");
    if (recipe.tag === "Success") {
      expect(V.fromExact(recipe.value!)).toMatchObject({ handle: "alice.test" });
    }

    await expect(client.login("alice.test", "bad-password")).rejects.toMatchObject({
      kind: "xrpc_error",
      detail: { kind: "declared_error", error: "AccountTakedown" },
    });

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
      await client.login("alice.test", "bad-password");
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
      expect(clientErr.cause).toEqual(clientErr.detail);
    }
  });
});
