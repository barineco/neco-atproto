import { describe, expect, test } from "vitest";
import { semanticValues as V } from "necoherence";
import { adapter, goals } from "../dist/lib.js";

describe("5-language goals via necoherence 0.5.0", () => {
  test("catalog lists all 64 goals and 66 recipes", () => {
    expect(goals.goalIds().length).toBe(64);
    expect(goals.recipeIds().length).toBe(66);
    expect(new Set(goals.recipesForGoal("profile.current"))).toEqual(
      new Set(["profile.current.with-login", "profile.current.with-session"]),
    );
    expect(goals.recipesForGoal("video.status")).toEqual(["video.upload.status"]);
  });

  test("single-site resolveHandle goal executes through semantic_execution", () => {
    const seen: string[] = [];
    const result = goals.executeRecipe(
      "com.atproto.identity.resolveHandle.default",
      { "operation.params": { handle: "alice.test" } },
      (call) => {
        seen.push(call.siteId);
        expect(call.operation).toBe("com.atproto.identity.resolveHandle");
        expect(V.fromExact(call.params!)).toEqual({ handle: "alice.test" });
        return goals.siteSuccess({ did: "did:plc:alice" });
      },
    );
    expect(result.tag).toBe("Success");
    if (result.tag === "Success") {
      expect(V.fromExact(result.value!)).toEqual({ did: "did:plc:alice" });
    }
    expect(seen).toEqual(["operation"]);
  });

  test("multi-site profile.current.with-login threads DID between sites", () => {
    const seen: string[] = [];
    const result = goals.executeRecipe(
      "profile.current.with-login",
      { "login.input": { identifier: "alice.test", password: "secret" } },
      (call) => {
        seen.push(call.siteId);
        if (call.siteId === "login") {
          return goals.siteSuccess({
            did: "did:plc:alice",
            handle: "alice.test",
            accessJwt: "access-jwt",
            refreshJwt: "refresh-jwt",
          });
        }
        if (call.siteId === "profile") {
          expect(V.fromExact(call.params!)).toEqual({ actor: "did:plc:alice" });
          return goals.siteSuccess({ did: "did:plc:alice", handle: "alice.test" });
        }
        throw new Error(`unexpected site ${call.siteId}`);
      },
    );
    expect(result.tag).toBe("Success");
    if (result.tag === "Success") {
      expect(V.fromExact(result.value!)).toEqual({ did: "did:plc:alice", handle: "alice.test" });
    }
    expect(seen).toEqual(["login", "profile"]);
  });

  test("4-site video.upload.status goal executes end-to-end", () => {
    const seen: string[] = [];
    const result = goals.executeRecipe(
      "video.upload.status",
      {
        "login.input": { identifier: "alice.test", password: "secret" },
        "service-auth.params": {
          aud: "did:web:video.example",
          lxm: "app.bsky.video.uploadVideo",
          exp: 1700000000n,
        },
        "upload.input": {
          $bytes: V.base64Encode(
            new TextEncoder().encode("video-bytes"),
            adapter.profileSignatures.library.profile.bytes_policy!,
          ),
        },
      },
      (call) => {
        seen.push(call.siteId);
        if (call.siteId === "login") {
          return goals.siteSuccess({
            did: "did:plc:alice",
            handle: "alice.test",
            accessJwt: "access-jwt",
            refreshJwt: "refresh-jwt",
          });
        }
        if (call.siteId === "service-auth") {
          return goals.siteSuccess({ token: "service-token" });
        }
        if (call.siteId === "upload") {
          return goals.siteSuccess({
            jobStatus: { jobId: "job-42", did: "did:plc:alice", state: "JOB_STATE_CREATED" },
          });
        }
        if (call.siteId === "status") {
          expect(V.fromExact(call.params!)).toEqual({ jobId: "job-42" });
          return goals.siteSuccess({
            jobStatus: { jobId: "job-42", did: "did:plc:alice", state: "JOB_STATE_COMPLETED" },
          });
        }
        throw new Error(`unexpected site ${call.siteId}`);
      },
    );
    expect(result.tag).toBe("Success");
    if (result.tag === "Success") {
      expect(V.fromExact(result.value!)).toEqual({
        jobId: "job-42",
        did: "did:plc:alice",
        state: "JOB_STATE_COMPLETED",
      });
    }
    expect(seen).toEqual(["login", "service-auth", "upload", "status"]);
  });

  test("invalid input fails before dispatch and declared failure propagates", () => {
    let calls = 0;
    const invalid = goals.executeRecipe(
      "profile.current.with-session",
      { "selected-did": "not-a-did" },
      () => {
        calls += 1;
        throw new Error("must not dispatch");
      },
    );
    expect(invalid.tag).toBe("ExecutionFailure");
    expect(calls).toBe(0);

    const declared = goals.executeRecipe(
      "profile.current.with-login",
      { "login.input": { identifier: "alice.test", password: "secret" } },
      () => goals.siteError("AccountTakedown", { error: "AccountTakedown", message: "taken down" }),
    );
    expect(declared.tag).toBe("DeclaredFailure");
    if (declared.tag === "DeclaredFailure") {
      expect(declared.embedding).toBe("login:error:AccountTakedown:error");
      expect(V.fromExact(declared.value!)).toEqual({ error: "AccountTakedown", message: "taken down" });
    }
  });

  test("catalog resolution rejects missing, negative, cyclic, and malformed $catalog_ref", () => {
    const valid = goals.resolveCatalog({
      schema: "atproto-goal-catalog@3",
      identity: "test",
      goals: [],
      shared: [{ k: 1 }, { nested: { $catalog_ref: 0 } }],
      recipes: [{ item: { $catalog_ref: 1 } }],
    });
    expect((valid.recipes[0] as unknown as { item: { nested: { k: number } } }).item.nested.k).toBe(1);

    const invalidCases: unknown[] = [
      { schema: "atproto-goal-catalog@3", shared: [], recipes: [{ $catalog_ref: 0 }] },
      { schema: "atproto-goal-catalog@3", shared: [{ a: 1 }], recipes: [{ $catalog_ref: 1 }] },
      { schema: "atproto-goal-catalog@3", shared: [{ a: 1 }], recipes: [{ $catalog_ref: -1 }] },
      { schema: "atproto-goal-catalog@3", shared: [{ $catalog_ref: 0 }], recipes: [] },
      { schema: "atproto-goal-catalog@3", shared: [{ $catalog_ref: 1 }, { a: 1 }], recipes: [] },
      { schema: "atproto-goal-catalog@3", shared: [{ a: 1 }], recipes: [{ $catalog_ref: 0, extra: 1 }] },
      { schema: "atproto-goal-catalog@3", shared: [{ a: 1 }], recipes: [{ $catalog_ref: "0" }] },
      { schema: "atproto-goal-catalog@1", shared: [], recipes: [] },
    ];
    for (const invalid of invalidCases) {
      expect(() => goals.resolveCatalog(invalid)).toThrow(goals.CatalogResolutionError);
    }
  });

  test("materialization lookup distinguishes Materialized, NotMaterialized, and UnknownTarget", () => {
    expect(adapter.materializationManifest.public_types.length).toBe(340);
    const mat = adapter.lookupType("app.bsky.actor.getProfile@/defs/main/parameters");
    expect(mat.tag).toBe("Materialized");

    const unmatId = "app.bsky.actor.defs#bskyAppProgressGuide@/defs/bskyAppProgressGuide/properties/guide";
    const unmat = adapter.lookupType(unmatId);
    expect(unmat.tag).toBe("NotMaterialized");
    if (unmat.tag === "NotMaterialized") {
      expect(unmat.target_ref).toBe(unmatId);
      expect(unmat.materialized_scope_digest).toBe(adapter.materializedScopeDigest);
    }

    const unknown = adapter.lookupType("com.example.nonexistent@/defs/missing");
    expect(unknown.tag).toBe("UnknownTarget");
  });
});
