package neco.atproto.goals;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import necoherence.semantic.ExactJson;
import necoherence.semantic.SemanticTypes;
import necoherence.semantic.SemanticValues;

public final class GoalsSmoke {
    private GoalsSmoke() {}

    private static int checks;

    private static void equal(Object actual, Object expected) {
        checks++;
        if (!Objects.equals(actual, expected)) {
            throw new AssertionError("Expected " + expected + ", got " + actual);
        }
    }

    private static void require(boolean condition, String message) {
        checks++;
        if (!condition) throw new AssertionError(message);
    }

    public static void main(String[] args) {
        equal(Goals.goalIds().size(), 64);
        equal(Goals.recipeIds().size(), 66);
        equal(Set.copyOf(Goals.recipesForGoal("profile.current")),
                Set.of("profile.current.with-login", "profile.current.with-session"));
        equal(Goals.recipesForGoal("video.status"), List.of("video.upload.status"));

        List<String> resolveSeen = new ArrayList<>();
        Goals.GoalResult resolved = Goals.executeRecipe(
                "com.atproto.identity.resolveHandle.default",
                Map.of("operation.params", ExactJson.obj("handle", ExactJson.str("alice.test"))),
                call -> {
                    resolveSeen.add(call.siteId());
                    equal(call.operation(), "com.atproto.identity.resolveHandle");
                    equal(ExactJson.s(ExactJson.f(call.params(), "handle")), "alice.test");
                    return Goals.SiteOutcome.siteSuccess(ExactJson.obj("did", ExactJson.str("did:plc:alice")));
                });
        require(resolved instanceof Goals.GoalSuccess, "resolveHandle must succeed: " + resolved);
        equal(ExactJson.s(ExactJson.f(((Goals.GoalSuccess) resolved).value(), "did")), "did:plc:alice");
        equal(resolveSeen, List.of("operation"));

        List<String> profileSeen = new ArrayList<>();
        Goals.GoalResult profile = Goals.executeRecipe(
                "profile.current.with-login",
                Map.of("login.input", ExactJson.obj(
                        "identifier", ExactJson.str("alice.test"),
                        "password", ExactJson.str("secret"))),
                call -> {
                    profileSeen.add(call.siteId());
                    return switch (call.siteId()) {
                        case "login" -> Goals.SiteOutcome.siteSuccess(ExactJson.obj(
                                "did", ExactJson.str("did:plc:alice"),
                                "handle", ExactJson.str("alice.test"),
                                "accessJwt", ExactJson.str("access-jwt"),
                                "refreshJwt", ExactJson.str("refresh-jwt")));
                        case "profile" -> {
                            equal(ExactJson.s(ExactJson.f(call.params(), "actor")), "did:plc:alice");
                            yield Goals.SiteOutcome.siteSuccess(ExactJson.obj(
                                    "did", ExactJson.str("did:plc:alice"),
                                    "handle", ExactJson.str("alice.test")));
                        }
                        default -> throw new AssertionError("Unexpected site: " + call.siteId());
                    };
                });
        require(profile instanceof Goals.GoalSuccess, "profile.current.with-login must succeed: " + profile);
        equal(ExactJson.s(ExactJson.f(((Goals.GoalSuccess) profile).value(), "handle")), "alice.test");
        equal(profileSeen, List.of("login", "profile"));

        List<String> videoSeen = new ArrayList<>();
        SemanticTypes.BytesPolicy bytesPolicy = new SemanticTypes.BytesPolicy(
                new SemanticTypes.ProfileRef(
                        "atproto-data-model",
                        "1",
                        "fd9932c6520dec75975131d25ad0d5624c4f8979e035ee15eee9381008c95af2"),
                true,
                SemanticTypes.BytesAlphabet.STANDARD,
                true,
                Optional.of("binary"));
        String b64 = SemanticValues.base64Encode(bytesPolicy, "video-bytes".getBytes(StandardCharsets.UTF_8));
        Goals.GoalResult video = Goals.executeRecipe(
                "video.upload.status",
                Map.of(
                        "login.input", ExactJson.obj(
                                "identifier", ExactJson.str("alice.test"),
                                "password", ExactJson.str("secret")),
                        "service-auth.params", ExactJson.obj(
                                "aud", ExactJson.str("did:web:video.example"),
                                "lxm", ExactJson.str("app.bsky.video.uploadVideo"),
                                "exp", ExactJson.num(BigInteger.valueOf(1700000000L))),
                        "upload.input", ExactJson.obj("$bytes", ExactJson.str(b64))),
                call -> {
                    videoSeen.add(call.siteId());
                    return switch (call.siteId()) {
                        case "login" -> Goals.SiteOutcome.siteSuccess(ExactJson.obj(
                                "did", ExactJson.str("did:plc:alice"),
                                "handle", ExactJson.str("alice.test"),
                                "accessJwt", ExactJson.str("access-jwt"),
                                "refreshJwt", ExactJson.str("refresh-jwt")));
                        case "service-auth" -> Goals.SiteOutcome.siteSuccess(ExactJson.obj(
                                "token", ExactJson.str("service-token")));
                        case "upload" -> Goals.SiteOutcome.siteSuccess(ExactJson.obj(
                                "jobStatus", ExactJson.obj(
                                        "jobId", ExactJson.str("job-42"),
                                        "did", ExactJson.str("did:plc:alice"),
                                        "state", ExactJson.str("JOB_STATE_CREATED"))));
                        case "status" -> {
                            equal(ExactJson.s(ExactJson.f(call.params(), "jobId")), "job-42");
                            yield Goals.SiteOutcome.siteSuccess(ExactJson.obj(
                                    "jobStatus", ExactJson.obj(
                                            "jobId", ExactJson.str("job-42"),
                                            "did", ExactJson.str("did:plc:alice"),
                                            "state", ExactJson.str("JOB_STATE_COMPLETED"))));
                        }
                        default -> throw new AssertionError("Unexpected site: " + call.siteId());
                    };
                });
        require(video instanceof Goals.GoalSuccess, "video.upload.status must succeed: " + video);
        equal(ExactJson.s(ExactJson.f(((Goals.GoalSuccess) video).value(), "state")), "JOB_STATE_COMPLETED");
        equal(videoSeen, List.of("login", "service-auth", "upload", "status"));

        int[] dispatchCalls = {0};
        Goals.GoalResult invalid = Goals.executeRecipe(
                "profile.current.with-session",
                Map.of("selected-did", ExactJson.str("not-a-did")),
                call -> {
                    dispatchCalls[0]++;
                    throw new AssertionError("must not dispatch");
                });
        require(invalid instanceof Goals.GoalExecutionFailure, "invalid input must be rejected");
        equal(dispatchCalls[0], 0);

        Goals.GoalResult declared = Goals.executeRecipe(
                "profile.current.with-login",
                Map.of("login.input", ExactJson.obj(
                        "identifier", ExactJson.str("alice.test"),
                        "password", ExactJson.str("secret"))),
                call -> Goals.SiteOutcome.siteError(
                        "AccountTakedown",
                        ExactJson.obj(
                                "error", ExactJson.str("AccountTakedown"),
                                "message", ExactJson.str("taken down"))));
        require(declared instanceof Goals.GoalDeclaredFailure, "declared failure must propagate: " + declared);
        Goals.GoalDeclaredFailure failure = (Goals.GoalDeclaredFailure) declared;
        equal(failure.embedding(), "login:error:AccountTakedown:error");
        equal(ExactJson.s(ExactJson.f(failure.value(), "error")), "AccountTakedown");

        var validCatalog = Goals.resolveCatalogJson(
                "{\"schema\":\"atproto-goal-catalog@3\",\"shared\":[{\"k\":1},{\"nested\":{\"$catalog_ref\":0}}],\"recipes\":[{\"item\":{\"$catalog_ref\":1}}]}");
        require(validCatalog != null, "valid DAG catalog must resolve");
        for (String bad : List.of(
                "{\"schema\":\"atproto-goal-catalog@3\",\"shared\":[],\"recipes\":[{\"$catalog_ref\":0}]}",
                "{\"schema\":\"atproto-goal-catalog@3\",\"shared\":[{\"a\":1}],\"recipes\":[{\"$catalog_ref\":1}]}",
                "{\"schema\":\"atproto-goal-catalog@3\",\"shared\":[{\"a\":1}],\"recipes\":[{\"$catalog_ref\":-1}]}",
                "{\"schema\":\"atproto-goal-catalog@3\",\"shared\":[{\"$catalog_ref\":0}],\"recipes\":[]}",
                "{\"schema\":\"atproto-goal-catalog@3\",\"shared\":[{\"$catalog_ref\":1},{\"a\":1}],\"recipes\":[]}",
                "{\"schema\":\"atproto-goal-catalog@3\",\"shared\":[{\"a\":1}],\"recipes\":[{\"$catalog_ref\":0,\"extra\":1}]}",
                "{\"schema\":\"atproto-goal-catalog@1\",\"shared\":[],\"recipes\":[]}",
                "not-json")) {
            boolean rejected = false;
            try {
                Goals.resolveCatalogJson(bad);
            } catch (Goals.CatalogResolutionException expected) {
                rejected = true;
            }
            require(rejected, "invalid catalog must throw CatalogResolutionException: " + bad);
        }

        equal(neco.atproto.adapter.Adapter.materializationManifest().publicTypes().size(), 340);
        require(neco.atproto.adapter.Adapter.lookupType("app.bsky.actor.getProfile@/defs/main/parameters")
                instanceof necoherence.semantic.TypeSignatures.Materialized<?>, "public root must be Materialized");
        String unmatId = "app.bsky.actor.defs#bskyAppProgressGuide@/defs/bskyAppProgressGuide/properties/guide";
        var unmat = neco.atproto.adapter.Adapter.lookupType(unmatId);
        require(unmat instanceof necoherence.semantic.TypeSignatures.NotMaterialized<?>, "non-root node must be NotMaterialized");
        var unmatInfo = (necoherence.semantic.TypeSignatures.NotMaterialized<?>) unmat;
        equal(unmatInfo.targetRef(), unmatId);
        equal(unmatInfo.materializedScopeDigest(), neco.atproto.lexicon.Lexicon.MATERIALIZED_SCOPE_DIGEST);
        require(neco.atproto.adapter.Adapter.lookupType("com.example.nonexistent@/defs/missing")
                instanceof necoherence.semantic.TypeSignatures.UnknownTarget<?>, "missing node must be UnknownTarget");

        System.out.println("Java goals smoke: " + checks + " checks passed; 64 goals / 66 recipes, single-site, 2-site, 4-site, invalid input, declared failure, catalog ref rejection, NotMaterialized");
    }
}
