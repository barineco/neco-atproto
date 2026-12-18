package neco.atproto.client;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import neco.atproto.goals.Goals;
import neco.atproto.lexicon.Lexicon;
import neco.atproto.network.NetworkBinding;
import neco.atproto.wire.Wire;
import necoherence.network.ByteString;
import necoherence.semantic.ExactJson;
import necoherence.semantic.SemanticValues;
import necoherence.semantic.WireJson;

public final class ClientSmoke {
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static int checks;

    private record Observed(String method, String path, String authorization, String body) {}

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

    public static void main(String[] args) throws IOException {
        boolean badEndpoint = false;
        try {
            AtprotoClient.connect("ftp://invalid");
        } catch (AtprotoClient.ClientException expected) {
            badEndpoint = expected.kind.equals("invalid_endpoint");
        }
        require(badEndpoint, "invalid endpoint must throw ClientException");

        // Reflection check of AtprotoClient public methods
        Set<String> actualPublicMethods = new HashSet<>();
        for (Method m : AtprotoClient.class.getDeclaredMethods()) {
            if (Modifier.isPublic(m.getModifiers()) && !m.isSynthetic()) {
                actualPublicMethods.add(m.getName());
            }
        }
        Set<String> expectedPublicMethods = Set.of(
                "connect", "withExecutor", "endpoint", "session", "restoreSession",
                "withBearer", "withoutSession", "refreshSessionExchange", "deleteSessionExchange",
                "call", "httpDispatcher", "runRecipe", "login",
                "getProfile", "getTimeline", "createPost", "getPostThread");
        equal(actualPublicMethods, expectedPublicMethods);

        List<Observed> observed = new CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/xrpc/", exchange -> {
            String method = exchange.getRequestMethod();
            String path = exchange.getRequestURI().toString();
            String auth = exchange.getRequestHeaders().getFirst("Authorization");
            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            observed.add(new Observed(method, path, auth, body));
            int status = 200;
            String contentType = "application/json";
            byte[] raw = null;
            if (path.equals("/xrpc/com.atproto.server.createSession")) {
                if (body.contains("bad-password")) {
                    status = 400;
                    raw = "{\"error\":\"AccountTakedown\",\"message\":\"taken down\"}".getBytes(StandardCharsets.UTF_8);
                } else if (body.contains("bad-ct")) {
                    contentType = "text/html";
                    raw = "{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"accessJwt\":\"access-tok\",\"refreshJwt\":\"refresh-tok\"}".getBytes(StandardCharsets.UTF_8);
                } else {
                    raw = "{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"accessJwt\":\"access-tok\",\"refreshJwt\":\"refresh-tok\"}".getBytes(StandardCharsets.UTF_8);
                }
            } else if (path.startsWith("/xrpc/app.bsky.actor.getProfile?")) {
                if (path.contains("actor=invalid-profile.test")) {
                    raw = "{\"handle\":\"alice.test\"}".getBytes(StandardCharsets.UTF_8);
                } else if (path.contains("actor=malformed-json.test")) {
                    raw = "{\"did\":".getBytes(StandardCharsets.UTF_8);
                } else if (path.contains("actor=empty-body.test")) {
                    raw = new byte[0];
                } else if (path.contains("actor=invalid-utf8.test")) {
                    raw = new byte[]{(byte) 0xff, (byte) 0xfe, 0};
                } else if (path.contains("actor=html-ct.test")) {
                    contentType = "text/html";
                    raw = "<html>bad</html>".getBytes(StandardCharsets.UTF_8);
                } else if (path.contains("actor=charset-latin1.test")) {
                    contentType = "application/json; charset=latin1";
                    raw = "{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"displayName\":\"Alice\"}".getBytes(StandardCharsets.UTF_8);
                } else if (path.contains("actor=charset-utf8.test")) {
                    contentType = "Application/JSON; Charset=\"UTF-8\"";
                    raw = "{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"displayName\":\"Alice\"}".getBytes(StandardCharsets.UTF_8);
                } else if (path.contains("actor=dup-key.test")) {
                    raw = "{\"did\":\"did:plc:a\",\"did\":\"did:plc:b\",\"handle\":\"alice.test\"}".getBytes(StandardCharsets.UTF_8);
                } else if (path.contains("actor=large-int.test")) {
                    raw = "{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"displayName\":\"Alice\",\"followersCount\":9007199254740993}".getBytes(StandardCharsets.UTF_8);
                } else {
                    raw = "{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"displayName\":\"Alice\"}".getBytes(StandardCharsets.UTF_8);
                }
            } else if (path.startsWith("/xrpc/app.bsky.feed.getTimeline")) {
                if (path.contains("cursor=missing")) {
                    raw = "{}".getBytes(StandardCharsets.UTF_8);
                } else if (path.contains("cursor=malformed")) {
                    raw = "{\"feed\":".getBytes(StandardCharsets.UTF_8);
                } else if (path.contains("cursor=empty")) {
                    raw = new byte[0];
                } else if (path.contains("cursor=utf8")) {
                    raw = new byte[]{(byte) 0xff, (byte) 0xfe, 0};
                } else if (path.contains("cursor=html")) {
                    contentType = "text/html";
                    raw = "<html>bad</html>".getBytes(StandardCharsets.UTF_8);
                } else if (path.contains("cursor=charset")) {
                    contentType = "application/json; charset=utf-8";
                    raw = "{\"feed\":[]}".getBytes(StandardCharsets.UTF_8);
                } else if (path.contains("cursor=dup")) {
                    raw = "{\"feed\":[],\"feed\":[]}".getBytes(StandardCharsets.UTF_8);
                } else if (path.contains("cursor=largeint")) {
                    raw = "{\"feed\":[{\"post\":{\"uri\":\"at://did:plc:alice/app.bsky.feed.post/3k2post\",\"cid\":\"bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"author\":{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\"},\"record\":{\"$type\":\"app.bsky.feed.post\",\"text\":\"hi\",\"createdAt\":\"2026-12-04T00:00:00Z\"},\"indexedAt\":\"2026-12-04T00:00:00Z\",\"likeCount\":9007199254740993}}]}".getBytes(StandardCharsets.UTF_8);
                } else {
                    raw = "{\"feed\":[]}".getBytes(StandardCharsets.UTF_8);
                }
            } else if (path.equals("/xrpc/com.atproto.repo.createRecord")) {
                if (body.contains("__missing__")) {
                    raw = "{}".getBytes(StandardCharsets.UTF_8);
                } else if (body.contains("__malformed__")) {
                    raw = "{\"uri\":".getBytes(StandardCharsets.UTF_8);
                } else if (body.contains("__empty__")) {
                    raw = new byte[0];
                } else if (body.contains("__utf8__")) {
                    raw = new byte[]{(byte) 0xff, (byte) 0xfe, 0};
                } else if (body.contains("__html__")) {
                    contentType = "text/html";
                    raw = "<html>bad</html>".getBytes(StandardCharsets.UTF_8);
                } else if (body.contains("__charset__")) {
                    contentType = "application/json; charset=utf-8";
                    raw = "{\"uri\":\"at://did:plc:alice/app.bsky.feed.post/3k2post\",\"cid\":\"bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}".getBytes(StandardCharsets.UTF_8);
                } else if (body.contains("__dup__")) {
                    raw = "{\"uri\":\"at://did:plc:alice/app.bsky.feed.post/1\",\"uri\":\"at://did:plc:alice/app.bsky.feed.post/2\",\"cid\":\"bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}".getBytes(StandardCharsets.UTF_8);
                } else {
                    raw = "{\"uri\":\"at://did:plc:alice/app.bsky.feed.post/3k2post\",\"cid\":\"bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}".getBytes(StandardCharsets.UTF_8);
                }
            } else if (path.startsWith("/xrpc/app.bsky.feed.getPostThread?")) {
                if (path.contains("%2Fmissing")) {
                    raw = "{}".getBytes(StandardCharsets.UTF_8);
                } else if (path.contains("%2Fmalformed")) {
                    raw = "{\"thread\":".getBytes(StandardCharsets.UTF_8);
                } else if (path.contains("%2Fempty")) {
                    raw = new byte[0];
                } else if (path.contains("%2Futf8")) {
                    raw = new byte[]{(byte) 0xff, (byte) 0xfe, 0};
                } else if (path.contains("%2Fhtml")) {
                    contentType = "text/html";
                    raw = "<html>bad</html>".getBytes(StandardCharsets.UTF_8);
                } else if (path.contains("%2Fcharset")) {
                    contentType = "application/json; charset=utf-8";
                    raw = "{\"thread\":{\"$type\":\"app.bsky.feed.defs#notFoundPost\",\"uri\":\"at://did:plc:alice/app.bsky.feed.post/3k2post\",\"notFound\":true}}".getBytes(StandardCharsets.UTF_8);
                } else if (path.contains("%2Fdup")) {
                    raw = "{\"thread\":{\"$type\":\"app.bsky.feed.defs#notFoundPost\",\"uri\":\"at://did:plc:alice/app.bsky.feed.post/1\",\"notFound\":true},\"thread\":{\"$type\":\"app.bsky.feed.defs#notFoundPost\",\"uri\":\"at://did:plc:alice/app.bsky.feed.post/2\",\"notFound\":true}}".getBytes(StandardCharsets.UTF_8);
                } else if (path.contains("%2Flargeint")) {
                    raw = "{\"thread\":{\"$type\":\"app.bsky.feed.defs#threadViewPost\",\"post\":{\"uri\":\"at://did:plc:alice/app.bsky.feed.post/3k2post\",\"cid\":\"bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"author\":{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\"},\"record\":{\"$type\":\"app.bsky.feed.post\",\"text\":\"hi\",\"createdAt\":\"2026-12-04T00:00:00Z\"},\"indexedAt\":\"2026-12-04T00:00:00Z\",\"likeCount\":9007199254740993}}}".getBytes(StandardCharsets.UTF_8);
                } else {
                    raw = "{\"thread\":{\"$type\":\"app.bsky.feed.defs#notFoundPost\",\"uri\":\"at://did:plc:alice/app.bsky.feed.post/3k2post\",\"notFound\":true}}".getBytes(StandardCharsets.UTF_8);
                }
            } else if (path.startsWith("/xrpc/com.atproto.identity.resolveHandle?")) {
                if (path.contains("handle=missing.test")) {
                    raw = "{}".getBytes(StandardCharsets.UTF_8);
                } else if (path.contains("handle=malformed.test")) {
                    raw = "{\"did\":".getBytes(StandardCharsets.UTF_8);
                } else if (path.contains("handle=empty.test")) {
                    raw = new byte[0];
                } else if (path.contains("handle=utf8.test")) {
                    raw = new byte[]{(byte) 0xff, (byte) 0xfe, 0};
                } else if (path.contains("handle=html.test")) {
                    contentType = "text/html";
                    raw = "<html>bad</html>".getBytes(StandardCharsets.UTF_8);
                } else if (path.contains("handle=charset.test")) {
                    contentType = "application/json; charset=utf-8";
                    raw = "{\"did\":\"did:plc:alice\"}".getBytes(StandardCharsets.UTF_8);
                } else if (path.contains("handle=dup.test")) {
                    raw = "{\"did\":\"did:plc:a\",\"did\":\"did:plc:b\"}".getBytes(StandardCharsets.UTF_8);
                } else {
                    raw = "{\"did\":\"did:plc:alice\"}".getBytes(StandardCharsets.UTF_8);
                }
            } else if (path.equals("/xrpc/app.bsky.actor.putPreferences")) {
                raw = body.contains("personalDetailsPref") ? "{}".getBytes(StandardCharsets.UTF_8) : new byte[0];
            } else if (path.startsWith("/xrpc/com.atproto.sync.getRepo?")) {
                contentType = path.contains("badct") ? "text/plain" : "application/vnd.ipld.car";
                raw = new byte[]{1, 2, 3, 4};
            } else if (path.equals("/xrpc/app.bsky.actor.getPreferences")) {
                if ("Bearer pref-missing-adult".equals(auth)) {
                    raw = "{\"preferences\":[{\"$type\":\"app.bsky.actor.defs#adultContentPref\"}]}".getBytes(StandardCharsets.UTF_8);
                } else if ("Bearer pref-missing-nux".equals(auth)) {
                    raw = "{\"preferences\":[{\"$type\":\"app.bsky.actor.defs#bskyAppStatePref\",\"nuxs\":[{\"id\":\"n1\"}]}]}".getBytes(StandardCharsets.UTF_8);
                } else if ("Bearer pref-optional-absent".equals(auth)) {
                    raw = "{\"preferences\":[{\"$type\":\"app.bsky.actor.defs#feedViewPref\",\"feed\":\"home\"},{\"$type\":\"app.bsky.actor.defs#mutedWordsPref\",\"items\":[{\"id\":\"m1\",\"value\":\"w\",\"targets\":[\"content\"]}]},{\"$type\":\"app.bsky.actor.defs#verificationPrefs\"},{\"$type\":\"app.bsky.actor.defs#liveEventPreferences\"}]}".getBytes(StandardCharsets.UTF_8);
                } else {
                    raw = "{\"preferences\":[]}".getBytes(StandardCharsets.UTF_8);
                }
            } else if (path.equals("/xrpc/com.atproto.server.deleteSession")) {
                raw = new byte[0];
            } else {
                status = 404;
                raw = "{\"error\":\"NotFound\",\"message\":\"unknown\"}".getBytes(StandardCharsets.UTF_8);
            }
            if (contentType != null) {
                exchange.getResponseHeaders().set("Content-Type", contentType);
            }
            if (raw.length > 0) {
                exchange.sendResponseHeaders(status, raw.length);
                try (OutputStream out = exchange.getResponseBody()) {
                    out.write(raw);
                }
            } else {
                exchange.sendResponseHeaders(status, -1);
                exchange.close();
            }
        });
        server.start();
        String endpoint = "http://127.0.0.1:" + server.getAddress().getPort();
        try {
            AtprotoClient client = AtprotoClient.connect(endpoint);
            require(client.session().isEmpty(), "initial client must have no session");

            boolean missingSession = false;
            try {
                client.createPost("blocked");
            } catch (AtprotoClient.ClientException expected) {
                missingSession = expected.kind.equals("missing_session");
            }
            require(missingSession, "unauthenticated createPost must throw missing_session");
            equal(observed.size(), 0);

            AtprotoClient.LoginResult login = client.login("alice.test", "app-password");
            require(login.client() == client, "login must return receiver client");
            require(client.session().isPresent(), "receiver client must hold session after login");
            equal(login.session().did(), "did:plc:alice");
            equal(login.session().handle(), "alice.test");
            require(login.session().refreshCredential() == null, "login session view must not expose refreshCredential");
            require(!login.session().toString().contains("access-tok"), "toString must redact accessJwt");

            AtprotoClient authed = login.client();
            Lexicon.TypeAppBskyActorGetProfileDefsMainOutputSchema profile = authed.getProfile("alice.test");
            equal(profile.value().did(), "did:plc:alice");
            equal(profile.value().handle(), "alice.test");
            equal(profile.value().displayName().orElse(null), "Alice");

            Lexicon.TypeAppBskyFeedGetTimelineDefsMainOutputSchema timeline = authed.getTimeline(10, null);
            equal(timeline.feed().size(), 0);

            Lexicon.TypeComAtprotoRepoCreateRecordDefsMainOutputSchema post =
                    authed.createPost("Hello AT Protocol!", "2026-12-04T00:00:00Z");
            equal(post.uri(), "at://did:plc:alice/app.bsky.feed.post/3k2post");
            equal(post.cid(), "bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");

            Lexicon.TypeAppBskyFeedGetPostThreadDefsMainOutputSchema thread =
                    authed.getPostThread("at://did:plc:alice/app.bsky.feed.post/3k2post", 3);
            require(
                    thread.thread() instanceof Lexicon.TypeAppBskyFeedGetPostThreadDefsMainOutputSchemaPropertiesThreadBranch1,
                    "thread must be notFoundPost branch");
            var notFound = ((Lexicon.TypeAppBskyFeedGetPostThreadDefsMainOutputSchemaPropertiesThreadBranch1) thread.thread()).value();
            equal(notFound.notFound(), true);
            equal(notFound.uri(), "at://did:plc:alice/app.bsky.feed.post/3k2post");

            JsonNode resolved = client.call(
                    "com.atproto.identity.resolveHandle",
                    MAPPER.createObjectNode().put("handle", "alice.test"),
                    null);
            equal(resolved.get("did").asText(), "did:plc:alice");

            boolean genericDeleteRejected = false;
            try {
                authed.call("com.atproto.server.deleteSession", null, null);
            } catch (AtprotoClient.ClientException expected) {
                genericDeleteRejected = expected.kind.equals("refresh_via_recipe_only");
            }
            require(genericDeleteRejected, "generic deleteSession call must throw refresh_via_recipe_only");

            RefreshExchange<Void> deleted = authed.deleteSessionExchange();
            require(deleted instanceof RefreshExchange.Accepted<?>, "deleteSessionExchange must succeed");
            require(authed.session().isEmpty(), "deleteSessionExchange must clear held session");

            Goals.GoalResult recipe = client.runRecipe(
                    "profile.current.with-login",
                    Map.of("login.input", ExactJson.obj(
                            "identifier", ExactJson.str("alice.test"),
                            "password", ExactJson.str("app-password"))));
            require(recipe instanceof Goals.GoalSuccess, "recipe must succeed: " + recipe);
            equal(ExactJson.s(ExactJson.f(((Goals.GoalSuccess) recipe).value(), "handle")), "alice.test");

            boolean declaredErr = false;
            try {
                client.login("alice.test", "bad-password");
            } catch (AtprotoClient.ClientException expected) {
                declaredErr = expected.kind.equals("xrpc_error")
                        && expected.detail instanceof Wire.DeclaredError d
                        && d.error().equals("AccountTakedown");
            }
            require(declaredErr, "bad password must throw declared AccountTakedown");

            equal(observed.get(0).authorization(), null);
            equal(observed.get(1).authorization(), "Bearer access-tok");
            equal(observed.get(2).authorization(), "Bearer access-tok");
            require(observed.get(2).path().contains("limit=10"), "timeline query must include limit=10");
            equal(observed.get(3).authorization(), "Bearer access-tok");
            require(observed.get(3).body().contains("Hello AT Protocol!"), "createPost body must contain text");
            equal(observed.get(6).authorization(), "Bearer refresh-tok");
            equal(observed.get(7).authorization(), null);
            equal(observed.get(8).authorization(), "Bearer access-tok");

            boolean invalidProfile = false;
            try {
                authed.getProfile("invalid-profile.test");
            } catch (AtprotoClient.ClientException expected) {
                invalidProfile = expected.kind.equals("response_shape")
                        && expected.detail instanceof Wire.ResponseShape shape
                        && shape.operation().equals("app.bsky.actor.getProfile")
                        && shape.kind().equals("schema")
                        && shape.source() instanceof Wire.DecodeCause.SchemaRejection;
            }
            require(invalidProfile, "schema-invalid 200 OK getProfile must throw response_shape(schema)");

            boolean malformedJson = false;
            try {
                authed.getProfile("malformed-json.test");
            } catch (AtprotoClient.ClientException expected) {
                malformedJson = expected.kind.equals("response_shape")
                        && expected.detail instanceof Wire.ResponseShape shape
                        && shape.operation().equals("app.bsky.actor.getProfile")
                        && shape.kind().equals("syntax")
                        && shape.source() instanceof Wire.DecodeCause.JsonSyntax;
            }
            require(malformedJson, "malformed JSON 200 OK getProfile must throw response_shape(syntax)");

            assertResponseShape(() -> authed.getProfile("empty-body.test"), "app.bsky.actor.getProfile", "syntax");
            assertResponseShape(() -> authed.getProfile("invalid-utf8.test"), "app.bsky.actor.getProfile", "utf8");
            assertResponseShape(() -> authed.getProfile("html-ct.test"), "app.bsky.actor.getProfile", "content_type");
            assertResponseShape(() -> authed.getProfile("charset-latin1.test"), "app.bsky.actor.getProfile", "content_type");
            equal(authed.getProfile("charset-utf8.test").value().did(), "did:plc:alice");
            assertResponseShape(() -> authed.getProfile("dup-key.test"), "app.bsky.actor.getProfile", "syntax");

            assertResponseShape(() -> authed.getTimeline(null, "missing"), "app.bsky.feed.getTimeline", "schema");
            assertResponseShape(() -> authed.getTimeline(null, "malformed"), "app.bsky.feed.getTimeline", "syntax");
            assertResponseShape(() -> authed.getTimeline(null, "empty"), "app.bsky.feed.getTimeline", "syntax");
            assertResponseShape(() -> authed.getTimeline(null, "utf8"), "app.bsky.feed.getTimeline", "utf8");
            assertResponseShape(() -> authed.getTimeline(null, "html"), "app.bsky.feed.getTimeline", "content_type");
            equal(authed.getTimeline(null, "charset").feed().size(), 0);
            assertResponseShape(() -> authed.getTimeline(null, "dup"), "app.bsky.feed.getTimeline", "syntax");

            assertResponseShape(() -> authed.createPost("__missing__", "2026-12-04T00:00:00Z"), "com.atproto.repo.createRecord", "schema");
            assertResponseShape(() -> authed.createPost("__malformed__", "2026-12-04T00:00:00Z"), "com.atproto.repo.createRecord", "syntax");
            assertResponseShape(() -> authed.createPost("__empty__", "2026-12-04T00:00:00Z"), "com.atproto.repo.createRecord", "syntax");
            assertResponseShape(() -> authed.createPost("__utf8__", "2026-12-04T00:00:00Z"), "com.atproto.repo.createRecord", "utf8");
            assertResponseShape(() -> authed.createPost("__html__", "2026-12-04T00:00:00Z"), "com.atproto.repo.createRecord", "content_type");
            equal(authed.createPost("__charset__", "2026-12-04T00:00:00Z").uri(), "at://did:plc:alice/app.bsky.feed.post/3k2post");
            assertResponseShape(() -> authed.createPost("__dup__", "2026-12-04T00:00:00Z"), "com.atproto.repo.createRecord", "syntax");

            assertResponseShape(() -> authed.getPostThread("at://did:plc:alice/app.bsky.feed.post/missing", null), "app.bsky.feed.getPostThread", "schema");
            assertResponseShape(() -> authed.getPostThread("at://did:plc:alice/app.bsky.feed.post/malformed", null), "app.bsky.feed.getPostThread", "syntax");
            assertResponseShape(() -> authed.getPostThread("at://did:plc:alice/app.bsky.feed.post/empty", null), "app.bsky.feed.getPostThread", "syntax");
            assertResponseShape(() -> authed.getPostThread("at://did:plc:alice/app.bsky.feed.post/utf8", null), "app.bsky.feed.getPostThread", "utf8");
            assertResponseShape(() -> authed.getPostThread("at://did:plc:alice/app.bsky.feed.post/html", null), "app.bsky.feed.getPostThread", "content_type");
            require(authed.getPostThread("at://did:plc:alice/app.bsky.feed.post/charset", null).thread() != null, "charset-utf8 thread ok");
            assertResponseShape(() -> authed.getPostThread("at://did:plc:alice/app.bsky.feed.post/dup", null), "app.bsky.feed.getPostThread", "syntax");

            for (var row : List.of(
                    Map.entry("missing.test", "schema"),
                    Map.entry("malformed.test", "syntax"),
                    Map.entry("empty.test", "syntax"),
                    Map.entry("utf8.test", "utf8"),
                    Map.entry("html.test", "content_type"),
                    Map.entry("dup.test", "syntax"))) {
                assertResponseShape(
                        () -> authed.call("com.atproto.identity.resolveHandle", MAPPER.createObjectNode().put("handle", row.getKey()), null),
                        "com.atproto.identity.resolveHandle",
                        row.getValue());
            }
            equal(authed.call("com.atproto.identity.resolveHandle", MAPPER.createObjectNode().put("handle", "charset.test"), null).get("did").asText(), "did:plc:alice");

            BigInteger expectedBig = new BigInteger("9007199254740993");
            equal(authed.getProfile("large-int.test").value().followersCount().orElseThrow(), expectedBig);
            equal(authed.getTimeline(null, "largeint").feed().getFirst().post().likeCount().orElseThrow(), expectedBig);
            var largeThread = authed.getPostThread("at://did:plc:alice/app.bsky.feed.post/largeint", null);
            var threadView = ((Lexicon.TypeAppBskyFeedGetPostThreadDefsMainOutputSchemaPropertiesThreadBranch2) largeThread.thread()).value();
            equal(threadView.post().likeCount().orElseThrow(), expectedBig);

            Lexicon.TypeAppBskyActorGetProfileDefsMainOutputSchema projTyped = authed.getProfile("alice.test");
            JsonNode projGeneric = authed.call("app.bsky.actor.getProfile", MAPPER.createObjectNode().put("actor", "alice.test"), null);
            Wire.Operation profileOp = ((Wire.Success<Wire.Operation>) Wire.operation("app.bsky.actor.getProfile")).value();
            byte[] profileRaw = "{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"displayName\":\"Alice\"}".getBytes(StandardCharsets.UTF_8);
            SemanticValues.WireValue projWire = (SemanticValues.WireValue) ((Wire.Success<Object>) profileOp.decodeOutput("application/json", profileRaw)).value();
            equal(projTyped.wire(neco.atproto.adapter.Adapter.LEXICON_RUNTIME), projWire);
            equal(projGeneric.get("did").asText(), SemanticValues.s(SemanticValues.f(projWire, "did")));
            equal(projGeneric.get("handle").asText(), SemanticValues.s(SemanticValues.f(projWire, "handle")));
            equal(projGeneric.get("displayName").asText(), SemanticValues.s(SemanticValues.f(projWire, "displayName")));

            final class UnlistedExecutorException extends RuntimeException {
                UnlistedExecutorException(String msg) { super(msg); }
            }
            AtprotoClient boomClient = AtprotoClient.withExecutor(endpoint, new NetworkBinding.OperationExecutor() {
                @Override
                public String endpoint() {
                    return endpoint;
                }

                @Override
                public NetworkBinding.OperationExecution execute(
                        String opId,
                        necoherence.network.NetworkEffect.HttpWireInstruction inst) {
                    throw new UnlistedExecutorException("unlisted-boom");
                }
            });
            boolean boomCaught = false;
            try {
                boomClient.getProfile("alice.test");
            } catch (UnlistedExecutorException expected) {
                boomCaught = expected.getMessage().equals("unlisted-boom");
            }
            require(boomCaught, "unlisted runtime exception must propagate unchanged");

            boolean unknownErrCaught = false;
            try {
                authed.call("com.atproto.repo.listRecords",
                        MAPPER.createObjectNode().put("repo", "did:plc:alice").put("collection", "app.bsky.feed.post"),
                        null);
            } catch (AtprotoClient.ClientException expected) {
                unknownErrCaught = expected.kind.equals("xrpc_error")
                        && expected.detail instanceof Wire.UnknownError u
                        && u.status() == 404
                        && u.error().equals("NotFound");
            }
            require(unknownErrCaught, "404 unknown error must throw xrpc_error(UnknownError)");

            equal(authed.call("app.bsky.actor.putPreferences", null, MAPPER.createObjectNode().set("preferences", MAPPER.createArrayNode())), null);
            var nonemptyUnitBody = MAPPER.createObjectNode();
            nonemptyUnitBody.set("preferences", MAPPER.createArrayNode().add(
                    MAPPER.createObjectNode().put("$type", "app.bsky.actor.defs#personalDetailsPref")));
            assertResponseShape(
                    () -> authed.call("app.bsky.actor.putPreferences", null, nonemptyUnitBody),
                    "app.bsky.actor.putPreferences",
                    "schema");
            assertResponseShape(
                    () -> authed.call("com.atproto.sync.getRepo", MAPPER.createObjectNode().put("did", "did:plc:alice"), null),
                    "com.atproto.sync.getRepo",
                    "schema");
            assertResponseShape(
                    () -> authed.call("com.atproto.sync.getRepo", MAPPER.createObjectNode().put("did", "did:plc:badct"), null),
                    "com.atproto.sync.getRepo",
                    "content_type");

            AtprotoClient freshAnon = AtprotoClient.connect(endpoint);
            assertResponseShape(() -> freshAnon.login("alice.test", "bad-ct"), "com.atproto.server.createSession", "content_type");
            require(freshAnon.session().isEmpty(), "createSession content_type failure must keep session empty");
            AtprotoClient.Session beforeRelogin = authed.session().orElseThrow();
            assertResponseShape(() -> authed.login("alice.test", "bad-ct"), "com.atproto.server.createSession", "content_type");
            equal(authed.session().orElseThrow(), beforeRelogin);

            AtprotoClient prefAdult = AtprotoClient.connect(endpoint).withBearer("did:plc:alice", "alice.test", "pref-missing-adult");
            assertResponseShape(() -> prefAdult.call("app.bsky.actor.getPreferences", null, null), "app.bsky.actor.getPreferences", "schema");
            AtprotoClient prefNux = AtprotoClient.connect(endpoint).withBearer("did:plc:alice", "alice.test", "pref-missing-nux");
            assertResponseShape(() -> prefNux.call("app.bsky.actor.getPreferences", null, null), "app.bsky.actor.getPreferences", "schema");
            AtprotoClient prefOpt = AtprotoClient.connect(endpoint).withBearer("did:plc:alice", "alice.test", "pref-optional-absent");
            JsonNode strictPrefs = prefOpt.call("app.bsky.actor.getPreferences", null, null);
            JsonNode prefsArr = strictPrefs.get("preferences");
            require(!prefsArr.get(0).has("hideRepliesByUnfollowed"), "optional feedViewPref default must not be injected");
            require(!prefsArr.get(1).get("items").get(0).has("actorTarget"), "optional mutedWord default must not be injected");
            require(!prefsArr.get(2).has("hideBadges"), "optional verificationPrefs default must not be injected");
            require(!prefsArr.get(3).has("hideAllFeeds"), "optional liveEventPreferences default must not be injected");
        } finally {
            server.stop(0);
        }
        System.out.println("Java client smoke: " + checks + " checks passed; login, helpers, generic call, recipe, Bearer auth, session holder, errors");
    }

    private static void assertResponseShape(Runnable call, String expectedOp, String expectedKind) {
        checks++;
        try {
            call.run();
        } catch (AtprotoClient.ClientException expected) {
            if (!expected.kind.equals("response_shape")) {
                throw new AssertionError("Expected response_shape, got " + expected.kind + " (" + expected.getMessage() + ")");
            }
            if (!(expected.detail instanceof Wire.ResponseShape shape)) {
                throw new AssertionError("Expected Wire.ResponseShape detail, got " + expected.detail);
            }
            if (!shape.operation().equals(expectedOp) || !shape.kind().equals(expectedKind)) {
                throw new AssertionError("Expected (" + expectedOp + ", " + expectedKind + "), got (" + shape.operation() + ", " + shape.kind() + ")");
            }
            if (expected.sessionKind().orElse(null) != AtprotoClient.SessionFailureKind.SCHEMA) {
                throw new AssertionError("Expected SessionFailureKind.SCHEMA, got " + expected.sessionKind());
            }
            return;
        }
        throw new AssertionError("Expected ClientException(response_shape) for " + expectedOp + " (" + expectedKind + ")");
    }
}
