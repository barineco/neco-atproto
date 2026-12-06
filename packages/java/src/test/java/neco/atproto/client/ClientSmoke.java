package neco.atproto.client;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CopyOnWriteArrayList;
import neco.atproto.goals.Goals;
import neco.atproto.lexicon.Lexicon;
import neco.atproto.wire.Wire;
import necoherence.semantic.ExactJson;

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

        List<Observed> observed = new CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/xrpc/", exchange -> {
            String method = exchange.getRequestMethod();
            String path = exchange.getRequestURI().toString();
            String auth = exchange.getRequestHeaders().getFirst("Authorization");
            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            observed.add(new Observed(method, path, auth, body));
            int status;
            String resp;
            if (path.equals("/xrpc/com.atproto.server.createSession")) {
                if (body.contains("bad-password")) {
                    status = 400;
                    resp = "{\"error\":\"AccountTakedown\",\"message\":\"taken down\"}";
                } else {
                    status = 200;
                    resp = "{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"accessJwt\":\"access-tok\",\"refreshJwt\":\"refresh-tok\"}";
                }
            } else if (path.startsWith("/xrpc/app.bsky.actor.getProfile?")) {
                status = 200;
                if (path.contains("actor=invalid-profile.test")) {
                    resp = "{\"handle\":\"alice.test\"}";
                } else if (path.contains("actor=malformed-json.test")) {
                    resp = "{\"did\":";
                } else {
                    resp = "{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"displayName\":\"Alice\"}";
                }
            } else if (path.startsWith("/xrpc/app.bsky.feed.getTimeline")) {
                status = 200;
                resp = "{\"feed\":[]}";
            } else if (path.equals("/xrpc/com.atproto.repo.createRecord")) {
                status = 200;
                resp = "{\"uri\":\"at://did:plc:alice/app.bsky.feed.post/3k2post\",\"cid\":\"bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}";
            } else if (path.startsWith("/xrpc/app.bsky.feed.getPostThread?")) {
                status = 200;
                resp = "{\"thread\":{\"$type\":\"app.bsky.feed.defs#notFoundPost\",\"uri\":\"at://did:plc:alice/app.bsky.feed.post/3k2post\",\"notFound\":true}}";
            } else if (path.startsWith("/xrpc/com.atproto.identity.resolveHandle?")) {
                status = 200;
                resp = "{\"did\":\"did:plc:alice\"}";
            } else if (path.equals("/xrpc/com.atproto.server.deleteSession")) {
                status = 200;
                resp = "";
            } else {
                status = 404;
                resp = "{\"error\":\"NotFound\",\"message\":\"unknown\"}";
            }
            byte[] raw = resp.getBytes(StandardCharsets.UTF_8);
            if (raw.length > 0) {
                exchange.getResponseHeaders().set("Content-Type", "application/json");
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
            require(client.session().isEmpty(), "original client must remain immutable");
            equal(login.session().did(), "did:plc:alice");
            equal(login.session().handle(), "alice.test");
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

            JsonNode deleted = authed.call("com.atproto.server.deleteSession", null, null);
            require(deleted == null, "void procedure with empty 200 body must return null");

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
            equal(observed.get(6).authorization(), "Bearer access-tok");
            equal(observed.get(7).authorization(), null);
            equal(observed.get(8).authorization(), "Bearer access-tok");

            boolean invalidProfile = false;
            try {
                authed.getProfile("invalid-profile.test");
            } catch (AtprotoClient.ClientException expected) {
                invalidProfile = expected.kind.equals("response_shape");
            }
            require(invalidProfile, "schema-invalid 200 OK getProfile must throw response_shape");

            boolean malformedJson = false;
            try {
                authed.getProfile("malformed-json.test");
            } catch (AtprotoClient.ClientException expected) {
                malformedJson = expected.kind.equals("response_shape");
            }
            require(malformedJson, "malformed JSON 200 OK getProfile must throw response_shape");
        } finally {
            server.stop(0);
        }
        System.out.println("Java client smoke: " + checks + " checks passed; login, helpers, generic call, recipe, Bearer auth, immutability, errors");
    }
}
