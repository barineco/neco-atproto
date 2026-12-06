package neco.atproto.client;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import neco.atproto.adapter.Adapter;
import neco.atproto.goals.Goals;
import neco.atproto.lexicon.Lexicon;
import neco.atproto.network.NetworkBinding;
import neco.atproto.wire.Json;
import neco.atproto.wire.Wire;
import necoherence.core.Nat;
import necoherence.network.ByteString;
import necoherence.network.NetworkEffect;
import necoherence.semantic.ExactJson;
import necoherence.semantic.SemanticValues;
import necoherence.semantic.SemanticValues.ValueRejection;
import necoherence.semantic.WireFailure;
import necoherence.semantic.WireJson;

public final class AtprotoClient {
    private static final long DEFAULT_BODY_LIMIT = 16L * 1024L * 1024L;
    private static final String DEFAULT_PROVENANCE = "neco-atproto-java-client@1";
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Set<String> NO_AUTH_OPERATIONS = Set.of(
            "com.atproto.server.createSession",
            "com.atproto.server.createAccount");
    private static final Set<String> REFRESH_OPERATIONS = Set.of(
            "com.atproto.server.refreshSession");

    public record Session(
            String did,
            String handle,
            String accessJwt,
            String refreshJwt) {
        public Session {
            Objects.requireNonNull(did, "did");
            Objects.requireNonNull(handle, "handle");
            Objects.requireNonNull(accessJwt, "accessJwt");
        }

        @Override
        public String toString() {
            return "Session[did=" + did + ", handle=" + handle
                    + ", accessJwt=<redacted>, refreshJwt="
                    + (refreshJwt == null ? "null" : "<redacted>") + "]";
        }
    }

    public record LoginResult(AtprotoClient client, Session session) {}

    public static final class ClientException extends RuntimeException {
        public final String kind;
        public final Object detail;

        public ClientException(String kind, String message, Object detail) {
            super(message);
            this.kind = kind;
            this.detail = detail;
        }

        public ClientException(String kind, String message, Object detail, Throwable cause) {
            super(message, cause);
            this.kind = kind;
            this.detail = detail;
        }
    }

    private final String endpoint;
    private final Session session;
    private final NetworkBinding.OperationExecutor customExecutor;

    private AtprotoClient(
            String endpoint,
            Session session,
            NetworkBinding.OperationExecutor customExecutor) {
        String normalized = Objects.requireNonNull(endpoint, "endpoint").replaceAll("/+$", "");
        if (!normalized.startsWith("http://") && !normalized.startsWith("https://")) {
            throw new ClientException("invalid_endpoint", "invalid service endpoint: " + endpoint, endpoint);
        }
        this.endpoint = normalized;
        this.session = session;
        this.customExecutor = customExecutor;
    }

    public static AtprotoClient connect(String endpoint) {
        return new AtprotoClient(endpoint, null, null);
    }

    public static AtprotoClient withExecutor(String endpoint, NetworkBinding.OperationExecutor executor) {
        return new AtprotoClient(endpoint, null, Objects.requireNonNull(executor, "executor"));
    }

    public String endpoint() {
        return endpoint;
    }

    public Optional<Session> session() {
        return Optional.ofNullable(session);
    }

    public AtprotoClient withSession(Session nextSession) {
        return new AtprotoClient(endpoint, Objects.requireNonNull(nextSession, "session"), customExecutor);
    }

    public AtprotoClient withBearer(String did, String handle, String accessJwt) {
        return withSession(new Session(did, handle, accessJwt, null));
    }

    public AtprotoClient withoutSession() {
        return new AtprotoClient(endpoint, null, customExecutor);
    }

    private static NetworkEffect.HostConfiguration defaultConfiguration() {
        return new NetworkEffect.HostConfiguration(
                Nat.fromLong(DEFAULT_BODY_LIMIT),
                Nat.fromLong(DEFAULT_BODY_LIMIT),
                Optional.empty(),
                Optional.empty());
    }

    private List<NetworkEffect.RawHeaderField> authHeaders(String operationId, Session override) {
        if (NO_AUTH_OPERATIONS.contains(operationId)) return List.of();
        Session active = override != null ? override : session;
        if (active == null) return List.of();
        String token = REFRESH_OPERATIONS.contains(operationId) && active.refreshJwt() != null
                ? active.refreshJwt()
                : active.accessJwt();
        return List.of(new NetworkEffect.RawHeaderField(
                "Authorization",
                ByteString.copyOf(("Bearer " + token).getBytes(StandardCharsets.UTF_8))));
    }

    private static String extractContentType(List<NetworkEffect.RawHeaderField> headers) {
        for (var header : headers) {
            if (header.name().equalsIgnoreCase("content-type")) {
                return new String(header.value().toArray(), StandardCharsets.UTF_8);
            }
        }
        return "";
    }

    @FunctionalInterface
    private interface TypedDecoder<T> {
        T decode(Lexicon.Runtime runtime, String text) throws ValueRejection;
    }

    private record RawCallResult(Wire.Operation operation, byte[] rawBody) {}

    public JsonNode call(String operationId, JsonNode params, JsonNode body) {
        return callInternal(operationId, params, body, null);
    }

    private RawCallResult callRawBody(
            String operationId,
            JsonNode params,
            JsonNode body,
            Session sessionOverride) {
        NetworkBinding.OperationDescriptor descriptor;
        try {
            descriptor = NetworkBinding.operationDescriptor(operationId);
        } catch (NetworkBinding.NetworkBindingException error) {
            throw new ClientException("unknown_operation", "unknown AT Protocol operation: " + operationId, operationId, error);
        }
        Wire.Result<Wire.Operation> lookup = Wire.operation(operationId);
        if (!(lookup instanceof Wire.Success<Wire.Operation> found)) {
            throw new ClientException("unknown_operation", "unknown AT Protocol operation: " + operationId, lookup);
        }
        Wire.Operation op = found.value();
        Wire.Result<Wire.Request> built;
        Object decodedParams = SemanticValues.Unit.VALUE;
        if (params != null) {
            Wire.Result<Object> res = op.decodeParameters(params.toString());
            if (!(res instanceof Wire.Success<Object> ok)) {
                throw new ClientException("request_invalid", "invalid parameters for " + operationId, res);
            }
            decodedParams = ok.value();
        } else if (descriptor.kind().equals("query")) {
            Wire.Result<Object> res = op.decodeParameters("{}");
            if (!(res instanceof Wire.Success<Object> ok)) {
                throw new ClientException("request_invalid", "invalid parameters for " + operationId, res);
            }
            decodedParams = ok.value();
        }
        Object decodedBody = SemanticValues.Unit.VALUE;
        if (body != null) {
            Wire.Result<Object> res = op.decodeInput(body.toString());
            if (!(res instanceof Wire.Success<Object> ok)) {
                throw new ClientException("request_invalid", "invalid input for " + operationId, res);
            }
            decodedBody = ok.value();
        }
        built = op.request(decodedParams, decodedBody, null);
        if (!(built instanceof Wire.Success<Wire.Request> reqSuccess)) {
            throw new ClientException("request_invalid", "invalid request for " + operationId, built);
        }
        Wire.Request wireRequest = reqSuccess.value();
        String fullPath = wireRequest.query().isEmpty()
                ? wireRequest.path()
                : wireRequest.path() + "?" + wireRequest.query();
        List<NetworkEffect.RawHeaderField> headers = new ArrayList<>(authHeaders(operationId, sessionOverride));
        byte[] payloadBytes;
        if (wireRequest.body() instanceof Wire.EmptyBody) {
            payloadBytes = new byte[0];
        } else if (wireRequest.body() instanceof Wire.JsonBody jsonBody) {
            payloadBytes = jsonBody.json().getBytes(StandardCharsets.UTF_8);
        } else {
            payloadBytes = ((Wire.BytesBody) wireRequest.body()).bytes();
        }
        if (wireRequest.contentType() != null) {
            headers.add(new NetworkEffect.RawHeaderField(
                    "Content-Type",
                    ByteString.copyOf(wireRequest.contentType().getBytes(StandardCharsets.UTF_8))));
        }
        NetworkEffect.HttpWireInstruction instruction = NetworkBinding.buildInstruction(
                endpoint, wireRequest.method(), fullPath, headers, payloadBytes);
        NetworkBinding.OperationExecution execution;
        if (customExecutor != null) {
            execution = customExecutor.execute(operationId, instruction);
        } else {
            try (var exec = new NetworkBinding.JavaNetworkExecutor(endpoint, DEFAULT_PROVENANCE, defaultConfiguration())) {
                execution = exec.execute(operationId, instruction);
            }
        }
        NetworkEffect.NetworkOutcome outcome = execution.terminal().outcome();
        if (!(outcome instanceof NetworkEffect.NetworkOutcome.Response responseOutcome)) {
            throw new ClientException("transport", "transport failure for " + operationId, outcome);
        }
        NetworkEffect.RawHttpResponse response = responseOutcome.response();
        byte[] rawBody = response.body().toArray();
        String contentType = extractContentType(response.headers());
        if (response.status() < 200 || response.status() >= 300) {
            Wire.ErrorValue err = op.decodeError(response.status(), contentType, rawBody);
            throw new ClientException(
                    "xrpc_error",
                    "XRPC error for " + operationId + " (HTTP " + response.status() + ")",
                    err);
        }
        return new RawCallResult(op, rawBody);
    }

    private JsonNode callInternal(
            String operationId,
            JsonNode params,
            JsonNode body,
            Session sessionOverride) {
        RawCallResult raw = callRawBody(operationId, params, body, sessionOverride);
        byte[] rawBody = raw.rawBody();
        if (rawBody.length == 0) {
            if (raw.operation().output().flatMap(Adapter.Body::encoding).isEmpty()) {
                return null;
            }
            throw new ClientException("decode", "missing response body for " + operationId, null);
        }
        try {
            return MAPPER.readTree(rawBody);
        } catch (IOException error) {
            throw new ClientException("decode", "invalid JSON response for " + operationId, error.getMessage(), error);
        }
    }

    private static String decodeUtf8Strict(String operationId, byte[] rawBody) {
        CharsetDecoder decoder = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT);
        try {
            return decoder.decode(ByteBuffer.wrap(rawBody)).toString();
        } catch (CharacterCodingException error) {
            throw new ClientException(
                    "decode",
                    "response body is not valid UTF-8 for " + operationId,
                    error.getMessage(),
                    error);
        }
    }

    private <T> T callTyped(
            String operationId,
            JsonNode params,
            JsonNode body,
            TypedDecoder<T> decoder) {
        RawCallResult raw = callRawBody(operationId, params, body, null);
        byte[] rawBody = raw.rawBody();
        if (rawBody.length == 0) {
            throw new ClientException("decode", "missing response body for " + operationId, null);
        }
        String text = decodeUtf8Strict(operationId, rawBody);
        try {
            return decoder.decode(Adapter.LEXICON_RUNTIME, text);
        } catch (ValueRejection | WireFailure.WireException error) {
            throw new ClientException(
                    "response_shape",
                    "invalid typed response for " + operationId + ": " + error.getMessage(),
                    error,
                    error);
        }
    }

    public Goals.SiteDispatch httpDispatcher() {
        AtomicReference<Session> active = new AtomicReference<>(session);
        return call -> {
            JsonNode paramsNode = toJsonNode(call.params());
            JsonNode bodyNode = toJsonNode(call.body());
            try {
                JsonNode value = callInternal(call.operation(), paramsNode, bodyNode, active.get());
                if (call.operation().equals("com.atproto.server.createSession") && value != null && value.isObject()) {
                    JsonNode did = value.get("did");
                    JsonNode handle = value.get("handle");
                    JsonNode access = value.get("accessJwt");
                    JsonNode refresh = value.get("refreshJwt");
                    if (did != null && did.isTextual()
                            && handle != null && handle.isTextual()
                            && access != null && access.isTextual()) {
                        active.set(new Session(
                                did.asText(),
                                handle.asText(),
                                access.asText(),
                                refresh != null && refresh.isTextual() ? refresh.asText() : null));
                    }
                }
                return Goals.SiteOutcome.siteSuccess(toExactJson(value));
            } catch (ClientException error) {
                if (error.kind.equals("xrpc_error") && error.detail instanceof Wire.DeclaredError declared) {
                    List<ExactJson.JsonMember> members = new ArrayList<>();
                    members.add(new ExactJson.JsonMember("error", ExactJson.str(declared.error())));
                    if (declared.message() != null) {
                        members.add(new ExactJson.JsonMember("message", ExactJson.str(declared.message())));
                    }
                    return Goals.SiteOutcome.siteError(declared.error(), new ExactJson.JsonObj(members));
                }
                throw error;
            }
        };
    }

    public Goals.GoalResult runRecipe(String recipeId, Map<String, ExactJson.JsonValue> inputs) {
        return Goals.executeRecipe(recipeId, inputs, httpDispatcher());
    }

    public LoginResult login(String identifier, String password) {
        ObjectNode body = MAPPER.createObjectNode()
                .put("identifier", identifier)
                .put("password", password);
        JsonNode value = call("com.atproto.server.createSession", null, body);
        if (value == null || !value.isObject()) {
            throw new ClientException("response_shape", "createSession response must be an object", value);
        }
        JsonNode did = value.get("did");
        JsonNode handle = value.get("handle");
        JsonNode access = value.get("accessJwt");
        JsonNode refresh = value.get("refreshJwt");
        if (did == null || !did.isTextual()
                || handle == null || !handle.isTextual()
                || access == null || !access.isTextual()) {
            throw new ClientException("response_shape", "createSession response missing session fields", value);
        }
        Session next = new Session(
                did.asText(),
                handle.asText(),
                access.asText(),
                refresh != null && refresh.isTextual() ? refresh.asText() : null);
        return new LoginResult(withSession(next), next);
    }

    public Lexicon.TypeAppBskyActorGetProfileDefsMainOutputSchema getProfile(String actor) {
        ObjectNode params = MAPPER.createObjectNode().put("actor", actor);
        return callTyped(
                "app.bsky.actor.getProfile",
                params,
                null,
                Lexicon.TypeAppBskyActorGetProfileDefsMainOutputSchema::decode);
    }

    public Lexicon.TypeAppBskyFeedGetTimelineDefsMainOutputSchema getTimeline(Integer limit, String cursor) {
        ObjectNode params = MAPPER.createObjectNode();
        if (limit != null) params.put("limit", limit);
        if (cursor != null) params.put("cursor", cursor);
        return callTyped(
                "app.bsky.feed.getTimeline",
                params,
                null,
                Lexicon.TypeAppBskyFeedGetTimelineDefsMainOutputSchema::decode);
    }

    public Lexicon.TypeComAtprotoRepoCreateRecordDefsMainOutputSchema createPost(String text) {
        return createPost(text, null);
    }

    public Lexicon.TypeComAtprotoRepoCreateRecordDefsMainOutputSchema createPost(String text, String createdAt) {
        if (session == null) {
            throw new ClientException("missing_session", "authenticated session required for createPost", null);
        }
        String timestamp = createdAt != null
                ? createdAt
                : DateTimeFormatter.ISO_INSTANT.format(Instant.now());
        ObjectNode record = MAPPER.createObjectNode()
                .put("$type", "app.bsky.feed.post")
                .put("text", text)
                .put("createdAt", timestamp);
        ObjectNode body = MAPPER.createObjectNode()
                .put("repo", session.did())
                .put("collection", "app.bsky.feed.post");
        body.set("record", record);
        return callTyped(
                "com.atproto.repo.createRecord",
                null,
                body,
                Lexicon.TypeComAtprotoRepoCreateRecordDefsMainOutputSchema::decode);
    }

    public Lexicon.TypeAppBskyFeedGetPostThreadDefsMainOutputSchema getPostThread(String uri, Integer depth) {
        ObjectNode params = MAPPER.createObjectNode().put("uri", uri);
        if (depth != null) params.put("depth", depth);
        return callTyped(
                "app.bsky.feed.getPostThread",
                params,
                null,
                Lexicon.TypeAppBskyFeedGetPostThreadDefsMainOutputSchema::decode);
    }

    private static JsonNode toJsonNode(ExactJson.JsonValue value) {
        if (value == null || value instanceof ExactJson.JsonNull) return null;
        try {
            String text = SemanticValues.encodeWire(WireJson.toWire(value));
            return MAPPER.readTree(text);
        } catch (IOException error) {
            throw new ClientException("decode", "failed to convert ExactJson to JsonNode", error.getMessage(), error);
        }
    }

    private static ExactJson.JsonValue toExactJson(JsonNode node) {
        if (node == null) return new ExactJson.JsonNull();
        try {
            SemanticValues.WireValue wire = Json.parse(node.toString());
            return WireJson.fromWire(wire);
        } catch (IOException error) {
            throw new ClientException("decode", "failed to convert JsonNode to ExactJson", error.getMessage(), error);
        }
    }
}
