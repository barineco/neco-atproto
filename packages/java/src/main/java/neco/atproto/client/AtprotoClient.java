// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

package neco.atproto.client;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;
import neco.atproto.adapter.Adapter;
import neco.atproto.goals.Goals;
import neco.atproto.lexicon.Lexicon;
import neco.atproto.network.NetworkBinding;
import neco.atproto.wire.Wire;
import necoherence.core.Nat;
import necoherence.network.ByteString;
import necoherence.network.NetworkEffect;
import necoherence.semantic.ExactJson;
import necoherence.semantic.SemanticValues;
import necoherence.semantic.WireJson;

public final class AtprotoClient {
    private static final long DEFAULT_BODY_LIMIT = 16L * 1024L * 1024L;
    private static final String DEFAULT_PROVENANCE = "neco-atproto-java-client@1";
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Set<String> NO_AUTH_OPERATIONS = Set.of(
            "com.atproto.server.createSession",
            "com.atproto.server.createAccount");

    public enum SessionFailureKind {
        MISSING_SESSION("missing_session"),
        MISSING_REFRESH_TOKEN("missing_refresh_token"),
        REFRESH_CONSUMED("refresh_consumed"),
        SESSION_SUPERSEDED("session_superseded"),
        REFRESH_VIA_RECIPE_ONLY("refresh_via_recipe_only"),
        STATUS("status"),
        SCHEMA("schema"),
        TRANSPORT("transport");

        private final String wireName;

        SessionFailureKind(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }
    }

    public record Session(
            String did,
            String handle,
            String accessJwt,
            RefreshExchange.RefreshCredential refreshCredential) {
        public Session {
            Objects.requireNonNull(did, "did");
            Objects.requireNonNull(handle, "handle");
            Objects.requireNonNull(accessJwt, "accessJwt");
        }

        @Override
        public String toString() {
            return "Session[did=" + did + ", handle=" + handle
                    + ", accessJwt=<redacted>, refreshCredential="
                    + (refreshCredential == null ? "null" : "<redacted>") + "]";
        }
    }

    public record SavedSession(
            String did,
            String handle,
            String accessJwt,
            String refreshToken) {
        public SavedSession {
            Objects.requireNonNull(did, "did");
            Objects.requireNonNull(handle, "handle");
            Objects.requireNonNull(accessJwt, "accessJwt");
        }

        public SavedSession(String did, String handle, String accessJwt) {
            this(did, handle, accessJwt, null);
        }

        @Override
        public String toString() {
            return "SavedSession[did=" + did + ", handle=" + handle
                    + ", accessJwt=<redacted>, refreshToken="
                    + (refreshToken == null ? "null" : "<redacted>") + "]";
        }
    }

    public record SupersededDetail(String operation, Goals.GoalResult completedResult) {
        public SupersededDetail {
            Objects.requireNonNull(operation, "operation");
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

        public Optional<SessionFailureKind> sessionKind() {
            return switch (kind) {
                case "missing_session" -> Optional.of(SessionFailureKind.MISSING_SESSION);
                case "missing_refresh_token" -> Optional.of(SessionFailureKind.MISSING_REFRESH_TOKEN);
                case "refresh_consumed" -> Optional.of(SessionFailureKind.REFRESH_CONSUMED);
                case "session_superseded" -> Optional.of(SessionFailureKind.SESSION_SUPERSEDED);
                case "refresh_via_recipe_only" -> Optional.of(SessionFailureKind.REFRESH_VIA_RECIPE_ONLY);
                case "status", "xrpc_error" -> Optional.of(SessionFailureKind.STATUS);
                case "schema", "response_shape" -> Optional.of(SessionFailureKind.SCHEMA);
                case "transport" -> Optional.of(SessionFailureKind.TRANSPORT);
                default -> Optional.empty();
            };
        }
    }

    private final String endpoint;
    private final SessionHolder sessionHolder;
    private final NetworkBinding.OperationExecutor customExecutor;

    private AtprotoClient(
            String endpoint,
            SessionHolder sessionHolder,
            NetworkBinding.OperationExecutor customExecutor) {
        String normalized = Objects.requireNonNull(endpoint, "endpoint").replaceAll("/+$", "");
        if (!normalized.startsWith("http://") && !normalized.startsWith("https://")) {
            throw new ClientException("invalid_endpoint", "invalid service endpoint: " + endpoint, endpoint);
        }
        this.endpoint = normalized;
        this.sessionHolder = Objects.requireNonNull(sessionHolder, "sessionHolder");
        this.customExecutor = customExecutor;
    }

    public static AtprotoClient connect(String endpoint) {
        return new AtprotoClient(endpoint, new SessionHolder(), null);
    }

    public static AtprotoClient withExecutor(String endpoint, NetworkBinding.OperationExecutor executor) {
        return new AtprotoClient(endpoint, new SessionHolder(), Objects.requireNonNull(executor, "executor"));
    }

    public String endpoint() {
        return endpoint;
    }

    public Optional<Session> session() {
        return sessionHolder.accessView();
    }

    SessionHolder sessionHolder() {
        return sessionHolder;
    }

    public AtprotoClient restoreSession(SavedSession saved) {
        Objects.requireNonNull(saved, "saved");
        RefreshExchange.RefreshCredential credential = RefreshExchange.RefreshCredential
                .fromResponseToken(saved.refreshToken())
                .orElse(null);
        RefreshState refresh = credential != null
                ? new RefreshState.Available(credential)
                : new RefreshState.Unavailable();
        Session view = new Session(saved.did(), saved.handle(), saved.accessJwt(), null);
        return new AtprotoClient(
                endpoint,
                new SessionHolder(new SessionState.Present(1L, refresh, view)),
                customExecutor);
    }

    public AtprotoClient withBearer(String did, String handle, String accessJwt) {
        Session view = new Session(did, handle, accessJwt, null);
        return new AtprotoClient(
                endpoint,
                new SessionHolder(new SessionState.Present(1L, new RefreshState.Unavailable(), view)),
                customExecutor);
    }

    public AtprotoClient withoutSession() {
        return new AtprotoClient(endpoint, new SessionHolder(), customExecutor);
    }

    private static NetworkEffect.HostConfiguration defaultConfiguration() {
        return new NetworkEffect.HostConfiguration(
                Nat.fromLong(DEFAULT_BODY_LIMIT),
                Nat.fromLong(DEFAULT_BODY_LIMIT),
                Optional.empty(),
                Optional.empty());
    }

    private <T> RefreshExchange.RefreshExecutionResult<T> executeWithExecutor(
            Function<NetworkBinding.OperationExecutor, RefreshExchange.RefreshExecutionResult<T>> runner) {
        if (customExecutor != null) {
            return runner.apply(customExecutor);
        }
        try (var exec = new NetworkBinding.JavaNetworkExecutor(endpoint, DEFAULT_PROVENANCE, defaultConfiguration())) {
            return runner.apply(exec);
        }
    }

    private record ConsumedAttempt(
            SessionState.Present consumedState,
            RefreshExchange.RefreshCredential credential,
            Session accessView) {}

    private ConsumedAttempt consumeForExchange(
            RefreshExchange.ExchangeOperation operation,
            SessionState expected) {
        if (expected instanceof SessionState.Absent) {
            return null;
        }
        SessionState.Present present = (SessionState.Present) expected;
        if (!(present.refresh() instanceof RefreshState.Available(RefreshExchange.RefreshCredential credential))) {
            return null;
        }
        SessionState.Present consumed = new SessionState.Present(
                present.revision() + 1L,
                new RefreshState.Consumed(),
                present.accessView());
        if (!sessionHolder.compareAndSet(present, consumed)) {
            throw new ClientException(
                    "session_superseded",
                    "session_superseded: session superseded before " + operation.wireName(),
                    new SupersededDetail(operation.wireName(), null));
        }
        return new ConsumedAttempt(consumed, credential, present.accessView());
    }

    private static <T> RefreshExchange<T> notSentFromState(
            RefreshExchange.ExchangeOperation operation,
            SessionState state) {
        if (state instanceof SessionState.Present present
                && present.refresh() instanceof RefreshState.Consumed) {
            return new RefreshExchange.NotSent<>(
                    new RefreshExchange.NotSentFailure(operation, RefreshExchange.NotSentCause.REFRESH_CONSUMED));
        }
        return new RefreshExchange.NotSent<>(
                new RefreshExchange.NotSentFailure(operation, RefreshExchange.NotSentCause.MISSING_CREDENTIAL));
    }

    public RefreshExchange<Session> refreshSessionExchange() {
        RefreshExchange.ExchangeOperation operation = RefreshExchange.ExchangeOperation.REFRESH_SESSION;
        SessionState before = sessionHolder.get();
        ConsumedAttempt attempt = consumeForExchange(operation, before);
        if (attempt == null) {
            return notSentFromState(operation, before);
        }
        RefreshExchange.RefreshExecutionResult<RefreshExchange.RefreshSessionPayload> result =
                executeWithExecutor(executor ->
                        RefreshExchange.exchangeRefreshSessionWithExecution(attempt.credential(), executor, null, null));
        RefreshExchange<RefreshExchange.RefreshSessionPayload> exchange = result.exchange();
        if (exchange instanceof RefreshExchange.Accepted<RefreshExchange.RefreshSessionPayload> accepted) {
            RefreshExchange.RefreshSessionPayload payload = accepted.value();
            Session view = new Session(payload.did(), payload.handle(), payload.accessJwt(), null);
            SessionState.Present next = new SessionState.Present(
                    attempt.consumedState().revision() + 1L,
                    new RefreshState.Available(payload.refreshCredential()),
                    view);
            if (!sessionHolder.compareAndSet(attempt.consumedState(), next)) {
                throw new ClientException(
                        "session_superseded",
                        "session_superseded: session superseded after " + operation.wireName(),
                        new SupersededDetail(operation.wireName(), null));
            }
            return new RefreshExchange.Accepted<>(view);
        }
        if (exchange instanceof RefreshExchange.NotSent<RefreshExchange.RefreshSessionPayload> notSent) {
            SessionState.Present restored = new SessionState.Present(
                    attempt.consumedState().revision() + 1L,
                    new RefreshState.Available(attempt.credential()),
                    attempt.accessView());
            if (!sessionHolder.compareAndSet(attempt.consumedState(), restored)) {
                throw new ClientException(
                        "session_superseded",
                        "session_superseded: session superseded after " + operation.wireName(),
                        new SupersededDetail(operation.wireName(), null));
            }
            return new RefreshExchange.NotSent<>(notSent.failure());
        }
        if (exchange instanceof RefreshExchange.Rejected<RefreshExchange.RefreshSessionPayload> rejected) {
            return new RefreshExchange.Rejected<>(rejected.rejection());
        }
        return new RefreshExchange.Unknown<>(
                ((RefreshExchange.Unknown<RefreshExchange.RefreshSessionPayload>) exchange).failure());
    }

    public RefreshExchange<Void> deleteSessionExchange() {
        RefreshExchange.ExchangeOperation operation = RefreshExchange.ExchangeOperation.DELETE_SESSION;
        SessionState before = sessionHolder.get();
        ConsumedAttempt attempt = consumeForExchange(operation, before);
        if (attempt == null) {
            return notSentFromState(operation, before);
        }
        RefreshExchange.RefreshExecutionResult<Void> result =
                executeWithExecutor(executor ->
                        RefreshExchange.exchangeDeleteSessionWithExecution(attempt.credential(), executor, null, null));
        RefreshExchange<Void> exchange = result.exchange();
        if (exchange instanceof RefreshExchange.Accepted<Void>) {
            SessionState.Absent next = new SessionState.Absent(attempt.consumedState().revision() + 1L);
            if (!sessionHolder.compareAndSet(attempt.consumedState(), next)) {
                throw new ClientException(
                        "session_superseded",
                        "session_superseded: session superseded after " + operation.wireName(),
                        new SupersededDetail(operation.wireName(), null));
            }
            return new RefreshExchange.Accepted<>(null);
        }
        if (exchange instanceof RefreshExchange.NotSent<Void> notSent) {
            SessionState.Present restored = new SessionState.Present(
                    attempt.consumedState().revision() + 1L,
                    new RefreshState.Available(attempt.credential()),
                    attempt.accessView());
            if (!sessionHolder.compareAndSet(attempt.consumedState(), restored)) {
                throw new ClientException(
                        "session_superseded",
                        "session_superseded: session superseded after " + operation.wireName(),
                        new SupersededDetail(operation.wireName(), null));
            }
            return new RefreshExchange.NotSent<>(notSent.failure());
        }
        return exchange;
    }

    private List<NetworkEffect.RawHeaderField> authHeaders(String operationId, SessionState override) {
        if (NO_AUTH_OPERATIONS.contains(operationId)) return List.of();
        if (Adapter.REFRESH_AUTH_OPERATIONS.contains(operationId)) {
            throw new ClientException(
                    "refresh_via_recipe_only",
                    "refresh operation " + operationId + " must be executed via recipe or exchange method",
                    operationId);
        }
        SessionState active = override != null ? override : sessionHolder.get();
        if (!(active instanceof SessionState.Present present)) return List.of();
        return List.of(new NetworkEffect.RawHeaderField(
                "Authorization",
                ByteString.copyOf(("Bearer " + present.accessView().accessJwt()).getBytes(StandardCharsets.UTF_8))));
    }

    private static String extractContentType(List<NetworkEffect.RawHeaderField> headers) {
        for (var header : headers) {
            if (header.name().equalsIgnoreCase("content-type")) {
                return new String(header.value().toArray(), StandardCharsets.UTF_8);
            }
        }
        return "";
    }

    private record RawCallResult(Wire.Operation operation, String contentType, byte[] rawBody) {}

    public JsonNode call(String operationId, JsonNode params, JsonNode body) {
        if (Adapter.REFRESH_AUTH_OPERATIONS.contains(operationId)) {
            throw new ClientException(
                    "refresh_via_recipe_only",
                    "refresh operation " + operationId + " must be executed via recipe or exchange method",
                    operationId);
        }
        return callInternal(operationId, params, body, null);
    }

    private RawCallResult callRawBody(
            String operationId,
            JsonNode params,
            JsonNode body,
            SessionState stateOverride) {
        if (Adapter.REFRESH_AUTH_OPERATIONS.contains(operationId)) {
            throw new ClientException(
                    "refresh_via_recipe_only",
                    "refresh operation " + operationId + " must be executed via recipe or exchange method",
                    operationId);
        }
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
        List<NetworkEffect.RawHeaderField> headers = new ArrayList<>(authHeaders(operationId, stateOverride));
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
            if (err instanceof Wire.DeclaredError || err instanceof Wire.UnknownError) {
                throw new ClientException(
                        "xrpc_error",
                        "XRPC error for " + operationId + " (HTTP " + response.status() + ")",
                        err);
            }
            throw new ClientException(
                    "status",
                    "HTTP status " + response.status() + " for " + operationId,
                    response.status());
        }
        return new RawCallResult(op, contentType, rawBody);
    }

    private static ClientException clientExceptionFromWireFailure(
            String operationId,
            Wire.Failure<?> failure) {
        Wire.ResponseShape shape = failure.responseShape() != null
                ? failure.responseShape()
                : new Wire.ResponseShape(operationId, "schema", new Wire.DecodeCause.UnexpectedBody(0));
        return new ClientException(
                "response_shape",
                "invalid response for " + operationId + " (" + shape.kind() + ")",
                shape,
                failure.cause());
    }

    private JsonNode callInternal(
            String operationId,
            JsonNode params,
            JsonNode body,
            SessionState stateOverride) {
        RawCallResult raw = callRawBody(operationId, params, body, stateOverride);
        Wire.Result<Object> decoded = raw.operation().decodeOutput(raw.contentType(), raw.rawBody());
        if (decoded instanceof Wire.Failure<Object> failure) {
            throw clientExceptionFromWireFailure(operationId, failure);
        }
        Object value = ((Wire.Success<Object>) decoded).value();
        if (value == SemanticValues.Unit.VALUE) {
            return null;
        }
        if (value instanceof SemanticValues.WireValue wireValue) {
            return toJsonNode(WireJson.fromWire(wireValue));
        }
        if (value instanceof SemanticValues.Bytes bytes) {
            throw new ClientException(
                    "response_shape",
                    "expected JSON or empty response body for " + operationId,
                    new Wire.ResponseShape(operationId, "schema", new Wire.DecodeCause.UnexpectedBody(bytes.value().length)));
        }
        throw new ClientException(
                "response_shape",
                "unexpected output type for " + operationId,
                new Wire.ResponseShape(operationId, "schema", new Wire.DecodeCause.UnexpectedBody(0)));
    }

    private <T> T callTyped(
            String operationId,
            JsonNode params,
            JsonNode body,
            Wire.WireValueDecoder<T> decoder) {
        RawCallResult raw = callRawBody(operationId, params, body, null);
        Wire.Result<T> decoded = raw.operation().decodeOutput(raw.contentType(), raw.rawBody(), decoder);
        if (decoded instanceof Wire.Failure<T> failure) {
            throw clientExceptionFromWireFailure(operationId, failure);
        }
        return ((Wire.Success<T>) decoded).value();
    }

    private static String nonEmptyText(JsonNode node) {
        if (node == null || !node.isTextual()) {
            return null;
        }
        String text = node.asText();
        return text.isEmpty() ? null : text;
    }

    private record ParsedSession(Session accessView, RefreshState refreshState) {}

    private static ParsedSession parseCreateSessionPayload(JsonNode value) {
        if (value == null || !value.isObject()) {
            throw new ClientException("schema", "createSession response must be an object", null);
        }
        String did = nonEmptyText(value.get("did"));
        String handle = nonEmptyText(value.get("handle"));
        String access = nonEmptyText(value.get("accessJwt"));
        if (did == null || handle == null || access == null) {
            throw new ClientException("schema", "createSession response missing session fields", null);
        }
        JsonNode refreshNode = value.get("refreshJwt");
        RefreshExchange.RefreshCredential credential = refreshNode != null && refreshNode.isTextual()
                ? RefreshExchange.RefreshCredential.fromResponseToken(refreshNode.asText()).orElse(null)
                : null;
        RefreshState refreshState = credential != null
                ? new RefreshState.Available(credential)
                : new RefreshState.Unavailable();
        return new ParsedSession(new Session(did, handle, access, null), refreshState);
    }

    private static JsonNode redactRefreshJwtInOutput(JsonNode value) {
        if (value instanceof ObjectNode obj && obj.has("refreshJwt")) {
            ObjectNode copy = obj.deepCopy();
            copy.put("refreshJwt", "<redacted>");
            return copy;
        }
        return value;
    }

    private static ClientException clientExceptionFromNotSent(
            String operationId,
            RefreshExchange.NotSentFailure failure) {
        if (failure.cause() == RefreshExchange.NotSentCause.MISSING_CREDENTIAL) {
            return new ClientException("missing_refresh_token", "missing_refresh_token: refresh token required for " + operationId, failure);
        }
        if (failure.cause() == RefreshExchange.NotSentCause.REFRESH_CONSUMED) {
            return new ClientException("refresh_consumed", "refresh_consumed: refresh token already consumed for " + operationId, failure);
        }
        return new ClientException("transport", "transport: request failed for " + operationId, failure);
    }

    private static ClientException clientExceptionFromUnknown(
            String operationId,
            RefreshExchange.UnknownFailure failure) {
        if (failure.cause() instanceof RefreshExchange.UnknownCause.ServerErrorStatus
                || failure.cause() instanceof RefreshExchange.UnknownCause.UnexpectedStatus) {
            return new ClientException("status", "status: request failed for " + operationId, failure);
        }
        if (failure.cause() instanceof RefreshExchange.UnknownCause.MalformedResponseBody
                || failure.cause() instanceof RefreshExchange.UnknownCause.InvalidResponseSchema) {
            return new ClientException("schema", "schema: request failed for " + operationId, failure);
        }
        return new ClientException("transport", "transport: request failed for " + operationId, failure);
    }

    private Goals.SiteOutcome dispatchRefreshSite(
            String operationId,
            JsonNode paramsNode,
            JsonNode bodyNode,
            AtomicReference<SessionState> workState) {
        SessionState before = workState.get();
        if (before instanceof SessionState.Absent) {
            throw new ClientException("missing_session", "missing_session: authenticated session required for " + operationId, operationId);
        }
        SessionState.Present present = (SessionState.Present) before;
        if (present.refresh() instanceof RefreshState.Unavailable) {
            throw new ClientException("missing_refresh_token", "missing_refresh_token: refresh token required for " + operationId, operationId);
        }
        if (present.refresh() instanceof RefreshState.Consumed) {
            throw new ClientException("refresh_consumed", "refresh_consumed: refresh token already consumed for " + operationId, operationId);
        }
        RefreshExchange.RefreshCredential credential =
                ((RefreshState.Available) present.refresh()).credential();
        SessionState.Present consumed = new SessionState.Present(
                present.revision() + 1L,
                new RefreshState.Consumed(),
                present.accessView());
        if (!sessionHolder.compareAndSet(present, consumed)) {
            throw new ClientException(
                    "session_superseded",
                    "session_superseded: session superseded before " + operationId,
                    new SupersededDetail(operationId, null));
        }
        workState.set(consumed);

        if (operationId.equals("com.atproto.server.deleteSession")) {
            RefreshExchange.RefreshExecutionResult<Void> result = executeWithExecutor(executor ->
                    RefreshExchange.exchangeDeleteSessionWithExecution(credential, executor, paramsNode, bodyNode));
            return applyDeleteSiteResult(operationId, consumed, credential, present.accessView(), result, workState);
        }
        RefreshExchange.RefreshExecutionResult<RefreshExchange.RefreshSessionPayload> result = executeWithExecutor(
                executor -> RefreshExchange.exchangeRefreshSessionWithExecution(
                        credential, executor, paramsNode, bodyNode));
        return applyRefreshSiteResult(operationId, consumed, credential, present.accessView(), result, workState);
    }

    private Goals.SiteOutcome applyRefreshSiteResult(
            String operationId,
            SessionState.Present consumed,
            RefreshExchange.RefreshCredential oldCredential,
            Session oldAccessView,
            RefreshExchange.RefreshExecutionResult<RefreshExchange.RefreshSessionPayload> result,
            AtomicReference<SessionState> workState) {
        RefreshExchange<RefreshExchange.RefreshSessionPayload> exchange = result.exchange();
        if (exchange instanceof RefreshExchange.Accepted<RefreshExchange.RefreshSessionPayload> accepted) {
            RefreshExchange.RefreshSessionPayload payload = accepted.value();
            Session view = new Session(payload.did(), payload.handle(), payload.accessJwt(), null);
            SessionState.Present next = new SessionState.Present(
                    consumed.revision() + 1L,
                    new RefreshState.Available(payload.refreshCredential()),
                    view);
            if (!sessionHolder.compareAndSet(consumed, next)) {
                throw new ClientException(
                        "session_superseded",
                        "session_superseded: session superseded after " + operationId,
                        new SupersededDetail(operationId, null));
            }
            workState.set(next);
            ObjectNode out = MAPPER.createObjectNode()
                    .put("did", payload.did())
                    .put("handle", payload.handle())
                    .put("accessJwt", payload.accessJwt())
                    .put("refreshJwt", "<redacted>");
            return Goals.SiteOutcome.siteSuccess(toExactJson(out));
        }
        if (exchange instanceof RefreshExchange.NotSent<RefreshExchange.RefreshSessionPayload> notSent) {
            SessionState.Present restored = new SessionState.Present(
                    consumed.revision() + 1L,
                    new RefreshState.Available(oldCredential),
                    oldAccessView);
            if (!sessionHolder.compareAndSet(consumed, restored)) {
                throw new ClientException(
                        "session_superseded",
                        "session_superseded: session superseded after " + operationId,
                        new SupersededDetail(operationId, null));
            }
            workState.set(restored);
            throw clientExceptionFromNotSent(operationId, notSent.failure());
        }
        if (exchange instanceof RefreshExchange.Rejected<RefreshExchange.RefreshSessionPayload> rejected) {
            return handleRejectedSiteOutcome(operationId, result.execution(), rejected.rejection());
        }
        RefreshExchange.UnknownFailure unknown =
                ((RefreshExchange.Unknown<RefreshExchange.RefreshSessionPayload>) exchange).failure();
        throw clientExceptionFromUnknown(operationId, unknown);
    }

    private Goals.SiteOutcome applyDeleteSiteResult(
            String operationId,
            SessionState.Present consumed,
            RefreshExchange.RefreshCredential oldCredential,
            Session oldAccessView,
            RefreshExchange.RefreshExecutionResult<Void> result,
            AtomicReference<SessionState> workState) {
        RefreshExchange<Void> exchange = result.exchange();
        if (exchange instanceof RefreshExchange.Accepted<Void>) {
            SessionState.Absent next = new SessionState.Absent(consumed.revision() + 1L);
            if (!sessionHolder.compareAndSet(consumed, next)) {
                throw new ClientException(
                        "session_superseded",
                        "session_superseded: session superseded after " + operationId,
                        new SupersededDetail(operationId, null));
            }
            workState.set(next);
            return Goals.SiteOutcome.siteSuccess(null);
        }
        if (exchange instanceof RefreshExchange.NotSent<Void> notSent) {
            SessionState.Present restored = new SessionState.Present(
                    consumed.revision() + 1L,
                    new RefreshState.Available(oldCredential),
                    oldAccessView);
            if (!sessionHolder.compareAndSet(consumed, restored)) {
                throw new ClientException(
                        "session_superseded",
                        "session_superseded: session superseded after " + operationId,
                        new SupersededDetail(operationId, null));
            }
            workState.set(restored);
            throw clientExceptionFromNotSent(operationId, notSent.failure());
        }
        if (exchange instanceof RefreshExchange.Rejected<Void> rejected) {
            return handleRejectedSiteOutcome(operationId, result.execution(), rejected.rejection());
        }
        RefreshExchange.UnknownFailure unknown = ((RefreshExchange.Unknown<Void>) exchange).failure();
        throw clientExceptionFromUnknown(operationId, unknown);
    }

    private Goals.SiteOutcome handleRejectedSiteOutcome(
            String operationId,
            NetworkBinding.OperationExecution execution,
            RefreshExchange.Rejection rejection) {
        if (execution != null
                && execution.terminal().outcome() instanceof NetworkEffect.NetworkOutcome.Response resp) {
            Wire.Result<Wire.Operation> lookup = Wire.operation(operationId);
            if (lookup instanceof Wire.Success<Wire.Operation> found) {
                NetworkEffect.RawHttpResponse response = resp.response();
                Wire.ErrorValue err = found.value().decodeError(
                        response.status(),
                        extractContentType(response.headers()),
                        response.body().toArray());
                if (err instanceof Wire.DeclaredError declared) {
                    List<ExactJson.JsonMember> members = new ArrayList<>();
                    members.add(new ExactJson.JsonMember("error", ExactJson.str(declared.error())));
                    if (declared.message() != null) {
                        members.add(new ExactJson.JsonMember("message", ExactJson.str(declared.message())));
                    }
                    return Goals.SiteOutcome.siteError(declared.error(), new ExactJson.JsonObj(members));
                }
            }
        }
        throw new ClientException(
                "status",
                "request failed for " + operationId + " (HTTP " + rejection.status() + ")",
                rejection);
    }

    public Goals.SiteDispatch httpDispatcher() {
        AtomicReference<SessionState> workState = new AtomicReference<>(sessionHolder.get());
        return call -> {
            JsonNode paramsNode = toJsonNode(call.params());
            JsonNode bodyNode = toJsonNode(call.body());
            try {
                if (Adapter.REFRESH_AUTH_OPERATIONS.contains(call.operation())) {
                    return dispatchRefreshSite(call.operation(), paramsNode, bodyNode, workState);
                }
                SessionState before = workState.get();
                JsonNode value = callInternal(call.operation(), paramsNode, bodyNode, before);
                if (call.operation().equals("com.atproto.server.createSession")) {
                    ParsedSession parsed = parseCreateSessionPayload(value);
                    SessionState.Present next = new SessionState.Present(
                            before.revision() + 1L,
                            parsed.refreshState(),
                            parsed.accessView());
                    if (!sessionHolder.compareAndSet(before, next)) {
                        throw new ClientException(
                                "session_superseded",
                                "session_superseded: session superseded after " + call.operation(),
                                new SupersededDetail(call.operation(), null));
                    }
                    workState.set(next);
                    return Goals.SiteOutcome.siteSuccess(toExactJson(redactRefreshJwtInOutput(value)));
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
        SessionState before = sessionHolder.get();
        ObjectNode body = MAPPER.createObjectNode()
                .put("identifier", identifier)
                .put("password", password);
        JsonNode value = call("com.atproto.server.createSession", null, body);
        ParsedSession parsed = parseCreateSessionPayload(value);
        SessionState.Present next = new SessionState.Present(
                before.revision() + 1L,
                parsed.refreshState(),
                parsed.accessView());
        if (!sessionHolder.compareAndSet(before, next)) {
            throw new ClientException(
                    "session_superseded",
                    "session superseded during com.atproto.server.createSession",
                    new SupersededDetail("com.atproto.server.createSession", null));
        }
        return new LoginResult(this, parsed.accessView());
    }

    public Lexicon.TypeAppBskyActorGetProfileDefsMainOutputSchema getProfile(String actor) {
        ObjectNode params = MAPPER.createObjectNode().put("actor", actor);
        return callTyped(
                "app.bsky.actor.getProfile",
                params,
                null,
                Lexicon.TypeAppBskyActorGetProfileDefsMainOutputSchema::fromWire);
    }

    public Lexicon.TypeAppBskyFeedGetTimelineDefsMainOutputSchema getTimeline(Integer limit, String cursor) {
        ObjectNode params = MAPPER.createObjectNode();
        if (limit != null) params.put("limit", limit);
        if (cursor != null) params.put("cursor", cursor);
        return callTyped(
                "app.bsky.feed.getTimeline",
                params,
                null,
                Lexicon.TypeAppBskyFeedGetTimelineDefsMainOutputSchema::fromWire);
    }

    public Lexicon.TypeComAtprotoRepoCreateRecordDefsMainOutputSchema createPost(String text) {
        return createPost(text, null);
    }

    public Lexicon.TypeComAtprotoRepoCreateRecordDefsMainOutputSchema createPost(String text, String createdAt) {
        Session active = session().orElseThrow(() -> new ClientException(
                "missing_session",
                "authenticated session required for createPost",
                null));
        String timestamp = createdAt != null
                ? createdAt
                : DateTimeFormatter.ISO_INSTANT.format(Instant.now());
        ObjectNode record = MAPPER.createObjectNode()
                .put("$type", "app.bsky.feed.post")
                .put("text", text)
                .put("createdAt", timestamp);
        ObjectNode body = MAPPER.createObjectNode()
                .put("repo", active.did())
                .put("collection", "app.bsky.feed.post");
        body.set("record", record);
        return callTyped(
                "com.atproto.repo.createRecord",
                null,
                body,
                Lexicon.TypeComAtprotoRepoCreateRecordDefsMainOutputSchema::fromWire);
    }

    public Lexicon.TypeAppBskyFeedGetPostThreadDefsMainOutputSchema getPostThread(String uri, Integer depth) {
        ObjectNode params = MAPPER.createObjectNode().put("uri", uri);
        if (depth != null) params.put("depth", depth);
        return callTyped(
                "app.bsky.feed.getPostThread",
                params,
                null,
                Lexicon.TypeAppBskyFeedGetPostThreadDefsMainOutputSchema::fromWire);
    }

    private static JsonNode toJsonNode(ExactJson.JsonValue value) {
        if (value == null || value instanceof ExactJson.JsonNull) return null;
        return toJsonNodeValue(value);
    }

    private static JsonNode toJsonNodeValue(ExactJson.JsonValue value) {
        if (value == null || value instanceof ExactJson.JsonNull) {
            return MAPPER.getNodeFactory().nullNode();
        }
        if (value instanceof ExactJson.JsonBool boolVal) {
            return MAPPER.getNodeFactory().booleanNode(boolVal.value());
        }
        if (value instanceof ExactJson.JsonNum numVal) {
            return MAPPER.getNodeFactory().numberNode(numVal.value());
        }
        if (value instanceof ExactJson.JsonDec decVal) {
            try {
                return MAPPER.getNodeFactory().numberNode(new BigDecimal(decVal.text()));
            } catch (NumberFormatException error) {
                throw new ClientException("schema", "invalid decimal value in ExactJson", decVal.text(), error);
            }
        }
        if (value instanceof ExactJson.JsonStr strVal) {
            return MAPPER.getNodeFactory().textNode(strVal.value());
        }
        if (value instanceof ExactJson.JsonArr arrVal) {
            ArrayNode arrayNode = MAPPER.createArrayNode();
            for (ExactJson.JsonValue item : arrVal.items()) {
                arrayNode.add(toJsonNodeValue(item));
            }
            return arrayNode;
        }
        if (value instanceof ExactJson.JsonObj objVal) {
            ObjectNode objectNode = MAPPER.createObjectNode();
            for (ExactJson.JsonMember member : objVal.members()) {
                objectNode.set(member.key(), toJsonNodeValue(member.value()));
            }
            return objectNode;
        }
        throw new ClientException("schema", "unsupported ExactJson value type: " + value.getClass().getName(), value);
    }

    private static ExactJson.JsonValue toExactJson(JsonNode node) {
        if (node == null || node.isNull() || node.isMissingNode()) {
            return ExactJson.NIL;
        }
        if (node.isBoolean()) {
            return new ExactJson.JsonBool(node.booleanValue());
        }
        if (node.isIntegralNumber()) {
            return ExactJson.num(node.bigIntegerValue());
        }
        if (node.isFloatingPointNumber()) {
            if ((node.isFloat() || node.isDouble()) && !Double.isFinite(node.doubleValue())) {
                throw new ClientException("schema", "non-finite floating point value in JsonNode", node);
            }
            String text = node.decimalValue().toString();
            if (!SemanticValues.isExactDecimal(text)) {
                throw new ClientException("schema", "invalid decimal number in JsonNode: " + text, node);
            }
            return new ExactJson.JsonDec(text);
        }
        if (node.isTextual()) {
            return ExactJson.str(node.textValue());
        }
        if (node.isArray()) {
            List<ExactJson.JsonValue> items = new ArrayList<>(node.size());
            for (JsonNode item : node) {
                items.add(toExactJson(item));
            }
            return ExactJson.arr(items);
        }
        if (node.isObject()) {
            List<ExactJson.JsonMember> members = new ArrayList<>(node.size());
            Iterator<Map.Entry<String, JsonNode>> fields = node.fields();
            while (fields.hasNext()) {
                Map.Entry<String, JsonNode> entry = fields.next();
                members.add(new ExactJson.JsonMember(entry.getKey(), toExactJson(entry.getValue())));
            }
            return new ExactJson.JsonObj(members);
        }
        throw new ClientException("schema", "unsupported JsonNode type: " + node.getNodeType(), node);
    }
}
