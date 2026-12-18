// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

package neco.atproto.client;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Function;
import neco.atproto.network.NetworkBinding;
import neco.atproto.wire.Wire;
import necoherence.network.ByteString;
import necoherence.network.NetworkEffect;
import necoherence.semantic.SemanticValues;

public sealed interface RefreshExchange<T>
        permits RefreshExchange.NotSent, RefreshExchange.Rejected, RefreshExchange.Accepted, RefreshExchange.Unknown {

    enum ExchangeOperation {
        REFRESH_SESSION("com.atproto.server.refreshSession"),
        DELETE_SESSION("com.atproto.server.deleteSession");

        private final String wireName;

        ExchangeOperation(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }
    }

    enum NotSentCause {
        MISSING_CREDENTIAL,
        REFRESH_CONSUMED,
        INVALID_ENDPOINT,
        INVALID_REQUEST,
        UNSUPPORTED_URI_SCHEME,
        INVALID_HOST_CONFIGURATION,
        DEADLINE_CONTROL_UNAVAILABLE,
        EXECUTION_START_FAILED,
        CANCELLED_BEFORE_SEND,
        DEADLINE_BEFORE_SEND
    }

    record NotSentFailure(ExchangeOperation operation, NotSentCause cause) {
        public NotSentFailure {
            Objects.requireNonNull(operation, "operation");
            Objects.requireNonNull(cause, "cause");
        }
    }

    sealed interface UnknownCause
            permits UnknownCause.TransportFailed,
                    UnknownCause.TimeoutAfterSend,
                    UnknownCause.CancelledAfterSend,
                    UnknownCause.DeadlineAfterSend,
                    UnknownCause.ServerErrorStatus,
                    UnknownCause.UnexpectedStatus,
                    UnknownCause.ResponseBodyLimitExceeded,
                    UnknownCause.MalformedResponseBody,
                    UnknownCause.InvalidResponseSchema {
        record TransportFailed() implements UnknownCause {}

        record TimeoutAfterSend() implements UnknownCause {}

        record CancelledAfterSend() implements UnknownCause {}

        record DeadlineAfterSend() implements UnknownCause {}

        record ServerErrorStatus(int status) implements UnknownCause {}

        record UnexpectedStatus(int status) implements UnknownCause {}

        record ResponseBodyLimitExceeded() implements UnknownCause {}

        record MalformedResponseBody() implements UnknownCause {}

        record InvalidResponseSchema() implements UnknownCause {}
    }

    record UnknownFailure(ExchangeOperation operation, UnknownCause cause) {
        public UnknownFailure {
            Objects.requireNonNull(operation, "operation");
            Objects.requireNonNull(cause, "cause");
        }
    }

    enum OAuthErrorName {
        INVALID_REQUEST("invalid_request"),
        INVALID_CLIENT("invalid_client"),
        INVALID_GRANT("invalid_grant"),
        UNAUTHORIZED_CLIENT("unauthorized_client"),
        UNSUPPORTED_GRANT_TYPE("unsupported_grant_type"),
        INVALID_SCOPE("invalid_scope"),
        INVALID_TOKEN("invalid_token"),
        INVALID_DPOP_PROOF("invalid_dpop_proof"),
        USE_DPOP_NONCE("use_dpop_nonce"),
        EXPIRED_TOKEN("ExpiredToken"),
        ACCOUNT_TAKEDOWN("AccountTakedown"),
        OTHER("other");

        private final String wireName;

        OAuthErrorName(String wireName) {
            this.wireName = wireName;
        }

        public String wireName() {
            return wireName;
        }

        public static Optional<OAuthErrorName> fromWire(String name) {
            if (name == null || name.isEmpty()) {
                return Optional.empty();
            }
            for (OAuthErrorName candidate : values()) {
                if (candidate != OTHER && candidate.wireName.equals(name)) {
                    return Optional.of(candidate);
                }
            }
            return Optional.of(OTHER);
        }
    }

    record Rejection(int status, Optional<OAuthErrorName> error) {
        public Rejection {
            Objects.requireNonNull(error, "error");
        }
    }

    record NotSent<T>(NotSentFailure failure) implements RefreshExchange<T> {
        public NotSent {
            Objects.requireNonNull(failure, "failure");
        }
    }

    record Rejected<T>(Rejection rejection) implements RefreshExchange<T> {
        public Rejected {
            Objects.requireNonNull(rejection, "rejection");
        }
    }

    record Accepted<T>(T value) implements RefreshExchange<T> {}

    record Unknown<T>(UnknownFailure failure) implements RefreshExchange<T> {
        public Unknown {
            Objects.requireNonNull(failure, "failure");
        }
    }

    final class RefreshCredential {
        private final String token;

        private RefreshCredential(String token) {
            this.token = token;
        }

        static Optional<RefreshCredential> fromResponseToken(String token) {
            if (token == null || token.isEmpty()) {
                return Optional.empty();
            }
            for (int i = 0; i < token.length(); i++) {
                char c = token.charAt(i);
                if (c < 0x21 || c > 0x7e) {
                    return Optional.empty();
                }
            }
            return Optional.of(new RefreshCredential(token));
        }

        @Override
        public String toString() {
            return "RefreshCredential(<redacted>)";
        }

        @Override
        public boolean equals(Object other) {
            return other instanceof RefreshCredential rc && Objects.equals(token, rc.token);
        }

        @Override
        public int hashCode() {
            return Objects.hashCode(token);
        }
    }

    record RefreshSessionPayload(
            String did,
            String handle,
            String accessJwt,
            RefreshCredential refreshCredential) {
        public RefreshSessionPayload {
            Objects.requireNonNull(did, "did");
            Objects.requireNonNull(handle, "handle");
            Objects.requireNonNull(accessJwt, "accessJwt");
            Objects.requireNonNull(refreshCredential, "refreshCredential");
        }
    }

    record RefreshExecutionResult<T>(
            RefreshExchange<T> exchange,
            NetworkBinding.OperationExecution execution) {
        public RefreshExecutionResult {
            Objects.requireNonNull(exchange, "exchange");
        }
    }

    private static Optional<String> decodeUtf8Strict(byte[] bytes) {
        CharsetDecoder decoder = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT);
        try {
            return Optional.of(decoder.decode(ByteBuffer.wrap(bytes)).toString());
        } catch (CharacterCodingException error) {
            return Optional.empty();
        }
    }

    private static Optional<OAuthErrorName> extractJsonErrorName(byte[] body) {
        Optional<String> decoded = decodeUtf8Strict(body);
        if (decoded.isEmpty()) {
            return Optional.empty();
        }
        try {
            JsonNode parsed = new ObjectMapper().readTree(decoded.get());
            if (parsed == null || !parsed.isObject()) {
                return Optional.empty();
            }
            JsonNode errNode = parsed.get("error");
            if (errNode == null || !errNode.isTextual()) {
                return Optional.empty();
            }
            return OAuthErrorName.fromWire(errNode.asText());
        } catch (IOException error) {
            return Optional.empty();
        }
    }

    private static boolean hasJsonContentType(NetworkEffect.RawHttpResponse response) {
        List<NetworkEffect.RawHeaderField> contentTypes = new ArrayList<>();
        for (NetworkEffect.RawHeaderField field : response.headers()) {
            if (field.name().equalsIgnoreCase("content-type")) {
                contentTypes.add(field);
            }
        }
        if (contentTypes.isEmpty()) {
            return true;
        }
        if (contentTypes.size() != 1) {
            return false;
        }
        Optional<String> decoded = decodeUtf8Strict(contentTypes.get(0).value().toArray());
        if (decoded.isEmpty()) {
            return false;
        }
        String media = decoded.get().split(";", 2)[0].trim().toLowerCase(Locale.ROOT);
        return media.equals("application/json");
    }

    private static String nonEmptyText(JsonNode node) {
        if (node == null || !node.isTextual()) {
            return null;
        }
        String value = node.asText();
        return value.isEmpty() ? null : value;
    }

    private static RefreshExchange<RefreshSessionPayload> validateRefreshSessionResponse(
            ExchangeOperation operation,
            NetworkEffect.RawHttpResponse response) {
        if (!hasJsonContentType(response)) {
            return new Unknown<>(new UnknownFailure(operation, new UnknownCause.MalformedResponseBody()));
        }
        Optional<String> text = decodeUtf8Strict(response.body().toArray());
        if (text.isEmpty()) {
            return new Unknown<>(new UnknownFailure(operation, new UnknownCause.MalformedResponseBody()));
        }
        JsonNode parsed;
        try {
            parsed = new ObjectMapper().readTree(text.get());
        } catch (IOException error) {
            return new Unknown<>(new UnknownFailure(operation, new UnknownCause.MalformedResponseBody()));
        }
        if (parsed == null || !parsed.isObject()) {
            return new Unknown<>(new UnknownFailure(operation, new UnknownCause.InvalidResponseSchema()));
        }
        String did = nonEmptyText(parsed.get("did"));
        String handle = nonEmptyText(parsed.get("handle"));
        String accessJwt = nonEmptyText(parsed.get("accessJwt"));
        JsonNode refreshNode = parsed.get("refreshJwt");
        Optional<RefreshCredential> refreshCred = refreshNode != null && refreshNode.isTextual()
                ? RefreshCredential.fromResponseToken(refreshNode.asText())
                : Optional.empty();
        if (did == null || handle == null || accessJwt == null || refreshCred.isEmpty()) {
            return new Unknown<>(new UnknownFailure(operation, new UnknownCause.InvalidResponseSchema()));
        }
        return new Accepted<>(new RefreshSessionPayload(did, handle, accessJwt, refreshCred.get()));
    }

    private static RefreshExchange<Void> validateDeleteSessionResponse(
            ExchangeOperation operation,
            NetworkEffect.RawHttpResponse response) {
        if (response.body().size() == 0) {
            return new Accepted<>(null);
        }
        return new Unknown<>(new UnknownFailure(operation, new UnknownCause.InvalidResponseSchema()));
    }

    private static NotSentCause classifyStartFailureCause(NetworkEffect.HostFailure cause) {
        if (cause instanceof NetworkEffect.HostFailure.UnsupportedUriScheme) {
            return NotSentCause.UNSUPPORTED_URI_SCHEME;
        }
        if (cause instanceof NetworkEffect.HostFailure.InvalidHostConfiguration) {
            return NotSentCause.INVALID_HOST_CONFIGURATION;
        }
        if (cause instanceof NetworkEffect.HostFailure.DeadlineControlUnavailable) {
            return NotSentCause.DEADLINE_CONTROL_UNAVAILABLE;
        }
        if (cause instanceof NetworkEffect.HostFailure.ExecutionStartFailed
                || cause instanceof NetworkEffect.HostFailure.HostRuntimeFailure
                || cause instanceof NetworkEffect.HostFailure.HostClosed) {
            return NotSentCause.EXECUTION_START_FAILED;
        }
        return null;
    }

    private static <T> RefreshExchange<T> classifyObservedFailure(
            ExchangeOperation operation,
            NetworkEffect.HostFailure cause) {
        if (cause instanceof NetworkEffect.HostFailure.Timeout) {
            return new Unknown<>(new UnknownFailure(operation, new UnknownCause.TimeoutAfterSend()));
        }
        if (cause instanceof NetworkEffect.HostFailure.ResponseBodyLimitExceeded) {
            return new Unknown<>(new UnknownFailure(operation, new UnknownCause.ResponseBodyLimitExceeded()));
        }
        if (cause instanceof NetworkEffect.HostFailure.MalformedResponse) {
            return new Unknown<>(new UnknownFailure(operation, new UnknownCause.MalformedResponseBody()));
        }
        return new Unknown<>(new UnknownFailure(operation, new UnknownCause.TransportFailed()));
    }

    private static <T> RefreshExchange<T> classifyBindingError(
            ExchangeOperation operation,
            NetworkBinding.NetworkBindingException error) {
        if ("InvalidAbsoluteTarget".equals(error.kind)) {
            return new NotSent<>(new NotSentFailure(operation, NotSentCause.INVALID_ENDPOINT));
        }
        if ("ReducerRejected".equals(error.kind)) {
            if (error.detail instanceof NetworkEffect.NetworkFailure.InvalidWireInstruction) {
                return new NotSent<>(new NotSentFailure(operation, NotSentCause.INVALID_REQUEST));
            }
            return new NotSent<>(new NotSentFailure(operation, NotSentCause.EXECUTION_START_FAILED));
        }
        return new Unknown<>(new UnknownFailure(operation, new UnknownCause.TransportFailed()));
    }

    static <T> RefreshExchange<T> classifyNetworkOutcome(
            ExchangeOperation operation,
            NetworkEffect.NetworkOutcome outcome,
            boolean started,
            Function<NetworkEffect.RawHttpResponse, RefreshExchange<T>> validateSuccess) {
        Objects.requireNonNull(operation, "operation");
        Objects.requireNonNull(outcome, "outcome");
        Objects.requireNonNull(validateSuccess, "validateSuccess");
        if (outcome instanceof NetworkEffect.NetworkOutcome.Response responseOutcome) {
            int status = responseOutcome.response().status();
            if (status >= 200 && status < 300) {
                return validateSuccess.apply(responseOutcome.response());
            }
            if (status >= 400 && status < 500) {
                return new Rejected<>(new Rejection(
                        status,
                        extractJsonErrorName(responseOutcome.response().body().toArray())));
            }
            if (status >= 500 && status < 600) {
                return new Unknown<>(new UnknownFailure(operation, new UnknownCause.ServerErrorStatus(status)));
            }
            return new Unknown<>(new UnknownFailure(operation, new UnknownCause.UnexpectedStatus(status)));
        }
        if (outcome instanceof NetworkEffect.NetworkOutcome.Failed failedOutcome) {
            NetworkEffect.NetworkHostFailure hostFailure = failedOutcome.failure();
            if (!started && hostFailure.stage() == NetworkEffect.HostStage.Start) {
                NotSentCause startCause = classifyStartFailureCause(hostFailure.cause());
                if (startCause != null) {
                    return new NotSent<>(new NotSentFailure(operation, startCause));
                }
            }
            return classifyObservedFailure(operation, hostFailure.cause());
        }
        if (outcome instanceof NetworkEffect.NetworkOutcome.Cancelled) {
            if (!started) {
                return new NotSent<>(new NotSentFailure(operation, NotSentCause.CANCELLED_BEFORE_SEND));
            }
            return new Unknown<>(new UnknownFailure(operation, new UnknownCause.CancelledAfterSend()));
        }
        if (!started) {
            return new NotSent<>(new NotSentFailure(operation, NotSentCause.DEADLINE_BEFORE_SEND));
        }
        return new Unknown<>(new UnknownFailure(operation, new UnknownCause.DeadlineAfterSend()));
    }

    private static <T> RefreshExecutionResult<T> executeRefreshOperation(
            ExchangeOperation operation,
            RefreshCredential credential,
            NetworkBinding.OperationExecutor executor,
            JsonNode params,
            JsonNode body,
            Function<NetworkEffect.RawHttpResponse, RefreshExchange<T>> validateSuccess) {
        if (credential == null) {
            return new RefreshExecutionResult<>(
                    new NotSent<>(new NotSentFailure(operation, NotSentCause.MISSING_CREDENTIAL)),
                    null);
        }
        Objects.requireNonNull(executor, "executor");
        NetworkBinding.OperationDescriptor descriptor;
        try {
            descriptor = NetworkBinding.operationDescriptor(operation.wireName());
        } catch (NetworkBinding.NetworkBindingException error) {
            return new RefreshExecutionResult<>(
                    new NotSent<>(new NotSentFailure(operation, NotSentCause.INVALID_REQUEST)),
                    null);
        }
        Wire.Result<Wire.Operation> lookup = Wire.operation(operation.wireName());
        if (!(lookup instanceof Wire.Success<Wire.Operation> found)) {
            return new RefreshExecutionResult<>(
                    new NotSent<>(new NotSentFailure(operation, NotSentCause.INVALID_REQUEST)),
                    null);
        }
        Wire.Operation op = found.value();
        Object decodedParams = SemanticValues.Unit.VALUE;
        if (params != null) {
            Wire.Result<Object> res = op.decodeParameters(params.toString());
            if (!(res instanceof Wire.Success<Object> ok)) {
                return new RefreshExecutionResult<>(
                        new NotSent<>(new NotSentFailure(operation, NotSentCause.INVALID_REQUEST)),
                        null);
            }
            decodedParams = ok.value();
        } else if (descriptor.kind().equals("query")) {
            Wire.Result<Object> res = op.decodeParameters("{}");
            if (!(res instanceof Wire.Success<Object> ok)) {
                return new RefreshExecutionResult<>(
                        new NotSent<>(new NotSentFailure(operation, NotSentCause.INVALID_REQUEST)),
                        null);
            }
            decodedParams = ok.value();
        }
        Object decodedBody = SemanticValues.Unit.VALUE;
        if (body != null) {
            Wire.Result<Object> res = op.decodeInput(body.toString());
            if (!(res instanceof Wire.Success<Object> ok)) {
                return new RefreshExecutionResult<>(
                        new NotSent<>(new NotSentFailure(operation, NotSentCause.INVALID_REQUEST)),
                        null);
            }
            decodedBody = ok.value();
        }
        Wire.Result<Wire.Request> built = op.request(decodedParams, decodedBody, null);
        if (!(built instanceof Wire.Success<Wire.Request> reqSuccess)) {
            return new RefreshExecutionResult<>(
                    new NotSent<>(new NotSentFailure(operation, NotSentCause.INVALID_REQUEST)),
                    null);
        }
        Wire.Request wireRequest = reqSuccess.value();
        String fullPath = wireRequest.query().isEmpty()
                ? wireRequest.path()
                : wireRequest.path() + "?" + wireRequest.query();
        List<NetworkEffect.RawHeaderField> headers = new ArrayList<>();
        headers.add(new NetworkEffect.RawHeaderField(
                "Authorization",
                ByteString.copyOf(("Bearer " + credential.token).getBytes(StandardCharsets.UTF_8))));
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
        NetworkEffect.HttpWireInstruction instruction;
        NetworkBinding.OperationExecution execution;
        try {
            instruction = NetworkBinding.buildInstruction(
                    executor.endpoint(), wireRequest.method(), fullPath, headers, payloadBytes);
            execution = executor.execute(operation.wireName(), instruction);
        } catch (NetworkBinding.NetworkBindingException error) {
            return new RefreshExecutionResult<>(classifyBindingError(operation, error), null);
        }
        boolean started = execution.causalIdentity().handle() != null;
        return new RefreshExecutionResult<>(
                classifyNetworkOutcome(operation, execution.terminal().outcome(), started, validateSuccess),
                execution);
    }

    static RefreshExecutionResult<RefreshSessionPayload> exchangeRefreshSessionWithExecution(
            RefreshCredential credential,
            NetworkBinding.OperationExecutor executor,
            JsonNode params,
            JsonNode body) {
        return executeRefreshOperation(
                ExchangeOperation.REFRESH_SESSION,
                credential,
                executor,
                params,
                body,
                response -> validateRefreshSessionResponse(ExchangeOperation.REFRESH_SESSION, response));
    }

    static RefreshExecutionResult<Void> exchangeDeleteSessionWithExecution(
            RefreshCredential credential,
            NetworkBinding.OperationExecutor executor,
            JsonNode params,
            JsonNode body) {
        return executeRefreshOperation(
                ExchangeOperation.DELETE_SESSION,
                credential,
                executor,
                params,
                body,
                response -> validateDeleteSessionResponse(ExchangeOperation.DELETE_SESSION, response));
    }

    static RefreshExchange<RefreshSessionPayload> exchangeRefreshSession(
            RefreshCredential credential,
            NetworkBinding.OperationExecutor executor) {
        return exchangeRefreshSessionWithExecution(credential, executor, null, null).exchange();
    }

    static RefreshExchange<Void> exchangeDeleteSession(
            RefreshCredential credential,
            NetworkBinding.OperationExecutor executor) {
        return exchangeDeleteSessionWithExecution(credential, executor, null, null).exchange();
    }
}
