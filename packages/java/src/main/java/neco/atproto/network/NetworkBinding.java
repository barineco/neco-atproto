package neco.atproto.network;

import com.fasterxml.jackson.databind.JsonNode;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import neco.atproto.adapter.Adapter;
import neco.atproto.wire.Wire;
import necoherence.core.Nat;
import necoherence.network.ByteString;
import necoherence.network.JavaHttpAdapter;
import necoherence.network.NetworkEffect;
import necoherence.progression.ExecutionHandle;
import necoherence.progression.RequestIdentity;
import necoherence.semantic.SemanticValues;

public final class NetworkBinding {
    private NetworkBinding() {}

    public static final String RETRY_RULE_SET = "neco-atproto-retry-rules@1";

    public record OperationDescriptor(
            String descriptorId,
            String kind,
            String method,
            String path,
            String auth) {}

    public record RetryRule(
            String descriptorId,
            String instructionDigest,
            String auth) {}

    public record RetryRuleSet(
            String version,
            List<RetryRule> rules) {
        public RetryRuleSet {
            Objects.requireNonNull(version);
            rules = List.copyOf(Objects.requireNonNull(rules));
        }
    }

    public static final RetryRuleSet PRODUCTION_RETRY_RULES =
            new RetryRuleSet(RETRY_RULE_SET, List.of());

    public record CausalIdentity(
            NetworkEffect.AttemptIdentity attempt,
            String instructionDigest,
            ExecutionHandle handle) {}

    public record OperationExecution(
            NetworkEffect.NetworkState state,
            NetworkEffect.NetworkTerminal terminal,
            int ledgerRecordCount,
            int issuedCommandCount,
            CausalIdentity causalIdentity) {}

    public static final class NetworkBindingException extends RuntimeException {
        public final String kind;
        public final Object detail;

        public NetworkBindingException(String kind, Object detail) {
            super(kind);
            this.kind = kind;
            this.detail = detail;
        }
    }

    public interface OperationExecutor {
        String endpoint();
        OperationExecution execute(
                String operationId,
                NetworkEffect.HttpWireInstruction instruction);
    }

    public static final class JavaNetworkExecutor
            implements OperationExecutor, AutoCloseable {
        private final String endpoint;
        private final String provenance;
        private final NetworkEffect.HostConfiguration configuration;
        private final JavaHttpAdapter adapter;
        private long revision;
        private OperationExecution lastExecution;

        public JavaNetworkExecutor(
                String endpoint,
                String provenance,
                NetworkEffect.HostConfiguration configuration) {
            this.endpoint = endpoint.replaceFirst("/$", "");
            this.provenance = provenance;
            this.configuration = configuration;
            this.adapter = new JavaHttpAdapter();
        }

        @Override
        public String endpoint() {
            return endpoint;
        }

        public OperationExecution lastExecution() {
            return lastExecution;
        }

        @Override
        public OperationExecution execute(
                String operationId,
                NetworkEffect.HttpWireInstruction instruction) {
            var attempt = new NetworkEffect.AttemptIdentity(
                    new RequestIdentity(operationId, provenance, Nat.fromLong(revision++)),
                    Nat.zero());
            var input = new NetworkEffect.AttemptInput(
                    attempt, instruction, Optional.empty(), configuration);
            var preparedResult = NetworkEffect.prepare(
                    NetworkEffect.NetworkState.empty(), input);
            if (!(preparedResult instanceof NetworkEffect.PrepareStep.Prepared prepared))
                throw new NetworkBindingException(
                        "ReducerRejected",
                        ((NetworkEffect.PrepareStep.Rejected) preparedResult).failure());
            var commandResult = NetworkEffect.sendCommand(
                    prepared.state(), prepared.prepared());
            if (!(commandResult instanceof NetworkEffect.CommandStep.CommandReady<?> ready))
                throw new NetworkBindingException(
                        "ReducerRejected",
                        ((NetworkEffect.CommandStep.Rejected<?>) commandResult).failure());
            var command = (NetworkEffect.SendCommand) ready.command();
            var start = adapter.start(command);
            var startedResult = NetworkEffect.observeStart(
                    ready.state(), prepared.prepared(), start.observation());
            if (startedResult instanceof NetworkEffect.NetworkStep.Terminal terminal)
                return record(
                        terminal.state(), terminal.settled().terminal(), attempt,
                        instruction, terminal.settled().handle().orElse(null));
            if (!(startedResult instanceof NetworkEffect.NetworkStep.Started started))
                throw new NetworkBindingException(
                        "ReducerRejected",
                        ((NetworkEffect.NetworkStep.Rejected) startedResult).failure());
            var state = started.state();
            while (true) {
                var poll = adapter.observe(started.started());
                var observation = switch (poll) {
                    case JavaHttpAdapter.PollResult.Pending value -> value.observation();
                    case JavaHttpAdapter.PollResult.Delivered value -> value.observation();
                    case JavaHttpAdapter.PollResult.Closed value -> value.observation();
                };
                var observed = NetworkEffect.observe(state, observation);
                if (observed instanceof NetworkEffect.NetworkStep.Pending pending) {
                    state = pending.state();
                    try {
                        Thread.sleep(1);
                    } catch (InterruptedException interrupted) {
                        Thread.currentThread().interrupt();
                        throw new NetworkBindingException("Interrupted", interrupted);
                    }
                    continue;
                }
                if (observed instanceof NetworkEffect.NetworkStep.Terminal terminal)
                    return record(
                            terminal.state(), terminal.settled().terminal(), attempt,
                            instruction, terminal.settled().handle().orElse(null));
                if (observed instanceof NetworkEffect.NetworkStep.Rejected rejected)
                    throw new NetworkBindingException(
                            "ReducerRejected", rejected.failure());
                throw new NetworkBindingException("UnexpectedNetworkStep", observed);
            }
        }

        private OperationExecution record(
                NetworkEffect.NetworkState state,
                NetworkEffect.NetworkTerminal terminal,
                NetworkEffect.AttemptIdentity attempt,
                NetworkEffect.HttpWireInstruction instruction,
                ExecutionHandle handle) {
            var execution = new OperationExecution(
                    state,
                    terminal,
                    state.attempts().size(),
                    1,
                    new CausalIdentity(
                            attempt, instructionDigest(instruction), handle));
            lastExecution = execution;
            return execution;
        }

        @Override
        public void close() {
            adapter.close();
        }
    }

    public static OperationDescriptor operationDescriptor(String operationId) {
        Adapter.Operation op = Adapter.operation(operationId)
                .orElseThrow(() -> new NetworkBindingException("UnknownOperation", operationId));
        return new OperationDescriptor(
                op.identity(), op.kind(), op.method(), op.path(), op.authBasis().status());
    }

    public static NetworkEffect.RetryPermission retryPermission(
            RetryRuleSet ruleSet,
            OperationDescriptor descriptor,
            RequestIdentity logical,
            NetworkEffect.AttemptIdentity from,
            NetworkEffect.HttpWireInstruction instruction) {
        String digest = instructionDigest(instruction);
        boolean matched = ruleSet.rules().stream().anyMatch(rule ->
                rule.descriptorId().equals(descriptor.descriptorId())
                        && rule.instructionDigest().equals(digest)
                        && rule.auth().equals(descriptor.auth()));
        if (!matched) {
            return new NetworkEffect.RetryPermission.RetryDenied(
                    logical,
                    from,
                    new NetworkEffect.OpaqueEvidence(
                            ruleSet.version() + ":" + descriptor.descriptorId() + ":" + digest + ":missing-rule"));
        }
        var nextAttempt = new NetworkEffect.AttemptIdentity(logical, from.ordinal().successor());
        var authorization = new NetworkEffect.RetryAuthorization(
                logical,
                from,
                nextAttempt,
                new NetworkEffect.OpaqueEvidence(
                        ruleSet.version() + ":" + descriptor.descriptorId() + ":" + digest));
        return new NetworkEffect.RetryPermission.RetryAllowed(authorization);
    }

    public static OperationExecution executeNetworkOperation(
            String operationId,
            JsonNode payload,
            List<NetworkEffect.RawHeaderField> extraHeaders,
            OperationExecutor executor) {
        OperationDescriptor descriptor = operationDescriptor(operationId);
        Wire.Result<Wire.Operation> lookup = Wire.operation(operationId);
        if (!(lookup instanceof Wire.Success<Wire.Operation> found))
            throw new NetworkBindingException("UnknownOperation", lookup);
        Wire.Operation operation = found.value();
        String json = payload == null ? "{}" : payload.toString();
        Wire.Result<Wire.Request> built;
        if (descriptor.kind().equals("query")) {
            Wire.Result<Object> params = operation.decodeParameters(json);
            if (!(params instanceof Wire.Success<Object> validParams))
                throw new NetworkBindingException("InvalidParameters", params);
            built = operation.request(validParams.value(), SemanticValues.Unit.VALUE, null);
        } else {
            Wire.Result<Object> input = operation.decodeInput(json);
            if (!(input instanceof Wire.Success<Object> validInput))
                throw new NetworkBindingException("InvalidInput", input);
            built = operation.request(SemanticValues.Unit.VALUE, validInput.value(), null);
        }
        if (!(built instanceof Wire.Success<Wire.Request> request))
            throw new NetworkBindingException("InvalidRequest", built);
        Wire.Request wireRequest = request.value();
        String fullPath = wireRequest.query().isEmpty()
                ? wireRequest.path()
                : wireRequest.path() + "?" + wireRequest.query();
        List<NetworkEffect.RawHeaderField> headers = new ArrayList<>();
        byte[] body;
        if (wireRequest.body() instanceof Wire.EmptyBody) {
            body = new byte[0];
        } else if (wireRequest.body() instanceof Wire.JsonBody jsonBody) {
            body = jsonBody.json().getBytes(StandardCharsets.UTF_8);
        } else {
            body = ((Wire.BytesBody) wireRequest.body()).bytes();
        }
        if (wireRequest.contentType() != null) {
            headers.add(new NetworkEffect.RawHeaderField(
                    "content-type",
                    ByteString.copyOf(wireRequest.contentType().getBytes(StandardCharsets.UTF_8))));
        }
        headers.addAll(extraHeaders);
        NetworkEffect.HttpWireInstruction instruction = buildInstruction(
                executor.endpoint(), wireRequest.method(), fullPath, headers, body);
        return executor.execute(operationId, instruction);
    }

    public static NetworkEffect.HttpWireInstruction buildInstruction(
            String endpoint,
            String method,
            String path,
            List<NetworkEffect.RawHeaderField> headers,
            byte[] body) {
        return new NetworkEffect.HttpWireInstruction(
                method,
                absoluteTarget(endpoint, path),
                headers,
                ByteString.copyOf(body));
    }

    public static String absoluteTarget(String endpoint, String path) {
        if (path.startsWith("http://") || path.startsWith("https://"))
            return path;
        if (path.startsWith("/")
                && (endpoint.startsWith("http://")
                        || endpoint.startsWith("https://")))
            return endpoint.replaceFirst("/$", "") + path;
        throw new NetworkBindingException(
                "InvalidAbsoluteTarget", List.of(endpoint, path));
    }

    public static String instructionDigest(
            NetworkEffect.HttpWireInstruction instruction) {
        try {
            var bytes = new ByteArrayOutputStream();
            append(bytes, instruction.method().getBytes(StandardCharsets.UTF_8));
            append(bytes, instruction.target().getBytes(StandardCharsets.UTF_8));
            for (var header : instruction.headers()) {
                append(bytes, header.name().getBytes(StandardCharsets.UTF_8));
                append(bytes, header.value().toArray());
            }
            append(bytes, instruction.body().toArray());
            return HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(bytes.toByteArray()));
        } catch (NoSuchAlgorithmException impossible) {
            throw new NetworkBindingException("Sha256Unavailable", impossible);
        }
    }

    private static void append(ByteArrayOutputStream output, byte[] value) {
        output.writeBytes(ByteBuffer.allocate(Long.BYTES).putLong(value.length).array());
        output.writeBytes(value);
    }
}
