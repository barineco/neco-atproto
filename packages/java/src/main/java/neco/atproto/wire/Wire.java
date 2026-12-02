package neco.atproto.wire;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.net.URLEncoder;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.io.IOException;
import neco.atproto.adapter.Adapter;
import necoherence.semantic.SemanticValues;
import necoherence.semantic.SemanticValues.*;

public final class Wire {
    private Wire() {}

    public sealed interface Result<T> permits Success, Failure {}
    public record Success<T>(T value) implements Result<T> {}
    public record Failure<T>(String operation, String phase, List<String> path, String condition,
                             ValueRejection generatedFailure, Throwable cause, Adapter.CodecLookup codecLookup) implements Result<T> {
        public Failure { path = List.copyOf(path); }
    }
    public sealed interface Body permits EmptyBody, JsonBody, BytesBody {}
    public record EmptyBody() implements Body {}
    public record JsonBody(String json) implements Body {}
    public record BytesBody(byte[] bytes) implements Body {}
    public record Request(String method, String path, String query, String bodyEncoding, String contentType, Body body) {}
    public record OperationValue(String operationIdentity, String sourceRevision, String effectClass,
                                 List<Adapter.Origin> inputProvenance, List<String> inputSchemaIdentity,
                                 String outputSchemaIdentity, List<String> failurePhases, String auth) {
        public OperationValue {
            inputProvenance = List.copyOf(inputProvenance);
            inputSchemaIdentity = List.copyOf(inputSchemaIdentity);
            failurePhases = List.copyOf(failurePhases);
        }
    }
    public sealed interface ErrorValue permits DeclaredError, UnknownError, ErrorSchemaViolation, NonJsonFailure, ErrorCodecUnavailable {}
    public record DeclaredError(String operationIdentity, String error, String message, String typeId, Object typedValue) implements ErrorValue {}
    public record UnknownError(String operationIdentity, String error, String message, int status, byte[] rawBody,
                               String typeId, Object typedValue) implements ErrorValue {}
    public record ErrorSchemaViolation(String operationIdentity, String field, String condition, int status,
                                       byte[] rawBody, ValueRejection generatedFailure) implements ErrorValue {}
    public record NonJsonFailure(String operationIdentity, int status, byte[] rawBody, Throwable cause) implements ErrorValue {}
    public record ErrorCodecUnavailable(String operationIdentity, int status, byte[] rawBody, Adapter.CodecLookup lookup) implements ErrorValue {}

    public static Result<Operation> operation(String identity) {
        Optional<Adapter.Operation> declaration = Adapter.operation(identity);
        Optional<Adapter.Subscription> subscription = Adapter.subscription(identity);
        if (declaration.isEmpty() && subscription.isEmpty())
            return new Failure<>(identity, "operation", List.of(), "unknown_operation", null, null, null);
        Operation operation = new Operation(identity, declaration, subscription);
        List<String> typeIds = new ArrayList<>(List.of(operation.paramsTypeId()));
        operation.input().ifPresent(body -> typeIds.add(body.typeId()));
        operation.output().ifPresent(body -> typeIds.add(body.typeId()));
        subscription.ifPresent(body -> typeIds.add(body.message().typeId()));
        try {
            for (String typeId : typeIds) codec(typeId);
            return new Success<>(operation);
        } catch (CodecMissing missing) { return missing.failure(identity, "operation"); }
    }

    public static Result<Object> decode(String typeId, String json) {
        try { return new Success<>(codec(typeId).decode(json)); }
        catch (CodecMissing missing) { return missing.failure(typeId, "decode"); }
        catch (ValueRejection rejected) { return new Failure<>(typeId, "decode", ValuePath.components(rejected.path()), SemanticValues.valueConditionTag(rejected.condition()), rejected, rejected, null); }
    }

    public static Result<String> encode(String typeId, Object value) {
        try { return new Success<>(codec(typeId).encode(value)); }
        catch (CodecMissing missing) { return missing.failure(typeId, "encode"); }
        catch (ValueRejection rejected) { return new Failure<>(typeId, "encode", ValuePath.components(rejected.path()), SemanticValues.valueConditionTag(rejected.condition()), rejected, rejected, null); }
        catch (ClassCastException rejected) { return new Failure<>(typeId, "encode", List.of(), "type", null, rejected, null); }
    }

    public static final class Operation {
        private final String identity;
        private final Optional<Adapter.Operation> declaration;
        private final Optional<Adapter.Subscription> subscription;

        private Operation(String identity, Optional<Adapter.Operation> declaration, Optional<Adapter.Subscription> subscription) {
            this.identity = identity;
            this.declaration = declaration;
            this.subscription = subscription;
        }

        public Optional<Adapter.Operation> declaration() { return declaration; }
        public Optional<Adapter.Subscription> subscription() { return subscription; }
        public String paramsTypeId() { return declaration.map(Adapter.Operation::params).orElseGet(() -> subscription.orElseThrow().params()); }
        public Optional<Adapter.Body> input() { return declaration.map(Adapter.Operation::input); }
        public Optional<Adapter.Body> output() { return declaration.map(Adapter.Operation::output); }
        public Adapter.AuthBasis authBasis() { return declaration.map(Adapter.Operation::authBasis).orElseGet(() -> subscription.orElseThrow().authBasis()); }
        public WireValue source() { return declaration.map(Adapter.Operation::source).orElseGet(() -> subscription.orElseThrow().source()); }
        public List<WireValue> declaredErrors() { return declaration.map(Adapter.Operation::declaredErrors).orElseGet(() -> subscription.orElseThrow().declaredErrors()); }
        public String method() { return declaration.map(Adapter.Operation::method).orElseGet(() -> subscription.orElseThrow().method()); }
        public String path() { return declaration.map(Adapter.Operation::path).orElseGet(() -> subscription.orElseThrow().path()); }

        public Result<Object> decodeParameters(String json) {
            try {
                Adapter.ValueCodec codec = codec(paramsTypeId());
                return new Success<>(codec.decode_with_defaults(codec.descriptor().kind().equals("Unit") ? "null" : json));
            } catch (CodecMissing missing) { return missing.failure(identity, "parameters"); }
            catch (ValueRejection rejected) { return rejected("parameters", rejected); }
        }

        public Result<Object> decodeInput(String json) {
            if (input().isEmpty()) return new Success<>(Unit.VALUE);
            return decodeBody(input().orElseThrow(), "input", json);
        }

        public Result<Request> request(Object parameters, Object input, String contentType) {
            try {
                Adapter.ValueCodec paramsCodec = codec(paramsTypeId());
                String query = "";
                if (!paramsCodec.descriptor().kind().equals("Unit")) {
                    Object actual = paramsCodec.decode_with_defaults(paramsCodec.encode(parameters));
                    ObjectValue params = (ObjectValue) Json.parse(paramsCodec.encode(actual));
                    StringBuilder encoded = new StringBuilder();
                    for (String name : paramsCodec.descriptor().field_names()) {
                        WireValue value = params.get(name);
                        if (value == null) continue;
                        if (value instanceof ArrayValue array) {
                            for (WireValue item : array.items()) pair(encoded, name, item);
                        } else pair(encoded, name, value);
                    }
                    query = encoded.toString();
                }
                return requestBody(query, input, contentType);
            } catch (CodecMissing missing) { return missing.failure(identity, "parameters"); }
            catch (ValueRejection rejected) { return rejected("parameters", rejected); }
            catch (ClassCastException rejected) { return failed("parameters", "type", rejected); }
            catch (IOException rejected) { return failed("parameters", "generated_api", rejected); }
        }

        private Result<Request> requestBody(String query, Object input, String contentType) {
            if (input().isEmpty()) return new Success<>(new Request(method(), path(), query, null, null, new EmptyBody()));
            Adapter.Body spec = input().orElseThrow();
            try {
                Adapter.ValueCodec codec = codec(spec.typeId());
                String kind = codec.descriptor().kind();
                if (kind.equals("Unit")) return new Success<>(new Request(method(), path(), query, null, null, new EmptyBody()));
                String encoding = spec.encoding().orElse(null);
                String chosen = contentType == null && encoding != null && !encoding.contains("*") ? encoding : contentType;
                if (chosen == null || encoding != null && encoding.contains("*") && chosen.split(";", 2)[0].contains("*"))
                    return failed("input", "content-type-required", null);
                if (!mimeMatches(encoding, chosen)) return failed("input", "content-type-mismatch", null);
                String encoded = codec.encode(input);
                if (kind.equals("RawBody")) {
                    Bytes body = (Bytes) input;
                    return new Success<>(new Request(method(), path(), query, encoding, chosen, new BytesBody(body.value())));
                }
                return new Success<>(new Request(method(), path(), query, encoding, chosen, new JsonBody(encoded)));
            } catch (CodecMissing missing) { return missing.failure(identity, "input"); }
            catch (ValueRejection rejected) { return rejected("input", rejected); }
            catch (ClassCastException rejected) { return failed("input", "type", rejected); }
        }

        public Result<Object> decodeOutput(byte[] bytes) {
            if (output().isEmpty()) return new Success<>(Unit.VALUE);
            Adapter.Body body = output().orElseThrow();
            try {
                Adapter.ValueCodec codec = codec(body.typeId());
                if (codec.descriptor().kind().equals("Unit")) return new Success<>(codec.decode("null"));
                if (codec.descriptor().kind().equals("RawBody")) {
                    Bytes raw = new Bytes(bytes);
                    codec.encode(raw);
                    return new Success<>(raw);
                }
                return new Success<>(codec.decode(utf8(bytes)));
            } catch (CodecMissing missing) { return missing.failure(identity, "output"); }
            catch (ValueRejection rejected) { return rejected("output", rejected); }
            catch (CharacterCodingException rejected) { return failed("output", "invalid_utf8", rejected); }
        }

        public ErrorValue decodeError(int status, String contentType, byte[] bytes) {
            String json;
            WireValue parsed;
            try {
                json = utf8(bytes);
                parsed = Json.parse(json);
            } catch (IOException | IllegalArgumentException rejected) {
                return new NonJsonFailure(identity, status, bytes, rejected);
            }
            if (!(parsed instanceof ObjectValue object)) return new NonJsonFailure(identity, status, bytes, null);
            String typeId = Adapter.definitionTypeIds("neco.atproto.xrpc#errorBody").getFirst();
            Object typed;
            try { typed = codec(typeId).decode(json); }
            catch (CodecMissing missing) { return new ErrorCodecUnavailable(identity, status, bytes, missing.lookup); }
            catch (ValueRejection rejected) {
                return new ErrorSchemaViolation(identity, pointer(ValuePath.components(rejected.path())),
                        rejected.condition() == SimpleValueCondition.MISSING_REQUIRED ? "required" : "type", status, bytes, rejected);
            }
            String name = ((StringValue) object.get("error")).value();
            for (int i = 0; i < name.length(); i++) {
                char character = name.charAt(i);
                if (character > 127) return new ErrorSchemaViolation(identity, "/error", "ascii", status, bytes, null);
                if (character == ' ' || (character >= '\t' && character <= '\r'))
                    return new ErrorSchemaViolation(identity, "/error", "no_whitespace", status, bytes, null);
            }
            String message = object.get("message") == null ? null : ((StringValue) object.get("message")).value();
            boolean declared = declaredErrors().stream().anyMatch(item -> Adapter.string(item, "name").equals(name));
            return declared ? new DeclaredError(identity, name, message, typeId, typed)
                    : new UnknownError(identity, name, message, status, bytes, typeId, typed);
        }

        private Result<Object> decodeBody(Adapter.Body body, String phase, String json) {
            try {
                Adapter.ValueCodec codec = codec(body.typeId());
                return new Success<>(codec.decode(codec.descriptor().kind().equals("Unit") ? "null" : json));
            } catch (CodecMissing missing) { return missing.failure(identity, phase); }
            catch (ValueRejection rejected) { return rejected(phase, rejected); }
        }

        private <T> Failure<T> rejected(String phase, ValueRejection rejected) {
            return new Failure<>(identity, phase, ValuePath.components(rejected.path()), SemanticValues.valueConditionTag(rejected.condition()), rejected, rejected, null);
        }
        private <T> Failure<T> failed(String phase, String condition, Throwable cause) {
            return new Failure<>(identity, phase, List.of(), condition, null, cause, null);
        }

        public OperationValue value() {
            List<Adapter.Origin> provenance = new ArrayList<>();
            List<String> inputs = new ArrayList<>();
            List<String> phases = new ArrayList<>();
            if (!unit(paramsTypeId())) {
                inputs.add(paramsTypeId());
                provenance.addAll(Adapter.origins_for(paramsTypeId()));
                phases.add("parameters");
            }
            input().filter(body -> !unit(body.typeId())).ifPresent(body -> {
                inputs.add(body.typeId());
                provenance.addAll(Adapter.origins_for(body.typeId()));
                phases.add("input");
            });
            Optional<Adapter.Body> valueOutput = output().filter(body -> !unit(body.typeId()));
            valueOutput.ifPresent(body -> phases.add("output"));
            subscription.ifPresent(body -> phases.add("message"));
            if (!declaredErrors().isEmpty()) phases.add("errors");
            String outputIdentity = subscription.map(item -> item.message().typeId()).orElseGet(() -> valueOutput.map(Adapter.Body::typeId).orElse(null));
            String effect = subscription.isPresent() ? "S-FRAME" : declaration.orElseThrow().kind().equals("query")
                    ? output().flatMap(Adapter.Body::encoding).orElse("").equals("application/json") ? "Q-JSON" : "Q-BINARY"
                    : input().flatMap(Adapter.Body::encoding).filter(encoding -> !encoding.equals("application/json")).isPresent() ? "P-BINARY" : "P-JSON";
            return new OperationValue(identity, Adapter.string(Adapter.field(source(), "source"), "revision"), effect,
                    provenance, inputs, outputIdentity, phases, authBasis().status());
        }
    }

    private static boolean unit(String typeId) {
        return Adapter.type_descriptor(typeId).orElseThrow().kind().equals("Unit");
    }

    private static Adapter.ValueCodec codec(String typeId) throws CodecMissing {
        Adapter.CodecLookup lookup = Adapter.codec(typeId);
        if (lookup instanceof Adapter.ValueCodec codec) return codec;
        throw new CodecMissing(lookup);
    }
    private static final class CodecMissing extends Exception {
        final Adapter.CodecLookup lookup;
        CodecMissing(Adapter.CodecLookup lookup) { this.lookup = lookup; }
        <T> Failure<T> failure(String identity, String phase) {
            return new Failure<>(identity, phase, List.of(), lookup instanceof Adapter.NonCodec ? "NonCodec" : "UnknownType", null, this, lookup);
        }
    }
    private static String utf8(byte[] bytes) throws CharacterCodingException {
        return StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString();
    }
    private static String pointer(List<String> path) {
        StringBuilder out = new StringBuilder();
        for (String step : path) out.append('/').append(step.replace("~", "~0").replace("/", "~1"));
        return out.toString();
    }
    private static boolean mimeMatches(String encoding, String contentType) {
        if (encoding == null) return false;
        String[] expected = encoding.toLowerCase(java.util.Locale.ROOT).split("/", -1);
        String[] actual = contentType.split(";", 2)[0].trim().toLowerCase(java.util.Locale.ROOT).split("/", -1);
        return expected.length == 2 && actual.length == 2 && !actual[0].isEmpty() && !actual[1].isEmpty()
                && (expected[0].equals("*") || expected[0].equals(actual[0]))
                && (expected[1].equals("*") || expected[1].equals(actual[1]));
    }
    private static void pair(StringBuilder out, String name, WireValue value) {
        if (out.length() > 0) out.append('&');
        String text = value instanceof StringValue string ? string.value()
                : value instanceof BooleanValue bool ? Boolean.toString(bool.value())
                : ((IntegerValue) value).value().toString();
        out.append(URLEncoder.encode(name, StandardCharsets.UTF_8)).append('=')
                .append(URLEncoder.encode(text, StandardCharsets.UTF_8));
    }

    public static String normalized(OperationValue value) {
        List<Object> provenance = new ArrayList<>();
        for (Adapter.Origin item : value.inputProvenance()) provenance.add(fields("repository", item.source().repository(), "revision", item.source().revision(), "path", item.source().path(), "locator", item.locator()));
        return json(fields("operation_identity", value.operationIdentity(), "source_revision", value.sourceRevision(),
                "effect_class", value.effectClass(), "input_provenance", provenance, "input_schema_identity", value.inputSchemaIdentity(),
                "output_schema_identity", value.outputSchemaIdentity(), "failure_phases", value.failurePhases(), "auth", value.auth()));
    }
    public static String normalized(Request value) {
        Map<String, Object> body;
        if (value.body() instanceof EmptyBody) body = fields("kind", "empty", "hex", "");
        else if (value.body() instanceof JsonBody encoded) body = fields("kind", "json", "hex", HexFormat.of().formatHex(encoded.json().getBytes(StandardCharsets.UTF_8)));
        else body = fields("kind", "bytes", "hex", HexFormat.of().formatHex(((BytesBody) value.body()).bytes()));
        return json(fields("method", value.method(), "path", value.path(), "query", value.query(), "body_encoding", value.bodyEncoding(), "content_type", value.contentType(), "body", body));
    }
    public static String normalized(ErrorValue value) {
        Map<String, Object> result;
        if (value instanceof DeclaredError error) result = fields("kind", "declared_error", "operation_identity", error.operationIdentity(), "error", error.error(), "message", error.message());
        else if (value instanceof UnknownError error) result = fields("kind", "unknown_error", "operation_identity", error.operationIdentity(), "error", error.error(), "message", error.message(), "status", error.status(), "raw_body", HexFormat.of().formatHex(error.rawBody()));
        else if (value instanceof ErrorSchemaViolation error) result = fields("kind", "schema_violation", "operation_identity", error.operationIdentity(), "field", error.field(), "condition", error.condition(), "status", error.status(), "raw_body", HexFormat.of().formatHex(error.rawBody()));
        else if (value instanceof ErrorCodecUnavailable error) result = fields("kind", "codec_unavailable", "operation_identity", error.operationIdentity(), "condition", error.lookup() instanceof Adapter.NonCodec ? "NonCodec" : "UnknownType");
        else {
            NonJsonFailure error = (NonJsonFailure) value;
            result = fields("kind", "non_json_failure", "operation_identity", error.operationIdentity(), "status", error.status(), "raw_body", HexFormat.of().formatHex(error.rawBody()));
        }
        return json(result);
    }
    private static Map<String, Object> fields(Object... fields) {
        LinkedHashMap<String, Object> result = new LinkedHashMap<>();
        for (int i = 0; i < fields.length; i += 2) result.put((String) fields[i], fields[i + 1]);
        return result;
    }
    private static String json(Object value) { return SemanticValues.encodeWire(wireValue(value)); }
    private static WireValue wireValue(Object value) {
        if (value == null) return new NullValue();
        if (value instanceof String text) return new StringValue(text);
        if (value instanceof Integer integer) return new IntegerValue(java.math.BigInteger.valueOf(integer));
        if (value instanceof List<?> list) return new ArrayValue(list.stream().map(Wire::wireValue).toList());
        List<Member> members = new ArrayList<>();
        for (var member : ((Map<?, ?>) value).entrySet()) members.add(new Member((String) member.getKey(), wireValue(member.getValue())));
        return new ObjectValue(members);
    }
}
