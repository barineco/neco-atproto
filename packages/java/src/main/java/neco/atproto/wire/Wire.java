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
import java.util.Objects;
import java.util.Optional;
import java.io.IOException;
import neco.atproto.adapter.Adapter;
import neco.atproto.lexicon.Lexicon;
import necoherence.semantic.SemanticValues;
import necoherence.semantic.SemanticValues.*;

public final class Wire {
    private Wire() {}

    public sealed interface DecodeCause permits
            DecodeCause.ContentTypeMismatch,
            DecodeCause.InvalidUtf8,
            DecodeCause.JsonSyntax,
            DecodeCause.SchemaRejection,
            DecodeCause.WireProtocolFailure,
            DecodeCause.CodecUnavailable,
            DecodeCause.UnexpectedBody {
        record ContentTypeMismatch(String expected, String actual) implements DecodeCause {}
        record InvalidUtf8(CharacterCodingException cause) implements DecodeCause {}
        record JsonSyntax(IOException cause) implements DecodeCause {}
        record SchemaRejection(ValueRejection cause) implements DecodeCause {}
        record WireProtocolFailure(necoherence.semantic.WireFailure.WireException cause) implements DecodeCause {}
        record CodecUnavailable(Adapter.CodecLookup lookup) implements DecodeCause {}
        record UnexpectedBody(int byteLength) implements DecodeCause {}
    }

    public record ResponseShape(String operation, String kind, DecodeCause source) {}

    @FunctionalInterface
    public interface WireValueDecoder<T> {
        T decode(Lexicon.Runtime runtime, WireValue value) throws ValueRejection;
    }

    public sealed interface Result<T> permits Success, Failure {}
    public record Success<T>(T value) implements Result<T> {}
    public record Failure<T>(String operation, String phase, List<String> path, String condition,
                             ValueRejection generatedFailure, Throwable cause, Adapter.CodecLookup codecLookup,
                             ResponseShape responseShape) implements Result<T> {
        public Failure { path = List.copyOf(path); }
        public Failure(String operation, String phase, List<String> path, String condition,
                       ValueRejection generatedFailure, Throwable cause, Adapter.CodecLookup codecLookup) {
            this(operation, phase, path, condition, generatedFailure, cause, codecLookup, null);
        }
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
        OperationKind kind;
        if (declaration.isPresent()) {
            kind = new OperationDecl(declaration.get());
        } else if (subscription.isPresent()) {
            kind = new SubscriptionDecl(subscription.get());
        } else {
            return new Failure<>(identity, "operation", List.of(), "unknown_operation", null, null, null);
        }
        Operation operation = new Operation(identity, kind);
        List<String> typeIds = new ArrayList<>(List.of(operation.paramsTypeId()));
        operation.input().ifPresent(body -> typeIds.add(body.typeId()));
        operation.output().ifPresent(body -> typeIds.add(body.typeId()));
        operation.subscription().ifPresent(body -> typeIds.add(body.message().typeId()));
        try {
            for (String typeId : typeIds) {
                codec(typeId);
                if (Adapter.type_descriptor(typeId).isEmpty()) {
                    return new Failure<>(identity, "operation", List.of(), "UnknownType", null, null, new Adapter.UnknownType(typeId));
                }
            }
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

    private sealed interface OperationKind permits OperationDecl, SubscriptionDecl {}
    private record OperationDecl(Adapter.Operation operation) implements OperationKind {}
    private record SubscriptionDecl(Adapter.Subscription subscription) implements OperationKind {}

    public static final class Operation {
        private final String identity;
        private final OperationKind kind;

        private Operation(String identity, OperationKind kind) {
            this.identity = identity;
            this.kind = kind;
        }

        public Optional<Adapter.Operation> declaration() {
            return kind instanceof OperationDecl decl ? Optional.of(decl.operation()) : Optional.empty();
        }
        public Optional<Adapter.Subscription> subscription() {
            return kind instanceof SubscriptionDecl sub ? Optional.of(sub.subscription()) : Optional.empty();
        }
        public String paramsTypeId() {
            return switch (kind) {
                case OperationDecl decl -> decl.operation().params();
                case SubscriptionDecl sub -> sub.subscription().params();
            };
        }
        public Optional<Adapter.Body> input() {
            return kind instanceof OperationDecl decl ? Optional.of(decl.operation().input()) : Optional.empty();
        }
        public Optional<Adapter.Body> output() {
            return kind instanceof OperationDecl decl ? Optional.of(decl.operation().output()) : Optional.empty();
        }
        public Adapter.AuthBasis authBasis() {
            return switch (kind) {
                case OperationDecl decl -> decl.operation().authBasis();
                case SubscriptionDecl sub -> sub.subscription().authBasis();
            };
        }
        public WireValue source() {
            return switch (kind) {
                case OperationDecl decl -> decl.operation().source();
                case SubscriptionDecl sub -> sub.subscription().source();
            };
        }
        public List<WireValue> declaredErrors() {
            return switch (kind) {
                case OperationDecl decl -> decl.operation().declaredErrors();
                case SubscriptionDecl sub -> sub.subscription().declaredErrors();
            };
        }
        public String method() {
            return switch (kind) {
                case OperationDecl decl -> decl.operation().method();
                case SubscriptionDecl sub -> sub.subscription().method();
            };
        }
        public String path() {
            return switch (kind) {
                case OperationDecl decl -> decl.operation().path();
                case SubscriptionDecl sub -> sub.subscription().path();
            };
        }

        public Result<Object> decodeParameters(String json) {
            try {
                Adapter.ValueCodec codec = codec(paramsTypeId());
                return new Success<>(codec.decode_with_defaults(codec.descriptor().kind().equals("Unit") ? "null" : json));
            } catch (CodecMissing missing) { return missing.failure(identity, "parameters"); }
            catch (ValueRejection rejected) { return rejected("parameters", rejected); }
        }

        public Result<Object> decodeInput(String json) {
            if (!(kind instanceof OperationDecl decl)) return new Success<>(Unit.VALUE);
            return decodeBody(decl.operation().input(), "input", json);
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
            if (!(kind instanceof OperationDecl decl)) return new Success<>(new Request(method(), path(), query, null, null, new EmptyBody()));
            Adapter.Body spec = decl.operation().input();
            try {
                Adapter.ValueCodec codec = codec(spec.typeId());
                String bodyKind = codec.descriptor().kind();
                if (bodyKind.equals("Unit")) return new Success<>(new Request(method(), path(), query, null, null, new EmptyBody()));
                String encoding = spec.encoding().orElse(null);
                String chosen = contentType == null && encoding != null && !encoding.contains("*") ? encoding : contentType;
                if (chosen == null || encoding != null && encoding.contains("*") && chosen.split(";", 2)[0].contains("*"))
                    return failed("input", "content-type-required", null);
                if (!mimeMatches(encoding, chosen)) return failed("input", "content-type-mismatch", null);
                String encoded = codec.encode(input);
                if (bodyKind.equals("RawBody")) {
                    Bytes body = (Bytes) input;
                    return new Success<>(new Request(method(), path(), query, encoding, chosen, new BytesBody(body.value())));
                }
                return new Success<>(new Request(method(), path(), query, encoding, chosen, new JsonBody(encoded)));
            } catch (CodecMissing missing) { return missing.failure(identity, "input"); }
            catch (ValueRejection rejected) { return rejected("input", rejected); }
            catch (ClassCastException rejected) { return failed("input", "type", rejected); }
        }

        public Result<Object> decodeOutput(String contentType, byte[] bytes) {
            return decodeOutputInternal(contentType, bytes, null);
        }

        public <T> Result<T> decodeOutput(String contentType, byte[] bytes, WireValueDecoder<T> decoder) {
            return decodeOutputInternal(contentType, bytes, Objects.requireNonNull(decoder, "decoder"));
        }

        @SuppressWarnings("unchecked")
        private <T> Result<T> decodeOutputInternal(String contentType, byte[] bytes, WireValueDecoder<T> decoder) {
            if (!(kind instanceof OperationDecl decl)) {
                return responseShapeFailure("output", List.of(), "subscription_output",
                        new ResponseShape(identity, "schema", new DecodeCause.UnexpectedBody(bytes.length)), null, null);
            }
            Adapter.Body body = decl.operation().output();
            Adapter.ValueCodec valueCodec;
            try {
                valueCodec = codec(body.typeId());
            } catch (CodecMissing missing) {
                return new Failure<>(identity, "output", List.of(),
                        missing.lookup instanceof Adapter.NonCodec ? "NonCodec" : "UnknownType",
                        null, missing, missing.lookup,
                        new ResponseShape(identity, "schema", new DecodeCause.CodecUnavailable(missing.lookup)));
            }
            String outputKind = valueCodec.descriptor().kind();
            if (outputKind.equals("Unit")) {
                if (bytes.length != 0) {
                    return responseShapeFailure("output", List.of(), "unexpected_body",
                            new ResponseShape(identity, "schema", new DecodeCause.UnexpectedBody(bytes.length)), null, null);
                }
                if (decoder != null) {
                    return responseShapeFailure("output", List.of(), "expected_json",
                            new ResponseShape(identity, "schema", new DecodeCause.UnexpectedBody(0)), null, null);
                }
                return new Success<>((T) Unit.VALUE);
            }
            if (outputKind.equals("RawBody")) {
                String expected = body.encoding().orElse("");
                if (contentType == null || !mimeMatches(expected, contentType)) {
                    return responseShapeFailure("output", List.of(), "content_type",
                            new ResponseShape(identity, "content_type", new DecodeCause.ContentTypeMismatch(expected, contentType)), null, null);
                }
                if (decoder != null) {
                    return responseShapeFailure("output", List.of(), "expected_json",
                            new ResponseShape(identity, "schema", new DecodeCause.UnexpectedBody(bytes.length)), null, null);
                }
                return new Success<>((T) new Bytes(bytes));
            }
            if (body.encoding().filter("application/json"::equals).isEmpty()) {
                return responseShapeFailure("output", List.of(), "encoding",
                        new ResponseShape(identity, "schema", new DecodeCause.UnexpectedBody(bytes.length)), null, null);
            }
            if (contentType == null || !jsonContentTypeMatches(contentType)) {
                return responseShapeFailure("output", List.of(), "content_type",
                        new ResponseShape(identity, "content_type", new DecodeCause.ContentTypeMismatch("application/json", contentType)), null, null);
            }
            String text;
            try {
                text = utf8(bytes);
            } catch (CharacterCodingException rejected) {
                return responseShapeFailure("output", List.of(), "utf8",
                        new ResponseShape(identity, "utf8", new DecodeCause.InvalidUtf8(rejected)), null, rejected);
            }
            WireValue wireValue;
            try {
                wireValue = Json.parse(text);
            } catch (IOException rejected) {
                return responseShapeFailure("output", List.of(), "syntax",
                        new ResponseShape(identity, "syntax", new DecodeCause.JsonSyntax(rejected)), null, rejected);
            } catch (necoherence.semantic.WireFailure.WireException rejected) {
                return responseShapeFailure("output", List.of(), "syntax",
                        new ResponseShape(identity, "syntax", new DecodeCause.WireProtocolFailure(rejected)), null, rejected);
            }
            try {
                if (decoder != null) {
                    return new Success<>(decoder.decode(Adapter.LEXICON_RUNTIME, wireValue));
                }
                Adapter.LEXICON_RUNTIME.validateValue(body.typeId(), wireValue);
                return new Success<>((T) wireValue);
            } catch (ValueRejection rejected) {
                return responseShapeFailure("output", ValuePath.components(rejected.path()),
                        SemanticValues.valueConditionTag(rejected.condition()),
                        new ResponseShape(identity, "schema", new DecodeCause.SchemaRejection(rejected)), rejected, rejected);
            } catch (necoherence.semantic.WireFailure.WireException rejected) {
                return responseShapeFailure("output", List.of(), "syntax",
                        new ResponseShape(identity, "syntax", new DecodeCause.WireProtocolFailure(rejected)), null, rejected);
            }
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
        private <T> Failure<T> responseShapeFailure(
                String phase,
                List<String> path,
                String condition,
                ResponseShape shape,
                ValueRejection generatedFailure,
                Throwable cause) {
            return new Failure<>(identity, phase, path, condition, generatedFailure, cause, null, shape);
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
            subscription().ifPresent(body -> phases.add("message"));
            if (!declaredErrors().isEmpty()) phases.add("errors");
            String outputIdentity = switch (kind) {
                case SubscriptionDecl sub -> sub.subscription().message().typeId();
                case OperationDecl ignored -> valueOutput.map(Adapter.Body::typeId).orElse(null);
            };
            String effect = switch (kind) {
                case SubscriptionDecl ignored -> "S-FRAME";
                case OperationDecl decl -> decl.operation().kind().equals("query")
                        ? output().flatMap(Adapter.Body::encoding).orElse("").equals("application/json") ? "Q-JSON" : "Q-BINARY"
                        : input().flatMap(Adapter.Body::encoding).filter(encoding -> !encoding.equals("application/json")).isPresent() ? "P-BINARY" : "P-JSON";
            };
            return new OperationValue(identity, Adapter.string(Adapter.field(source(), "source"), "revision"), effect,
                    provenance, inputs, outputIdentity, phases, authBasis().status());
        }
    }

    private static boolean unit(String typeId) {
        return Adapter.type_descriptor(typeId).map(descriptor -> descriptor.kind().equals("Unit")).orElse(false);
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
        if (encoding == null || contentType == null) return false;
        String[] expected = encoding.toLowerCase(java.util.Locale.ROOT).split("/", -1);
        String[] actual = contentType.split(";", 2)[0].trim().toLowerCase(java.util.Locale.ROOT).split("/", -1);
        return expected.length == 2 && actual.length == 2 && !actual[0].isEmpty() && !actual[1].isEmpty()
                && !actual[0].contains("*") && !actual[1].contains("*")
                && (expected[0].equals("*") || expected[0].equals(actual[0]))
                && (expected[1].equals("*") || expected[1].equals(actual[1]));
    }
    private static boolean jsonContentTypeMatches(String contentType) {
        if (contentType == null) return false;
        String[] parts = contentType.split(";", -1);
        if (parts.length == 0 || !parts[0].trim().equalsIgnoreCase("application/json")) {
            return false;
        }
        for (int i = 1; i < parts.length; i++) {
            String param = parts[i].trim();
            if (param.isEmpty()) continue;
            int eq = param.indexOf('=');
            if (eq >= 0) {
                String name = param.substring(0, eq).trim();
                if (name.equalsIgnoreCase("charset")) {
                    String val = param.substring(eq + 1).trim();
                    if (val.length() >= 2 && val.startsWith("\"") && val.endsWith("\"")) {
                        val = val.substring(1, val.length() - 1);
                    }
                    if (!val.equalsIgnoreCase("utf-8")) {
                        return false;
                    }
                }
            } else if (param.equalsIgnoreCase("charset")) {
                return false;
            }
        }
        return true;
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
