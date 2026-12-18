package neco.atproto.stream;

import java.math.BigInteger;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import neco.atproto.adapter.Adapter;
import neco.atproto.lexicon.Lexicon;
import neco.atproto.wire.ValuePath;
import necoherence.semantic.SemanticValues;
import necoherence.semantic.SemanticValues.ArrayValue;
import necoherence.semantic.SemanticValues.BooleanValue;
import necoherence.semantic.SemanticValues.DecimalValue;
import necoherence.semantic.SemanticValues.IntegerValue;
import necoherence.semantic.SemanticValues.Member;
import necoherence.semantic.SemanticValues.NullValue;
import necoherence.semantic.SemanticValues.ObjectValue;
import necoherence.semantic.SemanticValues.StringValue;
import necoherence.semantic.SemanticValues.ValueRejection;
import necoherence.semantic.SemanticValues.WireValue;

public final class Stream {
    private Stream() {}
    private static final BigInteger ERROR_OP = BigInteger.valueOf(-1);

    public sealed interface Message permits Event, Error, Ignored {}
    public record Event(
            String variant,
            String typeId,
            String originalType,
            Lexicon.TypeComAtprotoSyncSubscribeReposDefsMainMessageSchema typedValue) implements Message {}
    public record Error(String error, String message) implements Message {}
    public record Ignored(BigInteger op, String t) implements Message {}
    public sealed interface MessageResult permits MessageSuccess, StructuralFailure, SchemaViolation, CodecUnavailable {}
    public record MessageSuccess(Message value) implements MessageResult {}
    public record StructuralFailure(DecodeFailure<?> failure) implements MessageResult {}
    public record CodecUnavailable(String typeId, Adapter.CodecLookup lookup) implements MessageResult {}
    public record SchemaViolation(String operation, String typeId, List<String> path, String condition, ValueRejection generatedFailure) implements MessageResult {
        public SchemaViolation { path = List.copyOf(path); }
        public SchemaViolation(List<String> path, String condition, ValueRejection generatedFailure) {
            this(Binary.STREAM_OPERATION, "", path, condition, generatedFailure);
        }
        public String pointer() {
            StringBuilder result = new StringBuilder();
            for (String step : path) result.append('/').append(step.replace("~", "~0").replace("/", "~1"));
            return result.toString();
        }
    }

    public static BigInteger messageSeq(Lexicon.TypeComAtprotoSyncSubscribeReposDefsMainMessageSchema message) {
        return switch (message) {
            case Lexicon.TypeComAtprotoSyncSubscribeReposDefsMainMessageSchemaBranch0 account -> account.value().seq();
            case Lexicon.TypeComAtprotoSyncSubscribeReposDefsMainMessageSchemaBranch1 commit -> commit.value().seq();
            case Lexicon.TypeComAtprotoSyncSubscribeReposDefsMainMessageSchemaBranch2 identity -> identity.value().seq();
            case Lexicon.TypeComAtprotoSyncSubscribeReposDefsMainMessageSchemaBranch3 info -> null;
            case Lexicon.TypeComAtprotoSyncSubscribeReposDefsMainMessageSchemaBranch4 sync -> sync.value().seq();
            case Lexicon.TypeComAtprotoSyncSubscribeReposDefsMainMessageSchemaBranch5 other -> null;
        };
    }

    public static DecodeResult<RawStreamFrame> decodeFrame(byte[] bytes) {
        DecodeResult<Drisl.Decoded> result = Drisl.decodePrefix(bytes, 0, bytes.length,
                Binary.STREAM_OPERATION, "frame_header", false);
        if (result instanceof DecodeFailure<?> failure) return failure.propagate();
        Drisl.Decoded header = ((DecodeResult.Success<Drisl.Decoded>) result).value();
        if (!(header.value() instanceof Drisl.ObjectValue object)
                || !(object.value().get("op") instanceof Drisl.IntegerValue op))
            return failure("frame_header", "invalid_frame_header", null);
        Drisl.Value typeValue = object.value().get("t");
        if (typeValue != null && !(typeValue instanceof Drisl.StringValue))
            return failure("frame_header", "invalid_frame_header", null);
        String type = typeValue == null ? null : ((Drisl.StringValue) typeValue).value();
        if (op.value().equals(BigInteger.ONE) && type == null)
            return failure("frame_header", "missing_type", null);
        int payloadStart = header.nextOffset();
        DecodeResult<Drisl.Decoded> payloadResult = Drisl.decodePrefix(bytes, payloadStart, bytes.length,
                Binary.STREAM_OPERATION, "frame_payload", false);
        if (payloadResult instanceof DecodeFailure<?> failure) return failure.propagate();
        Drisl.Decoded payload = ((DecodeResult.Success<Drisl.Decoded>) payloadResult).value();
        if (payload.nextOffset() != bytes.length)
            return failure("frame_payload", "trailing_bytes", payload.nextOffset());
        return new DecodeResult.Success<>(new RawStreamFrame(op.value(), type,
                new ByteString(bytes, payloadStart, bytes.length - payloadStart)));
    }

    public static MessageResult decodeMessage(RawStreamFrame frame) {
        boolean error = frame.op().equals(ERROR_OP);
        String typeId = null;
        if (!error) {
            if (!frame.op().equals(BigInteger.ONE) || frame.t() == null)
                return new MessageSuccess(new Ignored(frame.op(), frame.t()));
            Adapter.Subscription declaration = Adapter.subscription(Binary.STREAM_OPERATION).orElseThrow();
            typeId = declaration.message().typeId();
            Adapter.CodecLookup lookup = Adapter.codec(typeId);
            if (!(lookup instanceof Adapter.ValueCodec codec)) return new CodecUnavailable(typeId, lookup);
            if (!codec.descriptor().wire_tags().contains(Binary.STREAM_OPERATION + frame.t()))
                return new MessageSuccess(new Ignored(frame.op(), frame.t()));
        }
        ByteString bytes = frame.payload();
        DecodeResult<Drisl.Decoded> parsed = Drisl.decodePrefix(bytes.source(), bytes.offset(), bytes.offset() + bytes.size(),
                Binary.STREAM_OPERATION, "message", false);
        if (parsed instanceof DecodeFailure<?> failed) {
            return new StructuralFailure(new DecodeFailure<>(failed.operation(), failed.phase(), failed.condition(),
                    failed.offset() == null ? null : failed.offset() - bytes.offset(), failed.sourceEvidence()));
        }
        Drisl.Decoded decoded = ((DecodeResult.Success<Drisl.Decoded>) parsed).value();
        if (decoded.nextOffset() != bytes.offset() + bytes.size())
            return new StructuralFailure(failure("message", "trailing_bytes", decoded.nextOffset() - bytes.offset()));
        DecodeFailure<Message> invalid = validateDataModel(decoded.value());
        if (invalid != null) return new StructuralFailure(invalid);
        if (!(decoded.value() instanceof Drisl.ObjectValue payload))
            return new StructuralFailure(failure("message", "invalid_payload", null));
        if (!error) {
            String originalType = null;
            boolean nonStringType = false;
            Drisl.Value rawType = payload.value().get("$type");
            if (rawType instanceof Drisl.StringValue typeStr) {
                originalType = typeStr.value();
            } else if (rawType != null) {
                nonStringType = true;
            }
            List<Member> members = new ArrayList<>(payload.value().size() + 1);
            if (!nonStringType) {
                members.add(new Member("$type", new StringValue(Binary.STREAM_OPERATION + frame.t())));
            }
            for (Map.Entry<String, Drisl.Value> entry : payload.value().entrySet()) {
                if (!nonStringType && entry.getKey().equals("$type")) {
                    continue;
                }
                members.add(new Member(entry.getKey(), toWireValue(entry.getValue())));
            }
            ObjectValue taggedWire = new ObjectValue(members);
            try {
                Lexicon.TypeComAtprotoSyncSubscribeReposDefsMainMessageSchema decodedMessage =
                        Lexicon.TypeComAtprotoSyncSubscribeReposDefsMainMessageSchema.fromWire(
                                Adapter.LEXICON_RUNTIME, taggedWire);
                Lexicon.TypeComAtprotoSyncSubscribeReposDefsMainMessageSchema verified = switch (decodedMessage) {
                    case Lexicon.TypeComAtprotoSyncSubscribeReposDefsMainMessageSchemaBranch0 account -> account;
                    case Lexicon.TypeComAtprotoSyncSubscribeReposDefsMainMessageSchemaBranch1 commit -> commit;
                    case Lexicon.TypeComAtprotoSyncSubscribeReposDefsMainMessageSchemaBranch2 identity -> identity;
                    case Lexicon.TypeComAtprotoSyncSubscribeReposDefsMainMessageSchemaBranch3 info -> info;
                    case Lexicon.TypeComAtprotoSyncSubscribeReposDefsMainMessageSchemaBranch4 sync -> sync;
                    case Lexicon.TypeComAtprotoSyncSubscribeReposDefsMainMessageSchemaBranch5 other -> other;
                };
                return new MessageSuccess(new Event(frame.t(), typeId, originalType, verified));
            } catch (ValueRejection rejected) {
                return new SchemaViolation(
                        Binary.STREAM_OPERATION,
                        typeId,
                        ValuePath.components(rejected.path()),
                        SemanticValues.valueConditionTag(rejected.condition()),
                        rejected);
            }
        }
        Drisl.Value errorValue = payload.value().get("error");
        Drisl.Value messageValue = payload.value().get("message");
        if (!(errorValue instanceof Drisl.StringValue errorName)
                || (messageValue != null && !(messageValue instanceof Drisl.StringValue)))
            return new StructuralFailure(failure("message", "invalid_error", null));
        return new MessageSuccess(new Error(errorName.value(),
                messageValue == null ? null : ((Drisl.StringValue) messageValue).value()));
    }

    private static DecodeFailure<Message> validateDataModel(Drisl.Value root) {
        ArrayDeque<Iterator<Drisl.Value>> pending = new ArrayDeque<>();
        Drisl.Value value = root;
        while (true) {
            if (value instanceof Drisl.FloatValue) return failure("message", "float_not_allowed", null);
            if (value instanceof Drisl.IntegerValue integer && integer.value().bitLength() > 63)
                return failure("message", "integer_range", null);
            if (value instanceof Drisl.LinkValue link) {
                ByteString cid = link.value();
                if (cid.size() != 36 || cid.unsignedByte(0) != 1
                        || (cid.unsignedByte(1) != 0x55 && cid.unsignedByte(1) != 0x71)
                        || cid.unsignedByte(2) != 0x12 || cid.unsignedByte(3) != 0x20)
                    return failure("message", "cid_profile", null);
            }
            if (value instanceof Drisl.ArrayValue array) pending.push(array.value().iterator());
            if (value instanceof Drisl.ObjectValue object) pending.push(object.value().values().iterator());
            while (!pending.isEmpty() && !pending.peek().hasNext()) pending.pop();
            if (pending.isEmpty()) return null;
            value = pending.peek().next();
        }
    }

    private static WireValue toWireValue(Drisl.Value value) {
        return switch (value) {
            case Drisl.NullValue ignored -> new NullValue();
            case Drisl.BooleanValue bool -> new BooleanValue(bool.value());
            case Drisl.IntegerValue integer -> new IntegerValue(integer.value());
            case Drisl.FloatValue floating -> new DecimalValue(Double.toString(floating.value()));
            case Drisl.StringValue string -> new StringValue(string.value());
            case Drisl.BytesValue bytes -> new ObjectValue(List.of(
                    new Member("$bytes", new StringValue(Normalized.encodeBytes(bytes.value())))));
            case Drisl.LinkValue link -> new ObjectValue(List.of(
                    new Member("$link", new StringValue(link.value().cidText()))));
            case Drisl.ArrayValue array -> {
                List<WireValue> items = new ArrayList<>(array.value().size());
                for (Drisl.Value item : array.value()) items.add(toWireValue(item));
                yield new ArrayValue(items);
            }
            case Drisl.ObjectValue object -> {
                List<Member> members = new ArrayList<>(object.value().size());
                for (Map.Entry<String, Drisl.Value> entry : object.value().entrySet()) {
                    members.add(new Member(entry.getKey(), toWireValue(entry.getValue())));
                }
                yield new ObjectValue(members);
            }
        };
    }

    private static <T> DecodeFailure<T> failure(String phase, String condition, Integer offset) {
        return Binary.failure(Binary.STREAM_OPERATION, phase, condition, offset);
    }
}
