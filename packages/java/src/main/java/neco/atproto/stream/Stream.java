package neco.atproto.stream;

import java.math.BigInteger;
import java.util.ArrayDeque;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import neco.atproto.adapter.Adapter;
import neco.atproto.lexicon.Lexicon;
import neco.atproto.wire.ValuePath;
import necoherence.semantic.SemanticValues;
import necoherence.semantic.SemanticValues.ValueRejection;

public final class Stream {
    private Stream() {}
    private static final BigInteger ERROR_OP = BigInteger.valueOf(-1);

    public sealed interface Message permits Event, Error, Ignored {}
    public record Event(
            String variant,
            Drisl.ObjectValue value,
            String typeId,
            Lexicon.TypeComAtprotoSyncSubscribeReposDefsMainMessageSchema typedValue) implements Message {}
    public record Error(String error, String message) implements Message {}
    public record Ignored(BigInteger op, String t) implements Message {}
    public sealed interface MessageResult permits MessageSuccess, StructuralFailure, SchemaViolation, CodecUnavailable {}
    public record MessageSuccess(Message value) implements MessageResult {}
    public record StructuralFailure(DecodeFailure<?> failure) implements MessageResult {}
    public record CodecUnavailable(String typeId, Adapter.CodecLookup lookup) implements MessageResult {}
    public record SchemaViolation(List<String> path, String condition, ValueRejection generatedFailure) implements MessageResult {
        public SchemaViolation { path = List.copyOf(path); }
        public String pointer() {
            StringBuilder result = new StringBuilder();
            for (String step : path) result.append('/').append(step.replace("~", "~0").replace("/", "~1"));
            return result.toString();
        }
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
        Adapter.ValueCodec messageCodec = null;
        String typeId = null;
        if (!error) {
            if (!frame.op().equals(BigInteger.ONE) || frame.t() == null)
                return new MessageSuccess(new Ignored(frame.op(), frame.t()));
            Adapter.Subscription declaration = Adapter.subscription(Binary.STREAM_OPERATION).orElseThrow();
            typeId = declaration.message().typeId();
            Adapter.CodecLookup lookup = Adapter.codec(typeId);
            if (!(lookup instanceof Adapter.ValueCodec codec)) return new CodecUnavailable(typeId, lookup);
            messageCodec = codec;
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
            LinkedHashMap<String, Drisl.Value> tagged = new LinkedHashMap<>(payload.value());
            tagged.put("$type", new Drisl.StringValue(Binary.STREAM_OPERATION + frame.t()));
            try {
                Object decodedMessage = messageCodec.decode(Normalized.dataModelJson(new Drisl.ObjectValue(tagged)));
                if (!(decodedMessage instanceof Lexicon.TypeComAtprotoSyncSubscribeReposDefsMainMessageSchema typed))
                    return new StructuralFailure(failure("message", "invalid_payload", null));
                return new MessageSuccess(new Event(frame.t(), payload, typeId, typed));
            } catch (ValueRejection rejected) {
                return new SchemaViolation(ValuePath.components(rejected.path()), SemanticValues.valueConditionTag(rejected.condition()), rejected);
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

    private static <T> DecodeFailure<T> failure(String phase, String condition, Integer offset) {
        return Binary.failure(Binary.STREAM_OPERATION, phase, condition, offset);
    }
}
