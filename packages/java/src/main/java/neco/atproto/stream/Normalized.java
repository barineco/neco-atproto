package neco.atproto.stream;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import neco.atproto.adapter.Adapter;
import necoherence.semantic.SemanticTypes;
import necoherence.semantic.SemanticValues;
import necoherence.semantic.SemanticValues.ArrayValue;
import necoherence.semantic.SemanticValues.Member;
import necoherence.semantic.SemanticValues.ObjectValue;
import necoherence.semantic.SemanticValues.StringValue;
import necoherence.semantic.SemanticValues.ValueRejection;
import necoherence.semantic.SemanticValues.WireValue;

public final class Normalized {
    private Normalized() {}

    static final SemanticTypes.BytesPolicy ATPROTO_BYTES_POLICY = new SemanticTypes.BytesPolicy(
            new SemanticTypes.ProfileRef(
                    "atproto-data-model",
                    "1",
                    "fd9932c6520dec75975131d25ad0d5624c4f8979e035ee15eee9381008c95af2"),
            true,
            SemanticTypes.BytesAlphabet.STANDARD,
            true,
            Optional.of("binary"));

    static String encodeBytes(ByteString value) {
        return SemanticValues.base64Encode(
                ATPROTO_BYTES_POLICY,
                Arrays.copyOfRange(value.source(), value.offset(), value.offset() + value.size()));
    }

    public static String toJson(DecodeResult<?> result) {
        StringBuilder out = new StringBuilder();
        if (result instanceof DecodeFailure<?> failure) {
            out.append("{\"kind\":\"failure\",\"operation\":");
            text(out, failure.operation());
            out.append(",\"phase\":"); text(out, failure.phase());
            out.append(",\"condition\":"); text(out, failure.condition());
            out.append(",\"offset\":").append(failure.offset()).append('}');
            return out.toString();
        }
        return successJson(((DecodeResult.Success<?>) result).value());
    }

    public static String toJson(Stream.MessageResult result) {
        if (result instanceof Stream.StructuralFailure failure) return toJson(failure.failure());
        if (result instanceof Stream.CodecUnavailable rejected) {
            StringBuilder out = new StringBuilder("{\"kind\":\"failure\",\"phase\":\"message\",\"condition\":");
            text(out, rejected.lookup() instanceof neco.atproto.adapter.Adapter.NonCodec ? "NonCodec" : "UnknownType");
            out.append(",\"type_id\":");
            text(out, rejected.typeId());
            return out.append('}').toString();
        }
        if (result instanceof Stream.SchemaViolation rejected) {
            StringBuilder out = new StringBuilder("{\"kind\":\"failure\",\"operation\":");
            text(out, rejected.operation());
            out.append(",\"phase\":\"message\",\"condition\":\"schema_violation\",\"offset\":null,\"path\":");
            text(out, rejected.pointer());
            return out.append('}').toString();
        }
        return successJson(((Stream.MessageSuccess) result).value());
    }

    private static String successJson(Object value) {
        StringBuilder out = new StringBuilder();
        if (value instanceof Car.Archive car) {
            out.append("{\"kind\":\"car\",\"version\":").append(car.version()).append(",\"roots\":[");
            boolean separator = false;
            for (ByteString root : car.roots()) {
                if (separator) out.append(',');
                text(out, root.hex());
                separator = true;
            }
            out.append("],\"blocks\":[");
            separator = false;
            for (Car.Block block : car.blocks()) {
                if (separator) out.append(',');
                out.append("{\"offset\":").append(block.offset()).append(",\"length\":").append(block.length());
                out.append(",\"cid\":"); text(out, block.cid().hex());
                out.append(",\"data\":"); text(out, block.data().hex());
                out.append('}');
                separator = true;
            }
            out.append("]}");
        } else if (value instanceof RawStreamFrame frame) {
            out.append("{\"kind\":\"frame\",\"op\":").append(frame.op()).append(",\"t\":");
            text(out, frame.t());
            out.append(",\"payload\":"); text(out, frame.payload().hex());
            out.append('}');
        } else if (value instanceof Stream.Event event) {
            WireValue wireValue;
            try {
                wireValue = event.typedValue().wire(Adapter.LEXICON_RUNTIME);
            } catch (ValueRejection rejected) {
                throw new IllegalStateException("validated stream event failed wire conversion", rejected);
            }
            WireValue restored = normalizeBytesWire(restoreOriginalType(wireValue, event.originalType()));
            out.append("{\"kind\":\"message\",\"variant\":"); text(out, event.variant());
            out.append(",\"value\":").append(SemanticValues.encodeWire(restored));
            out.append('}');
        } else if (value instanceof Stream.Error error) {
            out.append("{\"kind\":\"error\",\"error\":"); text(out, error.error());
            out.append(",\"message\":"); text(out, error.message());
            out.append('}');
        } else if (value instanceof Stream.Ignored ignored) {
            out.append("{\"kind\":\"ignored\",\"op\":").append(ignored.op()).append(",\"t\":");
            text(out, ignored.t()); out.append('}');
        } else if (value instanceof Drisl.Value drisl) appendValue(out, drisl);
        else throw new IllegalArgumentException("Unsupported normalized value type");
        return out.toString();
    }

    private static WireValue restoreOriginalType(WireValue value, String originalType) {
        if (!(value instanceof ObjectValue object)) {
            return value;
        }
        List<Member> members = new ArrayList<>(object.members().size());
        if (originalType != null) {
            members.add(new Member("$type", new StringValue(originalType)));
        }
        for (Member member : object.members()) {
            if (!member.key().equals("$type")) {
                members.add(member);
            }
        }
        return new ObjectValue(members);
    }

    static WireValue normalizeBytesWire(WireValue value) {
        if (value instanceof ObjectValue object) {
            if (object.members().size() == 1
                    && object.members().getFirst().key().equals("$bytes")
                    && object.members().getFirst().value() instanceof StringValue encoded) {
                byte[] decoded = SemanticValues.base64Decode(ATPROTO_BYTES_POLICY, encoded.value());
                return new ObjectValue(List.of(new Member(
                        "$bytes",
                        new StringValue(SemanticValues.base64Encode(ATPROTO_BYTES_POLICY, decoded)))));
            }
            List<Member> members = new ArrayList<>(object.members().size());
            for (Member member : object.members()) {
                members.add(new Member(member.key(), normalizeBytesWire(member.value())));
            }
            return new ObjectValue(members);
        }
        if (value instanceof ArrayValue array) {
            List<WireValue> items = new ArrayList<>(array.items().size());
            for (WireValue item : array.items()) {
                items.add(normalizeBytesWire(item));
            }
            return new ArrayValue(items);
        }
        return value;
    }

    public static String dataModelJson(Drisl.Value value) {
        StringBuilder out = new StringBuilder();
        appendValue(out, value);
        return out.toString();
    }

    private static final class Container {
        final Iterator<?> iterator;
        final boolean object;
        boolean separator;
        Container(Iterator<?> iterator, boolean object) { this.iterator = iterator; this.object = object; }
    }

    private static void appendValue(StringBuilder out, Drisl.Value initial) {
        ArrayDeque<Container> containers = new ArrayDeque<>();
        Drisl.Value value = initial;
        while (true) {
            switch (value) {
                case Drisl.NullValue ignored -> out.append("null");
                case Drisl.BooleanValue bool -> out.append(bool.value());
                case Drisl.IntegerValue integer -> out.append(integer.value());
                case Drisl.FloatValue floating -> out.append(floating.value());
                case Drisl.StringValue string -> text(out, string.value());
                case Drisl.BytesValue bytes -> {
                    out.append("{\"$bytes\":"); text(out, encodeBytes(bytes.value())); out.append('}');
                }
                case Drisl.LinkValue link -> {
                    out.append("{\"$link\":"); text(out, link.value().cidText()); out.append('}');
                }
                case Drisl.ArrayValue array -> {
                    out.append('['); containers.push(new Container(array.value().iterator(), false));
                }
                case Drisl.ObjectValue object -> {
                    out.append('{'); containers.push(new Container(object.value().entrySet().iterator(), true));
                }
            }
            value = null;
            while (!containers.isEmpty()) {
                Container container = containers.peek();
                if (!container.iterator.hasNext()) {
                    out.append(container.object ? '}' : ']');
                    containers.pop();
                    continue;
                }
                if (container.separator) out.append(',');
                container.separator = true;
                Object next = container.iterator.next();
                if (container.object) {
                    Map.Entry<?, ?> entry = (Map.Entry<?, ?>) next;
                    text(out, (String) entry.getKey()); out.append(':');
                    value = (Drisl.Value) entry.getValue();
                } else value = (Drisl.Value) next;
                break;
            }
            if (value == null) return;
        }
    }

    private static void text(StringBuilder out, String value) {
        if (value == null) { out.append("null"); return; }
        out.append('"');
        for (int i = 0; i < value.length(); i++) {
            char character = value.charAt(i);
            switch (character) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\b' -> out.append("\\b");
                case '\f' -> out.append("\\f");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                default -> {
                    if (character < 0x20) {
                        out.append("\\u00").append(Character.forDigit(character >>> 4, 16))
                                .append(Character.forDigit(character & 15, 16));
                    } else out.append(character);
                }
            }
        }
        out.append('"');
    }
}
