package neco.atproto.stream;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public final class Drisl {
    private Drisl() {}

    public sealed interface Value permits NullValue, BooleanValue, IntegerValue, FloatValue,
            StringValue, BytesValue, LinkValue, ArrayValue, ObjectValue {}
    public enum NullValue implements Value { INSTANCE }
    public record BooleanValue(boolean value) implements Value {}
    public record IntegerValue(BigInteger value) implements Value {}
    public record FloatValue(double value) implements Value {}
    public record StringValue(String value) implements Value {}
    public record BytesValue(ByteString value) implements Value {}
    public record LinkValue(ByteString value) implements Value {}
    public record ArrayValue(List<Value> value) implements Value {
        public ArrayValue { value = List.copyOf(value); }
    }
    public record ObjectValue(Map<String, Value> value) implements Value {
        public ObjectValue { value = Collections.unmodifiableMap(new LinkedHashMap<>(value)); }
    }
    public record Decoded(Value value, int nextOffset) {}

    public static DecodeResult<Value> decode(byte[] bytes) {
        DecodeResult<Decoded> parsed = decodePrefix(bytes, 0, bytes.length,
                Binary.STREAM_OPERATION, "frame_payload", false);
        if (parsed instanceof DecodeFailure<?> failure) return failure.propagate();
        Decoded decoded = ((DecodeResult.Success<Decoded>) parsed).value();
        if (decoded.nextOffset() != bytes.length)
            return Binary.failure(Binary.STREAM_OPERATION, "frame_payload", "trailing_bytes", decoded.nextOffset());
        return new DecodeResult.Success<>(decoded.value());
    }

    static DecodeResult<Decoded> decodePrefix(byte[] bytes, int start, int end,
                                              String operation, String phase, boolean dagCbor) {
        Parser parser = new Parser(bytes, start, end, operation, phase, dagCbor);
        Value value = parser.parse();
        if (parser.failure != null) return parser.failure.propagate();
        return new DecodeResult.Success<>(new Decoded(value, parser.position));
    }

    private static final class Container {
        final boolean map;
        final int tagOffset;
        long remaining;
        final List<Value> list;
        final Map<String, Value> fields;
        String key;
        int keyStart;
        int previousKeyStart = -1;
        int previousKeyLength;
        Container(boolean map, long count) {
            this.map = map;
            tagOffset = -1;
            remaining = count;
            list = map ? null : new ArrayList<>();
            fields = map ? new LinkedHashMap<>() : null;
        }
        Container(int tagOffset) {
            this.tagOffset = tagOffset;
            map = false;
            remaining = 1;
            list = null;
            fields = null;
        }
        Value finish() { return map ? new ObjectValue(fields) : new ArrayValue(list); }
    }

    private static final class Parser {
        final byte[] bytes;
        final int end;
        final String operation;
        final String phase;
        final boolean dagCbor;
        int position;
        int contentStart;
        int contentLength;
        DecodeFailure<?> failure;
        final ArrayDeque<Container> containers = new ArrayDeque<>();

        Parser(byte[] bytes, int position, int end, String operation, String phase, boolean dagCbor) {
            this.bytes = bytes;
            this.position = position;
            this.end = end;
            this.operation = operation;
            this.phase = phase;
            this.dagCbor = dagCbor;
        }
        void fail(String condition, int offset) {
            failure = Binary.failure(operation, phase, condition, offset);
        }
        boolean available(int count, int offset) {
            if (count > end - position) { fail("truncated_cbor", offset); return false; }
            return true;
        }
        long argument(int minor, int start) {
            if (minor < 24) return minor;
            if (minor == 31) { fail("indefinite_length", start); return 0; }
            if (minor > 27) { fail("invalid_cbor_argument", start); return 0; }
            int count = 1 << (minor - 24);
            if (!available(count, start)) return 0;
            long value = 0;
            for (int i = 0; i < count; i++) value = (value << 8) | (bytes[position++] & 255L);
            if ((count == 1 && value < 24) || (count == 2 && value <= 255)
                    || (count == 4 && value <= 65535)
                    || (count == 8 && Long.compareUnsigned(value, 0xffffffffL) <= 0))
                fail("non_minimal", start);
            return value;
        }
        Value parse() {
            Value value = null;
            while (failure == null) {
                if (value == null) {
                    if (!available(1, position)) return null;
                    Container parent = containers.peek();
                    if (parent != null && parent.map && parent.key == null) parent.keyStart = position;
                    value = atom();
                    if (failure != null) return null;
                    if (value == null) continue;
                }
                if (containers.isEmpty()) return value;
                Container parent = containers.peek();
                if (parent.tagOffset >= 0) {
                    containers.pop();
                    value = link(value, parent.tagOffset);
                    if (failure != null) return null;
                    continue;
                }
                if (parent.map && parent.key == null) {
                    if (!(value instanceof StringValue string)) { fail("invalid_map_key", parent.keyStart); return null; }
                    String key = string.value();
                    if (parent.fields.containsKey(key)) { fail("duplicate_map_key", parent.keyStart); return null; }
                    int keyOffset = contentStart;
                    int keyLength = contentLength;
                    if (parent.previousKeyStart >= 0) {
                        int comparison = Integer.compare(keyLength, parent.previousKeyLength);
                        if (comparison == 0) {
                            for (int i = 0; i < keyLength && comparison == 0; i++)
                                comparison = Integer.compare(bytes[keyOffset + i] & 255, bytes[parent.previousKeyStart + i] & 255);
                        }
                        if (comparison <= 0) {
                            fail("map_key_order", parent.keyStart);
                            return null;
                        }
                    }
                    parent.previousKeyStart = keyOffset;
                    parent.previousKeyLength = keyLength;
                    parent.key = key;
                    value = null;
                    continue;
                }
                if (parent.map) {
                    parent.fields.put(parent.key, value);
                    parent.key = null;
                } else parent.list.add(value);
                parent.remaining--;
                if (parent.remaining == 0) {
                    containers.pop();
                    value = parent.finish();
                } else value = null;
            }
            return null;
        }
        Value link(Value value, int start) {
            if (!(value instanceof BytesValue encoded) || encoded.value().size() == 0 || encoded.value().unsignedByte(0) != 0) {
                fail("invalid_cid", start);
                return null;
            }
            ByteString bytes = encoded.value();
            Binary.Cursor cid = new Binary.Cursor(bytes.source(), bytes.offset() + 1,
                    bytes.offset() + bytes.size(), operation, phase);
            ByteString link = cid.cid();
            if (cid.failure != null) { fail(cid.failure.condition(), start); return null; }
            if (cid.position != cid.end) { fail("invalid_cid", start); return null; }
            return new LinkValue(link);
        }
        Value atom() {
            int start = position;
            int token = bytes[position++] & 255;
            int major = token >>> 5;
            int minor = token & 31;
            if (minor >= 28 && minor <= 30) { fail("invalid_cbor_argument", start); return null; }
            if (major == 7) {
                if (minor == 20 || minor == 21) return new BooleanValue(minor == 21);
                if (minor == 22) return NullValue.INSTANCE;
                if (minor != 27) { fail(minor == 25 || minor == 26 ? "invalid_float_width" : minor == 31 ? "indefinite_length" : "invalid_simple", start); return null; }
                if (!available(8, start)) return null;
                long bits = 0;
                for (int i = 0; i < 8; i++) bits = (bits << 8) | (bytes[position++] & 255L);
                double value = Double.longBitsToDouble(bits);
                if (!Double.isFinite(value)) { fail("non_finite_float", start); return null; }
                if (!dagCbor && bits == Long.MIN_VALUE) { fail("negative_zero", start); return null; }
                return new FloatValue(value);
            }
            long argument = argument(minor, start);
            if (failure != null) return null;
            if (major == 0 || major == 1) {
                BigInteger magnitude = BigInteger.valueOf(argument & Long.MAX_VALUE);
                if (argument < 0) magnitude = magnitude.setBit(63);
                return new IntegerValue(major == 0 ? magnitude : magnitude.negate().subtract(BigInteger.ONE));
            }
            if (major == 6) {
                if (argument != 42) { fail("invalid_tag", start); return null; }
                containers.push(new Container(start));
                return null;
            }
            if (major == 2 || major == 3) {
                if (argument < 0 || argument > end - position) { fail("truncated_cbor", start); return null; }
                int length = (int) argument;
                contentStart = position;
                contentLength = length;
                position += length;
                if (major == 2) return new BytesValue(new ByteString(bytes, contentStart, length));
                if (!utf8(contentStart, length)) { fail("invalid_utf8", start); return null; }
                return new StringValue(new String(bytes, contentStart, length, StandardCharsets.UTF_8));
            }
            if (major == 4 || major == 5) {
                if (argument == 0) return major == 4 ? new ArrayValue(List.of()) : new ObjectValue(Map.of());
                containers.push(new Container(major == 5, argument));
                return null;
            }
            fail("invalid_simple", start);
            return null;
        }
        boolean utf8(int start, int length) {
            int limit = start + length;
            for (int i = start; i < limit;) {
                int first = bytes[i++] & 255;
                if (first < 128) continue;
                int count;
                int minimum;
                int maximum;
                if (first >= 0xc2 && first <= 0xdf) { count = 1; minimum = 0x80; maximum = 0xbf; }
                else if (first >= 0xe0 && first <= 0xef) {
                    count = 2; minimum = first == 0xe0 ? 0xa0 : 0x80; maximum = first == 0xed ? 0x9f : 0xbf;
                } else if (first >= 0xf0 && first <= 0xf4) {
                    count = 3; minimum = first == 0xf0 ? 0x90 : 0x80; maximum = first == 0xf4 ? 0x8f : 0xbf;
                } else return false;
                if (limit - i < count) return false;
                int second = bytes[i++] & 255;
                if (second < minimum || second > maximum) return false;
                for (int j = 1; j < count; j++) {
                    int continuation = bytes[i++] & 255;
                    if (continuation < 0x80 || continuation > 0xbf) return false;
                }
            }
            return true;
        }
    }
}
