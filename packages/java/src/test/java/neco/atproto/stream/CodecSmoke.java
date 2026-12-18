package neco.atproto.stream;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Objects;
import neco.atproto.adapter.Adapter;
import neco.atproto.lexicon.Lexicon;
import neco.atproto.wire.Json;
import neco.atproto.wire.Wire;
import necoherence.semantic.SemanticValues;
import static necoherence.semantic.SemanticValues.*;

public final class CodecSmoke {
    private static int checks;
    private static final CarLimits LIMITS = new CarLimits(Long.MAX_VALUE, Long.MAX_VALUE, Long.MAX_VALUE);
    private static final byte[] HEADER = hex("a261746723636f6d6d6974626f7001");

    public static void main(String[] args) throws Exception {
        byte[] identityRoot = hex("d82a450001550000");
        byte[] header = concat(hex("a265726f6f747381"), identityRoot, hex("6776657273696f6e01"));
        byte[] headerOnly = section(header);
        success(Car.decode(headerOnly, LIMITS));
        byte[] opaque = concat(headerOnly, section(hex("01550000ffff")));
        Car.Archive opaqueArchive = success(Car.decode(opaque, new CarLimits(opaque.length, 1, 2)));
        equal(opaqueArchive.blocks().get(0).data().hex(), "ffff");
        equal(Normalized.toJson(new DecodeResult.Success<>(opaqueArchive)),
                "{\"kind\":\"car\",\"version\":1,\"roots\":[\"01550000\"],\"blocks\":[{\"offset\":26,\"length\":7,\"cid\":\"01550000\",\"data\":\"ffff\"}]}");
        byte[] rootBoundary = header.clone();
        rootBoundary[10] = 0x44;
        failure(Car.decode(section(rootBoundary), LIMITS), "car_header", "truncated_cid", 9);
        failure(Car.decode(concat(headerOnly, hex("80")), LIMITS), "car_section_varint", "truncated_varint", headerOnly.length);
        failure(Car.decode(concat(headerOnly, hex("00")), LIMITS), "car_cid", "truncated_cid", headerOnly.length + 1);
        failure(Car.decode(concat(headerOnly, section(hex("02550000"))), LIMITS), "car_cid", "invalid_cid_version", headerOnly.length + 1);

        RawStreamFrame frame = success(Stream.decodeFrame(concat(HEADER, hex("a16373657101"))));
        equal(Normalized.toJson(new DecodeResult.Success<>(frame)),
                "{\"kind\":\"frame\",\"op\":1,\"t\":\"#commit\",\"payload\":\"a16373657101\"}");
        equal(Stream.decodeMessage(frame) instanceof Stream.SchemaViolation, true);
        Stream.MessageResult infoResult = Stream.decodeMessage(new RawStreamFrame(1, "#info", hex("a1646e616d656454657374")));
        equal(Normalized.toJson(infoResult),
                "{\"kind\":\"message\",\"variant\":\"#info\",\"value\":{\"name\":\"Test\"}}");
        Stream.Event infoEvent = (Stream.Event) success(infoResult);
        String infoName = switch (infoEvent.typedValue()) {
            case Lexicon.TypeComAtprotoSyncSubscribeReposDefsMainMessageSchemaBranch3 info -> info.value().name();
            case Lexicon.TypeComAtprotoSyncSubscribeReposDefsMainMessageSchemaBranch0 account -> throw new AssertionError(account);
            case Lexicon.TypeComAtprotoSyncSubscribeReposDefsMainMessageSchemaBranch1 commit -> throw new AssertionError(commit);
            case Lexicon.TypeComAtprotoSyncSubscribeReposDefsMainMessageSchemaBranch2 identity -> throw new AssertionError(identity);
            case Lexicon.TypeComAtprotoSyncSubscribeReposDefsMainMessageSchemaBranch4 sync -> throw new AssertionError(sync);
            case Lexicon.TypeComAtprotoSyncSubscribeReposDefsMainMessageSchemaBranch5 other -> throw new AssertionError(other);
        };
        equal(infoName, "Test");
        equal(Stream.messageSeq(infoEvent.typedValue()), null);
        String expectedMessageTypeId = Adapter.subscription("com.atproto.sync.subscribeRepos").orElseThrow().message().typeId();
        Stream.SchemaViolation missingName = (Stream.SchemaViolation) Stream.decodeMessage(new RawStreamFrame(1, "#info", hex("a0")));
        equal(missingName.operation(), "com.atproto.sync.subscribeRepos");
        equal(missingName.typeId(), expectedMessageTypeId);
        equal(missingName.pointer(), "/name");
        equal(missingName.condition(), "MissingRequired");
        equal(missingName.generatedFailure().path(), java.util.List.of(Json.parse("{\"tag\":\"Field\",\"value\":\"name\"}")));

        // Non-string $type rejected before rewrite at /$type
        for (byte[] badTypeCbor : new byte[][]{hex("182a"), hex("f6"), hex("f5"), hex("80"), hex("a0")}) {
            byte[] badPayload = cborMap(new String[]{"$type", "name"}, new byte[][]{badTypeCbor, cborText("OutdatedCursor")});
            Stream.MessageResult badTypeResult = Stream.decodeMessage(new RawStreamFrame(1, "#info", badPayload));
            equal(badTypeResult instanceof Stream.SchemaViolation, true);
            Stream.SchemaViolation badTypeViolation = (Stream.SchemaViolation) badTypeResult;
            equal(badTypeViolation.operation(), "com.atproto.sync.subscribeRepos");
            equal(badTypeViolation.typeId(), expectedMessageTypeId);
            equal(badTypeViolation.pointer(), "/$type");
        }

        // Original $type preserved when string and omitted when absent; seq extracted from typed value
        byte[] cidBytes = concat(hex("d82a58250001711220"), new byte[32]);
        byte[] commitWithoutType = cborMap(
                new String[]{"blobs", "blocks", "commit", "ops", "rebase", "repo", "rev", "seq", "since", "time", "tooBig"},
                new byte[][]{
                        hex("80"), hex("40"), cidBytes, hex("80"), hex("f4"),
                        cborText("did:plc:abc"), cborText("2222222222222"), hex("182a"), hex("f6"),
                        cborText("2026-10-04T00:00:00Z"), hex("f4")
                });
        Stream.Event commitEvent = (Stream.Event) success(Stream.decodeMessage(new RawStreamFrame(1, "#commit", commitWithoutType)));
        equal(commitEvent.originalType(), null);
        equal(Stream.messageSeq(commitEvent.typedValue()), BigInteger.valueOf(42));
        ObjectValue normalizedCommitObj = (ObjectValue) Json.parse(Normalized.toJson(new Stream.MessageSuccess(commitEvent)));
        equal(((ObjectValue) normalizedCommitObj.get("value")).get("$type"), null);
        equal(((IntegerValue) ((ObjectValue) normalizedCommitObj.get("value")).get("seq")).value(), BigInteger.valueOf(42));

        byte[] commitWithType = cborMap(
                new String[]{"$type", "blobs", "blocks", "commit", "ops", "rebase", "repo", "rev", "seq", "since", "time", "tooBig"},
                new byte[][]{
                        cborText("custom.commit#v1"), hex("80"), hex("40"), cidBytes, hex("80"), hex("f4"),
                        cborText("did:plc:abc"), cborText("2222222222222"), hex("182a"), hex("f6"),
                        cborText("2026-10-04T00:00:00Z"), hex("f4")
                });
        Stream.Event commitTaggedEvent = (Stream.Event) success(Stream.decodeMessage(new RawStreamFrame(1, "#commit", commitWithType)));
        equal(commitTaggedEvent.originalType(), "custom.commit#v1");
        equal(Stream.messageSeq(commitTaggedEvent.typedValue()), BigInteger.valueOf(42));
        ObjectValue normalizedTaggedObj = (ObjectValue) Json.parse(Normalized.toJson(new Stream.MessageSuccess(commitTaggedEvent)));
        equal(((StringValue) ((ObjectValue) normalizedTaggedObj.get("value")).get("$type")).value(), "custom.commit#v1");

        // All seq-bearing variants preserve seq via typed value
        byte[] identityPayload = cborMap(
                new String[]{"did", "seq", "time"},
                new byte[][]{cborText("did:plc:abc"), hex("1863"), cborText("2026-10-04T00:00:00Z")});
        Stream.Event identityEvent = (Stream.Event) success(Stream.decodeMessage(new RawStreamFrame(1, "#identity", identityPayload)));
        equal(Stream.messageSeq(identityEvent.typedValue()), BigInteger.valueOf(99));

        byte[] accountPayload = cborMap(
                new String[]{"active", "did", "seq", "time"},
                new byte[][]{hex("f5"), cborText("did:plc:abc"), hex("1864"), cborText("2026-10-04T00:00:00Z")});
        Stream.Event accountEvent = (Stream.Event) success(Stream.decodeMessage(new RawStreamFrame(1, "#account", accountPayload)));
        equal(Stream.messageSeq(accountEvent.typedValue()), BigInteger.valueOf(100));

        byte[] syncPayload = cborMap(
                new String[]{"blocks", "did", "rev", "seq", "time"},
                new byte[][]{hex("40"), cborText("did:plc:abc"), cborText("rev1"), hex("1865"), cborText("2026-10-04T00:00:00Z")});
        Stream.Event syncEvent = (Stream.Event) success(Stream.decodeMessage(new RawStreamFrame(1, "#sync", syncPayload)));
        equal(Stream.messageSeq(syncEvent.typedValue()), BigInteger.valueOf(101));

        equal(Normalized.toJson(Stream.decodeMessage(success(Stream.decodeFrame(hex("a1626f7020a1656572726f726653616d706c65"))))),
                "{\"kind\":\"error\",\"error\":\"Sample\",\"message\":null}");
        equal(Normalized.toJson(Stream.decodeMessage(success(Stream.decodeFrame(hex("a1626f7002fb3ff0000000000000"))))),
                "{\"kind\":\"ignored\",\"op\":2,\"t\":null}");
        equal(Normalized.toJson(Stream.decodeMessage(new RawStreamFrame(1, "#future", hex("ff")))),
                "{\"kind\":\"ignored\",\"op\":1,\"t\":\"#future\"}");
        failure(Stream.decodeFrame(hex("a1626f7001a0")), "frame_header", "missing_type", null);
        failure(Stream.decodeFrame(hex("a2617400626f7002a0")), "frame_header", "invalid_frame_header", null);
        failure(Stream.decodeFrame(hex("a1626f70f5a0")), "frame_header", "invalid_frame_header", null);
        failure(Stream.decodeFrame(hex("a1626f7002")), "frame_payload", "truncated_cbor", 5);
        failure(Stream.decodeFrame(hex("a1626f7002a0a0")), "frame_payload", "trailing_bytes", 6);
        failure(Stream.decodeMessage(new RawStreamFrame(1, "#commit", hex("a16178fb3ff0000000000000"))), "message", "float_not_allowed", null);
        failure(Stream.decodeMessage(new RawStreamFrame(1, "#commit", hex("a161781b8000000000000000"))), "message", "integer_range", null);
        failure(Stream.decodeMessage(new RawStreamFrame(1, "#commit", concat(hex("a16178"), identityRoot))), "message", "cid_profile", null);
        failure(Stream.decodeMessage(new RawStreamFrame(1, "#commit", hex("80"))), "message", "invalid_payload", null);
        failure(Stream.decodeMessage(new RawStreamFrame(-1, null, hex("a1656572726f7201"))), "message", "invalid_error", null);
        failure(Stream.decodeMessage(new RawStreamFrame(-1, null, hex("a2656572726f726158676d657373616765f6"))), "message", "invalid_error", null);
        byte[] blessedCid = concat(hex("d82a58250001711220"), new byte[32]);
        equal(Normalized.toJson(Stream.decodeMessage(new RawStreamFrame(1, "#info", concat(hex("a36162420102616c"), blessedCid, hex("646e616d656454657374"))))),
                "{\"kind\":\"message\",\"variant\":\"#info\",\"value\":{\"b\":{\"$bytes\":\"AQI\"},\"l\":{\"$link\":\"bafyreia" + "a".repeat(51) + "\"},\"name\":\"Test\"}}");
        Stream.Event maxEvent = (Stream.Event) success(Stream.decodeMessage(new RawStreamFrame(1, "#info", hex("a261781b7fffffffffffffff646e616d656454657374"))));
        ObjectValue maxNormalized = (ObjectValue) Json.parse(Normalized.toJson(new Stream.MessageSuccess(maxEvent)));
        equal(((IntegerValue) ((ObjectValue) maxNormalized.get("value")).get("x")).value(), BigInteger.valueOf(Long.MAX_VALUE));
        Stream.Event minEvent = (Stream.Event) success(Stream.decodeMessage(new RawStreamFrame(1, "#info", hex("a261783b7fffffffffffffff646e616d656454657374"))));
        ObjectValue minNormalized = (ObjectValue) Json.parse(Normalized.toJson(new Stream.MessageSuccess(minEvent)));
        equal(((IntegerValue) ((ObjectValue) minNormalized.get("value")).get("x")).value(), BigInteger.valueOf(Long.MIN_VALUE));
        failure(Stream.decodeMessage(new RawStreamFrame(1, "#info", hex("a161783b8000000000000000"))), "message", "integer_range", null);

        syntax("1801", "non_minimal", 0);
        syntax("9f", "indefinite_length", 0);
        syntax("ff", "indefinite_length", 0);
        syntax("f93c00", "invalid_float_width", 0);
        syntax("fb7ff0000000000000", "non_finite_float", 0);
        syntax("fb8000000000000000", "negative_zero", 0);
        syntax("a10101", "invalid_map_key", 1);
        syntax("a2616201616102", "map_key_order", 4);
        syntax("a2616101616102", "duplicate_map_key", 4);
        syntax("a3616101616202616103", "duplicate_map_key", 7);
        syntax("c000", "invalid_tag", 0);
        syntax("d82a4101", "invalid_cid", 0);
        syntax("62c080", "invalid_utf8", 0);
        syntax("f7", "invalid_simple", 0);
        syntax("1c", "invalid_cbor_argument", 0);
        syntax("fc", "invalid_cbor_argument", 0);
        syntax("81", "truncated_cbor", 1);
        syntax("a16161", "truncated_cbor", 3);
        syntax("1b0000", "truncated_cbor", 0);
        syntax("0102", "trailing_bytes", 1);
        equal(Normalized.toJson(Drisl.decode(hex("a1617882f56561220a5c62"))), "{\"x\":[true,\"a\\\"\\n\\\\b\"]}");
        byte[] deep = new byte[10001];
        Arrays.fill(deep, 0, deep.length - 1, (byte) 0x81);
        deep[deep.length - 1] = 1;
        Drisl.Value deepValue = success(Drisl.decode(deep));
        equal(Normalized.dataModelJson(deepValue).length(), 20001);
        equal(success(Stream.decodeMessage(new RawStreamFrame(2, null, concat(hex("a16178"), deep)))) instanceof Stream.Ignored, true);
        RawStreamFrame hugeOp = success(Stream.decodeFrame(hex("a1626f701bffffffffffffffffa0")));
        equal(hugeOp.op(), new BigInteger("18446744073709551615"));
        equal(success(Stream.decodeMessage(hugeOp)) instanceof Stream.Ignored, true);
        System.out.println("Java codec smoke: " + checks + " checks passed; boundaries, strict DRISL, messages, normalization, deep nesting");
    }

    private static byte[] cborText(String text) {
        byte[] utf8 = text.getBytes(StandardCharsets.UTF_8);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        if (utf8.length < 24) {
            out.write(0x60 + utf8.length);
        } else {
            out.write(0x78);
            out.write(utf8.length);
        }
        out.writeBytes(utf8);
        return out.toByteArray();
    }

    private static byte[] cborMap(String[] keys, byte[][] values) {
        Integer[] order = new Integer[keys.length];
        for (int i = 0; i < keys.length; i++) order[i] = i;
        Arrays.sort(order, (a, b) -> {
            byte[] ba = keys[a].getBytes(StandardCharsets.UTF_8);
            byte[] bb = keys[b].getBytes(StandardCharsets.UTF_8);
            int cmp = Integer.compare(ba.length, bb.length);
            return cmp != 0 ? cmp : Arrays.compareUnsigned(ba, bb);
        });
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(0xa0 + keys.length);
        for (int idx : order) {
            out.writeBytes(cborText(keys[idx]));
            out.writeBytes(values[idx]);
        }
        return out.toByteArray();
    }

    private static void syntax(String input, String condition, int offset) {
        failure(Drisl.decode(hex(input)), "frame_payload", condition, offset);
    }
    private static <T> T success(DecodeResult<T> result) {
        checks++;
        if (result instanceof DecodeResult.Success<T> value) return value.value();
        throw new AssertionError(Normalized.toJson(result));
    }
    private static Stream.Message success(Stream.MessageResult result) {
        checks++;
        if (result instanceof Stream.MessageSuccess value) return value.value();
        throw new AssertionError(Normalized.toJson(result));
    }
    private static void failure(Stream.MessageResult result, String phase, String condition, Integer offset) {
        if (!(result instanceof Stream.StructuralFailure rejected)) throw new AssertionError(Normalized.toJson(result));
        failure(rejected.failure(), phase, condition, offset);
    }
    private static void failure(DecodeResult<?> result, String phase, String condition, Integer offset) {
        checks++;
        if (!(result instanceof DecodeFailure<?> failure)) throw new AssertionError("Expected failure, got " + Normalized.toJson(result));
        equal(failure.phase(), phase);
        equal(failure.condition(), condition);
        equal(failure.offset(), offset);
        equal(failure.sourceEvidence().isEmpty(), false);
        equal(failure.operation(), phase.startsWith("car_") || phase.equals("limits")
                ? "com.atproto.sync.getRepo" : "com.atproto.sync.subscribeRepos");
    }
    private static void equal(Object actual, Object expected) {
        checks++;
        if (!Objects.equals(actual, expected)) throw new AssertionError("Expected " + expected + ", got " + actual);
    }
    private static byte[] hex(String value) { return HexFormat.of().parseHex(value); }
    private static byte[] concat(byte[]... values) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] value : values) out.writeBytes(value);
        return out.toByteArray();
    }
    private static byte[] section(byte[] bytes) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int length = bytes.length;
        while (length >= 128) { out.write((length & 127) | 128); length >>>= 7; }
        out.write(length);
        out.writeBytes(bytes);
        return out.toByteArray();
    }
}
