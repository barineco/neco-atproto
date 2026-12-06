package neco.atproto.stream;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Objects;
import java.util.HashSet;
import java.util.Set;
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
        byte[] fixture = Files.readAllBytes(Path.of(args[0]));
        byte[] original = fixture.clone();
        Car.Archive archive = success(Car.decode(fixture, LIMITS));
        equal(archive.version(), 1);
        equal(archive.roots().get(0).cidText(), "bafyreihyrpefhacm6kkp4ql6j6udakdit7g3dmkzfriqfykhjw6cad5lrm");
        equal(archive.roots().get(1).cidText(), "bafyreidj5idub6mapiupjwjsyyxhyhedxycv4vihfsicm2vt46o7morwlm");
        int[] offsets = {100, 192, 325, 366, 496, 537, 619, 660};
        int[] lengths = {92, 133, 41, 130, 41, 82, 41, 55};
        int[] dataLengths = {55, 97, 4, 94, 4, 47, 4, 18};
        equal(archive.blocks().size(), offsets.length);
        for (int i = 0; i < offsets.length; i++) {
            equal(archive.blocks().get(i).offset(), offsets[i]);
            equal(archive.blocks().get(i).length(), lengths[i]);
            equal(archive.blocks().get(i).data().size(), dataLengths[i]);
        }
        equal(archive.blocks().get(1).cid().cidText(), "QmNX6Tffavsya4xgBi2VJQnSuqy9GsxongxZZ9uZBqp16d");
        equal(archive.blocks().get(2).data().hex(), "63636363");
        equal(Arrays.equals(fixture, original), true);
        success(Car.decode(fixture, new CarLimits(fixture.length, 8, 97)));
        failure(Car.decode(fixture, new CarLimits(fixture.length - 1, 8, 97)), "limits", "max_bytes", null);
        failure(Car.decode(fixture, new CarLimits(fixture.length, 7, 97)), "limits", "max_blocks", null);
        failure(Car.decode(fixture, new CarLimits(fixture.length, 8, 96)), "limits", "max_block_bytes", null);
        failure(Car.decode(Arrays.copyOf(fixture, fixture.length - 1), LIMITS), "car_section", "truncated_section", 660);
        failure(Car.decode(hex("80"), LIMITS), "car_header_varint", "truncated_varint", 0);
        failure(Car.decode(hex("02a0"), LIMITS), "car_header", "truncated_header", 1);
        failure(Car.decode(hex("01a0"), LIMITS), "car_header", "invalid_header", null);
        byte[] hugeLength = new byte[21];
        Arrays.fill(hugeLength, (byte) 0xff);
        hugeLength[20] = 1;
        failure(Car.decode(hugeLength, LIMITS), "car_header", "truncated_header", hugeLength.length);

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
        Stream.SchemaViolation missingName = (Stream.SchemaViolation) Stream.decodeMessage(new RawStreamFrame(1, "#info", hex("a0")));
        equal(missingName.pointer(), "/name");
        equal(missingName.condition(), "MissingRequired");
        equal(missingName.generatedFailure().path(), java.util.List.of(Json.parse("{\"tag\":\"Field\",\"value\":\"name\"}")));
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
        success(Stream.decodeMessage(new RawStreamFrame(1, "#info", hex("a261783b7fffffffffffffff646e616d656454657374"))));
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
        if (args.length > 1) {
            ObjectValue corpus = (ObjectValue) Json.parse(Files.readString(Path.of(args[1])));
            Set<String> variants = new HashSet<>();
            com.fasterxml.jackson.databind.ObjectMapper parser = new com.fasterxml.jackson.databind.ObjectMapper();
            for (WireValue item : ((ArrayValue) corpus.get("cases")).items()) {
                ObjectValue test = (ObjectValue) item;
                if (!((StringValue) test.get("function")).value().equals("decode_message")) continue;
                ObjectValue expected = (ObjectValue) test.get("expected");
                if (!((StringValue) expected.get("kind")).value().equals("message")) continue;
                Stream.Event event = (Stream.Event) success(Stream.decodeMessage(success(Stream.decodeFrame(hex(((StringValue) test.get("bytes")).value())))));
                variants.add(event.variant());
                equal(event.typeId(), Adapter.subscription("com.atproto.sync.subscribeRepos").orElseThrow().message().typeId());
                Wire.Success<String> encoded = (Wire.Success<String>) Wire.encode(event.typeId(), event.typedValue());
                equal(encoded.value().contains("\"$type\""), true);
                equal(parser.readTree(Normalized.toJson(new Stream.MessageSuccess(event))), parser.readTree(SemanticValues.encodeWire(expected)));
            }
            equal(variants, Set.of("#commit", "#sync", "#identity", "#account", "#info"));
        }
        System.out.println("Java codec smoke: " + checks + " checks passed; CAR fixture, boundaries, strict DRISL, messages, normalization, deep nesting");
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
