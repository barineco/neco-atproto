// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

package neco.atproto.stream;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Objects;
import java.util.Set;
import neco.atproto.adapter.Adapter;
import neco.atproto.wire.Json;
import necoherence.semantic.SemanticValues;
import static necoherence.semantic.SemanticValues.*;

public final class CodecCarVectorSmoke {
    private static int checks;
    private static final CarLimits LIMITS = new CarLimits(Long.MAX_VALUE, Long.MAX_VALUE, Long.MAX_VALUE);

    public static void main(String[] args) throws Exception {
        if (args.length < 1) {
            throw new IllegalArgumentException("CAR fixture path argument required");
        }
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

        if (args.length > 1) {
            ObjectValue corpus = (ObjectValue) Json.parse(Files.readString(Path.of(args[1])));
            Set<String> variants = new HashSet<>();
            ObjectMapper parser = new ObjectMapper();
            for (WireValue item : ((ArrayValue) corpus.get("cases")).items()) {
                ObjectValue test = (ObjectValue) item;
                if (!((StringValue) test.get("function")).value().equals("decode_message")) continue;
                ObjectValue expected = (ObjectValue) test.get("expected");
                if (!((StringValue) expected.get("kind")).value().equals("message")) continue;
                Stream.Event event = (Stream.Event) success(
                        Stream.decodeMessage(success(Stream.decodeFrame(hex(((StringValue) test.get("bytes")).value())))));
                variants.add(event.variant());
                equal(event.typeId(), Adapter.subscription("com.atproto.sync.subscribeRepos").orElseThrow().message().typeId());
                WireValue wire = event.typedValue().wire(Adapter.LEXICON_RUNTIME);
                equal(((ObjectValue) wire).get("$type") instanceof StringValue, true);
                equal(parser.readTree(Normalized.toJson(new Stream.MessageSuccess(event))),
                        parser.readTree(SemanticValues.encodeWire(expected)));
            }
            equal(variants, Set.of("#commit", "#sync", "#identity", "#account", "#info"));
        }
        System.out.println("Java CAR vector smoke: " + checks + " checks passed");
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

    private static void failure(DecodeResult<?> result, String phase, String condition, Integer offset) {
        checks++;
        if (!(result instanceof DecodeFailure<?> failure)) {
            throw new AssertionError("Expected failure, got " + Normalized.toJson(result));
        }
        equal(failure.phase(), phase);
        equal(failure.condition(), condition);
        equal(failure.offset(), offset);
        equal(failure.sourceEvidence().isEmpty(), false);
        equal(failure.operation(), phase.startsWith("car_") || phase.equals("limits")
                ? "com.atproto.sync.getRepo" : "com.atproto.sync.subscribeRepos");
    }

    private static void equal(Object actual, Object expected) {
        checks++;
        if (!Objects.equals(actual, expected)) {
            throw new AssertionError("Expected " + expected + ", got " + actual);
        }
    }

    private static byte[] hex(String value) {
        return HexFormat.of().parseHex(value);
    }
}
