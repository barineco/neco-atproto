// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

package neco.atproto.stream;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import neco.atproto.adapter.Adapter;
import neco.atproto.lexicon.Lexicon;
import neco.atproto.wire.Json;
import necoherence.semantic.SemanticTypes;
import necoherence.semantic.SemanticValues;
import necoherence.semantic.SemanticValues.Bytes;
import necoherence.semantic.SemanticValues.BytesCodecCondition;
import necoherence.semantic.SemanticValues.BytesCodecFailure;
import necoherence.semantic.SemanticValues.Member;
import necoherence.semantic.SemanticValues.ObjectValue;
import necoherence.semantic.SemanticValues.StringValue;
import necoherence.semantic.SemanticValues.ValueRejection;
import necoherence.semantic.SemanticValues.WireValue;

public final class BytesEntriesTest {
    private static final String STANDARD_ALPHABET =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    private static int checks;

    private BytesEntriesTest() {}

    public static void main(String[] args) throws Exception {
        testDeterministicVectorsAndEntries();
        testRfc4648AndFiveConditionRejections();
        testLexiconAndNormalizationBoundaries();
        System.out.println("Java bytes entries test: " + checks + " checks passed");
    }

    private static void testDeterministicVectorsAndEntries() throws Exception {
        SemanticTypes.BytesPolicy policy = Normalized.ATPROTO_BYTES_POLICY;
        for (byte[] input : deterministicInputs()) {
            String expected = referenceStandardUnpaddedEncode(input);
            String encoded = SemanticValues.base64Encode(policy, input);
            equal(encoded, expected);
            require(!encoded.contains("="), "encoded output must not contain '='");
            require(isStandardAlphabetOnly(encoded), "encoded output must use standard alphabet only");
            byte[] decoded = SemanticValues.base64Decode(policy, encoded);
            require(Arrays.equals(decoded, input), "base64Decode roundtrip mismatch");

            String drislJson = Normalized.dataModelJson(new Drisl.BytesValue(new ByteString(input, 0, input.length)));
            equal(drislJson, "{\"$bytes\":\"" + expected + "\"}");

            byte[] syncFrame = buildSyncFrame(input);
            RawStreamFrame frame = switch (Stream.decodeFrame(syncFrame)) {
                case DecodeResult.Success<RawStreamFrame> ok -> ok.value();
                case DecodeFailure<RawStreamFrame> fail ->
                        throw new AssertionError("decodeFrame failed: " + Normalized.toJson(fail));
            };
            Stream.MessageResult msgResult = Stream.decodeMessage(frame);
            String normalizedJson = Normalized.toJson(msgResult);
            ObjectValue parsed = (ObjectValue) Json.parse(normalizedJson);
            ObjectValue blocksObj = (ObjectValue) ((ObjectValue) parsed.get("value")).get("blocks");
            equal(((StringValue) blocksObj.get("$bytes")).value(), expected);
        }

        byte[] bytes192 = new byte[192];
        Arrays.fill(bytes192, (byte) 0xab);
        String enc192 = SemanticValues.base64Encode(policy, bytes192);
        equal(enc192.length(), 256);
        require(Arrays.equals(SemanticValues.base64Decode(policy, enc192), bytes192), "192-byte roundtrip failed");

        byte[] bytes193 = new byte[193];
        Arrays.fill(bytes193, (byte) 0xab);
        String enc193 = SemanticValues.base64Encode(policy, bytes193);
        equal(enc193.length(), 258);
        String padded193 = enc193 + "==";
        equal(padded193.length(), 260);
        require(Arrays.equals(SemanticValues.base64Decode(policy, enc193), bytes193), "193-byte unpadded failed");
        require(Arrays.equals(SemanticValues.base64Decode(policy, padded193), bytes193), "193-byte padded failed");

        byte[] bytes256 = new byte[256];
        Arrays.fill(bytes256, (byte) 0xcd);
        String enc256 = SemanticValues.base64Encode(policy, bytes256);
        equal(enc256.length(), 342);
        require(Arrays.equals(SemanticValues.base64Decode(policy, enc256), bytes256), "256-byte roundtrip failed");
    }

    private static void testRfc4648AndFiveConditionRejections() {
        SemanticTypes.BytesPolicy policy = Normalized.ATPROTO_BYTES_POLICY;
        List<String[]> rfcVectors = List.of(
                new String[]{"", ""},
                new String[]{"f", "Zg=="},
                new String[]{"fo", "Zm8="},
                new String[]{"foo", "Zm9v"},
                new String[]{"foob", "Zm9vYg=="},
                new String[]{"fooba", "Zm9vYmE="},
                new String[]{"foobar", "Zm9vYmFy"});
        for (String[] pair : rfcVectors) {
            byte[] raw = pair[0].getBytes(StandardCharsets.US_ASCII);
            String padded = pair[1];
            String unpadded = stripTrailingEquals(padded);
            require(Arrays.equals(SemanticValues.base64Decode(policy, padded), raw), "RFC padded decode: " + padded);
            equal(SemanticValues.base64Encode(policy, raw), unpadded);
            require(Arrays.equals(SemanticValues.base64Decode(policy, unpadded), raw), "RFC unpadded decode: " + unpadded);
        }

        for (String accepted : List.of("AQ", "AQ==")) {
            require(Arrays.equals(SemanticValues.base64Decode(policy, accepted), new byte[]{0x01}),
                    "must accept: " + accepted);
        }

        record RejectionCase(String input, BytesCodecCondition expected) {}
        List<RejectionCase> rejectionCases = List.of(
                new RejectionCase("-_8=", new BytesCodecCondition.InvalidCharacter(0, '-')),
                new RejectionCase("AQ=", new BytesCodecCondition.PaddingCount(2, 1)),
                new RejectionCase("AQ===", new BytesCodecCondition.PaddingCount(2, 3)),
                new RejectionCase("AQ=ID", new BytesCodecCondition.PaddingPosition(2)),
                new RejectionCase("A", new BytesCodecCondition.InvalidLength()),
                new RejectionCase("AQIDB", new BytesCodecCondition.InvalidLength()),
                new RejectionCase("=", new BytesCodecCondition.PaddingCount(0, 1)),
                new RejectionCase("==", new BytesCodecCondition.PaddingCount(0, 2)),
                new RejectionCase("AR", new BytesCodecCondition.NonZeroPaddingBits(1)),
                new RejectionCase("AR==", new BytesCodecCondition.NonZeroPaddingBits(1)));

        for (RejectionCase testCase : rejectionCases) {
            BytesCodecCondition actual = expectCodecFailure(
                    () -> SemanticValues.base64Decode(policy, testCase.input()),
                    testCase.input());
            equal(actual, testCase.expected());

            WireValue wrapped = new ObjectValue(List.of(
                    new Member("$bytes", new StringValue(testCase.input()))));
            BytesCodecCondition normActual = expectCodecFailure(
                    () -> Normalized.normalizeBytesWire(wrapped),
                    "normalize:" + testCase.input());
            equal(normActual, testCase.expected());
        }
    }

    private static void testLexiconAndNormalizationBoundaries() throws Exception {
        Optional<SemanticTypes.BytesPolicy> profilePolicy =
                Adapter.LEXICON_RUNTIME.checked().valueContext().typed().profile().bytesPolicy();
        equal(profilePolicy, Optional.of(Normalized.ATPROTO_BYTES_POLICY));

        WireValue normalizedPadded = Normalized.normalizeBytesWire(
                new ObjectValue(List.of(new Member("$bytes", new StringValue("AQ==")))));
        equal(((StringValue) ((ObjectValue) normalizedPadded).get("$bytes")).value(), "AQ");

        ObjectValue syncWithPaddedBytes = new ObjectValue(List.of(
                new Member("$type", new StringValue("com.atproto.sync.subscribeRepos#sync")),
                new Member("blocks", new ObjectValue(List.of(new Member("$bytes", new StringValue("AQ=="))))),
                new Member("did", new StringValue("did:plc:ewvi7nxzyoun6zhxrhs64oiz")),
                new Member("rev", new StringValue("3jzfcijpj2z2a")),
                new Member("seq", new SemanticValues.IntegerValue(BigInteger.ONE)),
                new Member("time", new StringValue("2026-10-05T00:00:00.000Z"))));
        try {
            Lexicon.TypeComAtprotoSyncSubscribeReposDefsMainMessageSchema decodedPadded =
                    Lexicon.TypeComAtprotoSyncSubscribeReposDefsMainMessageSchema.fromWire(
                            Adapter.LEXICON_RUNTIME, syncWithPaddedBytes);
            String normalizedMsg = Normalized.toJson(new Stream.MessageSuccess(
                    new Stream.Event(
                            "#sync",
                            "com.atproto.sync.subscribeRepos#/defs/main/message/schema",
                            null,
                            decodedPadded)));
            ObjectValue parsedMsg = (ObjectValue) Json.parse(normalizedMsg);
            ObjectValue blocksObj = (ObjectValue) ((ObjectValue) parsedMsg.get("value")).get("blocks");
            equal(((StringValue) blocksObj.get("$bytes")).value(), "AQ");
        } catch (ValueRejection rejected) {
            throw new AssertionError("padded sync message must be accepted: " + rejected);
        }

        Adapter.ValueCodec syncCodec = (Adapter.ValueCodec) Adapter.codec(
                "com.atproto.sync.subscribeRepos#sync@/defs/sync");
        for (String invalid : List.of("AR", "AR==", "-_8=", "AQ=", "AQ=ID", "A", "=")) {
            String wire = "{\"blocks\":{\"$bytes\":\"" + invalid
                    + "\"},\"did\":\"did:plc:ewvi7nxzyoun6zhxrhs64oiz\",\"rev\":\"3jzfcijpj2z2a\",\"seq\":1,\"time\":\"2026-10-05T00:00:00.000Z\"}";
            boolean rejected = false;
            try {
                syncCodec.decode(wire);
            } catch (ValueRejection expected) {
                rejected = true;
            }
            require(rejected, "syncCodec.decode must reject: " + invalid);
        }

        try {
            Object decoded = syncCodec.decode(
                    "{\"blocks\":{\"$bytes\":\"AQI\"},\"did\":\"did:plc:ewvi7nxzyoun6zhxrhs64oiz\",\"rev\":\"3jzfcijpj2z2a\",\"seq\":1,\"time\":\"2026-10-05T00:00:00.000Z\"}");
            String encoded = syncCodec.encode(decoded);
            ObjectValue reencoded = (ObjectValue) Json.parse(encoded);
            equal(((StringValue) ((ObjectValue) reencoded.get("blocks")).get("$bytes")).value(), "AQI");

            var freshSync = Lexicon.TypeComAtprotoSyncSubscribeReposSyncDefsSync.of(
                    Adapter.LEXICON_RUNTIME,
                    new Bytes(new byte[]{0x01}),
                    "did:plc:ewvi7nxzyoun6zhxrhs64oiz",
                    "3jzfcijpj2z2a",
                    BigInteger.ONE,
                    "2026-10-05T00:00:00.000Z");
            ObjectValue freshWire = (ObjectValue) freshSync.wire(Adapter.LEXICON_RUNTIME);
            equal(((StringValue) ((ObjectValue) freshWire.get("blocks")).get("$bytes")).value(), "AQ");
        } catch (ValueRejection unexpected) {
            throw new AssertionError("valid sync roundtrip failed: " + unexpected);
        }
    }

    private static BytesCodecCondition expectCodecFailure(Runnable action, String label) {
        checks++;
        try {
            action.run();
        } catch (BytesCodecFailure failure) {
            return failure.condition();
        }
        throw new AssertionError("Expected BytesCodecFailure for " + label);
    }

    private static List<byte[]> deterministicInputs() {
        List<Integer> lengths = new ArrayList<>();
        for (int i = 0; i <= 64; i++) lengths.add(i);
        lengths.add(192);
        lengths.add(193);
        lengths.add(256);
        List<byte[]> cases = new ArrayList<>(lengths.size() * 3);
        for (int len : lengths) {
            byte[] zeros = new byte[len];
            byte[] ones = new byte[len];
            Arrays.fill(ones, (byte) 0xff);
            byte[] seq = new byte[len];
            for (int i = 0; i < len; i++) seq[i] = (byte) (i % 256);
            cases.add(zeros);
            cases.add(ones);
            cases.add(seq);
        }
        return cases;
    }

    private static String referenceStandardUnpaddedEncode(byte[] bytes) {
        StringBuilder out = new StringBuilder(((bytes.length + 2) / 3) * 4);
        for (int i = 0; i < bytes.length; i += 3) {
            int count = Math.min(3, bytes.length - i);
            int b0 = bytes[i] & 0xff;
            int b1 = count > 1 ? (bytes[i + 1] & 0xff) : 0;
            int b2 = count > 2 ? (bytes[i + 2] & 0xff) : 0;
            int acc = (b0 << 16) | (b1 << 8) | b2;
            int[] shifts = {18, 12, 6, 0};
            for (int j = 0; j < count + 1; j++) {
                out.append(STANDARD_ALPHABET.charAt((acc >>> shifts[j]) & 63));
            }
        }
        return out.toString();
    }

    private static boolean isStandardAlphabetOnly(String text) {
        for (int i = 0; i < text.length(); i++) {
            if (STANDARD_ALPHABET.indexOf(text.charAt(i)) < 0) return false;
        }
        return true;
    }

    private static String stripTrailingEquals(String text) {
        int end = text.length();
        while (end > 0 && text.charAt(end - 1) == '=') end--;
        return text.substring(0, end);
    }

    private static byte[] buildSyncFrame(byte[] blocks) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(0xa2);
        out.writeBytes(cborText("t"));
        out.writeBytes(cborText("#sync"));
        out.writeBytes(cborText("op"));
        out.write(0x01);

        out.write(0xa5);
        out.writeBytes(cborText("did"));
        out.writeBytes(cborText("did:plc:ewvi7nxzyoun6zhxrhs64oiz"));
        out.writeBytes(cborText("rev"));
        out.writeBytes(cborText("3jzfcijpj2z2a"));
        out.writeBytes(cborText("seq"));
        out.write(0x01);
        out.writeBytes(cborText("time"));
        out.writeBytes(cborText("2026-10-05T00:00:00.000Z"));
        out.writeBytes(cborText("blocks"));
        if (blocks.length <= 23) {
            out.write(0x40 + blocks.length);
        } else if (blocks.length <= 255) {
            out.write(0x58);
            out.write(blocks.length);
        } else {
            out.write(0x59);
            out.write((blocks.length >>> 8) & 0xff);
            out.write(blocks.length & 0xff);
        }
        out.writeBytes(blocks);
        return out.toByteArray();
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

    private static void equal(Object actual, Object expected) {
        checks++;
        if (!Objects.equals(actual, expected)) {
            throw new AssertionError("Expected " + expected + ", got " + actual);
        }
    }

    private static void require(boolean condition, String message) {
        checks++;
        if (!condition) {
            throw new AssertionError(message);
        }
    }
}
