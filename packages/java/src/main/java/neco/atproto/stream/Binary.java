package neco.atproto.stream;

import java.util.List;

final class Binary {
    static final String CAR_OPERATION = "com.atproto.sync.getRepo";
    static final String STREAM_OPERATION = "com.atproto.sync.subscribeRepos";
    static final String CAR_SOURCE = "specs/transport/car/carv1/index.md";
    static final String CBOR_SOURCE = "specs/codecs/dag-cbor/spec.md";
    static final String DRISL_SOURCE = "drisl.md";
    static final String STREAM_SOURCE = "src/app/[locale]/specs/event-stream/en.mdx";

    static <T> DecodeFailure<T> failure(String operation, String phase, String condition, Integer offset) {
        DecodeFailure.SourceEvidence evidence = switch (condition) {
            case "truncated_varint" -> evidence(CAR_SOURCE, 56, 56);
            case "truncated_header" -> evidence(CAR_SOURCE, 66, 66);
            case "truncated_section" -> evidence(CAR_SOURCE, 84, 92);
            case "truncated_cid" -> evidence(CAR_SOURCE, 96, 116);
            case "invalid_cid_version" -> evidence(CAR_SOURCE, 96, 108);
            case "invalid_cid" -> evidence(CBOR_SOURCE, 35, 39);
            case "invalid_header" -> evidence(CAR_SOURCE, 66, 73);
            case "invalid_version" -> evidence(CAR_SOURCE, 77, 77);
            case "invalid_roots" -> evidence(CAR_SOURCE, 71, 78);
            case "max_bytes", "max_blocks", "max_block_bytes" ->
                    evidence("src/app/[locale]/specs/repository/en.mdx", 161, 167);
            case "truncated_cbor", "indefinite_length" -> evidence(CBOR_SOURCE, 60, 60);
            case "non_minimal" -> evidence(CBOR_SOURCE, 53, 56);
            case "invalid_map_key" -> evidence(CBOR_SOURCE, 43, 43);
            case "map_key_order" -> evidence(CBOR_SOURCE, 57, 59);
            case "duplicate_map_key" -> evidence(CBOR_SOURCE, 47, 47);
            case "invalid_tag" -> evidence(CBOR_SOURCE, 51, 56);
            case "invalid_utf8" -> evidence("src/app/[locale]/specs/data-model/en.mdx", 36, 36);
            case "invalid_simple" -> evidence(CBOR_SOURCE, 61, 63);
            case "invalid_float_width" -> evidence(CBOR_SOURCE, 64, 64);
            case "non_finite_float" -> evidence(CBOR_SOURCE, 65, 65);
            case "invalid_cbor_argument" -> evidence(CBOR_SOURCE, 21, 23);
            case "negative_zero" -> evidence(DRISL_SOURCE, 20, 20);
            case "trailing_bytes" -> evidence(CBOR_SOURCE, 66, 66);
            case "integer_range" -> evidence("src/app/[locale]/specs/data-model/en.mdx", 35, 46);
            case "float_not_allowed" -> evidence("src/app/[locale]/specs/data-model/en.mdx", 37, 66);
            case "cid_profile" -> evidence("src/app/[locale]/specs/data-model/en.mdx", 134, 145);
            case "invalid_frame_header" -> evidence(STREAM_SOURCE, 52, 57);
            case "missing_type" -> evidence(STREAM_SOURCE, 57, 57);
            case "invalid_payload" -> evidence(STREAM_SOURCE, 61, 68);
            case "invalid_error" -> evidence(STREAM_SOURCE, 61, 64);
            default -> evidence(CBOR_SOURCE, 49, 66);
        };
        return new DecodeFailure<>(operation, phase, condition, offset, List.of(evidence));
    }

    private static DecodeFailure.SourceEvidence evidence(String path, int firstLine, int lastLine) {
        String repository;
        String revision;
        if (path.startsWith("src/app/")) {
            repository = "bluesky-social/atproto-website";
            revision = "ad5b0c7e299ac5f749f656d02f5a3e66895e6e15";
        } else if (path.equals(DRISL_SOURCE)) {
            repository = "dasl.ing/dasl.ing";
            revision = "74f3673af6fcee7610a23c6741523ca5a467a958";
        } else {
            repository = "ipld/ipld";
            revision = "ed4042af4548aa925fa2831a4cf608029a6f8673";
        }
        return new DecodeFailure.SourceEvidence(repository, revision, path, firstLine, lastLine);
    }

    static final class Cursor {
        final byte[] bytes;
        final int end;
        final String operation;
        final String phase;
        int position;
        DecodeFailure<?> failure;

        Cursor(byte[] bytes, int start, int end, String operation, String phase) {
            this.bytes = bytes;
            this.position = start;
            this.end = end;
            this.operation = operation;
            this.phase = phase;
        }

        void fail(String condition, int offset) {
            if (failure == null) failure = Binary.failure(operation, phase, condition, offset);
        }

        long varint() {
            long value = 0;
            int start = position;
            int shift = 0;
            boolean overflow = false;
            while (position < end) {
                int octet = bytes[position++] & 255;
                if (shift >= 63) {
                    if ((octet & 127) != 0) overflow = true;
                } else value |= (long) (octet & 127) << shift;
                if ((octet & 128) == 0) return overflow ? Long.MAX_VALUE : value;
                if (shift < 63) shift += 7;
            }
            fail("truncated_varint", start);
            return 0;
        }

        ByteString cid() {
            int start = position;
            if (end - position >= 2 && bytes[position] == 0x12 && bytes[position + 1] == 0x20) {
                if (end - position < 34) { fail("truncated_cid", start); return null; }
                position += 34;
            } else {
                long version = varint();
                if (failure != null) { failure = Binary.failure(operation, phase, "truncated_cid", start); return null; }
                if (version != 1) { fail("invalid_cid_version", start); return null; }
                varint();
                if (failure == null) varint();
                long length = failure == null ? varint() : 0;
                if (failure != null) {
                    failure = Binary.failure(operation, phase, "truncated_cid", start);
                    return null;
                }
                if (length < 0 || length > end - position) { fail("truncated_cid", start); return null; }
                position += (int) length;
            }
            return new ByteString(bytes, start, position - start);
        }
    }
}
