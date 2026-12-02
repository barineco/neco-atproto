package neco.atproto.stream;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;

public final class Car {
    private Car() {}

    public record Block(int offset, int length, ByteString cid, ByteString data) {}
    public record Archive(int version, List<ByteString> roots, List<Block> blocks) {
        public Archive {
            roots = List.copyOf(roots);
            blocks = List.copyOf(blocks);
        }
    }

    public static DecodeResult<Archive> decode(byte[] bytes, CarLimits limits) {
        if (bytes.length > limits.maxBytes()) return failure("limits", "max_bytes", null);
        Binary.Cursor prefix = new Binary.Cursor(bytes, 0, bytes.length, Binary.CAR_OPERATION, "car_header_varint");
        long headerLength = prefix.varint();
        if (prefix.failure != null) return prefix.failure.propagate();
        int headerStart = prefix.position;
        if (headerLength > bytes.length - headerStart) return failure("car_header", "truncated_header", headerStart);
        int headerEnd = headerStart + (int) headerLength;
        DecodeResult<Drisl.Decoded> headerResult = Drisl.decodePrefix(bytes, headerStart, headerEnd,
                Binary.CAR_OPERATION, "car_header", true);
        if (headerResult instanceof DecodeFailure<?> failed) return failed.propagate();
        Drisl.Decoded header = ((DecodeResult.Success<Drisl.Decoded>) headerResult).value();
        if (header.nextOffset() != headerEnd) return failure("car_header", "trailing_bytes", header.nextOffset());
        if (!(header.value() instanceof Drisl.ObjectValue object)
                || !object.value().containsKey("version") || !object.value().containsKey("roots"))
            return failure("car_header", "invalid_header", null);
        if (!(object.value().get("version") instanceof Drisl.IntegerValue version)
                || !version.value().equals(BigInteger.ONE)) return failure("car_header", "invalid_version", null);
        if (!(object.value().get("roots") instanceof Drisl.ArrayValue array) || array.value().isEmpty())
            return failure("car_header", "invalid_roots", null);
        List<ByteString> roots = new ArrayList<>();
        for (Drisl.Value root : array.value()) {
            if (!(root instanceof Drisl.LinkValue link)) return failure("car_header", "invalid_roots", null);
            roots.add(link.value());
        }
        List<Block> blocks = new ArrayList<>();
        int position = headerEnd;
        while (position < bytes.length) {
            int sectionStart = position;
            Binary.Cursor sectionPrefix = new Binary.Cursor(bytes, position, bytes.length,
                    Binary.CAR_OPERATION, "car_section_varint");
            long sectionLength = sectionPrefix.varint();
            if (sectionPrefix.failure != null) return sectionPrefix.failure.propagate();
            int cidStart = sectionPrefix.position;
            if (sectionLength > bytes.length - cidStart) return failure("car_section", "truncated_section", sectionStart);
            int sectionEnd = cidStart + (int) sectionLength;
            if (blocks.size() >= limits.maxBlocks()) return failure("limits", "max_blocks", null);
            Binary.Cursor cidCursor = new Binary.Cursor(bytes, cidStart, sectionEnd, Binary.CAR_OPERATION, "car_cid");
            ByteString cid = cidCursor.cid();
            if (cidCursor.failure != null) return cidCursor.failure.propagate();
            int dataLength = sectionEnd - cidCursor.position;
            if (dataLength > limits.maxBlockBytes()) return failure("limits", "max_block_bytes", null);
            blocks.add(new Block(sectionStart, sectionEnd - sectionStart, cid,
                    new ByteString(bytes, cidCursor.position, dataLength)));
            position = sectionEnd;
        }
        return new DecodeResult.Success<>(new Archive(1, roots, blocks));
    }

    private static <T> DecodeFailure<T> failure(String phase, String condition, Integer offset) {
        return Binary.failure(Binary.CAR_OPERATION, phase, condition, offset);
    }
}
