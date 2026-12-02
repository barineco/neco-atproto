package neco.atproto.stream;

import java.nio.ByteBuffer;
import java.util.HexFormat;

public final class ByteString {
    private final byte[] source;
    private final int offset;
    private final int length;

    ByteString(byte[] source, int offset, int length) {
        this.source = source;
        this.offset = offset;
        this.length = length;
    }

    public int size() { return length; }
    public int unsignedByte(int index) { return source[offset + index] & 255; }
    public ByteBuffer asReadOnlyBuffer() {
        return ByteBuffer.wrap(source, offset, length).slice().asReadOnlyBuffer();
    }
    byte[] source() { return source; }
    int offset() { return offset; }
    public String hex() { return HexFormat.of().formatHex(source, offset, offset + length); }
    public String base64() {
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        StringBuilder out = new StringBuilder((length * 4 + 2) / 3);
        int accumulator = 0;
        int bits = 0;
        for (int i = 0; i < length; i++) {
            accumulator = (accumulator << 8) | unsignedByte(i);
            bits += 8;
            while (bits >= 6) {
                bits -= 6;
                out.append(alphabet.charAt((accumulator >>> bits) & 63));
            }
        }
        if (bits > 0) out.append(alphabet.charAt((accumulator << (6 - bits)) & 63));
        return out.toString();
    }
    public String cidText() {
        if (length >= 2 && unsignedByte(0) == 0x12 && unsignedByte(1) == 0x20) {
            String alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
            java.math.BigInteger number = java.math.BigInteger.ZERO;
            for (int i = 0; i < length; i++) number = number.shiftLeft(8).add(java.math.BigInteger.valueOf(unsignedByte(i)));
            StringBuilder out = new StringBuilder();
            while (number.signum() > 0) {
                java.math.BigInteger[] digit = number.divideAndRemainder(java.math.BigInteger.valueOf(58));
                out.append(alphabet.charAt(digit[1].intValue()));
                number = digit[0];
            }
            return out.reverse().toString();
        }
        String alphabet = "abcdefghijklmnopqrstuvwxyz234567";
        StringBuilder out = new StringBuilder(1 + (length * 8 + 4) / 5).append('b');
        int accumulator = 0;
        int bits = 0;
        for (int i = 0; i < length; i++) {
            accumulator = (accumulator << 8) | unsignedByte(i);
            bits += 8;
            while (bits >= 5) {
                bits -= 5;
                out.append(alphabet.charAt((accumulator >>> bits) & 31));
            }
        }
        if (bits > 0) out.append(alphabet.charAt((accumulator << (5 - bits)) & 31));
        return out.toString();
    }
}
