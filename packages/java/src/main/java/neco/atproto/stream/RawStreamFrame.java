package neco.atproto.stream;

import java.math.BigInteger;

public record RawStreamFrame(BigInteger op, String t, ByteString payload) {
    public RawStreamFrame(BigInteger op, String t, byte[] payload) {
        this(op, t, new ByteString(payload, 0, payload.length));
    }
    public RawStreamFrame(long op, String t, byte[] payload) {
        this(BigInteger.valueOf(op), t, payload);
    }
}
