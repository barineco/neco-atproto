package neco.atproto.stream;

public sealed interface DecodeResult<T> permits DecodeResult.Success, DecodeFailure {
    record Success<T>(T value) implements DecodeResult<T> {}
}
