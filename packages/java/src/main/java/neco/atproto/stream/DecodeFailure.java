package neco.atproto.stream;

import java.util.List;

public record DecodeFailure<T>(String operation, String phase, String condition, Integer offset,
                               List<SourceEvidence> sourceEvidence) implements DecodeResult<T> {
    public DecodeFailure {
        sourceEvidence = List.copyOf(sourceEvidence);
    }

    public record SourceEvidence(String repository, String revision, String path, int firstLine, int lastLine) {}

    public <U> DecodeFailure<U> propagate() {
        return new DecodeFailure<>(operation, phase, condition, offset, sourceEvidence);
    }
}
