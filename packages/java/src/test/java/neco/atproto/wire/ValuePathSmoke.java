package neco.atproto.wire;

import java.util.List;
import neco.atproto.adapter.Adapter;
import neco.atproto.stream.Stream;
import necoherence.semantic.SemanticValues;
import necoherence.semantic.SemanticValues.*;

public final class ValuePathSmoke {
    public static void main(String[] args) throws Exception {
        String typeId = "com.atproto.repo.listRecords@/defs/main/parameters";
        String invalid = "{\"repo\":\"alice.example.com\",\"collection\":\"app.bsky.feed.post\",\"limit\":101}";
        Wire.Result<Object> result = Wire.decode(typeId, invalid);
        if (!(result instanceof Wire.Failure<?> failure)) throw new AssertionError("invalid limit must fail");
        if (!failure.path().equals(List.of("limit"))) throw new AssertionError(failure.path());
        if (failure.cause() != failure.generatedFailure()) throw new AssertionError("typed original cause required");
        String outputTypeId = Adapter.operation("com.atproto.repo.listRecords").orElseThrow().output().typeId();
        Wire.Result<Object> indexedResult = Wire.decode(outputTypeId, "{\"records\":[false]}");
        if (!(indexedResult instanceof Wire.Failure<?> indexedFailure)) throw new AssertionError("invalid array element must fail");
        if (!indexedFailure.path().equals(List.of("records", "0"))) throw new AssertionError(indexedFailure.path());
        if (indexedFailure.cause() != indexedFailure.generatedFailure()) throw new AssertionError("typed array cause required");
        WireValue index = indexedFailure.generatedFailure().path().get(1);
        if (!((StringValue) ((ObjectValue) index).get("tag")).value().equals("Index")) throw new AssertionError(index);
        if (!((StringValue) ((ObjectValue) index).get("value")).value().equals("0")) throw new AssertionError(index);
        List<WireValue> path = List.of(
            Json.parse("{\"tag\":\"Field\",\"value\":\"a/b~\"}"),
            Json.parse("{\"tag\":\"Variant\",\"value\":\"branch\"}"),
            index
        );
        ValueRejection retained = new ValueRejection(failure.generatedFailure().typeRef(), path, SimpleValueCondition.MISSING_REQUIRED, List.of(), new Absent<>());
        Stream.SchemaViolation projected = new Stream.SchemaViolation(ValuePath.components(path), SemanticValues.valueConditionTag(retained.condition()), retained);
        if (!projected.pointer().equals("/a~1b~0/0")) throw new AssertionError(projected.pointer());
        if (projected.generatedFailure() != retained || retained.path().size() != 3) throw new AssertionError("variant evidence required");
        System.out.println("java: real supplier array failure projected to /records/0; Field pointer escaped; Variant and original typed causes retained");
    }
}
