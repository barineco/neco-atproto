package neco.atproto.wire;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.cfg.JsonNodeFeature;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import necoherence.semantic.SemanticValues.*;

public final class Json {
    private Json() {}
    private static final ObjectMapper MAPPER = new ObjectMapper()
            .configure(JsonNodeFeature.STRIP_TRAILING_BIGDECIMAL_ZEROES, false)
            .enable(DeserializationFeature.USE_BIG_DECIMAL_FOR_FLOATS)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .enable(JsonParser.Feature.STRICT_DUPLICATE_DETECTION);

    public static WireValue parse(String text) throws IOException {
        JsonNode node = MAPPER.readTree(text);
        if (node == null || node.isMissingNode()) throw new IOException("JSON value required");
        return value(node);
    }

    private static WireValue value(JsonNode node) {
        if (node.isNull()) return new NullValue();
        if (node.isBoolean()) return new BooleanValue(node.booleanValue());
        if (node.isIntegralNumber()) return new IntegerValue(node.bigIntegerValue());
        if (node.isFloatingPointNumber()) return new DecimalValue(node.toString());
        if (node.isTextual()) return new StringValue(node.textValue());
        if (node.isArray()) {
            List<WireValue> items = new ArrayList<>(node.size());
            for (JsonNode item : node) items.add(value(item));
            return new ArrayValue(items);
        }
        List<Member> members = new ArrayList<>(node.size());
        Iterator<Map.Entry<String, JsonNode>> fields = node.fields();
        while (fields.hasNext()) {
            Map.Entry<String, JsonNode> field = fields.next();
            members.add(new Member(field.getKey(), value(field.getValue())));
        }
        return new ObjectValue(members);
    }
}
