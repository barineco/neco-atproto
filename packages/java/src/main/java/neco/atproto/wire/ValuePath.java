package neco.atproto.wire;

import java.util.ArrayList;
import java.util.List;
import necoherence.semantic.SemanticValues.*;

public final class ValuePath {
    private ValuePath() {}

    public static List<String> components(List<WireValue> path) {
        List<String> result = new ArrayList<>();
        for (WireValue step : path) {
            ObjectValue variant = (ObjectValue) step;
            String tag = ((StringValue) variant.get("tag")).value();
            if (tag.equals("Field")) result.add(((StringValue) variant.get("value")).value());
            else if (tag.equals("Index")) result.add(((StringValue) variant.get("value")).value());
        }
        return List.copyOf(result);
    }
}
