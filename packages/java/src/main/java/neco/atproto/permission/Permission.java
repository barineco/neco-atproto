package neco.atproto.permission;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import neco.atproto.adapter.Adapter;
import static necoherence.semantic.SemanticValues.*;

public final class Permission {
    private Permission() {}

    public enum Status { Understood, Pending, Ignored, DeclaredData }
    public enum Authorization { Allowed, Denied, Unresolved }
    public enum Domain { PermissionSet, Granular, DeclaredData }
    public sealed interface IncludeContext permits Unavailable, Resolved {}
    public record Unavailable() implements IncludeContext {}
    public record Resolved(Optional<String> audience) implements IncludeContext {
        public Resolved { audience = java.util.Objects.requireNonNull(audience); }
    }
    public record Interpretation(Status status, WireValue reason, WireValue declaration, WireValue unknown,
                                 String resource, List<String> targets, List<String> actions,
                                 String audience, boolean inheritAudience) {
        public Interpretation { targets = List.copyOf(targets); actions = List.copyOf(actions); }
    }
    public record PermissionSet(String identity, List<Interpretation> permissions, WireValue document) {
        public PermissionSet { permissions = List.copyOf(permissions); }
    }
    public record Request(String resource, String collection, String action, String lxm, String audience) {}
    public sealed interface Admission permits Admitted, Rejected {}
    public record Admitted(PermissionSet value) implements Admission {}
    public record Rejected(String pointer, String condition, WireValue value) implements Admission {}
    private static final Set<String> ACTIONS = Set.of("create", "update", "delete");

    public static List<PermissionSet> generatedSets() {
        return Adapter.PERMISSION_SETS.stream().map(Permission::fromAdapter).toList();
    }

    public static PermissionSet fromAdapter(Adapter.PermissionSet set) {
        return new PermissionSet(set.identity(), set.permissions().stream().map(Permission::fromAdapter).toList(), new NullValue());
    }

    public static Interpretation fromAdapter(Adapter.PermissionInterpretation permission) {
        WireValue declaration = fromExactJson(permission.declaration());
        Interpretation fields = interpret(declaration);
        ObjectValue encodedUnknown = (ObjectValue) permission.unknown();
        WireValue unknown = new ObjectValue(encodedUnknown.members().stream()
                .map(member -> new Member(member.key(), fromExactJson(member.value()))).toList());
        Status status = switch (permission.status()) {
            case "understood" -> Status.Understood;
            case "pending" -> Status.Pending;
            case "ignored" -> Status.Ignored;
            case "declared-data" -> Status.DeclaredData;
            default -> throw new IllegalArgumentException("unknown permission interpretation status");
        };
        return new Interpretation(status, permission.reason(), declaration, unknown, fields.resource(),
                fields.targets(), fields.actions(), fields.audience(), fields.inheritAudience());
    }

    public static WireValue fromExactJson(WireValue encoded) {
        if (!(encoded instanceof ObjectValue object)) throw new IllegalArgumentException("ExactJson object required");
        String kind = text(object.get("kind"));
        if (kind == null) throw new IllegalArgumentException("ExactJson kind required");
        WireValue value = object.get("value");
        return switch (kind) {
            case "null" -> new NullValue();
            case "boolean" -> {
                if (!(value instanceof BooleanValue)) throw new IllegalArgumentException("ExactJson boolean required");
                yield value;
            }
            case "string" -> {
                if (!(value instanceof StringValue)) throw new IllegalArgumentException("ExactJson string required");
                yield value;
            }
            case "integer" -> {
                String number = text(value);
                if (number == null || !number.matches("0|-?[1-9][0-9]*"))
                    throw new IllegalArgumentException("ExactJson normalized integer required");
                yield new IntegerValue(new java.math.BigInteger(number));
            }
            case "decimal" -> {
                String number = text(value);
                if (number == null || !number.matches("-?(0|[1-9][0-9]*)(\\.[0-9]+([eE][+-]?[0-9]+)?|[eE][+-]?[0-9]+)"))
                    throw new IllegalArgumentException("ExactJson decimal required");
                yield new DecimalValue(number);
            }
            case "array" -> {
                if (!(value instanceof ArrayValue array)) throw new IllegalArgumentException("ExactJson array required");
                yield new ArrayValue(array.items().stream().map(Permission::fromExactJson).toList());
            }
            case "object" -> {
                if (!(value instanceof ArrayValue members)) throw new IllegalArgumentException("ExactJson members required");
                List<Member> decoded = new ArrayList<>();
                Set<String> keys = new HashSet<>();
                for (WireValue item : members.items()) {
                    if (!(item instanceof ObjectValue member) || text(member.get("key")) == null)
                        throw new IllegalArgumentException("ExactJson member required");
                    String key = text(member.get("key"));
                    if (!keys.add(key)) throw new IllegalArgumentException("ExactJson duplicate member");
                    decoded.add(new Member(key, fromExactJson(member.get("value"))));
                }
                yield new ObjectValue(decoded);
            }
            default -> throw new IllegalArgumentException("unknown ExactJson kind");
        };
    }

    public static Admission admit(WireValue document) {
        if (!(document instanceof ObjectValue object)) return new Rejected("", "object", document);
        if (!(object.get("lexicon") instanceof IntegerValue version) || !version.value().equals(java.math.BigInteger.ONE))
            return new Rejected("/lexicon", "version", object.get("lexicon"));
        String identity = text(object.get("id"));
        if (!nsid(identity)) return new Rejected("/id", "nsid", object.get("id"));
        Rejected metadata = metadata(object, "");
        if (metadata != null) return metadata;
        if (object.get("revision") != null && !(object.get("revision") instanceof IntegerValue))
            return new Rejected("/revision", "integer", object.get("revision"));
        if (!(object.get("defs") instanceof ObjectValue defs) || defs.members().isEmpty())
            return new Rejected("/defs", "nonempty_object", object.get("defs"));
        for (Member definition : defs.members()) {
            String name = definition.key();
            String pointer = "/defs/" + escape(name);
            if (name.isEmpty() || name.contains("#") || name.contains("@") || name.codePoints().anyMatch(Character::isWhitespace))
                return new Rejected(pointer, "InvalidIdentity", definition.value());
            if (!(definition.value() instanceof ObjectValue item))
                return new Rejected(pointer, "AttributeType", definition.value());
            String kind = text(item.get("type"));
            if (!name.equals("main") && Set.of("query", "procedure", "subscription", "record", "permission-set").contains(kind == null ? "" : kind))
                return new Rejected(pointer, "MainPlacement", item.get("type"));
            Rejected invalid = name.equals("main") ? metadata(item, pointer) : namedSchema(item, pointer, true);
            if (invalid != null) return invalid;
        }
        if (!(defs.get("main") instanceof ObjectValue main)) return new Rejected("/defs/main", "object", defs.get("main"));
        if (!"permission-set".equals(text(main.get("type")))) return new Rejected("/defs/main/type", "permission-set", main.get("type"));
        if (!(main.get("permissions") instanceof ArrayValue permissions))
            return new Rejected("/defs/main/permissions", "required_array", main.get("permissions"));
        List<Interpretation> interpreted = new ArrayList<>();
        for (int i = 0; i < permissions.items().size(); i++) {
            WireValue value = permissions.items().get(i);
            String base = "/defs/main/permissions/" + i;
            if (!(value instanceof ObjectValue permission)) return new Rejected(base, "object", value);
            if (!"permission".equals(text(permission.get("type")))) return new Rejected(base + "/type", "permission", permission.get("type"));
            String resource = text(permission.get("resource"));
            if (resource == null) return new Rejected(base + "/resource", "required_string", permission.get("resource"));
            Rejected invalid = metadata(permission, base);
            if (invalid != null) return invalid;
            for (String key : List.of("collection", "action", "lxm", "accept", "attr")) {
                if (permission.get(key) != null && strings(permission.get(key)) == null)
                    return new Rejected(base + "/" + key, "strings", permission.get(key));
            }
            if (permission.get("aud") != null && !(permission.get("aud") instanceof StringValue))
                return new Rejected(base + "/aud", "string", permission.get("aud"));
            if (permission.get("inheritAud") != null && !(permission.get("inheritAud") instanceof BooleanValue))
                return new Rejected(base + "/inheritAud", "boolean", permission.get("inheritAud"));
            if (resource.equals("repo") || resource.equals("rpc")) {
                String key = resource.equals("repo") ? "collection" : "lxm";
                List<String> targets = strings(permission.get(key));
                if (targets == null || targets.isEmpty()) return new Rejected(base + "/" + key, "nonempty_strings", permission.get(key));
                if (targets.stream().anyMatch(target -> !nsid(target))) return new Rejected(base + "/" + key, "nsid_without_wildcard", permission.get(key));
                if (resource.equals("repo") && new HashSet<>(targets).size() != targets.size())
                    return new Rejected(base + "/collection", "unique", permission.get(key));
                if (resource.equals("repo") && permission.get("action") != null) {
                    List<String> actions = strings(permission.get("action"));
                    if (actions == null || new HashSet<>(actions).size() != actions.size() || !ACTIONS.containsAll(actions))
                        return new Rejected(base + "/action", "unique_repo_actions", permission.get("action"));
                }
                if (resource.equals("rpc")) {
                    if (permission.get("inheritAud") != null && !(permission.get("inheritAud") instanceof BooleanValue))
                        return new Rejected(base + "/inheritAud", "boolean", permission.get("inheritAud"));
                    if (permission.get("aud") == null && !truth(permission.get("inheritAud")))
                        return new Rejected(base + "/aud", "aud_or_inheritAud_required", null);
                }
            }
            interpreted.add(interpret(permission));
        }
        return new Admitted(new PermissionSet(identity, interpreted, document));
    }

    public static Interpretation interpret(WireValue declaration) {
        return interpret(Domain.PermissionSet, declaration, new Unavailable());
    }

    public static Interpretation interpret(Domain domain, WireValue declaration, IncludeContext context) {
        if (domain == Domain.DeclaredData)
            return result(Status.DeclaredData, "outside_permission_grammar", declaration, new NullValue(), null, List.of(), List.of(), null, false);
        if (!(declaration instanceof ObjectValue object) || !"permission".equals(text(object.get("type"))))
            return result(Status.Ignored, "invalid_permission", declaration, new NullValue(), null, List.of(), List.of(), null, false);
        String resource = text(object.get("resource"));
        if (!"repo".equals(resource) && !"rpc".equals(resource))
            return result(Status.Ignored, "unsupported_resource", declaration, declaration, resource, List.of(), List.of(), null, false);
        if (object.get("description") != null && !(object.get("description") instanceof StringValue))
            return new Interpretation(Status.Ignored,
                    new ObjectValue(List.of(new Member("reason", new StringValue("invalid")),
                            new Member("detail", new StringValue("description must be a string")))),
                    declaration, new NullValue(), resource, List.of(), List.of(), null, false);
        Set<String> known = resource.equals("repo") ? Set.of("type", "resource", "collection", "action", "description")
                : Set.of("type", "resource", "lxm", "aud", "inheritAud", "description");
        ObjectValue unknown = new ObjectValue(object.members().stream().filter(member -> !known.contains(member.key())).toList());
        if (!unknown.members().isEmpty()) return result(Status.Pending, "unknown_fields", declaration, unknown, resource, List.of(), List.of(), null, false);
        List<String> targets = strings(object.get(resource.equals("repo") ? "collection" : "lxm"));
        if (targets == null || targets.isEmpty() || resource.equals("repo") && new HashSet<>(targets).size() != targets.size()
                || targets.stream().anyMatch(target -> !nsid(target) && !(domain == Domain.Granular && target.equals("*"))))
            return result(Status.Ignored, "invalid_targets", declaration, new NullValue(), resource, List.of(), List.of(), null, false);
        if (resource.equals("rpc")) targets = targets.stream().distinct().sorted().toList();
        List<String> actions = List.of("create", "update", "delete");
        String audience = null;
        boolean inherit = false;
        if (resource.equals("repo")) {
            if (object.get("action") != null) actions = strings(object.get("action"));
            if (actions == null || new HashSet<>(actions).size() != actions.size() || !ACTIONS.containsAll(actions))
                return result(Status.Ignored, "invalid_actions", declaration, new NullValue(), resource, targets, List.of(), null, false);
        } else {
            if (domain == Domain.Granular && object.get("inheritAud") != null)
                return result(Status.Ignored, "inheritAud_requires_set", declaration, new NullValue(), resource, targets, List.of(), null, false);
            if (object.get("inheritAud") != null && !(object.get("inheritAud") instanceof BooleanValue))
                return result(Status.Ignored, "invalid_inheritAud", declaration, new NullValue(), resource, targets, List.of(), null, false);
            inherit = truth(object.get("inheritAud"));
            audience = text(object.get("aud"));
            if (inherit && object.get("aud") != null)
                return result(Status.Ignored, "aud_with_inheritAud", declaration, new NullValue(), resource, targets, List.of(), audience, inherit);
            if (!inherit && !"*".equals(audience) && !(domain == Domain.Granular && serviceAudience(audience)))
                return result(Status.Ignored, "invalid_audience", declaration, new NullValue(), resource, targets, List.of(), audience, inherit);
            if (targets.contains("*") && "*".equals(audience))
                return result(Status.Ignored, "unrestricted_rpc", declaration, new NullValue(), resource, targets, List.of(), audience, inherit);
        }
        return withContext(result(Status.Understood, "understood", declaration, new NullValue(), resource, targets, actions, audience, inherit), context);
    }

    public static Interpretation interpret(WireValue declaration, IncludeContext context) {
        return withContext(interpret(declaration), context);
    }

    public static Interpretation withContext(Interpretation permission, IncludeContext context) {
        if (permission.status() == Status.Understood && permission.inheritAudience()
                && context instanceof Resolved resolved && resolved.audience().isEmpty())
            return result(Status.Ignored, "include_audience_absent", permission.declaration(), permission.unknown(), permission.resource(),
                    permission.targets(), permission.actions(), null, true);
        if (permission.status() == Status.Understood && permission.inheritAudience()
                && context instanceof Resolved resolved && resolved.audience().isPresent()
                && !resolved.audience().get().equals("*") && !serviceAudience(resolved.audience().get()))
            return result(Status.Ignored, "invalid_include_audience", permission.declaration(), permission.unknown(), permission.resource(),
                    permission.targets(), permission.actions(), null, true);
        return permission;
    }

    public static Authorization authorize(PermissionSet set, Request request, IncludeContext context) {
        boolean unresolved = false;
        for (Interpretation value : set.permissions()) {
            Interpretation permission = withContext(value, context);
            Authorization result = authorize(set.identity(), permission, request, context);
            if (result == Authorization.Allowed) return result;
            unresolved |= result == Authorization.Unresolved;
        }
        return unresolved ? Authorization.Unresolved : Authorization.Denied;
    }

    public static Authorization authorize(String setIdentity, Interpretation permission, Request request, IncludeContext context) {
        if (permission.status() != Status.Understood || !java.util.Objects.equals(permission.resource(), request.resource())) return Authorization.Denied;
        String target = request.resource().equals("repo") ? request.collection() : request.lxm();
        if (!namespaceAuthority(setIdentity, target) || !permission.targets().contains(target)) return Authorization.Denied;
        if (request.resource().equals("repo")) return permission.actions().contains(request.action()) ? Authorization.Allowed : Authorization.Denied;
        if (!serviceAudience(request.audience())) return Authorization.Denied;
        String audience = permission.audience();
        if (permission.inheritAudience()) {
            if (context instanceof Unavailable) return Authorization.Unresolved;
            audience = ((Resolved) context).audience().orElse(null);
            if (audience == null) return Authorization.Denied;
        }
        return "*".equals(audience) || audience.equals(request.audience()) ? Authorization.Allowed : Authorization.Denied;
    }

    public static boolean namespaceAuthority(String setIdentity, String target) {
        if (!nsid(setIdentity) || !nsid(target)) return false;
        String[] namespace = setIdentity.split("\\.");
        String[] resource = target.split("\\.");
        if (resource.length < namespace.length) return false;
        for (int i = 0; i < namespace.length - 1; i++) if (!namespace[i].equals(resource[i])) return false;
        return true;
    }

    private static Interpretation result(Status status, String reason, WireValue declaration, WireValue unknown, String resource,
                                         List<String> targets, List<String> actions, String audience, boolean inherit) {
        return new Interpretation(status, new StringValue(reason), declaration, unknown, resource, targets, actions, audience, inherit);
    }
    private static String text(WireValue value) { return value instanceof StringValue string ? string.value() : null; }
    private static boolean truth(WireValue value) { return value instanceof BooleanValue bool && bool.value(); }
    private static List<String> strings(WireValue value) {
        if (!(value instanceof ArrayValue array)) return null;
        List<String> strings = new ArrayList<>();
        for (WireValue item : array.items()) {
            if (!(item instanceof StringValue string)) return null;
            strings.add(string.value());
        }
        return List.copyOf(strings);
    }
    private static boolean nsid(String value) {
        if (value == null || value.length() > 317 || value.lastIndexOf('.') > 253) return false;
        String[] parts = value.split("\\.", -1);
        if (parts.length < 3 || parts[parts.length - 1].length() > 63 || !parts[parts.length - 1].matches("[A-Za-z][A-Za-z0-9]*")) return false;
        for (int i = 0; i < parts.length - 1; i++) {
            if (parts[i].length() > 63 || !parts[i].matches("[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?")
                    || i == 0 && !Character.isLetter(parts[i].charAt(0))) return false;
        }
        return true;
    }

    private static Rejected metadata(ObjectValue object, String pointer) {
        for (String field : List.of("description", "title", "detail")) {
            if (object.get(field) != null && !(object.get(field) instanceof StringValue))
                return new Rejected(pointer + "/" + field, "AttributeType", object.get(field));
        }
        for (String field : List.of("title:lang", "detail:lang")) {
            WireValue value = object.get(field);
            if (value == null) continue;
            if (!(value instanceof ObjectValue languages)) return new Rejected(pointer + "/" + field, "AttributeType", value);
            for (Member member : languages.members()) {
                if (!(member.value() instanceof StringValue))
                    return new Rejected(pointer + "/" + field + "/" + escape(member.key()), "AttributeType", member.value());
                if (!languageTag(member.key()))
                    return new Rejected(pointer + "/" + field + "/" + escape(member.key()), "InvalidIdentity", member.value());
            }
        }
        return null;
    }

    private static Rejected namedSchema(WireValue value, String pointer, boolean definition) {
        if (!(value instanceof ObjectValue schema)) return new Rejected(pointer, "AttributeType", value);
        WireValue type = schema.get("type");
        if (type == null) return new Rejected(pointer + "/type", "MissingAttribute", null);
        String kind = text(type);
        if (kind == null) return new Rejected(pointer + "/type", "AttributeType", type);
        Set<String> kinds = Set.of("boolean", "integer", "string", "bytes", "cid-link", "blob", "array", "object", "token",
                "params", "permission", "ref", "union", "unknown", "query", "procedure", "subscription", "record", "permission-set");
        if (!kinds.contains(kind)) return new Rejected(pointer + "/type", "UnknownType", type);
        Set<String> allowed = definition ? Set.of("boolean", "integer", "string", "bytes", "cid-link", "blob", "array", "object", "token")
                : Set.of("boolean", "integer", "string", "bytes", "cid-link", "blob", "array", "ref", "union", "unknown");
        if (!allowed.contains(kind)) return new Rejected(pointer + "/type", "TypeContext", type);
        Rejected invalid = metadata(schema, pointer);
        if (invalid != null) return invalid;
        if (Set.of("boolean", "integer", "string").contains(kind) && schema.get("const") != null && schema.get("default") != null)
            return new Rejected(pointer + "/default", "ExclusiveAttributes", schema.get("default"));
        switch (kind) {
            case "boolean" -> {
                for (String key : List.of("const", "default")) {
                    invalid = attribute(schema, key, pointer, "boolean", false);
                    if (invalid != null) return invalid;
                }
            }
            case "integer" -> {
                invalid = range(schema, pointer, "minimum", "maximum", false);
                if (invalid != null) return invalid;
                invalid = arrayAttribute(schema, "enum", pointer, "integer", true, false);
                if (invalid != null) return invalid;
                for (String key : List.of("const", "default")) {
                    invalid = attribute(schema, key, pointer, "integer", false);
                    if (invalid != null) return invalid;
                    if (schema.get(key) instanceof IntegerValue number
                            && (!inRange(schema, number.value(), "minimum", "maximum") || !inEnum(schema, number)))
                        return new Rejected(pointer + "/" + key, "InvalidDefault", number);
                }
            }
            case "string" -> {
                invalid = range(schema, pointer, "minLength", "maxLength", true);
                if (invalid != null) return invalid;
                invalid = range(schema, pointer, "minGraphemes", "maxGraphemes", true);
                if (invalid != null) return invalid;
                invalid = attribute(schema, "format", pointer, "string", false);
                if (invalid != null) return invalid;
                invalid = arrayAttribute(schema, "enum", pointer, "string", true, false);
                if (invalid != null) return invalid;
                invalid = arrayAttribute(schema, "knownValues", pointer, "string", false, false);
                if (invalid != null) return invalid;
                for (String key : List.of("const", "default")) {
                    invalid = attribute(schema, key, pointer, "string", false);
                    if (invalid != null) return invalid;
                    if (schema.get(key) instanceof StringValue string
                            && (!inRange(schema, java.math.BigInteger.valueOf(string.value().getBytes(java.nio.charset.StandardCharsets.UTF_8).length), "minLength", "maxLength")
                            || !inEnum(schema, string)
                            || schema.get("format") instanceof StringValue format
                                && !Adapter.recognize_format(format.value(), string.value()).orElse(true)
                            || (schema.get("minGraphemes") != null || schema.get("maxGraphemes") != null)
                                && !inRange(schema, java.math.BigInteger.valueOf(Adapter.grapheme_count(string.value())), "minGraphemes", "maxGraphemes")))
                        return new Rejected(pointer + "/" + key, "InvalidDefault", string);
                }
            }
            case "bytes" -> {
                invalid = range(schema, pointer, "minLength", "maxLength", true);
                if (invalid != null) return invalid;
            }
            case "blob" -> {
                invalid = attribute(schema, "maxSize", pointer, "integer", true);
                if (invalid != null) return invalid;
                invalid = arrayAttribute(schema, "accept", pointer, "string", false, false);
                if (invalid != null) return invalid;
                if (schema.get("accept") instanceof ArrayValue accepts && accepts.items().stream().map(Permission::text).anyMatch(pattern -> !mimePattern(pattern)))
                    return new Rejected(pointer + "/accept", "InvalidConstraintRange", schema.get("accept"));
            }
            case "object" -> {
                WireValue propertiesValue = schema.get("properties");
                if (propertiesValue == null) return new Rejected(pointer + "/properties", "MissingRequiredAttribute", null);
                if (!(propertiesValue instanceof ObjectValue properties)) return new Rejected(pointer + "/properties", "AttributeType", propertiesValue);
                for (String key : List.of("required", "nullable")) {
                    invalid = arrayAttribute(schema, key, pointer, "string", true, false);
                    if (invalid != null) return invalid;
                    if (schema.get(key) instanceof ArrayValue names && names.items().stream().map(Permission::text).anyMatch(name -> properties.get(name) == null))
                        return new Rejected(pointer + "/" + key, "PresenceName", schema.get(key));
                }
                for (Member property : properties.members()) {
                    invalid = namedSchema(property.value(), pointer + "/properties/" + escape(property.key()), false);
                    if (invalid != null) return invalid;
                }
            }
            case "array" -> {
                invalid = range(schema, pointer, "minLength", "maxLength", true);
                if (invalid != null) return invalid;
                if (schema.get("items") == null) return new Rejected(pointer + "/items", "MissingAttribute", null);
                return namedSchema(schema.get("items"), pointer + "/items", false);
            }
            case "ref" -> {
                if (schema.get("ref") == null) return new Rejected(pointer + "/ref", "MissingAttribute", null);
                invalid = attribute(schema, "ref", pointer, "string", false);
                if (invalid != null) return invalid;
            }
            case "union" -> {
                invalid = arrayAttribute(schema, "refs", pointer, "string", true, true);
                if (invalid != null) return invalid;
                invalid = attribute(schema, "closed", pointer, "boolean", false);
                if (invalid != null) return invalid;
                if (truth(schema.get("closed")) && ((ArrayValue) schema.get("refs")).items().isEmpty())
                    return new Rejected(pointer + "/refs", "EmptyClosedUnion", schema.get("refs"));
            }
            default -> {}
        }
        return null;
    }

    private static Rejected attribute(ObjectValue schema, String key, String pointer, String kind, boolean natural) {
        WireValue value = schema.get(key);
        if (value == null) return null;
        boolean valid = switch (kind) {
            case "integer" -> value instanceof IntegerValue;
            case "boolean" -> value instanceof BooleanValue;
            case "string" -> value instanceof StringValue;
            default -> false;
        };
        if (!valid) return new Rejected(pointer + "/" + key, "AttributeType", value);
        if (natural && ((IntegerValue) value).value().signum() < 0)
            return new Rejected(pointer + "/" + key, "InvalidConstraintRange", value);
        return null;
    }

    private static Rejected arrayAttribute(ObjectValue schema, String key, String pointer, String kind, boolean unique, boolean required) {
        WireValue value = schema.get(key);
        if (value == null) return required ? new Rejected(pointer + "/" + key, "MissingAttribute", null) : null;
        if (!(value instanceof ArrayValue array)) return new Rejected(pointer + "/" + key, "AttributeType", value);
        for (int i = 0; i < array.items().size(); i++) {
            WireValue item = array.items().get(i);
            if (!(kind.equals("integer") ? item instanceof IntegerValue : item instanceof StringValue))
                return new Rejected(pointer + "/" + key + "/" + i, "AttributeType", item);
        }
        if (unique && new HashSet<>(array.items()).size() != array.items().size())
            return new Rejected(pointer + "/" + key, "DuplicateName", value);
        return null;
    }

    private static Rejected range(ObjectValue schema, String pointer, String min, String max, boolean natural) {
        Rejected invalid = attribute(schema, min, pointer, "integer", natural);
        if (invalid != null) return invalid;
        invalid = attribute(schema, max, pointer, "integer", natural);
        if (invalid != null) return invalid;
        if (schema.get(min) instanceof IntegerValue lower && schema.get(max) instanceof IntegerValue upper && lower.value().compareTo(upper.value()) > 0)
            return new Rejected(pointer, "InvalidConstraintRange", schema);
        return null;
    }

    private static boolean inRange(ObjectValue schema, java.math.BigInteger value, String min, String max) {
        return (!(schema.get(min) instanceof IntegerValue lower) || lower.value().compareTo(value) <= 0)
                && (!(schema.get(max) instanceof IntegerValue upper) || upper.value().compareTo(value) >= 0);
    }

    private static boolean inEnum(ObjectValue schema, WireValue value) {
        return !(schema.get("enum") instanceof ArrayValue enumeration) || enumeration.items().contains(value);
    }

    private static boolean mimePattern(String pattern) {
        return pattern != null && (pattern.equals("*/*")
                || pattern.matches("[A-Za-z0-9!#$%&'+.^_`|~-]+/([A-Za-z0-9!#$%&'+.^_`|~-]+|\\*)"));
    }

    private static boolean languageTag(String text) {
        if (Set.of("en-gb-oed", "i-ami", "i-bnn", "i-default", "i-enochian", "i-hak", "i-klingon", "i-lux", "i-mingo",
                "i-navajo", "i-pwn", "i-tao", "i-tay", "i-tsu", "sgn-be-fr", "sgn-be-nl", "sgn-ch-de", "art-lojban",
                "cel-gaulish", "no-bok", "no-nyn", "zh-guoyu", "zh-hakka", "zh-min", "zh-min-nan", "zh-xiang")
                .contains(text.toLowerCase(java.util.Locale.ROOT))) return true;
        String[] parts = text.split("-", -1);
        if (parts[0].equalsIgnoreCase("x")) {
            if (parts.length < 2) return false;
            for (int i = 1; i < parts.length; i++) if (!parts[i].matches("[A-Za-z0-9]{1,8}")) return false;
            return true;
        }
        if (!parts[0].matches("[A-Za-z]{2,8}")) return false;
        int i = 1;
        if (parts[0].length() <= 3) for (int count = 0; count < 3 && i < parts.length && parts[i].matches("[A-Za-z]{3}"); count++) i++;
        if (i < parts.length && parts[i].matches("[A-Za-z]{4}")) i++;
        if (i < parts.length && parts[i].matches("[A-Za-z]{2}|[0-9]{3}")) i++;
        Set<String> variants = new HashSet<>(), extensions = new HashSet<>();
        while (i < parts.length && parts[i].matches("[A-Za-z0-9]{5,8}|[0-9][A-Za-z0-9]{3}"))
            if (!variants.add(parts[i++].toLowerCase(java.util.Locale.ROOT))) return false;
        while (i < parts.length && parts[i].matches("[A-WY-Za-wy-z0-9]")) {
            if (!extensions.add(parts[i++].toLowerCase(java.util.Locale.ROOT))) return false;
            int start = i;
            while (i < parts.length && parts[i].matches("[A-Za-z0-9]{2,8}")) i++;
            if (start == i) return false;
        }
        if (i < parts.length && parts[i].equalsIgnoreCase("x")) {
            int start = ++i;
            while (i < parts.length && parts[i].matches("[A-Za-z0-9]{1,8}")) i++;
            if (start == i) return false;
        }
        return i == parts.length;
    }
    private static boolean serviceAudience(String audience) {
        if (audience == null) return false;
        int hash = audience.indexOf('#');
        if (hash < 0 || hash != audience.lastIndexOf('#') || hash == audience.length() - 1) return false;
        String did = audience.substring(0, hash);
        if (did.length() > 2048 || !did.matches("did:[a-z]+:[A-Za-z0-9._:%-]*[A-Za-z0-9._-]")) return false;
        for (int i = 0; i < did.length(); i++) {
            if (did.charAt(i) != '%') continue;
            if (i + 2 >= did.length() || Character.digit(did.charAt(i + 1), 16) < 0
                    || Character.digit(did.charAt(i + 2), 16) < 0) return false;
            i += 2;
        }
        return audience.substring(hash + 1).matches("([A-Za-z0-9._~!$&'()*+,;=:@/?-]|%[0-9A-Fa-f]{2})+");
    }
    private static String escape(String value) { return value.replace("~", "~0").replace("/", "~1"); }
}
