package neco.atproto.adapter;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.zip.GZIPInputStream;
import neco.atproto.lexicon.Lexicon;
import necoherence.semantic.TypeSignatures;
import static necoherence.semantic.SemanticValues.*;

public final class Adapter {
    private Adapter() {}
    private static final String GRAPH_RESOURCE = "/neco/atproto/lexicon.graph.json.gz";
    private static final String ADAPTER_RESOURCE = "/neco/atproto/adapter_library.json.gz";
    private static byte[] readResourceBytes(String path) {
        try (InputStream stream = Adapter.class.getResourceAsStream(path)) {
            if (stream == null) throw new IllegalStateException("Missing resource: " + path);
            return stream.readAllBytes();
        } catch (IOException error) {
            throw new ExceptionInInitializerError(error);
        }
    }
    private static String gunzipResource(String path) {
        try (InputStream stream = Adapter.class.getResourceAsStream(path)) {
            if (stream == null) throw new IllegalStateException("Missing resource: " + path);
            try (GZIPInputStream gzip = new GZIPInputStream(stream)) {
                return new String(gzip.readAllBytes(), StandardCharsets.UTF_8);
            }
        } catch (IOException error) {
            throw new ExceptionInInitializerError(error);
        }
    }
    private static WireValue parse(String text) { try { return TypeSignatures.parseWire(text); } catch (Exception failure) { throw new IllegalArgumentException("embedded adapter JSON", failure); } }
    private static final byte[] GRAPH_GZ = readResourceBytes(GRAPH_RESOURCE);
    public static final Lexicon.Runtime LEXICON_RUNTIME = initLexiconRuntime();
    private static Lexicon.Runtime initLexiconRuntime() {
        try { return Lexicon.initializeFromBytes(GRAPH_GZ); }
        catch (TypeSignatures.CompressedGraphFailure failure) { throw new ExceptionInInitializerError(failure); }
    }
    private static final String GRAPH_DOCUMENT_JSON = gunzipResource(GRAPH_RESOURCE);
    private static final WireValue GRAPH_DOCUMENT = parse(GRAPH_DOCUMENT_JSON);
    private static final WireValue SIGNATURE_LIBRARY = field(GRAPH_DOCUMENT, "signatures");
    private static final String ADAPTER_JSON = gunzipResource(ADAPTER_RESOURCE);
    public static String adapterJson() { return ADAPTER_JSON; }
    public static final WireValue LIBRARY = parse(ADAPTER_JSON);
    public static final String SCHEMA = string(LIBRARY, "schema");
    public static final String IDENTITY = string(LIBRARY, "identity");
    public static final String REVISION = string(LIBRARY, "revision");
    public static WireValue field(WireValue value, String name) { if (value instanceof ObjectValue object) return object.members().stream().filter(item -> item.key().equals(name)).map(Member::value).findFirst().orElseThrow(() -> new IllegalArgumentException("missing field: " + name)); throw new IllegalArgumentException("expected object"); }
    public static String string(WireValue value, String name) { WireValue item = field(value,name); if (item instanceof StringValue string) return string.value(); throw new IllegalArgumentException("expected string: " + name); }
    public static List<WireValue> items(WireValue value, String name) { WireValue item = field(value,name); if (item instanceof ArrayValue array) return array.items(); throw new IllegalArgumentException("expected array: " + name); }
    private static Optional<WireValue> lookup(List<WireValue> items, String key, String identity) { return items.stream().filter(item -> string(item,key).equals(identity)).findFirst(); }
    public record TypeDescriptor(String typeId, String kind, List<String> field_names, List<String> wire_tags, Optional<String> encoding) {}
    public record SourceIdentity(String repository, String revision, String path, String content_digest) {
        static SourceIdentity from(WireValue value) { return new SourceIdentity(string(value,"repository"),string(value,"revision"),string(value,"path"),string(value,"content_digest")); }
    }
    public record Origin(SourceIdentity source, List<String> locator) {
        static Origin from(WireValue value) { return new Origin(SourceIdentity.from(field(value,"source")),strings(value,"locator")); }
    }
    private static List<String> strings(WireValue value, String key) { return items(value,key).stream().map(item -> ((StringValue)item).value()).toList(); }
    private static final Map<String,TypeDescriptor> TYPE_DESCRIPTORS = descriptorMap();
    private static Map<String,TypeDescriptor> descriptorMap() {
        Map<String,TypeDescriptor> values = new LinkedHashMap<>();
        for (WireValue node : items(SIGNATURE_LIBRARY, "nodes")) {
            String id = string(node, "id");
            WireValue shape = field(node, "shape");
            String kind = string(shape, "tag");
            List<String> fieldNames = kind.equals("Product")
                ? items(field(shape, "value"), "fields").stream().map(f -> string(f, "wire_name")).toList()
                : List.of();
            List<String> wireTags;
            if (kind.equals("TaggedUnion")) {
                wireTags = items(field(shape, "value"), "branches").stream()
                    .filter(b -> string(field(b, "selector"), "tag").equals("InternalTag"))
                    .map(b -> string(b, "wire_tag"))
                    .toList();
            } else if (kind.equals("Sealed")) {
                wireTags = List.of(string(field(shape, "fields"), "tag"));
            } else {
                wireTags = List.of();
            }
            Optional<String> encoding = Optional.empty();
            if (kind.equals("RawBody")) {
                WireValue enc = field(field(shape, "fields"), "encoding");
                if (enc instanceof StringValue sv) encoding = Optional.of(sv.value());
            }
            values.put(id, new TypeDescriptor(id, kind, fieldNames, wireTags, encoding));
        }
        return Collections.unmodifiableMap(values);
    }
    private static final Map<String,List<Origin>> ORIGINS = originMap();
    private static List<Origin> resolveOrigins(
            String id,
            Map<String,WireValue> types,
            Map<String,List<Origin>> typeOrigins,
            Map<String,List<Origin>> defOrigins,
            Map<String,List<String>> associations,
            Set<String> seen,
            Map<String,List<Origin>> memo) {
        List<Origin> cached = memo.get(id);
        if (cached != null) return cached;
        if (!seen.add(id) || !types.containsKey(id)) return List.of();
        List<Origin> direct = typeOrigins.get(id);
        if (direct != null && !direct.isEmpty()) {
            memo.put(id, direct);
            return direct;
        }
        WireValue shape = types.get(id);
        if (string(shape, "tag").equals("Alias")) {
            List<Origin> resolved = resolveOrigins(string(field(shape, "fields"), "target"), types, typeOrigins, defOrigins, associations, new HashSet<>(seen), memo);
            if (!resolved.isEmpty()) {
                memo.put(id, resolved);
                return resolved;
            }
        }
        List<Origin> collected = new ArrayList<>();
        for (String defId : associations.getOrDefault(id, List.of())) {
            for (Origin origin : defOrigins.getOrDefault(defId, List.of())) {
                if (!collected.contains(origin)) collected.add(origin);
            }
        }
        List<Origin> result = List.copyOf(collected);
        memo.put(id, result);
        return result;
    }
    private static Map<String,List<Origin>> originMap() {
        Map<String,WireValue> types = new LinkedHashMap<>();
        for (WireValue node : items(SIGNATURE_LIBRARY, "nodes")) types.put(string(node, "id"), field(node, "shape"));
        Map<String,List<Origin>> typeOrigins = new LinkedHashMap<>();
        Map<String,List<Origin>> defOrigins = new LinkedHashMap<>();
        for (WireValue binding : items(SIGNATURE_LIBRARY, "provenance")) {
            WireValue target = field(binding, "target");
            String tag = string(target, "tag");
            if (tag.equals("Type")) typeOrigins.put(string(target, "value"), items(binding, "origins").stream().map(Origin::from).toList());
            else if (tag.equals("Definition")) defOrigins.put(string(target, "value"), items(binding, "origins").stream().map(Origin::from).toList());
        }
        Map<String,List<String>> associations = new LinkedHashMap<>();
        for (WireValue def : items(SIGNATURE_LIBRARY, "definitions")) {
            String defId = string(def, "id");
            WireValue shape = field(def, "shape");
            String tag = string(shape, "tag");
            List<String> ids = new ArrayList<>();
            if (tag.equals("Value") || tag.equals("Message")) ids.add(string(shape, "value"));
            else if (tag.equals("Operation")) {
                WireValue op = field(shape, "value");
                for (WireValue port : items(op, "inputs")) ids.add(string(field(port, "contract"), "type_id"));
                for (WireValue outcome : items(op, "outcomes")) for (WireValue port : items(outcome, "value_ports")) ids.add(string(field(port, "contract"), "type_id"));
            }
            for (String tid : ids) associations.computeIfAbsent(tid, ignored -> new ArrayList<>()).add(defId);
        }
        Map<String,List<Origin>> memo = new LinkedHashMap<>();
        Map<String,List<Origin>> values = new LinkedHashMap<>();
        for (String id : types.keySet()) {
            values.put(id, resolveOrigins(id, types, typeOrigins, defOrigins, associations, new HashSet<>(), memo));
        }
        return Collections.unmodifiableMap(values);
    }
    public static Optional<TypeDescriptor> type_descriptor(String typeId) { return Optional.ofNullable(TYPE_DESCRIPTORS.get(typeId)); }
    public static List<Origin> origins_for(String typeId) { return ORIGINS.getOrDefault(typeId,List.of()); }
    public record Body(String typeId, Optional<String> encoding) { static Body from(WireValue value) { WireValue encoding = field(value,"encoding"); return new Body(string(value,"type_id"), encoding instanceof StringValue item ? Optional.of(item.value()) : Optional.empty()); } }
    public record AuthBasis(String status, String owner, String evidence, List<WireValue> origins) { static AuthBasis from(WireValue value) { return new AuthBasis(string(value,"status"),string(value,"owner"),string(value,"evidence"),items(value,"origins")); } }
    public record Operation(String identity, String kind, String method, String path, String params, Body input, Body output, List<WireValue> declaredErrors, WireValue source, AuthBasis authBasis, List<WireValue> externalOutcomes) { static Operation from(WireValue value) { return new Operation(string(value,"identity"),string(value,"kind"),string(value,"method"),string(value,"path"),string(value,"params"),Body.from(field(value,"input")),Body.from(field(value,"output")),items(value,"declared_errors"),field(value,"source"),AuthBasis.from(field(value,"auth_basis")),items(value,"external_outcomes")); } }
    public record Subscription(String identity, String method, String path, String params, Body message, List<WireValue> declaredErrors, WireValue source, AuthBasis authBasis) { static Subscription from(WireValue value) { return new Subscription(string(value,"identity"),string(value,"method"),string(value,"path"),string(value,"params"),Body.from(field(value,"message")),items(value,"declared_errors"),field(value,"source"),AuthBasis.from(field(value,"auth_basis"))); } }
    public record PermissionInterpretation(String status, WireValue reason, WireValue declaration, WireValue unknown, WireValue understood) { static PermissionInterpretation from(WireValue value) { return new PermissionInterpretation(string(value,"status"),field(value,"reason"),field(value,"declaration"),field(value,"unknown"),field(value,"understood")); } }
    public record PermissionSet(String identity, String markerType, List<PermissionInterpretation> permissions) { static PermissionSet from(WireValue value) { return new PermissionSet(string(value,"identity"),string(value,"marker_type"),items(value,"permissions").stream().map(PermissionInterpretation::from).toList()); } }
    public static final List<WireValue> SOURCES = items(LIBRARY,"sources");
    public static final List<WireValue> DEFINITIONS = items(LIBRARY,"definitions");
    public static final List<Operation> OPERATIONS = items(LIBRARY,"operations").stream().map(Operation::from).toList();
    public static final List<Subscription> SUBSCRIPTIONS = items(LIBRARY,"subscriptions").stream().map(Subscription::from).toList();
    public static final List<PermissionSet> PERMISSION_SETS = items(LIBRARY,"permission_sets").stream().map(PermissionSet::from).toList();
    public static final WireValue EXTERNAL_CATALOG = field(LIBRARY,"external");
    public static final List<WireValue> UNSUPPORTED_ATTRIBUTES = items(LIBRARY,"unsupported_attributes");
    public static final List<WireValue> SEMANTIC_ISSUES = items(LIBRARY,"semantic_issues");
    public static final List<WireValue> CONSTRAINTS = items(LIBRARY,"constraints");
    public static final List<WireValue> GROUPS = items(SIGNATURE_LIBRARY,"groups");
    public static final List<WireValue> ANNOTATIONS = items(SIGNATURE_LIBRARY,"annotations");
    public static final Set<String> REFRESH_AUTH_OPERATIONS = Set.of("com.atproto.server.deleteSession", "com.atproto.server.refreshSession");
    public static Optional<Operation> operation(String identity) { return OPERATIONS.stream().filter(item -> item.identity().equals(identity)).findFirst(); }
    public static Optional<Subscription> subscription(String identity) { return SUBSCRIPTIONS.stream().filter(item -> item.identity().equals(identity)).findFirst(); }
    public static Optional<PermissionSet> permissionSet(String identity) { return PERMISSION_SETS.stream().filter(item -> item.identity().equals(identity)).findFirst(); }
    public static Optional<WireValue> declaration(String identity) { return lookup(DEFINITIONS,"identity",identity); }
    public static Optional<WireValue> group(String identity) { return lookup(GROUPS,"id",identity); }
    public static List<WireValue> annotationsFor(WireValue target) { return ANNOTATIONS.stream().filter(item -> field(item,"target").equals(target)).toList(); }
    public static List<String> definitionTypeIds(String identity) {
        Optional<WireValue> definition = lookup(items(SIGNATURE_LIBRARY,"definitions"),"id",identity);
        if (definition.isEmpty()) return List.of();
        WireValue shape = field(definition.get(),"shape"); String tag = string(shape,"tag");
        if (tag.equals("Value") || tag.equals("Message")) return List.of(string(shape,"value"));
        if (!tag.equals("Operation")) return List.of();
        WireValue operation = field(shape,"value"); List<String> result = new ArrayList<>();
        for(WireValue port:items(operation,"inputs")) result.add(string(field(port,"contract"),"type_id"));
        for(WireValue outcome:items(operation,"outcomes")) for(WireValue port:items(outcome,"value_ports")) result.add(string(field(port,"contract"),"type_id"));
        return List.copyOf(result);
    }
    public sealed interface CodecLookup permits ValueCodec, NonCodec, UnknownType {}
    public record ValueCodec(String typeId, Lexicon.Codec<?> codec, Lexicon.Decoder<?> defaultDecoder, TypeDescriptor descriptor) implements CodecLookup {
        public Object decode(String wire) throws ValueRejection { return codec.decoder().decode(wire); }
        public Object decode_with_defaults(String wire) throws ValueRejection { return defaultDecoder.decode(wire); }
        public String encode(Object value) throws ValueRejection { return encodeValue(typeId,codec,value); }
    }
    @SuppressWarnings("unchecked")
    private static <T> String encodeValue(String typeId, Lexicon.Codec<T> codec, Object value) throws ValueRejection {
        try { return codec.encoder().encode((T)value); }
        catch(ClassCastException failure) { throw new ValueRejection(TypeSignatures.typeReference(typeId),List.of(),SimpleValueCondition.INVALID_DATA_MODEL,List.of(),new NullSlot<>()); }
    }
    public record NonCodec(String typeId, String reason) implements CodecLookup {}
    public record UnknownType(String typeId) implements CodecLookup {}
    public static final Map<String,String> NON_CODECS = nonCodecMap();
    private static Map<String,String> nonCodecMap() {
        Map<String,String> values = new LinkedHashMap<>();
        for (PermissionSet set : PERMISSION_SETS) values.put(set.markerType(), "permission-set Unit marker");
        for (TypeDescriptor descriptor : TYPE_DESCRIPTORS.values()) {
            if (descriptor.kind().equals("Opaque")) values.put(descriptor.typeId(), "opaque type without value codec");
        }
        return Collections.unmodifiableMap(values);
    }
    private static Lexicon.Codec<WireValue> graphCodec(String typeId) {
        WireValue ref = TypeSignatures.typeReference(typeId);
        return new Lexicon.Codec<>(
            wire -> PROFILE_CONTEXT.decode(ref, wire),
            wire -> PROFILE_CONTEXT.decodeWithDefaults(ref, wire).value(),
            value -> { PROFILE_CONTEXT.validate(ref, value); return encodeWire(value); }
        );
    }
    public static final Map<String,Lexicon.Codec<?>> CODECS = codecMap();
    private static Map<String,Lexicon.Codec<?>> codecMap() {
        Map<String,Lexicon.Codec<?>> materialized = LEXICON_RUNTIME.codecs();
        Map<String,Lexicon.Codec<?>> values = new LinkedHashMap<>();
        for (String id : TYPE_DESCRIPTORS.keySet()) {
            if (NON_CODECS.containsKey(id)) continue;
            Lexicon.Codec<?> found = materialized.get(id);
            values.put(id, found != null ? found : graphCodec(id));
        }
        return Collections.unmodifiableMap(values);
    }
    public static CodecLookup codec(String typeId) {
        String reason = NON_CODECS.get(typeId);
        if (reason != null) return new NonCodec(typeId, reason);
        Lexicon.Codec<?> found = CODECS.get(typeId);
        if (found != null) return new ValueCodec(typeId, found, found.defaultDecoder(), TYPE_DESCRIPTORS.get(typeId));
        return new UnknownType(typeId);
    }
    public static String signatureExchangeJson() { return GRAPH_DOCUMENT_JSON; }
    public static WireValue signatureLibraryWire() { return SIGNATURE_LIBRARY; }
    private static final necoherence.semantic.SemanticValues.Context PROFILE_CONTEXT = LEXICON_RUNTIME.checked().valueContext();
    public static boolean format_defined(String name) { return PROFILE_CONTEXT.formatDefined(name); }
    public static java.util.Optional<Boolean> recognize_format(String name, String text) { return format_defined(name) ? java.util.Optional.of(PROFILE_CONTEXT.recognizeFormat(name,text)) : java.util.Optional.empty(); }
    public record GraphemeComponent(String unicode_version, String uax29_revision, String cluster_profile) {}
    public record GraphemeSource(String role, Origin origin) {}
    public record GraphemeProfile(GraphemeComponent component, String table_sha256, List<GraphemeSource> sources) {}
    public static GraphemeProfile grapheme_profile() {
        PROFILE_CONTEXT.graphemeRules();
        WireValue rules=field(field(SIGNATURE_LIBRARY,"profile"),"grapheme_rules");
        WireValue component=field(rules,"component");
        return new GraphemeProfile(new GraphemeComponent(string(component,"unicode_version"),string(component,"uax29_revision"),string(component,"cluster_profile")),string(rules,"table_sha256"),items(rules,"sources").stream().map(item->new GraphemeSource(string(item,"role"),Origin.from(field(item,"origin")))).toList());
    }
    public static int grapheme_count(String text) { return necoherence.semantic.SemanticGraphemes.graphemeLength(PROFILE_CONTEXT.graphemeRules(),text); }
    public static String validate_record_key(String typeId, String key) throws ValueRejection {
        WireValue record = lookup(items(LIBRARY,"records"),"type_id",typeId).orElseThrow(() -> new ValueRejection(TypeSignatures.typeReference(typeId),List.of(),SimpleValueCondition.INVALID_DATA_MODEL,List.of(),new NullSlot<>()));
        String rule = string(record,"key_rule");
        boolean specialized = switch(rule) { case "any" -> true; case "tid", "nsid" -> PROFILE_CONTEXT.recognizeFormat("key:"+rule,key); default -> rule.startsWith("literal:") && key.equals(rule.substring(8)); };
        if (!PROFILE_CONTEXT.recognizeFormat("record-key",key) || !specialized) throw new ValueRejection(TypeSignatures.typeReference(typeId),List.of(),new KeyFormat("record-key"),List.of(),new Present<>(new necoherence.semantic.ExactJson.JsonStr(key)));
        return key;
    }
    public static TypeSignatures.MaterializationManifest materializationManifest() { return Lexicon.materializationManifest(); }
    public static TypeSignatures.MaterializationRequirement materializationRequirement() { return Lexicon.materializationRequirement(); }
    public static TypeSignatures.MaterializationLookup<TypeSignatures.MaterializedDefinition> lookupDefinition(String targetId) { return Lexicon.lookupDefinition(targetId); }
    public static TypeSignatures.MaterializationLookup<Lexicon.Codec<?>> lookupType(String targetId) { return LEXICON_RUNTIME.lookupType(targetId); }
    public static void validateValue(String targetId, WireValue value) throws ValueRejection { LEXICON_RUNTIME.validateValue(targetId, value); }
    public static TypeSignatures.CheckedMaterializationScope initializeWithRequirement(TypeSignatures.MaterializationRequirement expected) throws TypeSignatures.MaterializationRequirementMismatch {
        return Lexicon.initializeWithRequirement(LEXICON_RUNTIME.checked(), expected);
    }
}
