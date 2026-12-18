package neco.atproto.goals;

import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.zip.GZIPInputStream;
import neco.atproto.adapter.Adapter;
import neco.atproto.wire.Json;
import necoherence.composition.SemanticComposition;
import necoherence.composition.SemanticExecution;
import necoherence.core.Nat;
import necoherence.network.ByteString;
import necoherence.network.NetworkEffect;
import necoherence.progression.ExecutionHandle;
import necoherence.progression.RequestIdentity;
import necoherence.semantic.ExactJson;
import necoherence.semantic.ExactJson.JsonMember;
import necoherence.semantic.ExactJson.JsonNull;
import necoherence.semantic.ExactJson.JsonObj;
import necoherence.semantic.ExactJson.JsonStr;
import necoherence.semantic.ExactJson.JsonValue;
import necoherence.semantic.SemanticGeneration;
import necoherence.semantic.SemanticValues;
import necoherence.semantic.SemanticValues.Absent;
import necoherence.semantic.SemanticValues.ArrayValue;
import necoherence.semantic.SemanticValues.IntegerValue;
import necoherence.semantic.SemanticValues.Member;
import necoherence.semantic.SemanticValues.NullSlot;
import necoherence.semantic.SemanticValues.ObjectValue;
import necoherence.semantic.SemanticValues.Present;
import necoherence.semantic.SemanticValues.Slot;
import necoherence.semantic.SemanticValues.StringValue;
import necoherence.semantic.SemanticValues.WireValue;
import necoherence.semantic.TypeSignatures;
import necoherence.semantic.WireJson;

public final class Goals {
    private Goals() {}

    private static final String CATALOG_RESOURCE = "/neco/atproto/goals_catalog.json.gz";
    private static final String CATALOG_REF_KEY = "$catalog_ref";
    private static final long BODY_LIMIT = 16L * 1024L * 1024L;

    public static final class CatalogResolutionException extends IllegalArgumentException {
        public CatalogResolutionException(String message) {
            super(message);
        }
    }

    private static WireValue resolveCatalogNode(WireValue value, List<WireValue> resolved, int limit) {
        if (value instanceof ArrayValue arr) {
            List<WireValue> items = new ArrayList<>(arr.items().size());
            for (WireValue item : arr.items()) {
                items.add(resolveCatalogNode(item, resolved, limit));
            }
            return new ArrayValue(items);
        }
        if (value instanceof ObjectValue obj) {
            boolean hasRef = false;
            WireValue refValue = null;
            for (Member m : obj.members()) {
                if (m.key().equals(CATALOG_REF_KEY)) {
                    hasRef = true;
                    refValue = m.value();
                }
            }
            if (hasRef) {
                if (obj.members().size() != 1) {
                    throw new CatalogResolutionException("malformed $catalog_ref object");
                }
                if (!(refValue instanceof IntegerValue iv)) {
                    throw new CatalogResolutionException("invalid $catalog_ref index");
                }
                BigInteger bi = iv.value();
                if (bi.signum() < 0 || bi.compareTo(BigInteger.valueOf(limit)) >= 0) {
                    throw new CatalogResolutionException("missing or cyclic $catalog_ref: " + bi);
                }
                return resolved.get(bi.intValueExact());
            }
            List<Member> members = new ArrayList<>(obj.members().size());
            for (Member m : obj.members()) {
                members.add(new Member(m.key(), resolveCatalogNode(m.value(), resolved, limit)));
            }
            return new ObjectValue(members);
        }
        return value;
    }

    public static ObjectValue resolveCatalogJson(String text) {
        WireValue parsed;
        try {
            parsed = Json.parse(text);
        } catch (IOException | RuntimeException error) {
            throw new CatalogResolutionException("invalid goal catalog JSON: " + error.getMessage());
        }
        if (!(parsed instanceof ObjectValue root)) {
            throw new CatalogResolutionException("goal catalog root must be an object");
        }
        WireValue schemaVal = root.get("schema");
        if (!(schemaVal instanceof StringValue sv) || !sv.value().equals("atproto-goal-catalog@3")) {
            throw new CatalogResolutionException("unsupported goal catalog schema: " + schemaVal);
        }
        WireValue sharedVal = root.get("shared");
        if (!(sharedVal instanceof ArrayValue sharedArr)) {
            throw new CatalogResolutionException("goal catalog missing shared table");
        }
        WireValue recipesVal = root.get("recipes");
        if (!(recipesVal instanceof ArrayValue recipesArr)) {
            throw new CatalogResolutionException("goal catalog missing recipes array");
        }
        List<WireValue> resolvedShared = new ArrayList<>(sharedArr.items().size());
        for (int i = 0; i < sharedArr.items().size(); i++) {
            resolvedShared.add(resolveCatalogNode(sharedArr.items().get(i), resolvedShared, i));
        }
        List<WireValue> resolvedRecipes = new ArrayList<>(recipesArr.items().size());
        for (WireValue recipe : recipesArr.items()) {
            resolvedRecipes.add(resolveCatalogNode(recipe, resolvedShared, resolvedShared.size()));
        }
        List<Member> outMembers = new ArrayList<>();
        for (Member m : root.members()) {
            if (m.key().equals("shared")) continue;
            if (m.key().equals("recipes")) outMembers.add(new Member("recipes", new ArrayValue(resolvedRecipes)));
            else outMembers.add(m);
        }
        return new ObjectValue(outMembers);
    }

    public record SiteDescriptor(String id, String operation, String effect) {}

    public record RecipeDescriptor(
            String id,
            String goal,
            List<String> argumentIds,
            List<SiteDescriptor> sites) {
        public RecipeDescriptor {
            argumentIds = List.copyOf(argumentIds);
            sites = List.copyOf(sites);
        }
    }

    public record SiteCall(
            String recipeId,
            String siteId,
            String operation,
            String effect,
            JsonValue params,
            JsonValue body) {}

    public record SiteOutcome(String outcomeId, Map<String, JsonValue> outputs) {
        public SiteOutcome {
            Objects.requireNonNull(outcomeId);
            outputs = Map.copyOf(Objects.requireNonNull(outputs));
        }

        public static SiteOutcome siteSuccess(JsonValue value) {
            if (value == null) return new SiteOutcome("success", Map.of());
            return new SiteOutcome("success", Map.of("output", value));
        }

        public static SiteOutcome siteError(String errorName, JsonValue body) {
            return new SiteOutcome("error:" + errorName, Map.of("error", Objects.requireNonNull(body)));
        }
    }

    @FunctionalInterface
    public interface SiteDispatch {
        SiteOutcome dispatch(SiteCall call);
    }

    public sealed interface GoalResult permits GoalSuccess, GoalDeclaredFailure, GoalExecutionFailure {}

    public record GoalSuccess(JsonValue value, Map<String, JsonValue> outputs) implements GoalResult {
        public GoalSuccess { outputs = Map.copyOf(outputs); }
    }

    public record GoalDeclaredFailure(String embedding, JsonValue value) implements GoalResult {}

    public record GoalExecutionFailure(String stage, String message, Object detail) implements GoalResult {
        public GoalExecutionFailure(String stage, String message) {
            this(stage, message, null);
        }
    }

    private record RecipeEntry(
            RecipeDescriptor descriptor,
            WireValue basisWire,
            WireValue expectedBasisWire,
            WireValue compositionWire) {}

    private static final class Catalog {
        final List<String> goals;
        final WireValue signatures;
        final List<RecipeEntry> recipes;
        final Map<String, RecipeEntry> byId;
        final Map<String, List<String>> byGoal;

        Catalog(List<String> goals, WireValue signatures, List<RecipeEntry> recipes) {
            this.goals = List.copyOf(goals);
            this.signatures = signatures;
            this.recipes = List.copyOf(recipes);
            Map<String, RecipeEntry> idMap = new LinkedHashMap<>();
            Map<String, List<String>> goalMap = new LinkedHashMap<>();
            for (RecipeEntry entry : recipes) {
                idMap.put(entry.descriptor().id(), entry);
                goalMap.computeIfAbsent(entry.descriptor().goal(), ignored -> new ArrayList<>())
                        .add(entry.descriptor().id());
            }
            this.byId = Map.copyOf(idMap);
            Map<String, List<String>> frozen = new LinkedHashMap<>();
            for (Map.Entry<String, List<String>> e : goalMap.entrySet()) {
                frozen.put(e.getKey(), List.copyOf(e.getValue()));
            }
            this.byGoal = Map.copyOf(frozen);
        }
    }

    private static volatile Catalog catalog;
    private static final ConcurrentHashMap<String, SemanticExecution.AdmittedComposition> ADMITTED =
            new ConcurrentHashMap<>();

    private static Catalog loadCatalog() {
        Catalog current = catalog;
        if (current != null) return current;
        synchronized (Goals.class) {
            if (catalog != null) return catalog;
            try (InputStream stream = Goals.class.getResourceAsStream(CATALOG_RESOURCE)) {
                if (stream == null) throw new IllegalStateException("Missing goal catalog resource: " + CATALOG_RESOURCE);
                try (GZIPInputStream gzip = new GZIPInputStream(stream)) {
                    String text = new String(gzip.readAllBytes(), StandardCharsets.UTF_8);
                    ObjectValue root = resolveCatalogJson(text);
                    List<String> goals = new ArrayList<>();
                    for (WireValue g : ((ArrayValue) root.get("goals")).items()) {
                        goals.add(((StringValue) g).value());
                    }
                    WireValue signatures = Adapter.signatureLibraryWire();
                    if (signatures == null) throw new IllegalStateException("Adapter missing signature library");
                    ArrayValue items = (ArrayValue) root.get("recipes");
                    List<RecipeEntry> list = new ArrayList<>(items.items().size());
                    for (WireValue rawItem : items.items()) {
                        ObjectValue item = (ObjectValue) rawItem;
                        String id = ((StringValue) item.get("id")).value();
                        String goal = ((StringValue) item.get("goal")).value();
                        List<String> argIds = new ArrayList<>();
                        for (WireValue rawArg : ((ArrayValue) item.get("arguments")).items()) {
                            argIds.add(((StringValue) ((ObjectValue) rawArg).get("id")).value());
                        }
                        List<SiteDescriptor> sites = new ArrayList<>();
                        for (WireValue rawSite : ((ArrayValue) item.get("sites")).items()) {
                            ObjectValue s = (ObjectValue) rawSite;
                            sites.add(new SiteDescriptor(
                                    ((StringValue) s.get("id")).value(),
                                    ((StringValue) s.get("operation")).value(),
                                    ((StringValue) s.get("effect")).value()));
                        }
                        list.add(new RecipeEntry(
                                new RecipeDescriptor(id, goal, argIds, sites),
                                item.get("basis"),
                                item.get("expected_basis"),
                                item.get("composition")));
                    }
                    catalog = new Catalog(goals, signatures, list);
                    return catalog;
                }
            } catch (IOException error) {
                throw new IllegalStateException("Failed to load goal catalog", error);
            }
        }
    }

    public static List<String> goalIds() {
        return loadCatalog().goals;
    }

    public static List<String> recipeIds() {
        return loadCatalog().recipes.stream().map(e -> e.descriptor().id()).toList();
    }

    public static List<String> recipesForGoal(String goalId) {
        return loadCatalog().byGoal.getOrDefault(goalId, List.of());
    }

    public static Optional<RecipeDescriptor> recipeDescriptor(String recipeId) {
        RecipeEntry entry = loadCatalog().byId.get(recipeId);
        return entry == null ? Optional.empty() : Optional.of(entry.descriptor());
    }

    public static SemanticExecution.AdmittedComposition admit(String recipeId) {
        Catalog loaded = loadCatalog();
        RecipeEntry entry = loaded.byId.get(recipeId);
        if (entry == null) throw new IllegalArgumentException("Unknown recipe: " + recipeId);
        return ADMITTED.computeIfAbsent(recipeId, ignored -> {
            ObjectValue exchange = new ObjectValue(List.of(
                    new Member("schema", new StringValue("ncoh-checked-generation@5")),
                    new Member("basis", entry.basisWire()),
                    new Member("signatures", loaded.signatures),
                    new Member("composition", entry.compositionWire()),
                    new Member("entrypoints", new ArrayValue(List.of()))));
            String expectedJson = SemanticValues.encodeWire(entry.expectedBasisWire());
            String exchangeJson = SemanticValues.encodeWire(exchange);
            SemanticGeneration.GenerationBasis expected = SemanticGeneration.GenerationBasis.decode(expectedJson);
            SemanticGeneration.CheckedGeneration checked = TypeSignatures.admitGeneration(expected, exchangeJson);
            SemanticExecution.AdmittedComposition composition = checked.composition();
            if (composition == null) throw new IllegalStateException("Recipe had no admitted composition");
            return composition;
        });
    }

    public static GoalResult executeRecipe(
            String recipeId,
            Map<String, JsonValue> inputs,
            SiteDispatch dispatch) {
        Catalog loaded = loadCatalog();
        RecipeEntry entry = loaded.byId.get(recipeId);
        if (entry == null) return new GoalExecutionFailure("lookup", "unknown recipe: " + recipeId);
        SemanticExecution.AdmittedComposition admitted;
        try {
            admitted = admit(recipeId);
        } catch (RuntimeException error) {
            return new GoalExecutionFailure("admission", String.valueOf(error.getMessage()));
        }

        Map<String, SiteDescriptor> sitesById = new LinkedHashMap<>();
        for (SiteDescriptor site : entry.descriptor().sites()) sitesById.put(site.id(), site);

        SemanticComposition.PreparedCompositionInput prepared = admitted.prepared();
        List<SemanticExecution.ArgumentValue> args = new ArrayList<>();
        for (SemanticComposition.InitialInput inputSpec : prepared.input().initialInputs()) {
            if (!(inputSpec.source() instanceof SemanticComposition.Argument)) continue;
            String name = inputSpec.id().value();
            if (!inputs.containsKey(name)) {
                args.add(new SemanticExecution.ArgumentValue(inputSpec.id(), new Absent<>()));
            } else {
                JsonValue value = inputs.get(name);
                Slot<JsonValue> slot = (value == null || value instanceof JsonNull)
                        ? new NullSlot<>()
                        : new Present<>(value);
                args.add(new SemanticExecution.ArgumentValue(inputSpec.id(), slot));
            }
        }

        long[] revision = {0L};
        long[] handleSeq = {0L};
        Map<String, JsonValue> completedOutputs = new LinkedHashMap<>();
        JsonValue[] lastCompletedValue = {null};
        NetworkEffect.HostConfiguration config = new NetworkEffect.HostConfiguration(
                Nat.fromLong(BODY_LIMIT), Nat.fromLong(BODY_LIMIT), Optional.empty(), Optional.empty());

        List<SemanticExecution.Provider> providers = new ArrayList<>();
        for (SemanticComposition.FunctionSignature signature : prepared.input().signatures()) {
            String opId = signature.reference().identity();
            if (signature.effect() == SemanticComposition.CompositionEffect.PURE_FUNCTION
                    || signature.effect() == SemanticComposition.CompositionEffect.DATA_ONLY) {
                providers.add(new SemanticExecution.Provider(
                        signature.reference(),
                        new SemanticExecution.PureProvider(portValues -> {
                            Map<String, JsonValue> callInputs = portMap(portValues);
                            SiteOutcome out = dispatch.dispatch(new SiteCall(
                                    recipeId, opId, opId, "PURE",
                                    callInputs.get("params"), callInputs.get("input")));
                            recordCompletedSite(completedOutputs, lastCompletedValue, opId, out);
                            return toCallResult(signature, out);
                        })));
            } else {
                SemanticExecution.NetworkPreparer preparer = portValues -> {
                    long rev = revision[0]++;
                    Map<String, JsonValue> callInputs = portMap(portValues);
                    JsonObj payload = encodeDispatchPayload(opId, callInputs);
                    byte[] bodyBytes = ExactJson.encode(payload).getBytes(StandardCharsets.UTF_8);
                    NetworkEffect.AttemptIdentity attempt = new NetworkEffect.AttemptIdentity(
                            new RequestIdentity(opId, "neco-atproto-java-goal@1", Nat.fromLong(rev)),
                            Nat.zero());
                    NetworkEffect.HttpWireInstruction wire = new NetworkEffect.HttpWireInstruction(
                            "POST",
                            "https://goal.local/" + opId,
                            List.of(),
                            ByteString.copyOf(bodyBytes));
                    return new SemanticExecution.ProviderSuccess<>(new SemanticExecution.Ready(
                            new NetworkEffect.AttemptInput(attempt, wire, Optional.empty(), config)));
                };
                SemanticExecution.NetworkDecoder decoder = response -> {
                    try {
                        String text = new String(response.body().toArray(), StandardCharsets.UTF_8);
                        ObjectValue obj = (ObjectValue) Json.parse(text);
                        String outcome = ((StringValue) obj.get("outcome")).value();
                        ObjectValue outObj = (ObjectValue) obj.get("outputs");
                        Map<String, JsonValue> outMap = new LinkedHashMap<>();
                        for (Member m : outObj.members()) outMap.put(m.key(), WireJson.fromWire(m.value()));
                        return toCallResult(signature, new SiteOutcome(outcome, outMap));
                    } catch (IOException | RuntimeException error) {
                        return new SemanticExecution.ProviderRejected<>(
                                new SemanticExecution.ProviderFailure(
                                        new SemanticComposition.SiteId(opId),
                                        "response decode failed: " + error.getMessage()));
                    }
                };
                providers.add(new SemanticExecution.Provider(
                        signature.reference(),
                        new SemanticExecution.PreparedHttpProvider(
                                new SemanticExecution.PreparedNetworkOwner(preparer, decoder))));
            }
        }

        SemanticExecution.RunResult step;
        try {
            step = SemanticExecution.start(
                    admitted, providers, args, NetworkEffect.NetworkState.empty());
        } catch (RuntimeException error) {
            return new GoalExecutionFailure("dispatch", String.valueOf(error.getMessage()), completedResult(completedOutputs, lastCompletedValue[0]));
        }
        while (true) {
            if (step instanceof SemanticExecution.RunRejected rejected) {
                return new GoalExecutionFailure(
                        "execution",
                        String.valueOf(rejected.failure().cause()),
                        completedResult(completedOutputs, lastCompletedValue[0]));
            }
            SemanticExecution.Progress progress = ((SemanticExecution.Progressed) step).progress();
            if (progress instanceof SemanticExecution.Completed completed) {
                SemanticExecution.ExecutionResult result = completed.result();
                if (result instanceof SemanticExecution.Success success) {
                    Map<String, JsonValue> outputs = new LinkedHashMap<>();
                    for (SemanticExecution.GoalValue item : success.outputs()) {
                        outputs.put(item.port().value(), slotToJson(item.value()));
                    }
                    JsonValue primary = outputs.containsKey("output")
                            ? outputs.get("output")
                            : outputs.isEmpty() ? null : outputs.values().iterator().next();
                    return new GoalSuccess(primary, outputs);
                }
                SemanticExecution.DeclaredFailure failure = (SemanticExecution.DeclaredFailure) result;
                return new GoalDeclaredFailure(failure.embedding().value(), slotToJson(failure.value()));
            }
            SemanticExecution.Pending pending = (SemanticExecution.Pending) progress;
            SemanticExecution.NetworkInstruction instruction = pending.instruction();
            if (instruction instanceof SemanticExecution.Send send) {
                NetworkEffect.AttemptIdentity attempt = send.command().prepared().input().attempt();
                ExecutionHandle handle = new ExecutionHandle("goal-exec-" + (++handleSeq[0]));
                try {
                    step = SemanticExecution.resume(
                            pending.execution(),
                            new SemanticExecution.Start(new NetworkEffect.StartObservation.Started(attempt, handle)));
                } catch (RuntimeException error) {
                    return new GoalExecutionFailure("dispatch", String.valueOf(error.getMessage()), completedResult(completedOutputs, lastCompletedValue[0]));
                }
            } else {
                SemanticExecution.Observe observe = (SemanticExecution.Observe) instruction;
                NetworkEffect.StartedAttempt started = observe.started();
                NetworkEffect.AttemptIdentity attempt = started.prepared().input().attempt();
                String siteId = activeSiteId(pending.execution().tree(), attempt.logical().kind());
                SiteDescriptor siteMeta = sitesById.get(siteId);
                SiteOutcome siteOut;
                try {
                    String payloadText = new String(
                            started.prepared().input().instruction().body().toArray(),
                            StandardCharsets.UTF_8);
                    ObjectValue payloadObj = (ObjectValue) Json.parse(payloadText);
                    String opId = ((StringValue) payloadObj.get("operation")).value();
                    ObjectValue inObj = (ObjectValue) payloadObj.get("inputs");
                    Map<String, JsonValue> inMap = new LinkedHashMap<>();
                    for (Member m : inObj.members()) inMap.put(m.key(), WireJson.fromWire(m.value()));
                    String effect = siteMeta != null ? siteMeta.effect() : "HttpRequestResponse";
                    siteOut = dispatch.dispatch(new SiteCall(
                            recipeId, siteId, opId, effect,
                            inMap.get("params"), inMap.get("input")));
                    recordCompletedSite(completedOutputs, lastCompletedValue, siteId, siteOut);
                } catch (IOException | RuntimeException error) {
                    return new GoalExecutionFailure(
                            "dispatch",
                            String.valueOf(error.getMessage()),
                            completedResult(completedOutputs, lastCompletedValue[0]));
                }
                JsonObj responseObj = encodeSiteOutcome(siteOut);
                byte[] respBytes = ExactJson.encode(responseObj).getBytes(StandardCharsets.UTF_8);
                NetworkEffect.RawHttpResponse raw = new NetworkEffect.RawHttpResponse(
                        200, List.of(), ByteString.copyOf(respBytes));
                NetworkEffect.AdapterObservation obs = new NetworkEffect.AdapterObservation.ResponseObservation(
                        attempt,
                        started.handle(),
                        new NetworkEffect.SourceSequence.None(),
                        raw,
                        NetworkEffect.HeaderProvenance.LibraryObserved,
                        new NetworkEffect.EffectStatus.EffectOccurred(
                                new NetworkEffect.EffectWitness(
                                        attempt,
                                        NetworkEffect.EffectWitnessSource.Adapter,
                                        new NetworkEffect.OpaqueEvidence("goal-dispatch"))));
                try {
                    step = SemanticExecution.resume(
                            pending.execution(),
                            new SemanticExecution.Host(new NetworkEffect.HostObservation.Delivered(Nat.zero(), obs)));
                } catch (RuntimeException error) {
                    return new GoalExecutionFailure(
                            "dispatch",
                            String.valueOf(error.getMessage()),
                            completedResult(completedOutputs, lastCompletedValue[0]));
                }
            }
        }
    }

    private static void recordCompletedSite(
            Map<String, JsonValue> completedOutputs,
            JsonValue[] lastCompletedValue,
            String siteId,
            SiteOutcome siteOut) {
        if (!siteOut.outcomeId().equals("success")) {
            return;
        }
        JsonValue rawVal;
        if (siteOut.outputs().containsKey("output")) {
            rawVal = siteOut.outputs().get("output");
        } else if (siteOut.outputs().isEmpty()) {
            rawVal = new JsonNull();
        } else {
            List<JsonMember> members = new ArrayList<>();
            for (Map.Entry<String, JsonValue> entry : siteOut.outputs().entrySet()) {
                members.add(new JsonMember(entry.getKey(), entry.getValue()));
            }
            rawVal = new JsonObj(members);
        }
        JsonValue safe = redactSensitiveFields(rawVal);
        completedOutputs.put(siteId, safe);
        lastCompletedValue[0] = safe;
    }

    private static GoalResult completedResult(Map<String, JsonValue> completedOutputs, JsonValue lastValue) {
        if (completedOutputs.isEmpty()) {
            return null;
        }
        return new GoalSuccess(lastValue, completedOutputs);
    }

    private static JsonValue redactSensitiveFields(JsonValue value) {
        if (value instanceof JsonObj obj) {
            List<JsonMember> members = new ArrayList<>(obj.members().size());
            for (JsonMember member : obj.members()) {
                if (member.key().equals("accessJwt") || member.key().equals("refreshJwt")) {
                    members.add(new JsonMember(member.key(), ExactJson.str("<redacted>")));
                } else {
                    members.add(new JsonMember(member.key(), redactSensitiveFields(member.value())));
                }
            }
            return new JsonObj(members);
        }
        if (value instanceof ExactJson.JsonArr arr) {
            List<JsonValue> items = new ArrayList<>(arr.items().size());
            for (JsonValue item : arr.items()) {
                items.add(redactSensitiveFields(item));
            }
            return new ExactJson.JsonArr(items);
        }
        return value;
    }

    private static String activeSiteId(SemanticComposition.PlanTree tree, String fallback) {
        if (tree instanceof SemanticComposition.InvokeTree invoke) {
            return invoke.invocation().site().value();
        }
        return fallback;
    }

    private static Map<String, JsonValue> portMap(List<SemanticExecution.PortValue> ports) {
        Map<String, JsonValue> map = new LinkedHashMap<>();
        for (SemanticExecution.PortValue port : ports) {
            if (port.value() instanceof Present<JsonValue> present) {
                map.put(port.port().value(), present.value());
            } else if (port.value() instanceof NullSlot<JsonValue>) {
                map.put(port.port().value(), new JsonNull());
            }
        }
        return map;
    }

    private static JsonValue slotToJson(Slot<JsonValue> slot) {
        if (slot instanceof Present<JsonValue> present) return present.value();
        return new JsonNull();
    }

    private static SemanticExecution.ProviderResult<SemanticExecution.CallResult> toCallResult(
            SemanticComposition.FunctionSignature signature,
            SiteOutcome out) {
        SemanticComposition.OutcomeId outcomeId = new SemanticComposition.OutcomeId(out.outcomeId());
        SemanticComposition.OutcomeContract contract = signature.outcomes().stream()
                .filter(c -> c.id().equals(outcomeId))
                .findFirst()
                .orElse(null);
        if (contract == null) {
            return new SemanticExecution.ProviderRejected<>(
                    new SemanticExecution.InvalidOutcome(
                            new SemanticComposition.SiteId(signature.reference().identity()),
                            outcomeId));
        }
        List<SemanticExecution.PortValue> portValues = new ArrayList<>();
        for (SemanticComposition.OutputPort port : contract.valuePorts()) {
            String portName = port.id().value();
            if (!out.outputs().containsKey(portName)) {
                portValues.add(new SemanticExecution.PortValue(port.id(), new Absent<>()));
            } else {
                JsonValue val = out.outputs().get(portName);
                Slot<JsonValue> slot = (val == null || val instanceof JsonNull)
                        ? new NullSlot<>()
                        : new Present<>(val);
                portValues.add(new SemanticExecution.PortValue(port.id(), slot));
            }
        }
        return new SemanticExecution.ProviderSuccess<>(new SemanticExecution.CallResult(outcomeId, portValues));
    }

    private static JsonObj encodeDispatchPayload(String opId, Map<String, JsonValue> inputs) {
        List<JsonMember> inMembers = new ArrayList<>();
        for (Map.Entry<String, JsonValue> entry : inputs.entrySet()) {
            inMembers.add(new JsonMember(entry.getKey(), entry.getValue()));
        }
        return ExactJson.obj("operation", ExactJson.str(opId), "inputs", new JsonObj(inMembers));
    }

    private static JsonObj encodeSiteOutcome(SiteOutcome out) {
        List<JsonMember> members = new ArrayList<>();
        for (Map.Entry<String, JsonValue> entry : out.outputs().entrySet()) {
            members.add(new JsonMember(entry.getKey(), entry.getValue()));
        }
        return ExactJson.obj("outcome", ExactJson.str(out.outcomeId()), "outputs", new JsonObj(members));
    }
}
