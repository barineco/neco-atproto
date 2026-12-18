package neco.atproto.wire;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import neco.atproto.adapter.Adapter;
import neco.atproto.lexicon.Lexicon;
import necoherence.semantic.SemanticValues;
import necoherence.semantic.SemanticValues.*;

public final class WireSmoke {
    private static int checks;
    public static void main(String[] args) throws Exception {
        if (args.length != 0) {
            ArrayValue expectations = (ArrayValue) Json.parse(Files.readString(Path.of(args[0])));
            List<Member> operations = new ArrayList<>();
            for (WireValue item : expectations.items()) {
                ObjectValue expected = (ObjectValue) item;
                String identity = text(expected.get("id"));
                Wire.Operation operation = success(Wire.operation(identity));
                List<Member> requests = new ArrayList<>();
                for (WireValue requestItem : ((ArrayValue) expected.get("wire_cases")).items()) {
                    ObjectValue request = (ObjectValue) requestItem;
                    ObjectValue input = (ObjectValue) request.get("input");
                    Object params = success(operation.decodeParameters(SemanticValues.encodeWire(input.get("params"))));
                    ObjectValue body = (ObjectValue) input.get("body");
                    Object typedBody = Unit.VALUE;
                    if (text(body.get("kind")).equals("json")) typedBody = success(operation.decodeInput(SemanticValues.encodeWire(body.get("value"))));
                    if (text(body.get("kind")).equals("bytes")) {
                        typedBody = new Bytes(HexFormat.of().parseHex(text(body.get("hex"))));
                    }
                    WireValue contentType = input.get("content_type");
                    Wire.Request actual = success(operation.request(params, typedBody,
                            contentType instanceof NullValue ? null : text(contentType)));
                    requests.add(new Member(text(request.get("id")), Json.parse(Wire.normalized(actual))));
                }
                List<Member> errors = new ArrayList<>();
                for (WireValue errorItem : ((ArrayValue) expected.get("error_cases")).items()) {
                    ObjectValue error = (ObjectValue) errorItem;
                    ObjectValue input = (ObjectValue) error.get("input");
                    Wire.ErrorValue actual = operation.decodeError(((IntegerValue) input.get("status")).value().intValueExact(),
                            text(input.get("content_type")), HexFormat.of().parseHex(text(input.get("body_hex"))));
                    errors.add(new Member(text(error.get("id")), Json.parse(Wire.normalized(actual))));
                }
                operations.add(new Member(identity, new ObjectValue(List.of(
                        new Member("operation", Json.parse(Wire.normalized(operation.value()))),
                        new Member("wire_cases", new ObjectValue(requests)), new Member("error_cases", new ObjectValue(errors))))));
            }
            System.out.println(SemanticValues.encodeWire(new ObjectValue(operations)));
            return;
        }
        Wire.Operation timeline = success(Wire.operation("app.bsky.feed.getTimeline"));
        Wire.Request timelineRequest = success(timeline.request(success(timeline.decodeParameters("{}")), Unit.VALUE, null));
        equal(timelineRequest.method(), "GET");
        equal(timelineRequest.path(), "/xrpc/app.bsky.feed.getTimeline");
        equal(timelineRequest.query(), "limit=50");
        Wire.Request explicit = success(timeline.request(success(timeline.decodeParameters("{\"limit\":17}")), Unit.VALUE, null));
        equal(explicit.query(), "limit=17");
        for (String unknown : List.of("true", "null", "{\"nested\":[]}", "[null]")) {
            Wire.Request ignored = success(timeline.request(success(timeline.decodeParameters("{\"future\":" + unknown + ",\"cursor\":\"next\"}")), Unit.VALUE, null));
            equal(java.util.Arrays.stream(ignored.query().split("&")).sorted().toList(), List.of("cursor=next", "limit=50"));
        }
        Wire.Operation notifications = success(Wire.operation("app.bsky.notification.listNotifications"));
        Wire.Request repeated = success(notifications.request(success(notifications.decodeParameters("{\"reasons\":[\"like\",\"follow\"],\"limit\":17}")), Unit.VALUE, null));
        equal(repeated.query().contains("reasons=like&reasons=follow"), true);
        equal(java.util.Arrays.stream(repeated.query().split("&")).sorted().toList(),
                List.of("limit=17", "reasons=follow", "reasons=like"));
        Wire.Operation session = success(Wire.operation("com.atproto.server.createSession"));
        Object credentials = success(session.decodeInput("{\"identifier\":\"alice.test\",\"password\":\"secret\"}"));
        Wire.Request login = success(session.request(Unit.VALUE, credentials, null));
        equal(login.method(), "POST");
        equal(login.contentType(), "application/json");
        ObjectValue loginJson = (ObjectValue) Json.parse(((Wire.JsonBody) login.body()).json());
        equal(text(loginJson.get("identifier")), "alice.test");
        equal(text(loginJson.get("password")), "secret");
        Wire.Result<Object> badCredentials = session.decodeInput("{\"identifier\":\"alice.test\"}");
        if (!(badCredentials instanceof Wire.Failure<?> rejected)) throw new AssertionError("Missing password accepted");
        equal(rejected.path(), List.of("password"));
        equal(SemanticValues.valueConditionTag(rejected.generatedFailure().condition()), "MissingRequired");
        Wire.Failure<?> mismatched = (Wire.Failure<?>) session.request(Unit.VALUE, credentials, "text/plain");
        equal(mismatched.phase(), "input");
        equal(mismatched.condition(), "content-type-mismatch");
        equal(success(session.request(Unit.VALUE, credentials, "Application/JSON; charset=utf-8")).contentType(), "Application/JSON; charset=utf-8");
        Wire.Operation upload = success(Wire.operation("com.atproto.repo.uploadBlob"));
        byte[] opaque = HexFormat.of().parseHex("000180ff0a");
        Wire.Request uploadRequest = success(upload.request(Unit.VALUE, new Bytes(opaque), "application/octet-stream"));
        equal(HexFormat.of().formatHex(((Wire.BytesBody) uploadRequest.body()).bytes()), "000180ff0a");
        equal(uploadRequest.contentType(), "application/octet-stream");
        equal(upload.value().effectClass(), "P-BINARY");
        for (String contentType : new String[]{null, "*/*"}) {
            Wire.Failure<?> missingMime = (Wire.Failure<?>) upload.request(Unit.VALUE, new Bytes(opaque), contentType);
            equal(missingMime.phase(), "input");
            equal(missingMime.condition(), "content-type-required");
        }
        Wire.Operation subscribe = success(Wire.operation("com.atproto.sync.subscribeRepos"));
        equal(success(subscribe.request(success(subscribe.decodeParameters("{\"cursor\":12}")), Unit.VALUE, null)).method(), "GET");
        equal(subscribe.value().effectClass(), "S-FRAME");
        equal(subscribe.value().outputSchemaIdentity(), subscribe.subscription().orElseThrow().message().typeId());
        equal(subscribe.value().auth(), "none");
        Wire.Operation record = success(Wire.operation("com.atproto.repo.getRecord"));
        equal(record.decodeError(400, "application/json", utf8("{\"error\":\"RecordNotFound\"}")) instanceof Wire.DeclaredError, true);
        byte[] unknownBody = utf8("{\"error\":\"FutureError\",\"message\":\"failure é\"}");
        Wire.UnknownError unknown = (Wire.UnknownError) record.decodeError(503, "application/json", unknownBody);
        equal(unknown.status(), 503);
        equal(HexFormat.of().formatHex(unknown.rawBody()), HexFormat.of().formatHex(unknownBody));
        equal(unknown.message(), "failure é");
        Wire.ErrorSchemaViolation missing = (Wire.ErrorSchemaViolation) record.decodeError(400, "application/json", utf8("{}"));
        equal(missing.field(), "/error"); equal(missing.condition(), "required");
        Wire.ErrorSchemaViolation invalid = (Wire.ErrorSchemaViolation) record.decodeError(400, "application/json", utf8("{\"error\":17}"));
        equal(invalid.field(), "/error"); equal(invalid.condition(), "type");
        equal(invalid.generatedFailure().path(), List.of(Json.parse("{\"tag\":\"Field\",\"value\":\"error\"}")));
        Wire.ErrorSchemaViolation whitespace = (Wire.ErrorSchemaViolation) record.decodeError(400, "application/json", utf8("{\"error\":\"Invalid Error\"}"));
        equal(whitespace.condition(), "no_whitespace");
        equal(((Wire.ErrorSchemaViolation) record.decodeError(400, "application/json", utf8("{\"error\":\"Érror\"}"))).condition(), "ascii");
        Wire.NonJsonFailure nonJson = (Wire.NonJsonFailure) record.decodeError(502, "text/html", utf8("<html>Bad Gateway</html>"));
        equal(nonJson.status(), 502);
        equal(HexFormat.of().formatHex(nonJson.rawBody()), HexFormat.of().formatHex(utf8("<html>Bad Gateway</html>")));
        equal(record.decodeError(502, "application/json", HexFormat.of().parseHex("ff")) instanceof Wire.NonJsonFailure, true);
        Wire.Operation blob = success(Wire.operation("com.atproto.sync.getBlob"));
        equal(record.decodeError(502, "application/json", new byte[0]) instanceof Wire.NonJsonFailure, true);
        equal(HexFormat.of().formatHex(((Bytes) success(blob.decodeOutput("application/octet-stream", opaque))).value()), "000180ff0a");
        Wire.Operation resolve = success(Wire.operation("com.atproto.identity.resolveHandle"));
        byte[] resolveBytes = utf8("{\"did\":\"did:plc:abcdefghijklmnopqrstuvwx\"}");
        ObjectValue genericOutput = (ObjectValue) success(resolve.decodeOutput("application/json", resolveBytes));
        equal(text(genericOutput.get("did")), "did:plc:abcdefghijklmnopqrstuvwx");
        Lexicon.TypeComAtprotoIdentityResolveHandleDefsMainOutputSchema typedOutput = success(
                resolve.decodeOutput(
                        "Application/JSON; Charset=\"UTF-8\"",
                        resolveBytes,
                        Lexicon.TypeComAtprotoIdentityResolveHandleDefsMainOutputSchema::fromWire));
        String outputType = resolve.output().orElseThrow().typeId();
        equal(text(((ObjectValue) Json.parse(success(Wire.encode(outputType, typedOutput)))).get("did")), "did:plc:abcdefghijklmnopqrstuvwx");
        byte[] preferences = utf8("{\"preferences\":[]}");
        Wire.Operation preferencesOperation = success(Wire.operation("app.bsky.actor.getPreferences"));
        Lexicon.TypeAppBskyActorGetPreferencesDefsMainOutputSchema typedPreferences = success(
                preferencesOperation.decodeOutput(
                        "application/json",
                        preferences,
                        Lexicon.TypeAppBskyActorGetPreferencesDefsMainOutputSchema::fromWire));
        equal(success(Wire.encode(preferencesOperation.output().orElseThrow().typeId(), typedPreferences)), "{\"preferences\":[]}");
        Wire.Operation getSession = success(Wire.operation("com.atproto.server.getSession"));
        Wire.Failure<?> wrongOutput = (Wire.Failure<?>) getSession.decodeOutput("application/json", preferences);
        equal(wrongOutput.phase(), "output");
        equal(wrongOutput.path(), List.of("did"));
        equal(wrongOutput.condition(), "MissingRequired");
        equal(wrongOutput.responseShape().operation(), "com.atproto.server.getSession");
        equal(wrongOutput.responseShape().kind(), "schema");
        equal(wrongOutput.responseShape().source() instanceof Wire.DecodeCause.SchemaRejection, true);

        for (String badCt : new String[]{null, "", "text/html", "application/json; charset=latin1", "application/json; charset"}) {
            Wire.Failure<?> ctFailure = (Wire.Failure<?>) resolve.decodeOutput(badCt, resolveBytes);
            equal(ctFailure.responseShape().kind(), "content_type");
            equal(ctFailure.responseShape().source() instanceof Wire.DecodeCause.ContentTypeMismatch, true);
        }
        for (byte[] badSyntax : new byte[][]{new byte[0], utf8("{\"did\":"), utf8("{\"did\":\"did:plc:a\",\"did\":\"did:plc:b\"}")}) {
            Wire.Failure<?> syntaxFailure = (Wire.Failure<?>) resolve.decodeOutput("application/json", badSyntax);
            equal(syntaxFailure.responseShape().kind(), "syntax");
            equal(syntaxFailure.responseShape().source() instanceof Wire.DecodeCause.JsonSyntax, true);
        }
        Wire.Failure<?> utf8Failure = (Wire.Failure<?>) resolve.decodeOutput("application/json", new byte[]{(byte) 0xff, (byte) 0xfe, 0});
        equal(utf8Failure.responseShape().kind(), "utf8");
        equal(utf8Failure.responseShape().source() instanceof Wire.DecodeCause.InvalidUtf8, true);

        final class UnlistedWireDecoderException extends RuntimeException {
            UnlistedWireDecoderException(String msg) { super(msg); }
        }
        boolean unlistedPropagated = false;
        try {
            resolve.decodeOutput("application/json", resolveBytes, (rt, wireVal) -> {
                throw new UnlistedWireDecoderException("wire-boom");
            });
        } catch (UnlistedWireDecoderException expected) {
            unlistedPropagated = expected.getMessage().equals("wire-boom");
        }
        equal(unlistedPropagated, true);

        Wire.Operation deleteSession = success(Wire.operation("com.atproto.server.deleteSession"));
        equal(success(deleteSession.decodeOutput("application/json", new byte[0])), Unit.VALUE);
        Wire.Failure<?> deleteNonEmpty = (Wire.Failure<?>) deleteSession.decodeOutput("application/json", utf8("{}"));
        equal(deleteNonEmpty.responseShape().kind(), "schema");
        equal(deleteNonEmpty.responseShape().source() instanceof Wire.DecodeCause.UnexpectedBody, true);
        Wire.Operation getRepo = success(Wire.operation("com.atproto.sync.getRepo"));
        equal(HexFormat.of().formatHex(((Bytes) success(getRepo.decodeOutput("Application/Vnd.Ipld.Car", opaque))).value()), "000180ff0a");
        for (String badRepoCt : new String[]{null, "", "text/plain", "application/json"}) {
            Wire.Failure<?> repoCtFail = (Wire.Failure<?>) getRepo.decodeOutput(badRepoCt, opaque);
            equal(repoCtFail.responseShape().kind(), "content_type");
        }

        Wire.Failure<?> prefMissingAdult = (Wire.Failure<?>) preferencesOperation.decodeOutput(
                "application/json",
                utf8("{\"preferences\":[{\"$type\":\"app.bsky.actor.defs#adultContentPref\"}]}"));
        equal(prefMissingAdult.responseShape().kind(), "schema");
        Wire.Failure<?> prefMissingNux = (Wire.Failure<?>) preferencesOperation.decodeOutput(
                "application/json",
                utf8("{\"preferences\":[{\"$type\":\"app.bsky.actor.defs#bskyAppStatePref\",\"nuxs\":[{\"id\":\"n1\"}]}]}"));
        equal(prefMissingNux.responseShape().kind(), "schema");
        ObjectValue strictPrefs = (ObjectValue) success(preferencesOperation.decodeOutput(
                "application/json",
                utf8("{\"preferences\":[{\"$type\":\"app.bsky.actor.defs#feedViewPref\",\"feed\":\"home\"},{\"$type\":\"app.bsky.actor.defs#mutedWordsPref\",\"items\":[{\"id\":\"m1\",\"value\":\"w\",\"targets\":[\"content\"]}]},{\"$type\":\"app.bsky.actor.defs#verificationPrefs\"},{\"$type\":\"app.bsky.actor.defs#liveEventPreferences\"}]}")));
        ArrayValue prefItems = (ArrayValue) strictPrefs.get("preferences");
        equal(((ObjectValue) prefItems.items().get(0)).get("hideRepliesByUnfollowed"), null);
        ObjectValue mutedItem = (ObjectValue) ((ArrayValue) ((ObjectValue) prefItems.items().get(1)).get("items")).items().get(0);
        equal(mutedItem.get("actorTarget"), null);
        equal(((ObjectValue) prefItems.items().get(2)).get("hideBadges"), null);
        equal(((ObjectValue) prefItems.items().get(3)).get("hideAllFeeds"), null);
        for (String contentType : new String[]{"text/plain", "", null}) {
            equal(record.decodeError(400, contentType, utf8("{\"error\":\"RecordNotFound\"}")) instanceof Wire.DeclaredError, true);
            equal(record.decodeError(503, contentType, utf8("{\"error\":\"FutureError\"}")) instanceof Wire.UnknownError, true);
            Wire.ErrorSchemaViolation error = (Wire.ErrorSchemaViolation) record.decodeError(400, contentType, utf8("{\"error\":17}"));
            equal(error.field(), "/error");
            equal(error.condition(), "type");
        }
        equal(Adapter.OPERATIONS.size() + Adapter.SUBSCRIPTIONS.size(), 64);
        for (Adapter.Operation descriptor : Adapter.OPERATIONS) {
            Wire.Operation operation = success(Wire.operation(descriptor.identity()));
            equal(operation.method(), descriptor.method());
            equal(operation.path(), descriptor.path());
            equal(operation.authBasis().owner(), "SDK route policy");
            equal(operation.authBasis().origins().isEmpty(), false);
            equal(Adapter.origins_for(operation.paramsTypeId()).isEmpty(), false);
            equal(descriptor.externalOutcomes().size(), 0);
        }
        for (Adapter.Subscription descriptor : Adapter.SUBSCRIPTIONS) {
            Wire.Operation operation = success(Wire.operation(descriptor.identity()));
            equal(operation.method(), descriptor.method());
            equal(operation.path(), descriptor.path());
            equal(operation.authBasis().owner(), "SDK route policy");
            equal(operation.subscription().orElseThrow().message().typeId(), descriptor.message().typeId());
        }
        equal(success(Wire.operation("app.bsky.feed.getTimeline")).authBasis().status(), "required");
        equal(success(Wire.operation("app.bsky.actor.getProfile")).authBasis().status(), "optional");
        equal(success(Wire.operation("com.atproto.identity.resolveHandle")).authBasis().status(), "none");
        equal(success(Wire.operation("com.atproto.sync.subscribeRepos")).authBasis().status(), "none");
        equal(Adapter.items(Adapter.EXTERNAL_CATALOG, "conditions").size(), 12);
        equal(Adapter.items(Adapter.EXTERNAL_CATALOG, "bindings").size(), 0);
        Wire.Failure<?> unknownCodec = (Wire.Failure<?>) Wire.decode("unknown.type", "{}");
        equal(unknownCodec.condition(), "UnknownType");
        equal(unknownCodec.codecLookup() instanceof Adapter.UnknownType, true);
        for (String typeId : Adapter.NON_CODECS.keySet()) {
            Wire.Failure<?> nonCodec = (Wire.Failure<?>) Wire.decode(typeId, "{}");
            equal(nonCodec.condition(), "NonCodec");
            equal(nonCodec.codecLookup() instanceof Adapter.NonCodec, true);
        }
        System.out.println("Java wire smoke: " + checks + " checks passed; defaults, repetition, typed bodies/output, error classification, operation provenance");
    }
    private static byte[] utf8(String text) { return text.getBytes(StandardCharsets.UTF_8); }
    private static String text(WireValue value) { return ((StringValue) value).value(); }
    private static <T> T success(Wire.Result<T> result) {
        checks++;
        if (result instanceof Wire.Success<T> success) return success.value();
        throw new AssertionError(result);
    }
    private static void equal(Object actual, Object expected) {
        checks++;
        if (!Objects.equals(actual, expected)) throw new AssertionError("Expected " + expected + ", got " + actual);
    }
}
