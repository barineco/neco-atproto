package neco.atproto.permission;

import java.util.List;
import java.util.Optional;
import java.util.Objects;
import neco.atproto.adapter.Adapter;
import neco.atproto.wire.Json;
import necoherence.semantic.SemanticValues;
import static necoherence.semantic.SemanticValues.*;
import static neco.atproto.permission.Permission.*;

public final class PermissionSmoke {
    private static int checks;
    private static final IncludeContext UNAVAILABLE = new Unavailable();
    private static final IncludeContext ABSENT = new Resolved(Optional.empty());
    private static final String AUDIENCE = "did:web:api.example.com#svc_appview";
    private static final IncludeContext INCLUDED = new Resolved(Optional.of(AUDIENCE));
    private static final String SET = "app.example.feed.authOnlyPost";

    public static void main(String[] args) throws Exception {
        String repo = "{\"type\":\"permission\",\"resource\":\"repo\",\"collection\":[\"app.example.feed.post\",\"app.example.feed.child.post\"]}";
        Interpretation understood = interpret(Json.parse(repo));
        equal(understood.status(), Status.Understood);
        for (String collection : List.of("app.example.feed.post", "app.example.feed.child.post")) {
            for (String action : List.of("create", "update", "delete")) {
                equal(authorize(SET, understood, repo(collection, action), UNAVAILABLE), Authorization.Allowed);
            }
        }
        for (String target : List.of("app.example.feed", "app.example.actor.profile", "app.example.feedx.post")) {
            Interpretation outside = interpret(Json.parse("{\"type\":\"permission\",\"resource\":\"repo\",\"collection\":[\"" + target + "\"]}"));
            equal(authorize(SET, outside, repo(target, "create"), INCLUDED), Authorization.Denied);
            equal(namespaceAuthority(SET, target), false);
        }
        equal(namespaceAuthority(SET, "app.example.feed.post"), true);
        equal(namespaceAuthority(SET, "app.example.feed.deep.child.post"), true);
        equal(namespaceAuthority(SET, "app.example.feeder.post"), false);
        Interpretation deleteOnly = interpret(Json.parse(repo.replace("}", ",\"action\":[\"delete\"]}")));
        equal(authorize(SET, deleteOnly, repo("app.example.feed.post", "delete"), INCLUDED), Authorization.Allowed);
        equal(authorize(SET, deleteOnly, repo("app.example.feed.post", "update"), INCLUDED), Authorization.Denied);
        equal(authorize(SET, understood, repo("app.example.feed.post", "read"), INCLUDED), Authorization.Denied);
        Interpretation pending = interpret(Json.parse(repo.replace("}", ",\"future\":{\"n\":9007199254740993}}")));
        equal(pending.status(), Status.Pending);
        equal(SemanticValues.encodeWire(pending.unknown()), "{\"future\":{\"n\":9007199254740993}}");
        Interpretation exactDecimal = interpret(Json.parse(repo.replace("}", ",\"future\":1.2345678901234567890123456789}")));
        equal(SemanticValues.encodeWire(exactDecimal.unknown()), "{\"future\":1.2345678901234567890123456789}");
        equal(exactDecimal.status(), Status.Pending);
        Interpretation ignored = interpret(Json.parse("{\"type\":\"permission\",\"resource\":\"future\",\"value\":true}"));
        equal(ignored.status(), Status.Ignored);
        equal(ignored.unknown(), ignored.declaration());
        equal(interpret(Json.parse("{\"type\":\"object\"}")).status(), Status.Ignored);
        equal(interpret(Domain.DeclaredData, Json.parse("{\"type\":\"object\"}"), UNAVAILABLE).status(), Status.DeclaredData);
        equal(interpret(Json.parse(repo.replace("}", ",\"description\":\"future constraint\"}"))).status(), Status.Understood);
        for (String description : List.of("1", "{}", "[]", "true", "null", "1.5")) {
            WireValue declaration = Json.parse(repo.replace("}", ",\"description\":" + description + "}"));
            Interpretation malformedDescription = interpret(declaration);
            equal(malformedDescription.status(), Status.Ignored);
            equal(Adapter.string(malformedDescription.reason(), "reason"), "invalid");
            equal(malformedDescription.declaration(), declaration);
            equal(authorize(SET, malformedDescription, repo("app.example.feed.post", "create"), UNAVAILABLE), Authorization.Denied);
            equal(admit(Json.parse(document(SemanticValues.encodeWire(declaration)))) instanceof Rejected, true);
        }
        for (String resource : List.of("blob", "account", "identity")) {
            equal(interpret(Json.parse("{\"type\":\"permission\",\"resource\":\"" + resource + "\"}")).status(), Status.Ignored);
        }
        for (String extra : List.of("\"action\":[\"read\"]", "\"action\":[\"delete\",\"delete\"]", "\"action\":null")) {
            equal(interpret(Json.parse(repo.replace("}", "," + extra + "}"))).status(), Status.Ignored);
        }
        String rpc = "{\"type\":\"permission\",\"resource\":\"rpc\",\"lxm\":[\"app.example.feed.getPosts\"],\"inheritAud\":true}";
        Interpretation inherited = interpret(Json.parse(rpc));
        Request api = new Request("rpc", null, null, "app.example.feed.getPosts", AUDIENCE);
        String repeatedRpc = rpc.replace("\"app.example.feed.getPosts\"", "\"app.example.feed.getPosts\",\"app.example.feed.getPosts\"");
        WireValue repeatedDeclaration = Json.parse(repeatedRpc);
        Interpretation repeated = interpret(repeatedDeclaration);
        equal(repeated.status(), Status.Understood);
        equal(repeated.targets(), List.of("app.example.feed.getPosts"));
        equal(repeated.declaration(), repeatedDeclaration);
        equal(SemanticValues.encodeWire(repeated.declaration()), SemanticValues.encodeWire(repeatedDeclaration));
        equal(authorize(SET, repeated, api, INCLUDED), Authorization.Allowed);
        equal(authorize(new PermissionSet(SET, List.of(repeated), new NullValue()), api, INCLUDED), Authorization.Allowed);
        equal(authorize(SET, repeated, api, UNAVAILABLE), Authorization.Unresolved);
        Admission repeatedAdmission = admit(Json.parse(document(repeatedRpc)));
        equal(repeatedAdmission instanceof Admitted, true);
        equal(((Admitted) repeatedAdmission).value().permissions().getFirst().status(), Status.Understood);
        equal(((Admitted) repeatedAdmission).value().permissions().getFirst().declaration(), repeatedDeclaration);
        equal(authorize(((Admitted) repeatedAdmission).value(), api, INCLUDED), Authorization.Allowed);
        String repeatedCollection = repo.replace("app.example.feed.child.post", "app.example.feed.post");
        String repeatedAction = repo.replace("}", ",\"action\":[\"delete\",\"delete\"]}");
        for (String duplicate : List.of(repeatedCollection, repeatedAction)) {
            Interpretation rejected = interpret(Json.parse(duplicate));
            equal(rejected.status(), Status.Ignored);
            equal(rejected.declaration(), Json.parse(duplicate));
            equal(authorize(SET, rejected, repo("app.example.feed.post", "delete"), INCLUDED), Authorization.Denied);
            equal(admit(Json.parse(document(duplicate))) instanceof Rejected, true);
        }
        equal(authorize(SET, inherited, api, UNAVAILABLE), Authorization.Unresolved);
        equal(authorize(SET, inherited, api, INCLUDED), Authorization.Allowed);
        equal(authorize(SET, inherited, api, ABSENT), Authorization.Denied);
        equal(interpret(Json.parse(rpc), ABSENT).status(), Status.Ignored);
        equal(interpret(Json.parse(rpc), UNAVAILABLE).status(), Status.Understood);
        equal(authorize(SET, inherited, new Request("rpc", null, null, "app.example.feed.getPosts", "did:web:other.test#svc"), INCLUDED), Authorization.Denied);
        Interpretation invalidAudience = interpret(Json.parse(rpc.replace("}", ",\"aud\":\"*\"}")));
        equal(invalidAudience.status(), Status.Ignored);
        equal(authorize(SET, invalidAudience, api, INCLUDED), Authorization.Denied);
        String wildcardRpc = rpc.replace("\"inheritAud\":true", "\"aud\":\"*\"");
        equal(authorize(SET, interpret(Json.parse(wildcardRpc)), api, UNAVAILABLE), Authorization.Allowed);
        equal(authorize(SET, interpret(Json.parse(wildcardRpc)), new Request("rpc", null, null, "app.example.feed.getPosts", null), INCLUDED), Authorization.Denied);
        equal(interpret(Json.parse(wildcardRpc.replace("app.example.feed.getPosts", "*"))).status(), Status.Ignored);
        equal(interpret(Json.parse(wildcardRpc.replace("app.example.feed.getPosts", "app.example.feed.*"))).status(), Status.Ignored);
        equal(interpret(Json.parse(wildcardRpc.replace("\"aud\":\"*\"", "\"aud\":\"" + AUDIENCE + "\""))).status(), Status.Ignored);
        for (String fixedAudience : List.of(AUDIENCE, "unsupported-service", "")) {
            String fixedPermission = wildcardRpc.replace("\"aud\":\"*\"", "\"aud\":\"" + fixedAudience + "\"");
            WireValue fixedDeclaration = Json.parse(fixedPermission);
            Admission fixedAdmission = admit(Json.parse(document(fixedPermission)));
            equal(fixedAdmission instanceof Admitted, true);
            Interpretation fixedInterpretation = ((Admitted) fixedAdmission).value().permissions().getFirst();
            equal(fixedInterpretation.status(), Status.Ignored);
            equal(fixedInterpretation.declaration(), fixedDeclaration);
            equal(authorize(((Admitted) fixedAdmission).value(), api, INCLUDED), Authorization.Denied);
            Admission fixedUnion = admit(Json.parse(document(fixedPermission + "," + repo)));
            equal(fixedUnion instanceof Admitted, true);
            equal(authorize(((Admitted) fixedUnion).value(), repo("app.example.feed.post", "create"), INCLUDED), Authorization.Allowed);
        }
        equal(interpret(Domain.Granular, Json.parse(wildcardRpc.replace("app.example.feed.getPosts", "*").replace("\"aud\":\"*\"", "\"aud\":\"" + AUDIENCE + "\"")), UNAVAILABLE).status(), Status.Understood);
        equal(interpret(Domain.Granular, Json.parse(wildcardRpc.replace("app.example.feed.getPosts", "*")), UNAVAILABLE).status(), Status.Ignored);
        String repeatedWildcard = wildcardRpc.replace("\"app.example.feed.getPosts\"", "\"*\",\"*\"");
        equal(interpret(Json.parse(repeatedWildcard)).status(), Status.Ignored);
        equal(admit(Json.parse(document(repeatedWildcard))) instanceof Rejected, true);
        equal(interpret(Domain.Granular, Json.parse(repeatedWildcard), UNAVAILABLE).status(), Status.Ignored);
        Interpretation granularRepeated = interpret(Domain.Granular,
                Json.parse(repeatedWildcard.replace("\"aud\":\"*\"", "\"aud\":\"" + AUDIENCE + "\"")), UNAVAILABLE);
        equal(granularRepeated.status(), Status.Understood);
        equal(granularRepeated.targets(), List.of("*"));
        equal(((ArrayValue) ((ObjectValue) granularRepeated.declaration()).get("lxm")).items().size(), 2);
        equal(interpret(Domain.Granular, Json.parse(wildcardRpc.replace("app.example.feed.getPosts", "app.example.feed.*")), UNAVAILABLE).status(), Status.Ignored);
        equal(interpret(Domain.Granular, Json.parse(repo.replace("\"app.example.feed.post\",\"app.example.feed.child.post\"", "\"*\"")), UNAVAILABLE).status(), Status.Understood);
        equal(interpret(Domain.Granular, Json.parse(rpc), UNAVAILABLE).status(), Status.Ignored);
        equal(authorize(SET, inherited, api, new Resolved(Optional.of("*"))), Authorization.Allowed);
        equal(interpret(Json.parse(rpc), new Resolved(Optional.of("invalid"))).status(), Status.Ignored);
        PermissionSet union = new PermissionSet(SET, List.of(pending, ignored, inherited, understood), new NullValue());
        equal(authorize(union, repo("app.example.feed.post", "create"), UNAVAILABLE), Authorization.Allowed);
        equal(authorize(union, api, UNAVAILABLE), Authorization.Unresolved);
        equal(authorize(union, api, ABSENT), Authorization.Denied);
        equal(authorize(union, api, INCLUDED), Authorization.Allowed);
        PermissionSet resolvable = new PermissionSet(SET, List.of(inherited, interpret(Json.parse(wildcardRpc))), new NullValue());
        equal(authorize(resolvable, api, UNAVAILABLE), Authorization.Allowed);
        String document = document(repo + "," + rpc + "," + SemanticValues.encodeWire(ignored.declaration()));
        Admission admission = admit(Json.parse(document));
        equal(admission instanceof Admitted, true);
        PermissionSet admitted = ((Admitted) admission).value();
        equal(admitted.permissions().size(), 3);
        equal(authorize(admitted, api, ABSENT), Authorization.Denied);
        equal(authorize(admitted, api, INCLUDED), Authorization.Allowed);
        equal(admit(Json.parse(document(rpc.replace("}", ",\"aud\":\"*\"}")))) instanceof Admitted, true);
        for (String bad : List.of(document.replace("\"lexicon\":1", "\"lexicon\":2"),
                document.replace("\"permissions\"", "\"omitted\""), document(repo.replace("app.example.feed.post", "*")),
                document(repo.replace("app.example.feed.post", "app.example.feed.*")),
                document(repo.replace("}", ",\"action\":[\"read\"]}")))) {
            equal(admit(Json.parse(bad)) instanceof Rejected, true);
        }
        WireValue reason = Json.parse("{\"code\":\"future\"}");
        Adapter.PermissionInterpretation generated = new Adapter.PermissionInterpretation("pending", reason, exact(pending.declaration()), exactFields((ObjectValue) pending.unknown()), new NullValue());
        Interpretation projected = fromAdapter(generated);
        equal(projected.status(), Status.Pending);
        equal(projected.reason(), reason);
        equal(projected.unknown(), pending.unknown());
        equal(projected.declaration(), pending.declaration());
        Adapter.PermissionSet generatedSet = new Adapter.PermissionSet(SET, "marker", List.of(generated,
                new Adapter.PermissionInterpretation("understood", new StringValue("understood"), exact(understood.declaration()), new ObjectValue(List.of()), new NullValue())));
        equal(authorize(fromAdapter(generatedSet), repo("app.example.feed.post", "create"), INCLUDED), Authorization.Allowed);
        Adapter.PermissionSet classified = new Adapter.PermissionSet(SET, "marker", List.of(
                new Adapter.PermissionInterpretation("pending", reason, exact(understood.declaration()), new ObjectValue(List.of()), new NullValue())));
        equal(authorize(fromAdapter(classified), repo("app.example.feed.post", "create"), INCLUDED), Authorization.Denied);
        String createPosts = "{\"type\":\"permission\",\"resource\":\"repo\",\"action\":[\"create\"],\"collection\":[\"app.bsky.feed.post\",\"app.bsky.feed.postgate\",\"app.bsky.feed.threadgate\"]}";
        WireValue createDeclaration = Json.parse(createPosts);
        Adapter.PermissionSet createPostsSet = new Adapter.PermissionSet("app.bsky.authCreatePosts", "marker", List.of(
                new Adapter.PermissionInterpretation("understood", new StringValue("known-resource"), exact(createDeclaration), new ObjectValue(List.of()), new NullValue())));
        PermissionSet restored = fromAdapter(createPostsSet);
        equal(restored.permissions().getFirst().declaration(), createDeclaration);
        equal(authorize(restored, repo("app.bsky.feed.post", "create"), UNAVAILABLE), Authorization.Allowed);
        equal(authorize(restored, repo("app.bsky.feed.post", "delete"), UNAVAILABLE), Authorization.Denied);
        WireValue allExactKinds = Json.parse("{\"null\":null,\"boolean\":true,\"integer\":900719925474099312345,\"decimal\":1.23000000000000000000001,\"string\":\"é\",\"array\":[null,false,{\"nested\":[]}] }");
        equal(fromExactJson(exact(allExactKinds)), allExactKinds);
        equal(fromExactJson(Json.parse("{\"kind\":\"decimal\",\"value\":\"1.2300e+17\"}")), new DecimalValue("1.2300e+17"));
        for (String invalidService : List.of("did:m123:val#svc", "did:12m:val#svc", "did:METHOD:val#svc",
                "did:m:val:#svc", "did:m:val%#svc", "did:m:val/#svc", "did:m:val?#svc",
                "did:m:val#svc#other", "did:m:val#svc%", "did:m:val#svc%2g", "did:m:val#svc space",
                "did:m:" + "v".repeat(2043) + "#svc")) {
            Request invalidRequest = new Request("rpc", null, null, "app.example.feed.getPosts", invalidService);
            equal(authorize(SET, interpret(Json.parse(wildcardRpc)), invalidRequest, UNAVAILABLE), Authorization.Denied);
            equal(authorize(SET, inherited, invalidRequest, UNAVAILABLE), Authorization.Denied);
            equal(interpret(Json.parse(rpc), new Resolved(Optional.of(invalidService))).status(), Status.Ignored);
        }
        for (String invalidPercent : List.of("did:method:val%GG#svc", "did:method:val%2#svc")) {
            String granularJson = wildcardRpc.replace("\"aud\":\"*\"", "\"aud\":\"" + invalidPercent + "\"");
            Interpretation granular = interpret(Domain.Granular, Json.parse(granularJson), UNAVAILABLE);
            equal(granular.status(), Status.Ignored);
            equal(authorize(SET, granular, new Request("rpc", null, null, "app.example.feed.getPosts", invalidPercent), UNAVAILABLE), Authorization.Denied);
            IncludeContext invalidInclude = new Resolved(Optional.of(invalidPercent));
            equal(interpret(Json.parse(rpc), invalidInclude).status(), Status.Ignored);
            equal(authorize(SET, inherited, new Request("rpc", null, null, "app.example.feed.getPosts", invalidPercent), invalidInclude), Authorization.Denied);
        }
        for (String validAudience : List.of("did:m:v#svc", "did:method:val:two#service_name",
                "did:method:val%20encoding#svc", "did:m:v#svc~!$&'()*+,;=:@/?%20",
                "did:m:" + "v".repeat(2042) + "#svc")) {
            Request validRequest = new Request("rpc", null, null, "app.example.feed.getPosts", validAudience);
            equal(authorize(SET, interpret(Json.parse(wildcardRpc)), validRequest, UNAVAILABLE), Authorization.Allowed);
            equal(authorize(SET, inherited, validRequest, new Resolved(Optional.of(validAudience))), Authorization.Allowed);
        }
        for (String field : List.of("description", "title", "detail")) {
            equal(admit(Json.parse(document(repo).replace("\"lexicon\":1", "\"lexicon\":1,\"" + field + "\":1"))) instanceof Rejected, true);
            equal(admit(Json.parse(document(repo).replace("\"type\":\"permission-set\"", "\"type\":\"permission-set\",\"" + field + "\":true"))) instanceof Rejected, true);
            equal(admit(Json.parse(document(repo.replace("}", ",\"" + field + "\":null}")))) instanceof Rejected, true);
        }
        for (String language : List.of("ja", "en-US", "zh-Hant-TW", "de-CH-1901", "x-example", "i-klingon")) {
            equal(admit(Json.parse(document(repo).replace("\"type\":\"permission-set\"", "\"type\":\"permission-set\",\"title:lang\":{\"" + language + "\":\"text\"}"))) instanceof Admitted, true);
        }
        for (String language : List.of("", "123", "en_US", "en-", "en-a", "de-1901-1901", "en-a-foo-a-bar", "x")) {
            equal(admit(Json.parse(document(repo).replace("\"type\":\"permission-set\"", "\"type\":\"permission-set\",\"detail:lang\":{\"" + language + "\":\"text\"}"))) instanceof Rejected, true);
        }
        equal(admit(Json.parse(document(repo).replace("\"type\":\"permission-set\"", "\"type\":\"permission-set\",\"title:lang\":{\"ja\":false}"))) instanceof Rejected, true);
        for (String kind : List.of("query", "procedure", "subscription", "record", "permission-set", "permission", "params", "ref", "union", "unknown")) {
            String extraDefinition = document(repo).replace("\"defs\":{", "\"defs\":{\"extra\":{\"type\":\"" + kind + "\"},");
            equal(admit(Json.parse(extraDefinition)) instanceof Rejected, true);
        }
        for (String name : List.of("", "bad#name", "bad@name", "bad name")) {
            String extraDefinition = document(repo).replace("\"defs\":{", "\"defs\":{\"" + name + "\":{\"type\":\"token\"},");
            equal(admit(Json.parse(extraDefinition)) instanceof Rejected, true);
        }
        equal(admit(Json.parse(document(repo).replace("\"defs\":{", "\"defs\":{\"extra\":{\"type\":\"token\",\"description\":\"text\"},"))) instanceof Admitted, true);
        equal(admit(Json.parse(document(repo).replace("\"defs\":{", "\"defs\":{\"extra\":{\"type\":\"object\"},"))) instanceof Rejected, true);
        for (String permissionJson : List.of("{\"type\":\"permission\",\"resource\":\"future\",\"collection\":1}",
                "{\"type\":\"permission\",\"resource\":\"future\",\"action\":[true]}",
                "{\"type\":\"permission\",\"resource\":\"future\",\"lxm\":null}",
                "{\"type\":\"permission\",\"resource\":\"future\",\"aud\":true}",
                "{\"type\":\"permission\",\"resource\":\"future\",\"inheritAud\":1}",
                "{\"type\":\"permission\",\"resource\":\"blob\",\"accept\":\"image/*\"}",
                "{\"type\":\"permission\",\"resource\":\"account\",\"attr\":\"email\"}")) {
            equal(admit(Json.parse(document(permissionJson))) instanceof Rejected, true);
        }
        equal(admit(Json.parse(document("{\"type\":\"permission\",\"resource\":\"future\",\"lxm\":[\"future\"],\"aud\":\"did:m:v#svc\"}"))) instanceof Admitted, true);
        rejectedHelper("{\"type\":\"object\"}", "/defs/helper/properties", "MissingRequiredAttribute");
        rejectedHelper("{\"type\":\"array\"}", "/defs/helper/items", "MissingAttribute");
        rejectedHelper("{\"type\":\"ref\",\"ref\":\"#other\"}", "/defs/helper/type", "TypeContext");
        rejectedHelper("{\"type\":\"integer\",\"minimum\":\"bad\"}", "/defs/helper/minimum", "AttributeType");
        rejectedHelper("{\"type\":\"integer\",\"minimum\":2,\"default\":1}", "/defs/helper/default", "InvalidDefault");
        rejectedHelper("{\"type\":\"integer\",\"maximum\":2,\"const\":3}", "/defs/helper/const", "InvalidDefault");
        rejectedHelper("{\"type\":\"integer\",\"enum\":[1,2],\"default\":3}", "/defs/helper/default", "InvalidDefault");
        rejectedHelper("{\"type\":\"string\",\"enum\":[\"a\"],\"const\":\"b\"}", "/defs/helper/const", "InvalidDefault");
        rejectedHelper("{\"type\":\"string\",\"maxLength\":1,\"default\":\"é\"}", "/defs/helper/default", "InvalidDefault");
        rejectedHelper("{\"type\":\"string\",\"minGraphemes\":2,\"default\":\"é\"}", "/defs/helper/default", "InvalidDefault");
        rejectedHelper("{\"type\":\"integer\",\"minimum\":3,\"maximum\":1}", "/defs/helper", "InvalidConstraintRange");
        rejectedHelper("{\"type\":\"bytes\",\"minLength\":-1}", "/defs/helper/minLength", "InvalidConstraintRange");
        rejectedHelper("{\"type\":\"string\",\"format\":true}", "/defs/helper/format", "AttributeType");
        rejectedHelper("{\"type\":\"boolean\",\"const\":true,\"default\":false}", "/defs/helper/default", "ExclusiveAttributes");
        rejectedHelper("{\"type\":\"boolean\",\"default\":1}", "/defs/helper/default", "AttributeType");
        rejectedHelper("{\"type\":\"integer\",\"enum\":[1,\"x\"]}", "/defs/helper/enum/1", "AttributeType");
        rejectedHelper("{\"type\":\"integer\",\"enum\":[1,1]}", "/defs/helper/enum", "DuplicateName");
        rejectedHelper("{\"type\":\"string\",\"knownValues\":[false]}", "/defs/helper/knownValues/0", "AttributeType");
        rejectedHelper("{\"type\":\"blob\",\"maxSize\":\"bad\"}", "/defs/helper/maxSize", "AttributeType");
        rejectedHelper("{\"type\":\"blob\",\"accept\":[\"text/ht*\"]}", "/defs/helper/accept", "InvalidConstraintRange");
        rejectedHelper("{\"type\":\"object\",\"properties\":null}", "/defs/helper/properties", "AttributeType");
        rejectedHelper("{\"type\":\"object\",\"properties\":{},\"required\":[\"x\"]}", "/defs/helper/required", "PresenceName");
        rejectedHelper("{\"type\":\"object\",\"properties\":{\"x\":{\"type\":\"string\"}},\"required\":[\"x\",\"x\"]}", "/defs/helper/required", "DuplicateName");
        rejectedHelper("{\"type\":\"object\",\"properties\":{\"x\":{\"type\":\"params\",\"properties\":{}}}}", "/defs/helper/properties/x/type", "TypeContext");
        rejectedHelper("{\"type\":\"object\",\"properties\":{\"x\":{\"type\":\"union\",\"closed\":true,\"refs\":[]}}}", "/defs/helper/properties/x/refs", "EmptyClosedUnion");
        rejectedHelper("{\"type\":\"object\",\"properties\":{\"x\":{\"type\":\"ref\"}}}", "/defs/helper/properties/x/ref", "MissingAttribute");
        rejectedHelper("{\"type\":\"array\",\"items\":{\"type\":\"object\",\"properties\":{}}}", "/defs/helper/items/type", "TypeContext");
        rejectedHelper("{\"type\":\"array\",\"items\":null}", "/defs/helper/items", "AttributeType");
        rejectedHelper("{\"type\":\"not-a-type\"}", "/defs/helper/type", "UnknownType");
        rejectedHelper("{}", "/defs/helper/type", "MissingAttribute");
        rejectedHelper("{\"type\":null}", "/defs/helper/type", "AttributeType");
        for (String helper : List.of("{\"type\":\"object\",\"properties\":{}}",
                "{\"type\":\"object\",\"properties\":{\"x\":{\"type\":\"ref\",\"ref\":\"#other\"}},\"nullable\":[\"x\"]}",
                "{\"type\":\"array\",\"items\":{\"type\":\"string\"},\"minLength\":0,\"maxLength\":2}",
                "{\"type\":\"boolean\",\"default\":false}",
                "{\"type\":\"integer\",\"minimum\":2,\"maximum\":3,\"enum\":[2,3],\"default\":2}",
                "{\"type\":\"string\",\"format\":\"did\",\"default\":\"did:plc:abc\"}",
                "{\"type\":\"string\",\"format\":\"future-format\",\"default\":\"wrong\"}",
                "{\"type\":\"string\",\"minLength\":2,\"maxLength\":2,\"default\":\"é\"}",
                "{\"type\":\"string\",\"minGraphemes\":1,\"maxGraphemes\":1,\"default\":\"é\"}",
                "{\"type\":\"blob\",\"accept\":[\"*/*\",\"image/*\",\"application/x!#$%&'+-.^_`|~\"]}",
                "{\"type\":\"cid-link\"}", "{\"type\":\"token\",\"description\":\"symbol\"}")) {
            equal(admit(Json.parse(helperDocument(helper))) instanceof Admitted, true);
        }
        equal(generatedSets().size(), Adapter.PERMISSION_SETS.size());
        rejectedHelper("{\"type\":\"string\",\"format\":\"did\",\"default\":\"wrong\"}", "/defs/helper/default", "InvalidDefault");
        equal(Adapter.format_defined("did"), true);
        equal(Adapter.recognize_format("did", "wrong"), Optional.of(false));
        equal(Adapter.recognize_format("did", "did:plc:abc"), Optional.of(true));
        equal(Adapter.format_defined("future-format"), false);
        equal(Adapter.recognize_format("future-format", "wrong"), Optional.empty());
        rejectedHelper("{\"type\":\"string\",\"format\":\"did\",\"const\":\"wrong\"}", "/defs/helper/const", "InvalidDefault");
        rejectedHelper("{\"type\":\"object\",\"properties\":{\"x\":{\"type\":\"string\",\"format\":\"did\",\"default\":\"wrong\"}}}", "/defs/helper/properties/x/default", "InvalidDefault");
        equal(admit(Json.parse(helperDocument("{\"type\":\"string\",\"format\":\"future-format\",\"const\":\"wrong\"}"))) instanceof Admitted, true);
        System.out.println("Java permission smoke: " + checks + " checks passed; admission, interpretation, authority, repo actions, audience, set union, exact values");
    }

    private static String document(String permissions) {
        return "{\"lexicon\":1,\"id\":\"" + SET + "\",\"defs\":{\"main\":{\"type\":\"permission-set\",\"permissions\":[" + permissions + "]}}}";
    }
    private static String helperDocument(String helper) {
        return document("").replace("\"defs\":{", "\"defs\":{\"helper\":" + helper + ",");
    }
    private static void rejectedHelper(String helper, String pointer, String condition) throws Exception {
        Admission admission = admit(Json.parse(helperDocument(helper)));
        equal(admission instanceof Rejected, true);
        Rejected rejected = (Rejected) admission;
        equal(rejected.pointer(), pointer);
        equal(rejected.condition(), condition);
    }
    private static WireValue exact(WireValue value) {
        String kind;
        WireValue payload;
        if (value instanceof NullValue) return new ObjectValue(List.of(new Member("kind", new StringValue("null"))));
        if (value instanceof BooleanValue) { kind = "boolean"; payload = value; }
        else if (value instanceof StringValue) { kind = "string"; payload = value; }
        else if (value instanceof IntegerValue number) { kind = "integer"; payload = new StringValue(number.value().toString()); }
        else if (value instanceof DecimalValue number) { kind = "decimal"; payload = new StringValue(number.text()); }
        else if (value instanceof ArrayValue array) { kind = "array"; payload = new ArrayValue(array.items().stream().map(PermissionSmoke::exact).toList()); }
        else {
            kind = "object";
            payload = new ArrayValue(((ObjectValue) value).members().stream().map(member -> (WireValue) new ObjectValue(List.of(
                    new Member("key", new StringValue(member.key())), new Member("value", exact(member.value()))))).toList());
        }
        return new ObjectValue(List.of(new Member("kind", new StringValue(kind)), new Member("value", payload)));
    }
    private static ObjectValue exactFields(ObjectValue value) {
        return new ObjectValue(value.members().stream().map(member -> new Member(member.key(), exact(member.value()))).toList());
    }
    private static Request repo(String collection, String action) { return new Request("repo", collection, action, null, null); }
    private static void equal(Object actual, Object expected) {
        checks++;
        if (!Objects.equals(actual, expected)) throw new AssertionError("Expected " + expected + ", got " + actual);
    }
}
