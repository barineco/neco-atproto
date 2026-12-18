// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

package neco.atproto.client;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import neco.atproto.goals.Goals;
import neco.atproto.network.NetworkBinding;
import necoherence.core.Nat;
import necoherence.network.ByteString;
import necoherence.network.NetworkEffect;
import necoherence.progression.ExecutionHandle;
import necoherence.progression.RequestIdentity;
import necoherence.semantic.ExactJson;

public final class SessionStateSmoke {
    private static int checks;

    private SessionStateSmoke() {}

    private static void equal(Object actual, Object expected) {
        checks++;
        if (!Objects.equals(actual, expected)) {
            throw new AssertionError("Expected " + expected + ", got " + actual);
        }
    }

    private static void require(boolean condition, String message) {
        checks++;
        if (!condition) {
            throw new AssertionError(message);
        }
    }

    private static NetworkBinding.OperationExecution sampleExecution(
            String operationId,
            NetworkEffect.NetworkOutcome outcome,
            String handle) {
        var attempt = new NetworkEffect.AttemptIdentity(
                new RequestIdentity(operationId, "session-state-smoke@1", Nat.zero()),
                Nat.zero());
        ExecutionHandle execHandle = handle != null ? new ExecutionHandle(handle) : null;
        return new NetworkBinding.OperationExecution(
                NetworkEffect.NetworkState.empty(),
                new NetworkEffect.NetworkTerminal(
                        outcome,
                        new NetworkEffect.EffectStatus.Unknown(
                                NetworkEffect.UnknownEffectReason.HostFailure)),
                1,
                1,
                new NetworkBinding.CausalIdentity(attempt, "00", execHandle));
    }

    private static NetworkEffect.NetworkOutcome jsonResponse(int status, String bodyText) {
        byte[] raw = bodyText == null ? new byte[0] : bodyText.getBytes(StandardCharsets.UTF_8);
        return new NetworkEffect.NetworkOutcome.Response(
                new NetworkEffect.RawHttpResponse(
                        status,
                        List.of(new NetworkEffect.RawHeaderField(
                                "content-type",
                                ByteString.copyOf("application/json".getBytes(StandardCharsets.UTF_8)))),
                        ByteString.copyOf(raw)),
                NetworkEffect.HeaderProvenance.LibraryNormalized);
    }

    private static String extractAuthorization(NetworkEffect.HttpWireInstruction instruction) {
        for (var field : instruction.headers()) {
            if (field.name().equalsIgnoreCase("authorization")) {
                return new String(field.value().toArray(), StandardCharsets.UTF_8);
            }
        }
        return null;
    }

    private record RecordedCall(String operationId, String authorization) {}

    private static final class FakeExecutor implements NetworkBinding.OperationExecutor {
        @FunctionalInterface
        interface Handler {
            NetworkBinding.OperationExecution handle(
                    String operationId,
                    NetworkEffect.HttpWireInstruction instruction);
        }

        private final String endpoint;
        private final Handler handler;
        final List<RecordedCall> calls = new CopyOnWriteArrayList<>();

        FakeExecutor(String endpoint, Handler handler) {
            this.endpoint = endpoint;
            this.handler = handler;
        }

        @Override
        public String endpoint() {
            return endpoint;
        }

        @Override
        public NetworkBinding.OperationExecution execute(
                String operationId,
                NetworkEffect.HttpWireInstruction instruction) {
            calls.add(new RecordedCall(operationId, extractAuthorization(instruction)));
            return handler.handle(operationId, instruction);
        }
    }

    private static void testTransitions() {
        String endpoint = "https://pds.example";
        FakeExecutor noop = new FakeExecutor(endpoint, (op, inst) -> {
            throw new AssertionError("executor must not be called for " + op);
        });
        AtprotoClient client = AtprotoClient.withExecutor(endpoint, noop);
        RefreshExchange<AtprotoClient.Session> absentRefresh = client.refreshSessionExchange();
        require(absentRefresh instanceof RefreshExchange.NotSent<?>, "absent refresh must be NotSent");
        equal(((RefreshExchange.NotSent<?>) absentRefresh).failure().cause(),
                RefreshExchange.NotSentCause.MISSING_CREDENTIAL);
        equal(noop.calls.size(), 0);

        AtprotoClient bearer = client.withBearer("did:plc:alice", "alice.test", "acc-bearer");
        require(bearer.session().isPresent(), "withBearer must present session");
        RefreshExchange<AtprotoClient.Session> bearerRefresh = bearer.refreshSessionExchange();
        require(bearerRefresh instanceof RefreshExchange.NotSent<?>, "bearer refresh must be NotSent");
        equal(((RefreshExchange.NotSent<?>) bearerRefresh).failure().cause(),
                RefreshExchange.NotSentCause.MISSING_CREDENTIAL);
        RefreshExchange<Void> bearerDelete = bearer.deleteSessionExchange();
        require(bearerDelete instanceof RefreshExchange.NotSent<?>, "bearer delete must be NotSent");
        equal(((RefreshExchange.NotSent<?>) bearerDelete).failure().cause(),
                RefreshExchange.NotSentCause.MISSING_CREDENTIAL);
        equal(noop.calls.size(), 0);

        String secret1 = "secret-ref-1";
        String secret2 = "secret-ref-2";
        String secretAccess2 = "secret-acc-2";
        FakeExecutor seqExec = new FakeExecutor(endpoint, (op, inst) -> {
            String auth = extractAuthorization(inst);
            if ("Bearer secret-ref-1".equals(auth)) {
                return sampleExecution(
                        op,
                        jsonResponse(
                                200,
                                "{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"accessJwt\":\""
                                        + secretAccess2 + "\",\"refreshJwt\":\"" + secret2 + "\"}"),
                        "h1");
            }
            return sampleExecution(op, jsonResponse(400, "{\"error\":\"ExpiredToken\"}"), "h2");
        });
        AtprotoClient restored = AtprotoClient.withExecutor(endpoint, seqExec)
                .restoreSession(new AtprotoClient.SavedSession(
                        "did:plc:alice", "alice.test", "secret-acc-1", secret1));

        RefreshExchange<AtprotoClient.Session> first = restored.refreshSessionExchange();
        require(first instanceof RefreshExchange.Accepted<?>, "first refresh must succeed");
        AtprotoClient.Session view = ((RefreshExchange.Accepted<AtprotoClient.Session>) first).value();
        equal(view.accessJwt(), secretAccess2);
        require(view.refreshCredential() == null, "returned view must not expose refreshCredential");

        RefreshExchange<AtprotoClient.Session> rejected = restored.refreshSessionExchange();
        require(rejected instanceof RefreshExchange.Rejected<?>, "400 must be Rejected");
        equal(seqExec.calls.get(1).authorization(), "Bearer " + secret2);

        RefreshExchange<AtprotoClient.Session> afterRejected = restored.refreshSessionExchange();
        require(afterRejected instanceof RefreshExchange.NotSent<?>, "after rejected must be NotSent");
        equal(((RefreshExchange.NotSent<?>) afterRejected).failure().cause(),
                RefreshExchange.NotSentCause.REFRESH_CONSUMED);
        RefreshExchange<Void> deleteAfterRejected = restored.deleteSessionExchange();
        require(deleteAfterRejected instanceof RefreshExchange.NotSent<?>, "delete after rejected must be NotSent");
        equal(((RefreshExchange.NotSent<?>) deleteAfterRejected).failure().cause(),
                RefreshExchange.NotSentCause.REFRESH_CONSUMED);
        equal(seqExec.calls.size(), 2);

        FakeExecutor delExec = new FakeExecutor(endpoint, (op, inst) ->
                sampleExecution(op, jsonResponse(200, null), "h-del"));
        AtprotoClient forDelete = AtprotoClient.withExecutor(endpoint, delExec)
                .restoreSession(new AtprotoClient.SavedSession("did:plc:alice", "alice.test", "acc-3", "ref-3"));
        RefreshExchange<Void> deleted = forDelete.deleteSessionExchange();
        require(deleted instanceof RefreshExchange.Accepted<?>, "deleteSessionExchange must succeed");
        require(forDelete.session().isEmpty(), "session must be cleared after deleteSessionExchange");
        equal(delExec.calls.get(0).authorization(), "Bearer ref-3");

        FakeExecutor badLoginExec = new FakeExecutor(endpoint, (op, inst) ->
                sampleExecution(op, jsonResponse(200, "{\"did\":\"did:plc:alice\"}"), "h-bad-login"));
        AtprotoClient badLoginClient = AtprotoClient.withExecutor(endpoint, badLoginExec);
        boolean badSchema = false;
        try {
            badLoginClient.login("alice.test", "pw");
        } catch (AtprotoClient.ClientException ex) {
            badSchema = ex.sessionKind().equals(Optional.of(AtprotoClient.SessionFailureKind.SCHEMA));
        }
        require(badSchema, "incomplete createSession 2xx must produce schema failure");
        require(badLoginClient.session().isEmpty(), "failed login must keep holder absent");
    }

    private static void testSendTime() {
        String endpoint = "https://pds.example";
        var cfg = new NetworkEffect.HostConfiguration(
                Nat.fromLong(1024), Nat.fromLong(1024), Optional.empty(), Optional.empty());
        var attempt = new NetworkEffect.AttemptIdentity(
                new RequestIdentity("com.atproto.server.refreshSession", "t", Nat.zero()),
                Nat.zero());

        AtomicReference<AtprotoClient> clientRef = new AtomicReference<>();
        AtomicReference<SessionState> observedStateAtSend = new AtomicReference<>();
        FakeExecutor preSendFailExec = new FakeExecutor(endpoint, (op, inst) -> {
            observedStateAtSend.set(clientRef.get().sessionHolder().get());
            return sampleExecution(
                    op,
                    new NetworkEffect.NetworkOutcome.Failed(
                            new NetworkEffect.NetworkHostFailure(
                                    attempt,
                                    NetworkEffect.HostStage.Start,
                                    cfg,
                                    new NetworkEffect.HostFailure.ExecutionStartFailed())),
                    null);
        });
        AtprotoClient preClient = AtprotoClient.withExecutor(endpoint, preSendFailExec)
                .restoreSession(new AtprotoClient.SavedSession("did:plc:alice", "alice.test", "acc-1", "ref-1"));
        clientRef.set(preClient);

        RefreshExchange<AtprotoClient.Session> preRes = preClient.refreshSessionExchange();
        require(preRes instanceof RefreshExchange.NotSent<?>, "pre-send failure must be NotSent");
        equal(((RefreshExchange.NotSent<?>) preRes).failure().cause(),
                RefreshExchange.NotSentCause.EXECUTION_START_FAILED);
        require(observedStateAtSend.get() instanceof SessionState.Present present
                        && present.refresh() instanceof RefreshState.Consumed,
                "holder state at send time must be Consumed");
        require(preClient.sessionHolder().get() instanceof SessionState.Present restored
                        && restored.refresh() instanceof RefreshState.Available,
                "NotSent must restore Available");
        equal(preClient.sessionHolder().get().revision(), 3L);

        FakeExecutor serverErrExec = new FakeExecutor(endpoint, (op, inst) -> {
            if (inst.headers().stream()
                    .anyMatch(h -> h.name().equalsIgnoreCase("authorization")
                            && new String(h.value().toArray(), StandardCharsets.UTF_8).equals("Bearer ref-1"))) {
                return sampleExecution(op, jsonResponse(502, "{\"error\":\"BadGateway\"}"), "h-502");
            }
            throw new AssertionError("expected original token ref-1 after NotSent restore");
        });
        AtprotoClient postClient = AtprotoClient.withExecutor(endpoint, serverErrExec)
                .restoreSession(new AtprotoClient.SavedSession("did:plc:alice", "alice.test", "acc-1", "ref-1"));
        RefreshExchange<AtprotoClient.Session> unknownRes = postClient.refreshSessionExchange();
        require(unknownRes instanceof RefreshExchange.Unknown<?>, "502 must be Unknown");
        require(postClient.sessionHolder().get() instanceof SessionState.Present kept
                        && kept.refresh() instanceof RefreshState.Consumed,
                "Unknown must keep Consumed");

        RefreshExchange<AtprotoClient.Session> nextRes = postClient.refreshSessionExchange();
        require(nextRes instanceof RefreshExchange.NotSent<?>, "next refresh after Unknown must be NotSent");
        equal(((RefreshExchange.NotSent<?>) nextRes).failure().cause(),
                RefreshExchange.NotSentCause.REFRESH_CONSUMED);
        equal(serverErrExec.calls.size(), 1);
    }

    private static void testFallback() {
        String endpoint = "https://pds.example";
        FakeExecutor failIfCalled = new FakeExecutor(endpoint, (op, inst) -> {
            throw new AssertionError("must not send HTTP for " + op);
        });

        AtprotoClient bearer = AtprotoClient.withExecutor(endpoint, failIfCalled)
                .withBearer("did:plc:alice", "alice.test", "acc-only");
        Goals.GoalResult bearerRes = bearer.runRecipe("session.current.refresh", Map.of());
        require(bearerRes instanceof Goals.GoalExecutionFailure f
                        && f.message().contains("missing_refresh_token"),
                "Unavailable refresh must fail with missing_refresh_token, got: " + bearerRes);

        AtprotoClient absent = AtprotoClient.withExecutor(endpoint, failIfCalled);
        Goals.GoalResult absentRes = absent.runRecipe("session.current.refresh", Map.of());
        require(absentRes instanceof Goals.GoalExecutionFailure f
                        && f.message().contains("missing_session"),
                "Absent refresh must fail with missing_session, got: " + absentRes);

        FakeExecutor errExec = new FakeExecutor(endpoint, (op, inst) ->
                sampleExecution(op, jsonResponse(500, "{\"error\":\"InternalError\"}"), "h-err"));
        AtprotoClient consumed = AtprotoClient.withExecutor(endpoint, errExec)
                .restoreSession(new AtprotoClient.SavedSession("did:plc:alice", "alice.test", "acc-1", "ref-1"));
        require(consumed.refreshSessionExchange() instanceof RefreshExchange.Unknown<?>, "500 must be Unknown");
        Goals.GoalResult consumedRes = consumed.runRecipe("session.current.refresh", Map.of());
        require(consumedRes instanceof Goals.GoalExecutionFailure f
                        && f.message().contains("refresh_consumed"),
                "Consumed refresh must fail with refresh_consumed, got: " + consumedRes);
        equal(failIfCalled.calls.size(), 0);
        equal(errExec.calls.size(), 1);
    }

    private static void testConcurrent() throws Exception {
        String endpoint = "https://pds.example";
        CountDownLatch inFlight = new CountDownLatch(1);
        CountDownLatch releaseFirst = new CountDownLatch(1);
        FakeExecutor exec = new FakeExecutor(endpoint, (op, inst) -> {
            inFlight.countDown();
            try {
                if (!releaseFirst.await(5, TimeUnit.SECONDS)) {
                    throw new AssertionError("timed out waiting for releaseFirst");
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new AssertionError(e);
            }
            return sampleExecution(
                    op,
                    jsonResponse(
                            200,
                            "{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"accessJwt\":\"acc-win\",\"refreshJwt\":\"ref-win\"}"),
                    "h-win");
        });
        AtprotoClient shared = AtprotoClient.withExecutor(endpoint, exec)
                .restoreSession(new AtprotoClient.SavedSession("did:plc:alice", "alice.test", "acc-1", "ref-1"));

        AtomicReference<RefreshExchange<AtprotoClient.Session>> firstResult = new AtomicReference<>();
        AtomicReference<Throwable> firstError = new AtomicReference<>();
        Thread t1 = new Thread(() -> {
            try {
                firstResult.set(shared.refreshSessionExchange());
            } catch (Throwable err) {
                firstError.set(err);
            }
        });
        t1.start();
        require(inFlight.await(5, TimeUnit.SECONDS), "first refresh must enter executor");

        boolean secondRejectedBeforeSend = false;
        try {
            RefreshExchange<AtprotoClient.Session> second = shared.refreshSessionExchange();
            secondRejectedBeforeSend = second instanceof RefreshExchange.NotSent<?> ns
                    && ns.failure().cause() == RefreshExchange.NotSentCause.REFRESH_CONSUMED;
        } catch (AtprotoClient.ClientException ex) {
            secondRejectedBeforeSend = ex.kind.equals("session_superseded");
        }
        require(secondRejectedBeforeSend, "concurrent second refresh must be rejected before send");
        equal(exec.calls.size(), 1);

        releaseFirst.countDown();
        t1.join(5000);
        require(!t1.isAlive(), "first refresh thread must finish");
        require(firstError.get() == null, "first refresh must not throw: " + firstError.get());
        require(firstResult.get() instanceof RefreshExchange.Accepted<?>, "first refresh must succeed");
        equal(shared.session().orElseThrow().accessJwt(), "acc-win");

        CountDownLatch inFlight2 = new CountDownLatch(1);
        CountDownLatch release2 = new CountDownLatch(1);
        FakeExecutor raceExec = new FakeExecutor(endpoint, (op, inst) -> {
            if ("com.atproto.server.refreshSession".equals(op)) {
                inFlight2.countDown();
                try {
                    if (!release2.await(5, TimeUnit.SECONDS)) {
                        throw new AssertionError("timed out waiting for release2");
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new AssertionError(e);
                }
                return sampleExecution(
                        op,
                        jsonResponse(
                                200,
                                "{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"accessJwt\":\"acc-stale\",\"refreshJwt\":\"ref-stale\"}"),
                        "h-stale");
            }
            return sampleExecution(
                    op,
                    jsonResponse(
                            200,
                            "{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"accessJwt\":\"acc-login-wins\",\"refreshJwt\":\"ref-login-wins\"}"),
                    "h-login");
        });
        AtprotoClient raceClient = AtprotoClient.withExecutor(endpoint, raceExec)
                .restoreSession(new AtprotoClient.SavedSession("did:plc:alice", "alice.test", "acc-0", "ref-0"));

        AtomicReference<Throwable> staleErr = new AtomicReference<>();
        Thread tRace = new Thread(() -> {
            try {
                raceClient.refreshSessionExchange();
            } catch (Throwable err) {
                staleErr.set(err);
            }
        });
        tRace.start();
        require(inFlight2.await(5, TimeUnit.SECONDS), "race refresh must enter executor");

        raceClient.login("alice.test", "pw");
        release2.countDown();
        tRace.join(5000);
        require(!tRace.isAlive(), "race thread must finish");
        require(staleErr.get() instanceof AtprotoClient.ClientException ce
                        && ce.kind.equals("session_superseded"),
                "superseded refresh after concurrent login must throw session_superseded");
        equal(raceClient.session().orElseThrow().accessJwt(), "acc-login-wins");
    }

    private static void testLoginReceiver() {
        String endpoint = "https://pds.example";
        FakeExecutor exec = new FakeExecutor(endpoint, (op, inst) -> {
            if ("com.atproto.server.createSession".equals(op)) {
                return sampleExecution(
                        op,
                        jsonResponse(
                                200,
                                "{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"accessJwt\":\"login-acc\",\"refreshJwt\":\"login-ref\"}"),
                        "h-login");
            }
            return sampleExecution(
                    op,
                    jsonResponse(200, "{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\"}"),
                    "h-profile");
        });
        AtprotoClient client = AtprotoClient.withExecutor(endpoint, exec);
        AtprotoClient.LoginResult login = client.login("alice.test", "secret");
        require(login.client() == client, "login must return receiver");
        equal(login.session().did(), "did:plc:alice");
        require(login.session().refreshCredential() == null, "login session view must omit refreshCredential");
        equal(client.session().orElseThrow(), login.session());

        AtprotoClient recipeClient = AtprotoClient.withExecutor(endpoint, exec);
        Goals.GoalResult recipe = recipeClient.runRecipe(
                "profile.current.with-login",
                Map.of("login.input", ExactJson.obj(
                        "identifier", ExactJson.str("alice.test"),
                        "password", ExactJson.str("secret"))));
        require(recipe instanceof Goals.GoalSuccess, "recipe must succeed: " + recipe);
        AtprotoClient.Session held = recipeClient.session().orElseThrow();
        equal(held.accessJwt(), "login-acc");
        require(held.refreshCredential() == null, "session() view must omit refreshCredential");
    }

    private static void testClosedFailureKinds() {
        List<String> kinds = Arrays.stream(AtprotoClient.SessionFailureKind.values())
                .map(AtprotoClient.SessionFailureKind::wireName)
                .toList();
        equal(kinds, List.of(
                "missing_session",
                "missing_refresh_token",
                "refresh_consumed",
                "session_superseded",
                "refresh_via_recipe_only",
                "status",
                "schema",
                "transport"));

        String secretAccess = "secret-access-token-xyz";
        String secretRefresh = "secret-refresh-token-xyz";
        String endpoint = "https://pds.example";
        AtprotoClient anon = AtprotoClient.connect(endpoint);
        try {
            anon.createPost("blocked");
            throw new AssertionError("expected missing_session");
        } catch (AtprotoClient.ClientException ex) {
            equal(ex.sessionKind().orElseThrow(), AtprotoClient.SessionFailureKind.MISSING_SESSION);
        }

        try {
            anon.call("com.atproto.server.refreshSession", null, null);
            throw new AssertionError("expected refresh_via_recipe_only");
        } catch (AtprotoClient.ClientException ex) {
            equal(ex.sessionKind().orElseThrow(), AtprotoClient.SessionFailureKind.REFRESH_VIA_RECIPE_ONLY);
        }

        FakeExecutor errExec = new FakeExecutor(endpoint, (op, inst) ->
                sampleExecution(op, jsonResponse(500, "not-json"), "h-500"));
        AtprotoClient authed = AtprotoClient.withExecutor(endpoint, errExec)
                .restoreSession(new AtprotoClient.SavedSession("did:plc:alice", "alice.test", secretAccess, secretRefresh));
        try {
            authed.getProfile("alice.test");
            throw new AssertionError("expected status");
        } catch (AtprotoClient.ClientException ex) {
            equal(ex.sessionKind().orElseThrow(), AtprotoClient.SessionFailureKind.STATUS);
            require(!String.valueOf(ex.getMessage()).contains(secretAccess), "message must redact access token");
            require(!String.valueOf(ex.getMessage()).contains(secretRefresh), "message must redact refresh token");
            require(!String.valueOf(ex.detail).contains(secretAccess), "detail must redact access token");
            require(!String.valueOf(ex.detail).contains(secretRefresh), "detail must redact refresh token");
        }
    }

    private static void testCompletedResult() {
        String endpoint = "https://pds.example";
        FakeExecutor exec = new FakeExecutor(endpoint, (op, inst) -> {
            if ("com.atproto.server.createSession".equals(op)) {
                return sampleExecution(
                        op,
                        jsonResponse(
                                200,
                                "{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"accessJwt\":\"acc-site1\",\"refreshJwt\":\"ref-site1\"}"),
                        "h-site1");
            }
            return sampleExecution(
                    op,
                    jsonResponse(
                            200,
                            "{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"accessJwt\":\"acc-site2\",\"refreshJwt\":\"ref-site2\"}"),
                    "h-site2");
        });
        AtprotoClient client = AtprotoClient.withExecutor(endpoint, exec);
        Goals.SiteDispatch inner = client.httpDispatcher();
        Goals.GoalResult result = Goals.executeRecipe(
                "profile.current.with-login",
                Map.of("login.input", ExactJson.obj(
                        "identifier", ExactJson.str("alice.test"),
                        "password", ExactJson.str("secret"))),
                siteCall -> {
                    if ("login".equals(siteCall.siteId())) {
                        return inner.dispatch(siteCall);
                    }
                    client.login("alice.test", "concurrent-override");
                    return inner.dispatch(new Goals.SiteCall(
                            siteCall.recipeId(),
                            siteCall.siteId(),
                            "com.atproto.server.refreshSession",
                            "refresh-session",
                            null,
                            null));
                });
        require(result instanceof Goals.GoalExecutionFailure, "expected GoalExecutionFailure, got: " + result);
        Goals.GoalExecutionFailure failure = (Goals.GoalExecutionFailure) result;
        require(failure.message().contains("session_superseded"), "expected session_superseded message: " + failure.message());
        require(failure.detail() instanceof Goals.GoalSuccess, "detail must hold completed GoalSuccess: " + failure.detail());
        Goals.GoalSuccess completed = (Goals.GoalSuccess) failure.detail();
        require(completed.outputs().containsKey("login"), "completed outputs must include login site");
        require(!failure.toString().contains("ref-site1"), "failure must redact refresh token");
        require(!failure.toString().contains("acc-site1"), "failure must redact access token");
    }

    private static void testGenericCall() {
        String endpoint = "https://pds.example";
        FakeExecutor failIfCalled = new FakeExecutor(endpoint, (op, inst) -> {
            throw new AssertionError("generic call must not invoke executor for " + op);
        });
        AtprotoClient client = AtprotoClient.withExecutor(endpoint, failIfCalled)
                .restoreSession(new AtprotoClient.SavedSession("did:plc:alice", "alice.test", "acc-1", "ref-1"));

        for (String op : List.of("com.atproto.server.refreshSession", "com.atproto.server.deleteSession")) {
            boolean rejected = false;
            try {
                client.call(op, null, null);
            } catch (AtprotoClient.ClientException ex) {
                rejected = ex.kind.equals("refresh_via_recipe_only")
                        && ex.sessionKind().equals(Optional.of(AtprotoClient.SessionFailureKind.REFRESH_VIA_RECIPE_ONLY));
            }
            require(rejected, "generic call must reject " + op + " with refresh_via_recipe_only");
        }
        equal(failIfCalled.calls.size(), 0);
    }

    private static void testWorkRevision() {
        String endpoint = "https://pds.example";
        FakeExecutor exec = new FakeExecutor(endpoint, (op, inst) -> {
            if ("com.atproto.server.createSession".equals(op)) {
                return sampleExecution(
                        op,
                        jsonResponse(
                                200,
                                "{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"accessJwt\":\"acc-work-1\",\"refreshJwt\":\"ref-work-1\"}"),
                        "h-w1");
            }
            if ("com.atproto.server.refreshSession".equals(op)) {
                return sampleExecution(
                        op,
                        jsonResponse(
                                200,
                                "{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"accessJwt\":\"acc-work-2\",\"refreshJwt\":\"ref-work-2\"}"),
                        "h-w2");
            }
            return sampleExecution(
                    op,
                    jsonResponse(200, "{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\"}"),
                    "h-profile");
        });
        AtprotoClient client = AtprotoClient.withExecutor(endpoint, exec);
        Goals.SiteDispatch dispatcher = client.httpDispatcher();
        Goals.SiteOutcome firstWrite = dispatcher.dispatch(new Goals.SiteCall(
                "custom",
                "site1",
                "com.atproto.server.createSession",
                "install-session",
                null,
                ExactJson.obj("identifier", ExactJson.str("alice.test"), "password", ExactJson.str("pw"))));
        equal(firstWrite.outcomeId(), "success");

        Goals.SiteOutcome secondWrite = dispatcher.dispatch(new Goals.SiteCall(
                "custom",
                "site2",
                "com.atproto.server.refreshSession",
                "refresh-session",
                null,
                null));
        equal(secondWrite.outcomeId(), "success");
        equal(client.session().orElseThrow().accessJwt(), "acc-work-2");
        equal(exec.calls.get(1).authorization(), "Bearer ref-work-1");
    }

    private static void testSuccessors() {
        String endpoint = "https://pds.example";
        FakeExecutor exec = new FakeExecutor(endpoint, (op, inst) ->
                sampleExecution(
                        op,
                        jsonResponse(
                                200,
                                "{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"accessJwt\":\"acc-next\",\"refreshJwt\":\"ref-next\"}"),
                        "h-succ"));
        AtprotoClient base = AtprotoClient.withExecutor(endpoint, exec);

        AtprotoClient bearer = base.withBearer("did:plc:alice", "alice.test", "acc-only");
        RefreshExchange<AtprotoClient.Session> bearerRes = bearer.refreshSessionExchange();
        require(bearerRes instanceof RefreshExchange.NotSent<?> ns
                        && ns.failure().cause() == RefreshExchange.NotSentCause.MISSING_CREDENTIAL,
                "withBearer must set Unavailable");
        equal(exec.calls.size(), 0);

        AtprotoClient restoredNoRef = base.restoreSession(
                new AtprotoClient.SavedSession("did:plc:alice", "alice.test", "acc-only", null));
        RefreshExchange<AtprotoClient.Session> noRefRes = restoredNoRef.refreshSessionExchange();
        require(noRefRes instanceof RefreshExchange.NotSent<?> ns
                        && ns.failure().cause() == RefreshExchange.NotSentCause.MISSING_CREDENTIAL,
                "restoreSession without refresh must set Unavailable");

        AtprotoClient restoredWithRef = base.restoreSession(
                new AtprotoClient.SavedSession("did:plc:alice", "alice.test", "acc-restored", "ref-restored"));
        AtprotoClient.Session view = restoredWithRef.session().orElseThrow();
        equal(view.accessJwt(), "acc-restored");
        require(view.refreshCredential() == null, "session() view must not expose refreshCredential");

        RefreshExchange<AtprotoClient.Session> okRes = restoredWithRef.refreshSessionExchange();
        require(okRes instanceof RefreshExchange.Accepted<?>, "restoreSession with refresh must permit refresh");
        equal(exec.calls.get(0).authorization(), "Bearer ref-restored");
        equal(((RefreshExchange.Accepted<AtprotoClient.Session>) okRes).value().accessJwt(), "acc-next");

        AtprotoClient cleared = restoredWithRef.withoutSession();
        require(cleared.session().isEmpty(), "withoutSession must start Absent");
        require(restoredWithRef.session().isPresent(), "withoutSession must allocate independent holder");
    }

    public static void main(String[] args) throws Exception {
        Map<String, ThrowingRunnable> tests = Map.of(
                "transitions", SessionStateSmoke::testTransitions,
                "send_time", SessionStateSmoke::testSendTime,
                "fallback", SessionStateSmoke::testFallback,
                "concurrent", SessionStateSmoke::testConcurrent,
                "login_receiver", SessionStateSmoke::testLoginReceiver,
                "closed_failure_kinds", SessionStateSmoke::testClosedFailureKinds,
                "completed_result", SessionStateSmoke::testCompletedResult,
                "generic_call", SessionStateSmoke::testGenericCall,
                "work_revision", SessionStateSmoke::testWorkRevision,
                "successors", SessionStateSmoke::testSuccessors);
        if (args.length == 0) {
            for (String key : List.of(
                    "transitions",
                    "send_time",
                    "fallback",
                    "concurrent",
                    "login_receiver",
                    "closed_failure_kinds",
                    "completed_result",
                    "generic_call",
                    "work_revision",
                    "successors")) {
                tests.get(key).run();
            }
        } else {
            for (String name : args) {
                ThrowingRunnable target = tests.get(name);
                if (target == null) {
                    throw new IllegalArgumentException("Unknown test case: " + name);
                }
                target.run();
            }
        }
        System.out.println("Java session state smoke: " + checks + " checks passed");
    }

    @FunctionalInterface
    private interface ThrowingRunnable {
        void run() throws Exception;
    }
}
