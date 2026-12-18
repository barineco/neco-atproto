// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

package neco.atproto.client;

import com.sun.net.httpserver.HttpServer;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.RecordComponent;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import neco.atproto.network.NetworkBinding;
import necoherence.core.Nat;
import necoherence.network.ByteString;
import necoherence.network.NetworkEffect;
import necoherence.progression.ExecutionHandle;
import necoherence.progression.RequestIdentity;

public final class RefreshExchangeSmoke {
    private static int checks;

    private record ObservedRequest(String method, String path, String authorization, String body) {}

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
            NetworkEffect.NetworkOutcome outcome,
            String handle) {
        var attempt = new NetworkEffect.AttemptIdentity(
                new RequestIdentity("com.atproto.server.refreshSession", "test@1", Nat.zero()),
                Nat.zero());
        var instruction = new NetworkEffect.HttpWireInstruction(
                "POST",
                "http://127.0.0.1:1/xrpc/com.atproto.server.refreshSession",
                List.of(),
                ByteString.copyOf(new byte[0]));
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

    private static final class FakeExecutor implements NetworkBinding.OperationExecutor {
        @FunctionalInterface
        interface Handler {
            NetworkBinding.OperationExecution handle(
                    String operationId,
                    NetworkEffect.HttpWireInstruction instruction);
        }

        private final String endpoint;
        private final Handler handler;
        private final List<String> calls = new ArrayList<>();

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
            calls.add(operationId);
            return handler.handle(operationId, instruction);
        }
    }

    private static RefreshExchange.RefreshCredential makeCredential(String refreshToken) {
        return RefreshExchange.RefreshCredential.fromResponseToken(refreshToken).orElseThrow();
    }

    private static void testJavaExchangeOutcomes() {
        RefreshExchange.RefreshCredential cred = makeCredential("refresh-tok");
        var cfg = new NetworkEffect.HostConfiguration(
                Nat.fromLong(1024), Nat.fromLong(1024), Optional.empty(), Optional.empty());
        var attempt = new NetworkEffect.AttemptIdentity(
                new RequestIdentity("com.atproto.server.refreshSession", "t", Nat.zero()),
                Nat.zero());

        FakeExecutor missingExec = new FakeExecutor("http://127.0.0.1:1", (op, inst) ->
                sampleExecution(jsonResponse(200, "{}"), "unused"));
        RefreshExchange<RefreshExchange.RefreshSessionPayload> missingRes =
                RefreshExchange.exchangeRefreshSession(null, missingExec);
        require(missingRes instanceof RefreshExchange.NotSent<?>, "missing credential must be NotSent");
        equal(((RefreshExchange.NotSent<?>) missingRes).failure().cause(),
                RefreshExchange.NotSentCause.MISSING_CREDENTIAL);
        equal(missingExec.calls.size(), 0);

        FakeExecutor startFailedExec = new FakeExecutor("http://127.0.0.1:1", (op, inst) ->
                sampleExecution(
                        new NetworkEffect.NetworkOutcome.Failed(
                                new NetworkEffect.NetworkHostFailure(
                                        attempt,
                                        NetworkEffect.HostStage.Start,
                                        cfg,
                                        new NetworkEffect.HostFailure.UnsupportedUriScheme())),
                        null));
        RefreshExchange<RefreshExchange.RefreshSessionPayload> startRes =
                RefreshExchange.exchangeRefreshSession(cred, startFailedExec);
        require(startRes instanceof RefreshExchange.NotSent<?>, "StartFailed must be NotSent");
        equal(((RefreshExchange.NotSent<?>) startRes).failure().cause(),
                RefreshExchange.NotSentCause.UNSUPPORTED_URI_SCHEME);
        equal(startFailedExec.calls.size(), 1);

        FakeExecutor afterSendExec = new FakeExecutor("http://127.0.0.1:1", (op, inst) ->
                sampleExecution(
                        new NetworkEffect.NetworkOutcome.Failed(
                                new NetworkEffect.NetworkHostFailure(
                                        attempt,
                                        NetworkEffect.HostStage.ResponseHeaders,
                                        cfg,
                                        new NetworkEffect.HostFailure.ResponseHeadersFailed())),
                        "h1"));
        RefreshExchange<RefreshExchange.RefreshSessionPayload> afterRes =
                RefreshExchange.exchangeRefreshSession(cred, afterSendExec);
        require(afterRes instanceof RefreshExchange.Unknown<?>, "after send failure must be Unknown");
        require(((RefreshExchange.Unknown<?>) afterRes).failure().cause()
                        instanceof RefreshExchange.UnknownCause.TransportFailed,
                "after send failure must be TransportFailed");
        equal(afterSendExec.calls.size(), 1);

        FakeExecutor rejectedExec = new FakeExecutor("http://127.0.0.1:1", (op, inst) ->
                sampleExecution(
                        jsonResponse(400, "{\"error\":\"ExpiredToken\",\"message\":\"expired\"}"),
                        "h2"));
        RefreshExchange<RefreshExchange.RefreshSessionPayload> rejectedRes =
                RefreshExchange.exchangeRefreshSession(cred, rejectedExec);
        require(rejectedRes instanceof RefreshExchange.Rejected<?>, "4xx must be Rejected");
        RefreshExchange.Rejection rejection = ((RefreshExchange.Rejected<?>) rejectedRes).rejection();
        equal(rejection.status(), 400);
        equal(rejection.error(), Optional.of(RefreshExchange.OAuthErrorName.EXPIRED_TOKEN));
        equal(rejectedExec.calls.size(), 1);

        FakeExecutor redirectExec = new FakeExecutor("http://127.0.0.1:1", (op, inst) ->
                sampleExecution(jsonResponse(302, "{}"), "h3"));
        RefreshExchange<RefreshExchange.RefreshSessionPayload> redirectRes =
                RefreshExchange.exchangeRefreshSession(cred, redirectExec);
        require(redirectRes instanceof RefreshExchange.Unknown<?>, "3xx must be Unknown");
        equal(((RefreshExchange.Unknown<?>) redirectRes).failure().cause(),
                new RefreshExchange.UnknownCause.UnexpectedStatus(302));

        FakeExecutor invalid2xxExec = new FakeExecutor("http://127.0.0.1:1", (op, inst) ->
                sampleExecution(jsonResponse(200, "{\"did\":\"did:plc:alice\"}"), "h4"));
        RefreshExchange<RefreshExchange.RefreshSessionPayload> invalid2xxRes =
                RefreshExchange.exchangeRefreshSession(cred, invalid2xxExec);
        require(invalid2xxRes instanceof RefreshExchange.Unknown<?>, "invalid 2xx must be Unknown");
        require(((RefreshExchange.Unknown<?>) invalid2xxRes).failure().cause()
                        instanceof RefreshExchange.UnknownCause.InvalidResponseSchema,
                "invalid 2xx must be InvalidResponseSchema");

        FakeExecutor acceptedExec = new FakeExecutor("http://127.0.0.1:1", (op, inst) ->
                sampleExecution(
                        jsonResponse(
                                200,
                                "{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"accessJwt\":\"access-2\",\"refreshJwt\":\"refresh-2\"}"),
                        "h5"));
        RefreshExchange<RefreshExchange.RefreshSessionPayload> acceptedRes =
                RefreshExchange.exchangeRefreshSession(cred, acceptedExec);
        require(acceptedRes instanceof RefreshExchange.Accepted<?>, "valid 2xx must be Accepted");
        equal(((RefreshExchange.Accepted<RefreshExchange.RefreshSessionPayload>) acceptedRes).value().did(),
                "did:plc:alice");
        equal(acceptedExec.calls.size(), 1);

        FakeExecutor delInvalidExec = new FakeExecutor("http://127.0.0.1:1", (op, inst) ->
                sampleExecution(jsonResponse(200, "{\"x\":1}"), "h6"));
        RefreshExchange<Void> delInvalidRes = RefreshExchange.exchangeDeleteSession(cred, delInvalidExec);
        require(delInvalidRes instanceof RefreshExchange.Unknown<?>, "non-empty delete 2xx must be Unknown");

        FakeExecutor delOkExec = new FakeExecutor("http://127.0.0.1:1", (op, inst) ->
                sampleExecution(jsonResponse(200, null), "h7"));
        RefreshExchange<Void> delOkRes = RefreshExchange.exchangeDeleteSession(cred, delOkExec);
        require(delOkRes instanceof RefreshExchange.Accepted<?>, "empty delete 2xx must be Accepted");
        equal(delOkExec.calls.size(), 1);
    }

    private static void testJavaConnectBranch() throws IOException {
        RefreshExchange.RefreshCredential cred = makeCredential("refresh-tok");
        int closedPort;
        try (ServerSocket socket = new ServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1"))) {
            closedPort = socket.getLocalPort();
        }
        var cfg = new NetworkEffect.HostConfiguration(
                Nat.fromLong(1024 * 1024), Nat.fromLong(1024 * 1024), Optional.empty(), Optional.empty());
        try (var closedExecutor = new NetworkBinding.JavaNetworkExecutor(
                "http://127.0.0.1:" + closedPort,
                "test@1",
                cfg)) {
            RefreshExchange<RefreshExchange.RefreshSessionPayload> closedRes =
                    RefreshExchange.exchangeRefreshSession(cred, closedExecutor);
            require(closedRes instanceof RefreshExchange.Unknown<?>,
                    "observed ConnectException must be Unknown, got " + closedRes);
            require(((RefreshExchange.Unknown<?>) closedRes).failure().cause()
                            instanceof RefreshExchange.UnknownCause.TransportFailed,
                    "observed ConnectException cause must be TransportFailed");
        }

        try (var badSchemeExecutor = new NetworkBinding.JavaNetworkExecutor("ftp://invalid", "test@1", cfg)) {
            RefreshExchange<RefreshExchange.RefreshSessionPayload> badSchemeRes =
                    RefreshExchange.exchangeRefreshSession(cred, badSchemeExecutor);
            require(badSchemeRes instanceof RefreshExchange.NotSent<?>,
                    "pre-send invalid endpoint must be NotSent");
        }

        var attempt = new NetworkEffect.AttemptIdentity(
                new RequestIdentity("com.atproto.server.refreshSession", "t", Nat.zero()),
                Nat.zero());
        for (NetworkEffect.HostFailure startFailure : List.of(
                new NetworkEffect.HostFailure.UnsupportedUriScheme(),
                new NetworkEffect.HostFailure.InvalidHostConfiguration(),
                new NetworkEffect.HostFailure.DeadlineControlUnavailable(),
                new NetworkEffect.HostFailure.ExecutionStartFailed())) {
            FakeExecutor startExec = new FakeExecutor("http://127.0.0.1:1", (op, inst) ->
                    sampleExecution(
                            new NetworkEffect.NetworkOutcome.Failed(
                                    new NetworkEffect.NetworkHostFailure(
                                            attempt, NetworkEffect.HostStage.Start, cfg, startFailure)),
                            null));
            RefreshExchange<RefreshExchange.RefreshSessionPayload> startRes =
                    RefreshExchange.exchangeRefreshSession(cred, startExec);
            require(startRes instanceof RefreshExchange.NotSent<?>,
                    "StartFailed(" + startFailure + ") must be NotSent");
        }

        FakeExecutor observedConnExec = new FakeExecutor("http://127.0.0.1:1", (op, inst) ->
                sampleExecution(
                        new NetworkEffect.NetworkOutcome.Failed(
                                new NetworkEffect.NetworkHostFailure(
                                        attempt,
                                        NetworkEffect.HostStage.Start,
                                        cfg,
                                        new NetworkEffect.HostFailure.ConnectionFailed())),
                        "started-1"));
        RefreshExchange<RefreshExchange.RefreshSessionPayload> observedConnRes =
                RefreshExchange.exchangeRefreshSession(cred, observedConnExec);
        require(observedConnRes instanceof RefreshExchange.Unknown<?>,
                "observed Start/ConnectionFailed must be Unknown");
    }

    private static void testGenericDeleteAndMissingCredential() throws IOException {
        List<ObservedRequest> observed = new CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/xrpc/", exchange -> {
            String method = exchange.getRequestMethod();
            String path = exchange.getRequestURI().toString();
            String auth = exchange.getRequestHeaders().getFirst("Authorization");
            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            observed.add(new ObservedRequest(method, path, auth, body));
            if (path.equals("/xrpc/com.atproto.server.createSession")) {
                byte[] raw = "{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"accessJwt\":\"access-tok\",\"refreshJwt\":\"refresh-tok\"}"
                        .getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().set("Content-Type", "application/json");
                exchange.sendResponseHeaders(200, raw.length);
                try (OutputStream out = exchange.getResponseBody()) {
                    out.write(raw);
                }
            } else if (path.equals("/xrpc/com.atproto.server.deleteSession")) {
                exchange.sendResponseHeaders(200, -1);
                exchange.close();
            } else {
                exchange.sendResponseHeaders(404, -1);
                exchange.close();
            }
        });
        server.start();
        String endpoint = "http://127.0.0.1:" + server.getAddress().getPort();
        try {
            AtprotoClient anon = AtprotoClient.connect(endpoint);
            AtprotoClient authed = anon.login("alice.test", "app-password").client();
            observed.clear();

            boolean genericDeleteRejected = false;
            try {
                authed.call("com.atproto.server.deleteSession", null, null);
            } catch (AtprotoClient.ClientException expected) {
                genericDeleteRejected = expected.kind.equals("refresh_via_recipe_only");
            }
            require(genericDeleteRejected, "generic deleteSession call must throw refresh_via_recipe_only");
            equal(observed.size(), 0);

            RefreshExchange<Void> delExchange = authed.deleteSessionExchange();
            require(delExchange instanceof RefreshExchange.Accepted<?>, "deleteSessionExchange must succeed");
            equal(observed.size(), 1);
            equal(observed.get(0).authorization(), "Bearer refresh-tok");

            AtprotoClient bearerOnly = anon.withBearer("did:plc:alice", "alice.test", "access-tok");
            for (String op : List.of("com.atproto.server.refreshSession", "com.atproto.server.deleteSession")) {
                boolean caught = false;
                try {
                    bearerOnly.call(op, null, null);
                } catch (AtprotoClient.ClientException expected) {
                    caught = expected.kind.equals("refresh_via_recipe_only");
                }
                require(caught, op + " via generic call must throw refresh_via_recipe_only");
            }
            RefreshExchange<AtprotoClient.Session> missingRefresh = bearerOnly.refreshSessionExchange();
            require(missingRefresh instanceof RefreshExchange.NotSent<?>, "missing refresh exchange must be NotSent");
            equal(((RefreshExchange.NotSent<?>) missingRefresh).failure().cause(),
                    RefreshExchange.NotSentCause.MISSING_CREDENTIAL);

            RefreshExchange<Void> missingDelete = bearerOnly.deleteSessionExchange();
            require(missingDelete instanceof RefreshExchange.NotSent<?>, "missing delete exchange must be NotSent");
            equal(((RefreshExchange.NotSent<?>) missingDelete).failure().cause(),
                    RefreshExchange.NotSentCause.MISSING_CREDENTIAL);

            equal(observed.size(), 1);
        } finally {
            server.stop(0);
        }
    }

    private static String readHttpRequest(InputStream in) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        byte[] tmp = new byte[1024];
        while (true) {
            int n = in.read(tmp);
            if (n < 0) {
                break;
            }
            buf.write(tmp, 0, n);
            String text = buf.toString(StandardCharsets.ISO_8859_1);
            int headerEnd = text.indexOf("\r\n\r\n");
            if (headerEnd >= 0) {
                int contentLength = 0;
                for (String line : text.substring(0, headerEnd).split("\r\n")) {
                    if (line.toLowerCase().startsWith("content-length:")) {
                        contentLength = Integer.parseInt(line.substring("content-length:".length()).trim());
                    }
                }
                int totalNeeded = headerEnd + 4 + contentLength;
                if (buf.size() >= totalNeeded) {
                    return text;
                }
            }
        }
        return buf.toString(StandardCharsets.ISO_8859_1);
    }

    private static void testJavaNoTransportResendAnd5xx() throws Exception {
        RefreshExchange.RefreshCredential cred = makeCredential("refresh-tok");

        List<ObservedRequest> retryServerReqs = new CopyOnWriteArrayList<>();
        HttpServer retryServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        AtomicInteger nextStatus = new AtomicInteger(503);
        retryServer.createContext("/xrpc/", exchange -> {
            String method = exchange.getRequestMethod();
            String path = exchange.getRequestURI().toString();
            String auth = exchange.getRequestHeaders().getFirst("Authorization");
            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            retryServerReqs.add(new ObservedRequest(method, path, auth, body));
            int status = nextStatus.get();
            if (status == 503) {
                exchange.getResponseHeaders().set("Retry-After", "0");
            }
            byte[] raw = ("{\"error\":\"UpstreamError\",\"status\":" + status + "}").getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(status, raw.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(raw);
            }
        });
        retryServer.start();
        String retryEndpoint = "http://127.0.0.1:" + retryServer.getAddress().getPort();
        var cfg = new NetworkEffect.HostConfiguration(
                Nat.fromLong(1024 * 1024), Nat.fromLong(1024 * 1024), Optional.empty(), Optional.empty());
        try (var exec = new NetworkBinding.JavaNetworkExecutor(retryEndpoint, "test@1", cfg)) {
            RefreshExchange<RefreshExchange.RefreshSessionPayload> res503 =
                    RefreshExchange.exchangeRefreshSession(cred, exec);
            require(res503 instanceof RefreshExchange.Unknown<?>, "503 must be Unknown");
            equal(((RefreshExchange.Unknown<?>) res503).failure().cause(),
                    new RefreshExchange.UnknownCause.ServerErrorStatus(503));
            equal(retryServerReqs.size(), 1);
            equal(retryServerReqs.get(0).method(), "POST");

            nextStatus.set(500);
            RefreshExchange<RefreshExchange.RefreshSessionPayload> res500 =
                    RefreshExchange.exchangeRefreshSession(cred, exec);
            require(res500 instanceof RefreshExchange.Unknown<?>, "500 must be Unknown");
            equal(((RefreshExchange.Unknown<?>) res500).failure().cause(),
                    new RefreshExchange.UnknownCause.ServerErrorStatus(500));
            equal(retryServerReqs.size(), 2);

            nextStatus.set(502);
            RefreshExchange<RefreshExchange.RefreshSessionPayload> res502 =
                    RefreshExchange.exchangeRefreshSession(cred, exec);
            require(res502 instanceof RefreshExchange.Unknown<?>, "502 must be Unknown");
            equal(((RefreshExchange.Unknown<?>) res502).failure().cause(),
                    new RefreshExchange.UnknownCause.ServerErrorStatus(502));
            equal(retryServerReqs.size(), 3);
        } finally {
            retryServer.stop(0);
        }

        List<String> rawRequests = new CopyOnWriteArrayList<>();
        try (ServerSocket listener = new ServerSocket(0, 8, java.net.InetAddress.getByName("127.0.0.1"))) {
            Thread serverThread = new Thread(() -> {
                try {
                    try (Socket conn1 = listener.accept()) {
                        String req1 = readHttpRequest(conn1.getInputStream());
                        rawRequests.add(req1);
                        byte[] loginBody = "{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"accessJwt\":\"access-tok\",\"refreshJwt\":\"refresh-tok\"}"
                                .getBytes(StandardCharsets.UTF_8);
                        String headers = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                                + loginBody.length + "\r\nConnection: keep-alive\r\n\r\n";
                        conn1.getOutputStream().write(headers.getBytes(StandardCharsets.US_ASCII));
                        conn1.getOutputStream().write(loginBody);
                        conn1.getOutputStream().flush();

                        String req2 = readHttpRequest(conn1.getInputStream());
                        if (!req2.isEmpty()) {
                            rawRequests.add(req2);
                        }
                        conn1.close();
                    }
                    try {
                        listener.setSoTimeout(200);
                        try (Socket extra = listener.accept()) {
                            String extraReq = readHttpRequest(extra.getInputStream());
                            if (!extraReq.isEmpty()) {
                                rawRequests.add(extraReq);
                            }
                        }
                    } catch (IOException ignored) {
                    }
                } catch (IOException ignored) {
                }
            });
            serverThread.setDaemon(true);
            serverThread.start();

            String rawEndpoint = "http://127.0.0.1:" + listener.getLocalPort();
            try (var pooledExec = new NetworkBinding.JavaNetworkExecutor(rawEndpoint, "test@1", cfg)) {
                AtprotoClient client = AtprotoClient.withExecutor(rawEndpoint, pooledExec);
                AtprotoClient authed = client.login("alice.test", "app-password").client();
                equal(rawRequests.size(), 1);
                RefreshExchange<AtprotoClient.Session> res = authed.refreshSessionExchange();
                require(res instanceof RefreshExchange.Unknown<?>,
                        "drop on pooled POST must be Unknown, got " + res);
                serverThread.join(5000);
                equal(rawRequests.size(), 2);
            }
        }
    }

    private static Path resolveFixturesDir() {
        List<Path> candidates = List.of(
                Path.of("fixtures"),
                Path.of("packages", "java", "fixtures"));
        for (Path candidate : candidates) {
            if (Files.isDirectory(candidate)) {
                return candidate.toAbsolutePath().normalize();
            }
        }
        throw new AssertionError("Cannot locate packages/java/fixtures directory");
    }

    private static String runJavac(Path javacBin, String classpath, Path outDir, Path sourceFile) throws Exception {
        ProcessBuilder pb = new ProcessBuilder(
                javacBin.toString(),
                "-J-Duser.language=en",
                "-J-Duser.country=US",
                "-cp", classpath,
                "-d", outDir.toString(),
                sourceFile.toString());
        pb.redirectErrorStream(true);
        Process process = pb.start();
        String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        int code = process.waitFor();
        return code + "\n" + output;
    }

    private static void testJavaRefreshVisibility() throws Exception {
        Path fixtures = resolveFixturesDir();
        Path failFile = fixtures.resolve("RefreshExchangeVisibilityFail.java");
        Path okFile = fixtures.resolve("RefreshExchangeVisibilityOk.java");
        require(Files.isRegularFile(failFile), "missing visibility fail fixture");
        require(Files.isRegularFile(okFile), "missing visibility ok fixture");

        Path javaCmd = Path.of(ProcessHandle.current().info().command().orElse("java"));
        Path javacBin = javaCmd.getParent().resolve("javac");
        if (!Files.isExecutable(javacBin)) {
            javacBin = Path.of("javac");
        }
        String classpath = System.getProperty("java.class.path");
        Path outDir = Files.createTempDirectory("java-refresh-visibility-");
        try {
            String failResult = runJavac(javacBin, classpath, outDir, failFile);
            int failCode = Integer.parseInt(failResult.substring(0, failResult.indexOf('\n')));
            String failOutput = failResult.substring(failResult.indexOf('\n') + 1);
            require(failCode != 0, "negative fixture must fail javac");
            require(failOutput.contains("has private access"),
                    "javac failure must report has private access, got: " + failOutput);

            String okResult = runJavac(javacBin, classpath, outDir, okFile);
            int okCode = Integer.parseInt(okResult.substring(0, okResult.indexOf('\n')));
            String okOutput = okResult.substring(okResult.indexOf('\n') + 1);
            require(okCode == 0, "positive control must pass javac, got: " + okOutput);
        } finally {
            try (var walk = Files.walk(outDir)) {
                walk.sorted((a, b) -> b.compareTo(a)).forEach(path -> {
                    try {
                        Files.deleteIfExists(path);
                    } catch (IOException ignored) {
                    }
                });
            }
        }
    }

    private static void testSdkRefreshStringUnexposed() {
        List<String> componentNames = Arrays.stream(AtprotoClient.Session.class.getRecordComponents())
                .map(RecordComponent::getName)
                .toList();
        require(!componentNames.contains("refreshJwt"),
                "Session must not expose refreshJwt record component");
        require(componentNames.contains("refreshCredential"),
                "Session must hold refreshCredential");

        String secret = "secret-refresh-token-value";
        FakeExecutor loginExec = new FakeExecutor("http://127.0.0.1:1", (op, inst) ->
                sampleExecution(
                        jsonResponse(
                                200,
                                "{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"accessJwt\":\"access-tok\",\"refreshJwt\":\""
                                        + secret + "\"}"),
                        "login-1"));
        AtprotoClient.LoginResult login = AtprotoClient.withExecutor("http://127.0.0.1:1", loginExec)
                .login("alice.test", "app-password");
        AtprotoClient.Session session = login.session();
        require(!session.toString().contains(secret), "Session.toString must redact refresh token");
        require(session.refreshCredential() == null, "login session view must not expose refreshCredential");
        require(!makeCredential(secret).toString().contains(secret),
                "RefreshCredential.toString must redact refresh token");

        FakeExecutor errExec = new FakeExecutor("http://127.0.0.1:1", (op, inst) ->
                sampleExecution(jsonResponse(500, "{\"error\":\"InternalError\"}"), "err-1"));
        AtprotoClient authedErr = AtprotoClient.withExecutor("http://127.0.0.1:1", errExec)
                .restoreSession(new AtprotoClient.SavedSession("did:plc:alice", "alice.test", "access-tok", secret));
        RefreshExchange<AtprotoClient.Session> errExchange = authedErr.refreshSessionExchange();
        require(!errExchange.toString().contains(secret), "exchange failure must not contain secret");

        String rotatedSecret = "rotated-secret-refresh-token-value";
        FakeExecutor genericRefreshExec = new FakeExecutor("http://127.0.0.1:1", (op, inst) ->
                sampleExecution(
                        jsonResponse(
                                200,
                                "{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"accessJwt\":\"access-2\",\"refreshJwt\":\""
                                        + rotatedSecret + "\"}"),
                        "refresh-call-1"));
        AtprotoClient authedRefresh = AtprotoClient.withExecutor("http://127.0.0.1:1", genericRefreshExec)
                .restoreSession(new AtprotoClient.SavedSession("did:plc:alice", "alice.test", "access-tok", secret));
        boolean genericRejected = false;
        try {
            authedRefresh.call("com.atproto.server.refreshSession", null, null);
        } catch (AtprotoClient.ClientException expected) {
            genericRejected = expected.kind.equals("refresh_via_recipe_only");
        }
        require(genericRejected, "generic refreshSession call must throw refresh_via_recipe_only");
        RefreshExchange<AtprotoClient.Session> rotatedExchange = authedRefresh.refreshSessionExchange();
        require(rotatedExchange instanceof RefreshExchange.Accepted<?>, "refreshSessionExchange must succeed");
        AtprotoClient.Session rotatedView =
                ((RefreshExchange.Accepted<AtprotoClient.Session>) rotatedExchange).value();
        equal(rotatedView.did(), "did:plc:alice");
        equal(rotatedView.accessJwt(), "access-2");
        require(rotatedView.refreshCredential() == null, "refresh view must not expose refreshCredential");
        require(!rotatedView.toString().contains(rotatedSecret),
                "refresh view must not expose raw refresh token");
    }

    public static void main(String[] args) throws Exception {
        Set<String> selected = Set.of(args);
        Map<String, ThrowingRunnable> tests = Map.of(
                "java_exchange_outcomes", RefreshExchangeSmoke::testJavaExchangeOutcomes,
                "java_connect_branch", RefreshExchangeSmoke::testJavaConnectBranch,
                "generic_delete_refresh_credential", RefreshExchangeSmoke::testGenericDeleteAndMissingCredential,
                "generic_missing_refresh_credential", RefreshExchangeSmoke::testGenericDeleteAndMissingCredential,
                "java_no_transport_resend", RefreshExchangeSmoke::testJavaNoTransportResendAnd5xx,
                "java_exchange_server_5xx", RefreshExchangeSmoke::testJavaNoTransportResendAnd5xx,
                "java_refresh_visibility", RefreshExchangeSmoke::testJavaRefreshVisibility,
                "sdk_refresh_string_unexposed", RefreshExchangeSmoke::testSdkRefreshStringUnexposed);
        if (selected.isEmpty()) {
            testJavaExchangeOutcomes();
            testJavaConnectBranch();
            testGenericDeleteAndMissingCredential();
            testJavaNoTransportResendAnd5xx();
            testJavaRefreshVisibility();
            testSdkRefreshStringUnexposed();
        } else {
            for (String name : args) {
                ThrowingRunnable target = tests.get(name);
                if (target == null) {
                    throw new IllegalArgumentException("Unknown test case: " + name);
                }
                target.run();
            }
        }
        System.out.println("Java refresh exchange smoke: " + checks + " checks passed");
    }

    @FunctionalInterface
    private interface ThrowingRunnable {
        void run() throws Exception;
    }
}
