package neco.atproto.network;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.List;
import necoherence.core.Nat;
import necoherence.network.JavaHttpAdapter;
import necoherence.network.NetworkEffect;

public final class RetryRuleSetSmoke {
    private RetryRuleSetSmoke() {}

    private record Peer(Thread thread, int[] received, String endpoint) {}

    private static Peer startPeer(int rounds) throws IOException {
        ServerSocket listener = new ServerSocket(0, rounds + 1, java.net.InetAddress.getByName("127.0.0.1"));
        int port = listener.getLocalPort();
        int[] received = {0};
        Thread thread = new Thread(() -> {
            try {
                for (int i = 0; i < rounds; i++) {
                    try (Socket socket = listener.accept()) {
                        BufferedReader reader = new BufferedReader(
                                new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));
                        String requestLine = reader.readLine();
                        if (requestLine == null || !requestLine.startsWith(
                                "GET /xrpc/com.atproto.identity.resolveHandle?handle=alice.test HTTP/1.1")) {
                            throw new AssertionError("unexpected request line: " + requestLine);
                        }
                        byte[] body = "{\"did\":\"did:plc:alice\"}".getBytes(StandardCharsets.UTF_8);
                        OutputStream out = socket.getOutputStream();
                        out.write(("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                                + body.length + "\r\n\r\n").getBytes(StandardCharsets.UTF_8));
                        out.write(body);
                        out.flush();
                        received[0]++;
                    }
                }
                listener.close();
            } catch (IOException error) {
                throw new RuntimeException(error);
            }
        });
        thread.start();
        return new Peer(thread, received, "http://127.0.0.1:" + port);
    }

    private record FirstAttempt(NetworkBinding.OperationExecution execution) {}

    private static FirstAttempt executeFirstAttempt(String endpoint) {
        NetworkEffect.HostConfiguration configuration = new NetworkEffect.HostConfiguration(
                Nat.fromLong(1024), Nat.fromLong(1024), java.util.Optional.empty(), java.util.Optional.empty());
        try (NetworkBinding.JavaNetworkExecutor executor =
                new NetworkBinding.JavaNetworkExecutor(endpoint, "pack-java-retry-rule-set-smoke@1", configuration)) {
            ObjectNode input = new ObjectMapper().createObjectNode().put("handle", "alice.test");
            NetworkBinding.OperationExecution execution = NetworkBinding.executeNetworkOperation(
                    "com.atproto.identity.resolveHandle", input, List.of(), executor);
            return new FirstAttempt(execution);
        }
    }

    private static void require(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }

    private static void publicOperationDeniedByEmptyProductionRuleSet() throws IOException, InterruptedException {
        Peer peer = startPeer(1);
        FirstAttempt first = executeFirstAttempt(peer.endpoint());
        NetworkEffect.AttemptRecord record = first.execution().state().attempts().get(0);
        NetworkBinding.OperationDescriptor descriptor =
                NetworkBinding.operationDescriptor("com.atproto.identity.resolveHandle");

        NetworkEffect.RetryPermission permission = NetworkBinding.retryPermission(
                NetworkBinding.PRODUCTION_RETRY_RULES, descriptor,
                record.input().attempt().logical(), record.input().attempt(), record.input().instruction());
        require(permission instanceof NetworkEffect.RetryPermission.RetryDenied, "empty rule set must deny");
        var denied = (NetworkEffect.RetryPermission.RetryDenied) permission;
        require(denied.evidence().value().contains(NetworkBinding.RETRY_RULE_SET), "evidence must contain rule set version");
        require(denied.evidence().value().contains("missing-rule"), "evidence must contain missing-rule");

        peer.thread().join(2000);
        require(peer.received()[0] == 1, "peer must receive exactly one request");
    }

    private static void matchingRuleAllowsRetryAndDispatchesSecondAttempt() throws IOException, InterruptedException {
        Peer peer = startPeer(2);
        FirstAttempt first = executeFirstAttempt(peer.endpoint());
        NetworkEffect.AttemptRecord record = first.execution().state().attempts().get(0);
        NetworkBinding.OperationDescriptor descriptor =
                NetworkBinding.operationDescriptor("com.atproto.identity.resolveHandle");
        String digest = NetworkBinding.instructionDigest(record.input().instruction());
        NetworkBinding.RetryRuleSet ruleSet = new NetworkBinding.RetryRuleSet(
                "pack-java-retry-rule-set-smoke-rules@1",
                List.of(new NetworkBinding.RetryRule(
                        descriptor.descriptorId(), digest, descriptor.auth())));

        NetworkEffect.RetryPermission permission = NetworkBinding.retryPermission(
                ruleSet, descriptor,
                record.input().attempt().logical(), record.input().attempt(), record.input().instruction());
        require(permission instanceof NetworkEffect.RetryPermission.RetryAllowed, "matching rule must allow retry");
        var allowed = (NetworkEffect.RetryPermission.RetryAllowed) permission;
        require(allowed.authorization().next().ordinal().equals(Nat.one()), "next ordinal must be 1");

        NetworkEffect.RetryRequest retryRequest = new NetworkEffect.RetryRequest(
                permission, record.input().instruction(), record.input().deadline(), record.input().configuration());
        NetworkEffect.PrepareStep retried = NetworkEffect.retry(first.execution().state(), retryRequest);
        require(retried instanceof NetworkEffect.PrepareStep.Prepared, "retry must append a prepared attempt");
        var prepared = (NetworkEffect.PrepareStep.Prepared) retried;
        require(prepared.state().attempts().size() == 2, "state must have two attempts");
        require(prepared.state().attempts().get(1).input().attempt().ordinal().equals(Nat.one()),
                "second attempt ordinal must be 1");

        NetworkEffect.CommandStep<?> commandStep = NetworkEffect.sendCommand(prepared.state(), prepared.prepared());
        require(commandStep instanceof NetworkEffect.CommandStep.CommandReady<?>, "sendCommand must ready");
        var ready = (NetworkEffect.CommandStep.CommandReady<?>) commandStep;
        try (JavaHttpAdapter adapter = new JavaHttpAdapter()) {
            var start = adapter.start((NetworkEffect.SendCommand) ready.command());
            NetworkEffect.NetworkStep startedStep =
                    NetworkEffect.observeStart(ready.state(), prepared.prepared(), start.observation());
            NetworkEffect.SettledAttempt settled;
            if (startedStep instanceof NetworkEffect.NetworkStep.Terminal terminal) {
                settled = terminal.settled();
            } else {
                require(startedStep instanceof NetworkEffect.NetworkStep.Started, "start must produce Started or Terminal");
                var started = (NetworkEffect.NetworkStep.Started) startedStep;
                var state = started.state();
                var handle = started.started();
                while (true) {
                    var poll = adapter.observe(handle);
                    var observation = switch (poll) {
                        case JavaHttpAdapter.PollResult.Pending value -> value.observation();
                        case JavaHttpAdapter.PollResult.Delivered value -> value.observation();
                        case JavaHttpAdapter.PollResult.Closed value -> value.observation();
                    };
                    var observed = NetworkEffect.observe(state, observation);
                    if (observed instanceof NetworkEffect.NetworkStep.Pending pending) {
                        state = pending.state();
                        continue;
                    }
                    require(observed instanceof NetworkEffect.NetworkStep.Terminal, "poll must settle");
                    settled = ((NetworkEffect.NetworkStep.Terminal) observed).settled();
                    break;
                }
            }
            require(settled.terminal().outcome() instanceof NetworkEffect.NetworkOutcome.Response, "must be a response");
            require(settled.prepared().input().attempt().ordinal().equals(Nat.one()), "settled ordinal must be 1");
        }

        peer.thread().join(2000);
        require(peer.received()[0] == 2, "peer must receive two requests");
    }

    private static void kindFlipAloneCreatesNoPermission() throws IOException, InterruptedException {
        Peer peer = startPeer(1);
        FirstAttempt first = executeFirstAttempt(peer.endpoint());
        NetworkEffect.AttemptRecord record = first.execution().state().attempts().get(0);
        NetworkBinding.OperationDescriptor descriptor =
                NetworkBinding.operationDescriptor("com.atproto.identity.resolveHandle");
        NetworkBinding.OperationDescriptor flippedKind = new NetworkBinding.OperationDescriptor(
                descriptor.descriptorId(),
                descriptor.kind().equals("query") ? "procedure" : "query",
                descriptor.method(),
                descriptor.path(),
                descriptor.auth());

        NetworkEffect.RetryPermission permission = NetworkBinding.retryPermission(
                NetworkBinding.PRODUCTION_RETRY_RULES, flippedKind,
                record.input().attempt().logical(), record.input().attempt(), record.input().instruction());
        require(permission instanceof NetworkEffect.RetryPermission.RetryDenied, "kind flip alone must not permit");

        peer.thread().join(2000);
        require(peer.received()[0] == 1, "peer must receive exactly one request");
    }

    private static void mismatchedDigestDoesNotMatch() throws IOException, InterruptedException {
        Peer peer = startPeer(1);
        FirstAttempt first = executeFirstAttempt(peer.endpoint());
        NetworkEffect.AttemptRecord record = first.execution().state().attempts().get(0);
        NetworkBinding.OperationDescriptor descriptor =
                NetworkBinding.operationDescriptor("com.atproto.identity.resolveHandle");
        NetworkEffect.HttpWireInstruction original = record.input().instruction();
        NetworkEffect.HttpWireInstruction mutated = new NetworkEffect.HttpWireInstruction(
                original.method(), original.target() + "&mutated=1", original.headers(), original.body());
        NetworkBinding.RetryRuleSet ruleSet = new NetworkBinding.RetryRuleSet(
                "pack-java-retry-rule-set-smoke-rules@1",
                List.of(new NetworkBinding.RetryRule(descriptor.descriptorId(),
                        NetworkBinding.instructionDigest(mutated), descriptor.auth())));

        NetworkEffect.RetryPermission permission = NetworkBinding.retryPermission(
                ruleSet, descriptor,
                record.input().attempt().logical(), record.input().attempt(), record.input().instruction());
        require(permission instanceof NetworkEffect.RetryPermission.RetryDenied, "mismatched digest must not match");
        var denied = (NetworkEffect.RetryPermission.RetryDenied) permission;
        require(denied.evidence().value().contains("pack-java-retry-rule-set-smoke-rules@1"), "evidence version");
        require(denied.evidence().value().contains("missing-rule"), "evidence missing-rule");

        peer.thread().join(2000);
        require(peer.received()[0] == 1, "peer must receive exactly one request");
    }

    public static void main(String[] args) throws Exception {
        publicOperationDeniedByEmptyProductionRuleSet();
        matchingRuleAllowsRetryAndDispatchesSecondAttempt();
        kindFlipAloneCreatesNoPermission();
        mismatchedDigestDoesNotMatch();
        System.out.println("Java retry rule set smoke: 4 checks passed");
    }
}
