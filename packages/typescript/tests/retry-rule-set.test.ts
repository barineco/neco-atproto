import { describe, expect, test } from "vitest";
import * as net from "node:net";
import { networkEffect } from "necoherence";
import { FetchHttpAdapter } from "necoherence-http-adapter";
import {
  DirectAuth,
  FetchNetworkExecutor,
  PRODUCTION_RETRY_RULES,
  RETRY_RULE_SET,
  type RetryRule,
  type RetryRuleSet,
  executeNetworkOperation,
  instructionDigest,
  operationDescriptor,
  retryPermission,
} from "../dist/network-binding.js";
import { decodeOutput } from "../dist/wire.js";

function requireString(value: unknown, field: string): string {
  if (typeof value !== "string") throw new Error(`expected ${field} to be a string`);
  return value;
}

function requireDid(value: unknown): string {
  if (
    typeof value !== "object" ||
    value === null ||
    !("did" in value) ||
    typeof value.did !== "string"
  ) {
    throw new Error("expected output with a string did field");
  }
  return value.did;
}

/** Starts a raw loopback peer that answers `rounds` connections with a fixed
 * `resolveHandle` response and counts the requests it actually received. */
function peer(rounds: number): { received: { count: number }; endpoint: Promise<string>; closed: Promise<void> } {
  const received = { count: 0 };
  const endpointGate = Promise.withResolvers<string>();
  const closedGate = Promise.withResolvers<void>();
  const server = net.createServer((socket) => {
    socket.once("data", (chunk) => {
      expect(chunk.toString("utf8")).toMatch(
        /^GET \/xrpc\/com\.atproto\.identity\.resolveHandle\?handle=alice\.test HTTP\/1\.1/,
      );
      const body = JSON.stringify({ did: "did:plc:alice" });
      socket.end(
        `HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n${body}`,
      );
      received.count += 1;
      if (received.count >= rounds) {
        server.close(() => closedGate.resolve());
      }
    });
  });
  server.listen(0, "127.0.0.1", () => {
    const address = server.address();
    if (address === null || typeof address === "string") throw new Error("expected AddressInfo");
    endpointGate.resolve(`http://127.0.0.1:${address.port}`);
  });
  return { received, endpoint: endpointGate.promise, closed: closedGate.promise };
}

async function executeFirstAttempt(endpointUrl: string) {
  const configuration: networkEffect.HostConfiguration = {
    requestBodyLimit: 1024n,
    responseBodyLimit: 1024n,
    cancellation: null,
    monotonicClock: null,
  };
  const executor = new FetchNetworkExecutor(
    endpointUrl,
    "pack-typescript-retry-rule-set-test@1",
    configuration,
  );
  const descriptor = operationDescriptor("com.atproto.identity.resolveHandle");
  if (descriptor === undefined) throw new Error("resolveHandle descriptor is missing");
  const result = await executeNetworkOperation(
    descriptor,
    { handle: "alice.test" },
    DirectAuth.none(),
    executor,
  );
  return { descriptor, result };
}

// `descriptor.auth` is the SDK's own compiled-in declaration data, always
// shaped `{mode, name?}` by the generator.
function operationAuth(descriptor: Readonly<{ auth: Readonly<Record<string, unknown>> }>): Readonly<Record<string, unknown>> {
  return descriptor.auth;
}

describe("retry rule set against a real loopback peer", () => {
  test("public operation is denied by the empty production rule set; peer sees one request", async () => {
    const { received, endpoint, closed } = peer(1);
    const { descriptor, result } = await executeFirstAttempt(await endpoint);
    const decoded = decodeOutput(descriptor.descriptor_id, result.contentType, result.body);
    expect(decoded.kind).toBe("output");
    if (decoded.kind !== "output") throw new Error("expected decoded output");
    expect(requireDid(decoded.value)).toBe("did:plc:alice");
    const record = networkEffect.networkAttempts(result.execution.state)[0]!;

    // (b) the operation has no owner rule in the empty production rule set:
    // denied, and since we never retry the peer never sees a second request.
    const permission = retryPermission(
      PRODUCTION_RETRY_RULES,
      descriptor,
      record.input.attempt.logical,
      record.input.attempt,
      record.input.instruction,
    );
    expect(permission.tag).toBe("RetryDenied");
    if (permission.tag !== "RetryDenied") throw new Error("unreachable");
    expect(permission.evidence.value).toContain(RETRY_RULE_SET);
    expect(permission.evidence.value).toContain("missing-rule");

    await closed;
    expect(received.count).toBe(1);
  });

  test("matching rule allows retry; adapter dispatches the second attempt", async () => {
    // (a) with a rule set containing one rule for this operation, a settled
    // attempt followed by retryPermission -> retry -> sendCommand -> adapter
    // start must dispatch ordinal 1 and the peer must receive a second request.
    const { received, endpoint, closed } = peer(2);
    const { descriptor, result } = await executeFirstAttempt(await endpoint);
    const record = networkEffect.networkAttempts(result.execution.state)[0]!;
    const digest = instructionDigest(record.input.instruction);
    const rule: RetryRule = {
      operationId: requireString(descriptor.descriptor_id, "descriptor_id"),
      instructionDigest: digest,
      auth: operationAuth(descriptor),
    };
    const ruleSet: RetryRuleSet = {
      version: "pack-typescript-retry-rule-set-test-rules@1",
      rules: [rule],
    };

    const permission = retryPermission(
      ruleSet,
      descriptor,
      record.input.attempt.logical,
      record.input.attempt,
      record.input.instruction,
    );
    expect(permission.tag).toBe("RetryAllowed");
    if (permission.tag !== "RetryAllowed") throw new Error("unreachable");
    expect(permission.authorization.next.ordinal).toBe(1n);

    const retryRequest: networkEffect.RetryRequest = {
      permission,
      instruction: record.input.instruction,
      deadline: record.input.deadline,
      configuration: record.input.configuration,
    };
    const retried = networkEffect.retry(result.execution.state, retryRequest);
    expect(retried.tag).toBe("Prepared");
    if (retried.tag !== "Prepared") throw new Error("unreachable");
    expect(networkEffect.networkAttempts(retried.state).length).toBe(2);
    expect(networkEffect.networkAttempts(retried.state)[1]!.input.attempt.ordinal).toBe(1n);

    const commandStep = networkEffect.sendCommand(retried.state, retried.prepared);
    expect(commandStep.tag).toBe("CommandReady");
    if (commandStep.tag !== "CommandReady") throw new Error("unreachable");
    const adapter = new FetchHttpAdapter({});
    const start = adapter.start(commandStep.command);
    const startedStep = networkEffect.observeStart(commandStep.state, retried.prepared, start);
    let settled: networkEffect.SettledAttempt;
    if (startedStep.tag === "Terminal") {
      settled = startedStep.settled;
    } else {
      expect(startedStep.tag).toBe("Started");
      if (startedStep.tag !== "Started") throw new Error("unreachable");
      let state = startedStep.state;
      const started = startedStep.started;
      for (;;) {
        const poll = adapter.observe(started);
        if (poll.tag === "UnknownExecution") throw new Error("unexpected UnknownExecution");
        const observed = networkEffect.observe(state, poll);
        if (observed.tag === "Pending") {
          state = observed.state;
          // Mirrors network-binding.ts's own polling cadence; "Pending"
          // carries no event to await instead of a fixed yield.
          await new Promise<void>((resolve) => setTimeout(resolve, 1));
          continue;
        }
        expect(observed.tag).toBe("Terminal");
        if (observed.tag !== "Terminal") throw new Error("unreachable");
        settled = observed.settled;
        break;
      }
    }
    expect(settled.terminal.outcome.tag).toBe("Response");
    expect(settled.prepared.input.attempt.ordinal).toBe(1n);

    await closed;
    expect(received.count).toBe(2);
  });

  test("flipping only the operation kind creates no permission under the empty rule set", async () => {
    // (c) flipping the descriptor's query/procedure tag alone, with the rule
    // set still empty, must never create permission.
    const { received, endpoint, closed } = peer(1);
    const { descriptor, result } = await executeFirstAttempt(await endpoint);
    const record = networkEffect.networkAttempts(result.execution.state)[0]!;
    const flippedKind = { ...descriptor, kind: descriptor.kind === "query" ? "procedure" : "query" };

    const permission = retryPermission(
      PRODUCTION_RETRY_RULES,
      flippedKind,
      record.input.attempt.logical,
      record.input.attempt,
      record.input.instruction,
    );
    expect(permission.tag).toBe("RetryDenied");

    await closed;
    expect(received.count).toBe(1);
  });

  test("a rule with a mismatched instruction digest does not match", async () => {
    // (d) a rule bound to a different instruction (same operation and auth,
    // different digest) must not match the actual, unmutated instruction.
    const { received, endpoint, closed } = peer(1);
    const { descriptor, result } = await executeFirstAttempt(await endpoint);
    const record = networkEffect.networkAttempts(result.execution.state)[0]!;
    const mutated: networkEffect.HttpWireInstruction = {
      ...record.input.instruction,
      target: `${record.input.instruction.target}&mutated=1`,
    };
    const rule: RetryRule = {
      operationId: requireString(descriptor.descriptor_id, "descriptor_id"),
      instructionDigest: instructionDigest(mutated),
      auth: operationAuth(descriptor),
    };
    const ruleSet: RetryRuleSet = {
      version: "pack-typescript-retry-rule-set-test-rules@1",
      rules: [rule],
    };

    const permission = retryPermission(
      ruleSet,
      descriptor,
      record.input.attempt.logical,
      record.input.attempt,
      record.input.instruction,
    );
    expect(permission.tag).toBe("RetryDenied");
    if (permission.tag !== "RetryDenied") throw new Error("unreachable");
    expect(permission.evidence.value).toContain("pack-typescript-retry-rule-set-test-rules@1");
    expect(permission.evidence.value).toContain("missing-rule");

    await closed;
    expect(received.count).toBe(1);
  });
});
