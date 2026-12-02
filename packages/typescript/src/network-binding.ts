import { networkEffect } from "necoherence";
import { FetchHttpAdapter, type FetchHttpAdapterOptions } from "necoherence-http-adapter";
import * as adapter from "./adapter.js";
import * as wire from "./wire.js";

export interface CausalIdentity {
  readonly attempt: networkEffect.AttemptIdentity;
  readonly instructionDigest: string;
  readonly handle: networkEffect.ExecutionHandle | null;
}

export interface OperationExecution {
  readonly state: networkEffect.NetworkState;
  readonly terminal: networkEffect.NetworkTerminal;
  readonly ledgerRecordCount: number;
  readonly issuedCommandCount: number;
  readonly causalIdentity: CausalIdentity;
}

export class NetworkBindingError extends Error {
  public constructor(
    public readonly kind: string,
    public readonly detail: unknown,
  ) {
    super(kind);
  }
}

export interface OperationExecutor {
  readonly endpoint: string;
  execute(
    operationId: string,
    instruction: networkEffect.HttpWireInstruction,
  ): Promise<OperationExecution>;
}

export class FetchNetworkExecutor implements OperationExecutor {
  readonly #adapter: FetchHttpAdapter;
  readonly #configuration: networkEffect.HostConfiguration;
  readonly #provenance: string;
  #revision = 0n;
  #lastExecution: OperationExecution | null = null;
  public readonly endpoint: string;

  public constructor(
    endpoint: string,
    provenance: string,
    configuration: networkEffect.HostConfiguration,
    options: FetchHttpAdapterOptions = {},
  ) {
    this.endpoint = endpoint.replace(/\/$/, "");
    this.#provenance = provenance;
    this.#configuration = configuration;
    this.#adapter = new FetchHttpAdapter(options);
  }

  public get lastExecution(): OperationExecution | null {
    return this.#lastExecution;
  }

  public async execute(
    operationId: string,
    instruction: networkEffect.HttpWireInstruction,
  ): Promise<OperationExecution> {
    const attempt: networkEffect.AttemptIdentity = {
      logical: {
        kind: operationId,
        provenance: this.#provenance,
        revision: this.#revision,
      },
      ordinal: 0n,
    };
    this.#revision += 1n;
    const prepared = networkEffect.prepare(networkEffect.emptyNetworkState(), {
      attempt,
      instruction,
      deadline: null,
      configuration: this.#configuration,
    });
    if (prepared.tag !== "Prepared") {
      throw new NetworkBindingError("ReducerRejected", prepared.failure);
    }
    const command = networkEffect.sendCommand(prepared.state, prepared.prepared);
    if (command.tag !== "CommandReady") {
      throw new NetworkBindingError("ReducerRejected", command.failure);
    }
    const start = this.#adapter.start(command.command);
    const started = networkEffect.observeStart(command.state, prepared.prepared, start);
    if (started.tag === "Terminal") {
      return this.#record(
        started.state,
        started.settled.terminal,
        attempt,
        instruction,
        started.settled.handle,
      );
    }
    if (started.tag === "Rejected") {
      throw new NetworkBindingError("ReducerRejected", started.failure);
    }
    if (started.tag !== "Started") {
      throw new NetworkBindingError("UnexpectedNetworkStep", started);
    }
    let state = started.state;
    while (true) {
      const poll = this.#adapter.observe(started.started);
      if (poll.tag === "UnknownExecution") {
        throw new NetworkBindingError("UnknownExecution", poll);
      }
      const observed = networkEffect.observe(state, poll);
      if (observed.tag === "Pending") {
        state = observed.state;
        await new Promise<void>((resolve) => setTimeout(resolve, 1));
        continue;
      }
      if (observed.tag === "Terminal") {
        return this.#record(
          observed.state,
          observed.settled.terminal,
          attempt,
          instruction,
          observed.settled.handle,
        );
      }
      if (observed.tag === "Rejected") {
        throw new NetworkBindingError("ReducerRejected", observed.failure);
      }
      throw new NetworkBindingError("UnexpectedNetworkStep", observed);
    }
  }

  #record(
    state: networkEffect.NetworkState,
    terminal: networkEffect.NetworkTerminal,
    attempt: networkEffect.AttemptIdentity,
    instruction: networkEffect.HttpWireInstruction,
    handle: networkEffect.ExecutionHandle | null,
  ): OperationExecution {
    const execution: OperationExecution = {
      state,
      terminal,
      ledgerRecordCount: networkEffect.networkAttempts(state).length,
      issuedCommandCount: 1,
      causalIdentity: {
        attempt,
        instructionDigest: instructionDigest(instruction),
        handle,
      },
    };
    this.#lastExecution = execution;
    return execution;
  }
}

export function absoluteTarget(endpoint: string, path: string): string {
  if (path.startsWith("http://") || path.startsWith("https://")) return path;
  if (
    path.startsWith("/")
    && (endpoint.startsWith("http://") || endpoint.startsWith("https://"))
  ) return endpoint.replace(/\/$/, "") + path;
  throw new NetworkBindingError("InvalidAbsoluteTarget", { endpoint, path });
}

export function instructionDigest(
  instruction: networkEffect.HttpWireInstruction,
): string {
  let hash = 0xcbf29ce484222325n;
  const update = (bytes: ArrayLike<number>): void => {
    const length = BigInt(bytes.length);
    for (let shift = 56n; shift >= 0n; shift -= 8n) {
      hash ^= (length >> shift) & 0xffn;
      hash = BigInt.asUintN(64, hash * 0x100000001b3n);
    }
    for (let index = 0; index < bytes.length; index += 1) {
      hash ^= BigInt(bytes[index]!);
      hash = BigInt.asUintN(64, hash * 0x100000001b3n);
    }
  };
  const encoder = new TextEncoder();
  update(encoder.encode(instruction.method));
  update(encoder.encode(instruction.target));
  for (const header of instruction.headers) {
    update(encoder.encode(header.name));
    update(header.value);
  }
  update(instruction.body);
  return `fnv1a64:${hash.toString(16).padStart(16, "0")}`;
}

export const RETRY_RULE_SET = "atproto-operation-retry-rules@1";

export interface OperationAuthDescriptor {
  readonly mode: string;
  readonly name?: string | null;
}

export interface OperationDescriptor {
  readonly descriptor_id: string;
  readonly kind: "query" | "procedure";
  readonly method: string;
  readonly path: string;
  readonly auth: OperationAuthDescriptor;
  readonly output: adapter.Body;
}

export class DirectAuth {
  private constructor(
    public readonly mode: "none" | "bearer",
    public readonly token: string | null = null,
  ) {}

  public static none(): DirectAuth {
    return new DirectAuth("none", null);
  }

  public static bearer(token: string): DirectAuth {
    return new DirectAuth("bearer", token);
  }

  public headers(): readonly networkEffect.RawHeaderField[] {
    if (this.mode === "bearer" && this.token !== null) {
      return [{ name: "Authorization", value: new TextEncoder().encode(`Bearer ${this.token}`) }];
    }
    return [];
  }
}

export class BinaryOutput {
  public constructor(
    public readonly mediaType: string,
    public readonly body: Uint8Array,
  ) {}
}

export class NetworkOperationResult {
  public constructor(
    public readonly value: unknown,
    public readonly execution: OperationExecution,
  ) {}
}

export class NetworkOperationFailure extends Error {
  public constructor(
    public readonly phase: string,
    public readonly execution: OperationExecution,
    public readonly detail: unknown,
  ) {
    super(phase);
  }
}

export interface RetryRule {
  readonly operationId: string;
  readonly instructionDigest: string;
  readonly auth: Readonly<Record<string, unknown>>;
}

export interface RetryRuleSet {
  readonly version: string;
  readonly rules: readonly RetryRule[];
}

export const PRODUCTION_RETRY_RULES: RetryRuleSet = {
  version: RETRY_RULE_SET,
  rules: [],
};

export function operationDescriptor(identity: string): OperationDescriptor | undefined {
  const declaration = adapter.operation(identity);
  if (declaration === undefined) return undefined;
  return {
    descriptor_id: declaration.identity,
    kind: declaration.kind,
    method: declaration.method,
    path: declaration.path,
    auth: { mode: declaration.auth_basis.status, name: null },
    output: declaration.output,
  };
}

function sameAuth(
  left: Readonly<Record<string, unknown>>,
  right: Readonly<Record<string, unknown>>,
): boolean {
  return left.mode === right.mode && (left.name ?? null) === (right.name ?? null);
}

export function retryPermission(
  ruleSet: RetryRuleSet,
  descriptor: Readonly<{ descriptor_id: string; auth: Readonly<Record<string, unknown>> }>,
  logical: networkEffect.RequestIdentity,
  parent: networkEffect.AttemptIdentity,
  instruction: networkEffect.HttpWireInstruction,
): networkEffect.RetryPermission {
  const digest = instructionDigest(instruction);
  const matched = ruleSet.rules.find(
    (candidate) =>
      candidate.operationId === descriptor.descriptor_id
      && candidate.instructionDigest === digest
      && sameAuth(candidate.auth, descriptor.auth),
  );
  if (matched !== undefined) {
    const next: networkEffect.AttemptIdentity = {
      logical,
      ordinal: parent.ordinal + 1n,
    };
    return {
      tag: "RetryAllowed",
      authorization: {
        logical,
        from: parent,
        next,
        protocolEvidence: { value: `${ruleSet.version}:${matched.operationId}:${digest}` },
      },
    };
  }
  return {
    tag: "RetryDenied",
    logical,
    parent,
    evidence: { value: `${ruleSet.version}:missing-rule:${digest}` },
  };
}

export async function executeNetworkOperation(
  descriptor: OperationDescriptor,
  params: unknown,
  auth: DirectAuth,
  executor: OperationExecutor,
  body: unknown = undefined,
  contentType: string | null = null,
): Promise<NetworkOperationResult> {
  const encoded = wire.encodeRequest(descriptor.descriptor_id, params, body, contentType);
  if (encoded.kind === "failure") {
    throw new NetworkBindingError("InvalidRequest", encoded);
  }
  const encoder = new TextEncoder();
  const path = encoded.query.length > 0 ? `${encoded.path}?${encoded.query}` : encoded.path;
  const headers: networkEffect.RawHeaderField[] = [...auth.headers()];
  if (encoded.content_type !== null) {
    headers.push({ name: "Content-Type", value: encoder.encode(encoded.content_type) });
  }
  if (descriptor.output.encoding !== null) {
    headers.push({ name: "Accept", value: encoder.encode(descriptor.output.encoding) });
  }
  const instruction: networkEffect.HttpWireInstruction = {
    method: encoded.method,
    target: absoluteTarget(executor.endpoint, path),
    headers,
    body: encoded.body,
  };
  const execution = await executor.execute(descriptor.descriptor_id, instruction);
  const outcome = execution.terminal.outcome;
  if (outcome.tag !== "Response") {
    throw new NetworkOperationFailure("transport", execution, outcome);
  }
  const response = outcome.response;
  const responseBody = new Uint8Array(response.body);
  if (response.status < 200n || response.status >= 300n) {
    throw new NetworkOperationFailure("status", execution, response.status);
  }
  const encoding = descriptor.output.encoding;
  let value: unknown;
  if (encoding !== null && encoding !== "application/json") {
    const mediaHeader = response.headers.find((h) => h.name.toLowerCase() === "content-type");
    const mediaType = mediaHeader === undefined ? null : new TextDecoder().decode(mediaHeader.value);
    if (mediaType === null || (encoding !== "*/*" && encoding !== mediaType)) {
      throw new NetworkOperationFailure("decode", execution, mediaType);
    }
    value = new BinaryOutput(mediaType, responseBody);
  } else if (responseBody.length === 0 && encoding === null) {
    value = null;
  } else {
    try {
      value = JSON.parse(new TextDecoder().decode(responseBody));
    } catch (error) {
      throw new NetworkOperationFailure("decode", execution, error);
    }
  }
  return new NetworkOperationResult(value, execution);
}
