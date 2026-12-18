import { readFileSync } from "node:fs";
import { gunzipSync } from "node:zlib";
import {
  networkEffect as N,
  semanticExecution as E,
  semanticSignatures as S,
  semanticValues as V,
} from "necoherence";
import * as adapter from "./adapter.js";

const CATALOG_REF_KEY = "$catalog_ref";

export class CatalogResolutionError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CatalogResolutionError";
  }
}

function resolveCatalogNode(value: unknown, resolved: readonly unknown[], limit: number): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => resolveCatalogNode(item, resolved, limit));
  }
  if (value !== null && typeof value === "object") {
    const record = value as Record<string, unknown>;
    if (Object.prototype.hasOwnProperty.call(record, CATALOG_REF_KEY)) {
      const keys = Object.keys(record);
      if (keys.length !== 1) {
        throw new CatalogResolutionError("malformed $catalog_ref object");
      }
      const idx = record[CATALOG_REF_KEY];
      if (typeof idx !== "number" || !Number.isInteger(idx) || idx < 0 || idx >= limit) {
        throw new CatalogResolutionError(`missing or cyclic $catalog_ref: ${String(idx)}`);
      }
      return resolved[idx];
    }
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(record)) {
      out[k] = resolveCatalogNode(v, resolved, limit);
    }
    return out;
  }
  return value;
}

export function resolveCatalog(raw: unknown): GoalCatalogBundle {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new CatalogResolutionError("goal catalog root must be an object");
  }
  const obj = raw as Record<string, unknown>;
  if (obj.schema !== "atproto-goal-catalog@3") {
    throw new CatalogResolutionError(`unsupported goal catalog schema: ${String(obj.schema)}`);
  }
  if (!Array.isArray(obj.shared)) {
    throw new CatalogResolutionError("goal catalog missing shared table");
  }
  if (!Array.isArray(obj.recipes)) {
    throw new CatalogResolutionError("goal catalog missing recipes array");
  }
  const resolvedShared: unknown[] = [];
  for (let i = 0; i < obj.shared.length; i += 1) {
    resolvedShared.push(resolveCatalogNode(obj.shared[i], resolvedShared, i));
  }
  const resolvedRecipes = obj.recipes.map((recipe) =>
    resolveCatalogNode(recipe, resolvedShared, resolvedShared.length),
  ) as CatalogRecipeEntry[];
  return {
    schema: obj.schema as string,
    identity: obj.identity as string,
    goals: obj.goals as readonly string[],
    recipes: resolvedRecipes,
  };
}

export interface RecipeArgumentDescriptor {
  readonly id: string;
  readonly kind: string;
  readonly type_id: string;
  readonly ownership?: Readonly<Record<string, string>>;
}

export interface RecipeSiteDescriptor {
  readonly id: string;
  readonly operation: string;
  readonly effect: string;
  readonly inputs: readonly { readonly id: string; readonly kind: string; readonly type_id: string }[];
  readonly output: string;
}

export interface RecipeDescriptor {
  readonly id: string;
  readonly goal: string;
  readonly arguments: readonly RecipeArgumentDescriptor[];
  readonly sites: readonly RecipeSiteDescriptor[];
  readonly return_type: string;
  readonly return_source: Readonly<Record<string, unknown>>;
  readonly input_ownership?: unknown;
}

interface CatalogRecipeEntry extends RecipeDescriptor {
  readonly module: string;
  readonly basis: unknown;
  readonly expected_basis: unknown;
  readonly composition: unknown;
}

interface GoalCatalogBundle {
  readonly schema: string;
  readonly identity: string;
  readonly goals: readonly string[];
  readonly recipes: readonly CatalogRecipeEntry[];
}

export interface SiteCall {
  readonly recipeId: string;
  readonly siteId: string;
  readonly operation: string;
  readonly effect: string;
  readonly params: V.ExactJson | null;
  readonly body: V.ExactJson | null;
}

export interface SiteOutcome {
  readonly outcomeId: string;
  readonly portId: string;
  readonly value: V.ExactJson;
}

export function siteSuccess(value: unknown): SiteOutcome {
  return { outcomeId: "success", portId: "output", value: V.toExact(value) };
}

export function siteError(errorName: string, body: unknown): SiteOutcome {
  return { outcomeId: `error:${errorName}`, portId: "error", value: V.toExact(body) };
}

export type GoalResult =
  | { readonly tag: "Success"; readonly recipeId: string; readonly goalId: string; readonly value: V.ExactJson | null }
  | { readonly tag: "DeclaredFailure"; readonly recipeId: string; readonly goalId: string; readonly embedding: string; readonly value: V.ExactJson | null }
  | { readonly tag: "ExecutionFailure"; readonly recipeId: string; readonly goalId: string; readonly cause: unknown; readonly detail?: unknown };

export type SiteDispatcher = (call: SiteCall) => SiteOutcome;
export type AsyncSiteDispatcher = (call: SiteCall) => SiteOutcome | Promise<SiteOutcome>;

let catalogCache: GoalCatalogBundle | null = null;
const admittedCache = new Map<string, S.CheckedSignatureGeneration>();

function loadCatalog(): GoalCatalogBundle {
  if (catalogCache === null) {
    const compressed = readFileSync(new URL("./goals_catalog.json.gz", import.meta.url));
    catalogCache = resolveCatalog(JSON.parse(gunzipSync(compressed).toString("utf8")));
  }
  return catalogCache;
}

export function goalIds(): readonly string[] {
  return [...loadCatalog().goals];
}

export function recipeIds(): readonly string[] {
  return loadCatalog().recipes.map((entry) => entry.id);
}

export function recipesForGoal(goalId: string): readonly string[] {
  return loadCatalog().recipes.filter((entry) => entry.goal === goalId).map((entry) => entry.id);
}

export function recipeDescriptor(recipeId: string): RecipeDescriptor | undefined {
  const entry = loadCatalog().recipes.find((candidate) => candidate.id === recipeId);
  if (entry === undefined) return undefined;
  return {
    id: entry.id,
    goal: entry.goal,
    arguments: entry.arguments,
    sites: entry.sites,
    return_type: entry.return_type,
    return_source: entry.return_source,
    input_ownership: entry.input_ownership,
  };
}

export function admitRecipe(recipeId: string): S.CheckedSignatureGeneration {
  const cached = admittedCache.get(recipeId);
  if (cached !== undefined) return cached;
  const catalog = loadCatalog();
  const entry = catalog.recipes.find((candidate) => candidate.id === recipeId);
  if (entry === undefined) throw new Error(`unknown recipe: ${recipeId}`);
  const expected = S.decodeExpectedBasisJson(JSON.stringify(entry.expected_basis));
  const exchange = JSON.stringify({
    schema: "ncoh-checked-generation@5",
    basis: entry.basis,
    signatures: adapter.signatureLibraryDocument(),
    composition: entry.composition,
    entrypoints: [],
  });
  const result = S.admitSignatureGeneration(expected, exchange);
  if (result.tag !== "Admitted") {
    throw new Error(`recipe admission failed for ${recipeId}: ${JSON.stringify(result.failure)}`);
  }
  admittedCache.set(recipeId, result.checked);
  return result.checked;
}

function toSlot(value: V.ExactJson): V.ExactSlot {
  return value.tag === "Null" ? { tag: "Null" } : { tag: "Present", value };
}

function fromSlot(slot: V.ExactSlot | undefined): V.ExactJson | null {
  if (slot === undefined || slot.tag === "Absent" || slot.tag === "Null") return null;
  return slot.value;
}

interface PreparedRecipeRun {
  readonly goalId: string;
  readonly sitesById: ReadonlyMap<string, RecipeSiteDescriptor>;
  readonly pendingArgs: Map<string, readonly [V.ExactJson | null, V.ExactJson | null]>;
  readonly pendingOutcomes: Map<string, SiteOutcome>;
  readonly completedResults: GoalResult[];
  stepResult: ReturnType<typeof E.start>;
  handleStep: number;
}

function prepareRecipeRun(
  recipeId: string,
  inputs: Readonly<Record<string, unknown>>,
): PreparedRecipeRun | GoalResult {
  const descriptor = recipeDescriptor(recipeId);
  if (descriptor === undefined) {
    return { tag: "ExecutionFailure", recipeId, goalId: "", cause: `unknown recipe ${recipeId}` };
  }
  const admitted = admitRecipe(recipeId);
  const composition = admitted.composition;
  if (composition === null) {
    return { tag: "ExecutionFailure", recipeId, goalId: descriptor.goal, cause: "recipe composition absent" };
  }
  const goalId = descriptor.goal;
  const initialValues: (readonly [string, V.ExactSlot])[] = [];
  for (const arg of descriptor.arguments) {
    if (Object.prototype.hasOwnProperty.call(inputs, arg.id)) {
      const raw = inputs[arg.id];
      initialValues.push([
        arg.id,
        raw === null ? { tag: "Null" } : { tag: "Present", value: V.toExact(raw) },
      ]);
    }
  }
  const sitesByOp = new Map(descriptor.sites.map((site) => [site.operation, site]));
  const sitesById = new Map(descriptor.sites.map((site) => [site.id, site]));
  const pendingArgs = new Map<string, readonly [V.ExactJson | null, V.ExactJson | null]>();
  const pendingOutcomes = new Map<string, SiteOutcome>();
  const providers: E.Provider[] = [];
  for (const sig of composition.prepared.input.signatures) {
    const site = sitesByOp.get(sig.reference.identity);
    if (site === undefined) continue;
    const sid = site.id;
    providers.push({
      reference: sig.reference,
      implementation: {
        tag: "PreparedHttp",
        owner: {
          prepare: (argumentsList) => {
            const argMap = new Map(argumentsList);
            pendingArgs.set(sid, [fromSlot(argMap.get("params")), fromSlot(argMap.get("input"))]);
            const attempt: N.AttemptIdentity = {
              logical: { kind: "atproto-goal", provenance: `${recipeId}:${sid}`, revision: 1n },
              ordinal: 0n,
            };
            const input: N.AttemptInput = {
              attempt,
              instruction: {
                method: "POST",
                target: `https://goal.local/${sid}`,
                headers: [],
                body: new Uint8Array(),
              },
              deadline: null,
              configuration: {
                requestBodyLimit: 1024n,
                responseBodyLimit: 1024n,
                cancellation: null,
                monotonicClock: null,
              },
            };
            return { tag: "Ok", value: { tag: "Ready", input } };
          },
          decode: () => {
            const outcome = pendingOutcomes.get(sid);
            pendingOutcomes.delete(sid);
            if (outcome === undefined) {
              return { tag: "Failed", failure: { tag: "InvalidPlan", condition: `missing site outcome for ${sid}` } };
            }
            return {
              tag: "Ok",
              value: {
                outcome: outcome.outcomeId,
                outputs: [[outcome.portId, toSlot(outcome.value)]],
              },
            };
          },
        },
      },
    });
  }
  return {
    goalId,
    sitesById,
    pendingArgs,
    pendingOutcomes,
    completedResults: [],
    stepResult: E.start(composition, providers, initialValues, N.emptyNetworkState()),
    handleStep: 0,
  };
}

type StepEvent =
  | { readonly kind: "done"; readonly result: GoalResult }
  | {
      readonly kind: "send";
      readonly siteId: string;
      readonly call: SiteCall;
      readonly attempt: N.AttemptIdentity;
      readonly execution: Parameters<typeof E.resume>[0];
    };

function advanceRecipeRun(recipeId: string, run: PreparedRecipeRun): StepEvent {
  for (;;) {
    if (run.stepResult.tag === "Failed") {
      return {
        kind: "done",
        result: { tag: "ExecutionFailure", recipeId, goalId: run.goalId, cause: run.stepResult.failure.cause },
      };
    }
    const progress = run.stepResult.value;
    if (progress.tag === "Completed") {
      if (progress.result.tag === "Success") {
        const out = progress.result.outputs.find(([id]) => id === "output")?.[1];
        return { kind: "done", result: { tag: "Success", recipeId, goalId: run.goalId, value: fromSlot(out) } };
      }
      return {
        kind: "done",
        result: {
          tag: "DeclaredFailure",
          recipeId,
          goalId: run.goalId,
          embedding: progress.result.embedding,
          value: fromSlot(progress.result.value),
        },
      };
    }
    if (progress.instruction.tag === "Send") {
      const preparedInput = progress.instruction.command.prepared.input;
      const siteId = preparedInput.instruction.target.replace(/^https:\/\/goal\.local\//, "");
      const site = run.sitesById.get(siteId);
      const args = run.pendingArgs.get(siteId);
      run.pendingArgs.delete(siteId);
      if (site === undefined || args === undefined) {
        return {
          kind: "done",
          result: { tag: "ExecutionFailure", recipeId, goalId: run.goalId, cause: `unknown site ${siteId}` },
        };
      }
      return {
        kind: "send",
        siteId,
        call: {
          recipeId,
          siteId,
          operation: site.operation,
          effect: site.effect,
          params: args[0],
          body: args[1],
        },
        attempt: preparedInput.attempt,
        execution: progress.execution,
      };
    }
    if (progress.instruction.tag === "Observe") {
      const started = progress.instruction.started;
      run.stepResult = E.resume(progress.execution, {
        tag: "Host",
        observation: {
          tag: "Delivered",
          delivery: 0n,
          observation: {
            tag: "ResponseObservation",
            attempt: started.prepared.input.attempt,
            handle: started.handle,
            sourceSequence: { tag: "none" },
            response: { status: 200, headers: [], body: new Uint8Array() },
            provenance: "LibraryNormalized",
            effect: { tag: "Unknown", reason: "NoResponse" },
          },
        },
      });
      continue;
    }
    return {
      kind: "done",
      result: { tag: "ExecutionFailure", recipeId, goalId: run.goalId, cause: progress.instruction },
    };
  }
}

function sanitizeExactJson(value: V.ExactJson): V.ExactJson {
  if (value.tag === "Array") {
    return {
      tag: "Array",
      items: value.items.map(sanitizeExactJson),
    };
  }
  if (value.tag !== "Object") {
    return value;
  }
  return {
    tag: "Object",
    members: value.members.map((member) =>
      member.key === "accessJwt" || member.key === "refreshJwt"
        ? { key: member.key, value: { tag: "String", value: "<redacted>" } }
        : { key: member.key, value: sanitizeExactJson(member.value) },
    ),
  };
}

function recordCompletedSiteResult(
  run: PreparedRecipeRun,
  event: Extract<StepEvent, { readonly kind: "send" }>,
  outcome: SiteOutcome,
): void {
  const sanitized = sanitizeExactJson(outcome.value);
  if (outcome.outcomeId === "success") {
    run.completedResults.push({
      tag: "Success",
      recipeId: event.call.recipeId,
      goalId: event.call.siteId,
      value: sanitized,
    });
  } else {
    run.completedResults.push({
      tag: "DeclaredFailure",
      recipeId: event.call.recipeId,
      goalId: event.call.siteId,
      embedding: outcome.outcomeId,
      value: sanitized,
    });
  }
}

function enrichSupersededFailure(
  recipeId: string,
  run: PreparedRecipeRun,
  event: Extract<StepEvent, { readonly kind: "send" }>,
  error: unknown,
): GoalResult {
  if (
    error !== null
    && typeof error === "object"
    && (error as { kind?: unknown }).kind === "session_superseded"
  ) {
    const existing = (error as { detail?: unknown }).detail;
    const baseDetail =
      existing !== null && typeof existing === "object" && !Array.isArray(existing)
        ? (existing as Record<string, unknown>)
        : {};
    const detail: Record<string, unknown> = {
      ...baseDetail,
      operation: typeof baseDetail.operation === "string" ? baseDetail.operation : event.call.operation,
      completedResults: [...run.completedResults],
    };
    let cause: unknown = error;
    if (error instanceof Error && error.constructor !== Error) {
      const Ctor = error.constructor as new (
        kind: string,
        message: string,
        detail: unknown,
        options?: ErrorOptions,
      ) => Error;
      cause = new Ctor("session_superseded", error.message, detail, { cause: error });
    } else if (error instanceof Error) {
      cause = Object.assign(new Error(error.message, { cause: error }), {
        kind: "session_superseded",
        detail,
      });
    }
    return {
      tag: "ExecutionFailure",
      recipeId,
      goalId: run.goalId,
      cause,
      detail,
    };
  }
  return { tag: "ExecutionFailure", recipeId, goalId: run.goalId, cause: error };
}

function resumeAfterDispatch(
  run: PreparedRecipeRun,
  event: Extract<StepEvent, { readonly kind: "send" }>,
  outcome: SiteOutcome,
): void {
  recordCompletedSiteResult(run, event, outcome);
  run.pendingOutcomes.set(event.siteId, outcome);
  const handle = { value: `goal-${run.handleStep++}` };
  run.stepResult = E.resume(event.execution, {
    tag: "Start",
    observation: { tag: "Started", attempt: event.attempt, handle },
  });
}

export function executeRecipe(
  recipeId: string,
  inputs: Readonly<Record<string, unknown>>,
  dispatch: SiteDispatcher,
): GoalResult {
  const prepared = prepareRecipeRun(recipeId, inputs);
  if ("tag" in prepared) return prepared;
  for (;;) {
    const event = advanceRecipeRun(recipeId, prepared);
    if (event.kind === "done") return event.result;
    let outcome: SiteOutcome;
    try {
      outcome = dispatch(event.call);
    } catch (error) {
      return enrichSupersededFailure(recipeId, prepared, event, error);
    }
    resumeAfterDispatch(prepared, event, outcome);
  }
}

export async function executeRecipeAsync(
  recipeId: string,
  inputs: Readonly<Record<string, unknown>>,
  dispatch: AsyncSiteDispatcher,
): Promise<GoalResult> {
  const prepared = prepareRecipeRun(recipeId, inputs);
  if ("tag" in prepared) return prepared;
  for (;;) {
    const event = advanceRecipeRun(recipeId, prepared);
    if (event.kind === "done") return event.result;
    let outcome: SiteOutcome;
    try {
      outcome = await dispatch(event.call);
    } catch (error) {
      return enrichSupersededFailure(recipeId, prepared, event, error);
    }
    resumeAfterDispatch(prepared, event, outcome);
  }
}
