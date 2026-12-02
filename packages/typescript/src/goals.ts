import { readFileSync } from "node:fs";
import { gunzipSync } from "node:zlib";
import {
  networkEffect as N,
  semanticExecution as E,
  semanticSignatures as S,
  semanticValues as V,
} from "necoherence";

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
  readonly signatures: unknown;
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
  | { readonly tag: "ExecutionFailure"; readonly recipeId: string; readonly goalId: string; readonly cause: unknown };

export type SiteDispatcher = (call: SiteCall) => SiteOutcome;

let catalogCache: GoalCatalogBundle | null = null;
const admittedCache = new Map<string, S.CheckedSignatureGeneration>();

function loadCatalog(): GoalCatalogBundle {
  if (catalogCache === null) {
    const compressed = readFileSync(new URL("./goals_catalog.json.gz", import.meta.url));
    catalogCache = JSON.parse(gunzipSync(compressed).toString("utf8")) as GoalCatalogBundle;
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
    signatures: catalog.signatures,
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

export function executeRecipe(
  recipeId: string,
  inputs: Readonly<Record<string, unknown>>,
  dispatch: SiteDispatcher,
): GoalResult {
  const admitted = admitRecipe(recipeId);
  const composition = admitted.composition;
  const descriptor = recipeDescriptor(recipeId);
  if (composition === null || descriptor === undefined) {
    return { tag: "ExecutionFailure", recipeId, goalId: descriptor?.goal ?? "", cause: "recipe composition absent" };
  }
  const goalId = descriptor.goal;
  const initialValues: (readonly [string, V.ExactSlot])[] = [];
  for (const arg of descriptor.arguments) {
    if (Object.prototype.hasOwnProperty.call(inputs, arg.id)) {
      initialValues.push([arg.id, { tag: "Present", value: V.toExact(inputs[arg.id]) }]);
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

  let stepResult = E.start(composition, providers, initialValues, N.emptyNetworkState());
  let handleStep = 0;
  for (;;) {
    if (stepResult.tag === "Failed") {
      return { tag: "ExecutionFailure", recipeId, goalId, cause: stepResult.failure.cause };
    }
    const progress = stepResult.value;
    if (progress.tag === "Completed") {
      if (progress.result.tag === "Success") {
        const out = progress.result.outputs.find(([id]) => id === "output")?.[1];
        return { tag: "Success", recipeId, goalId, value: fromSlot(out) };
      }
      return {
        tag: "DeclaredFailure",
        recipeId,
        goalId,
        embedding: progress.result.embedding,
        value: fromSlot(progress.result.value),
      };
    }
    if (progress.instruction.tag === "Send") {
      const preparedInput = progress.instruction.command.prepared.input;
      const siteId = preparedInput.instruction.target.replace(/^https:\/\/goal\.local\//, "");
      const site = sitesById.get(siteId);
      const args = pendingArgs.get(siteId);
      pendingArgs.delete(siteId);
      if (site === undefined || args === undefined) {
        return { tag: "ExecutionFailure", recipeId, goalId, cause: `unknown site ${siteId}` };
      }
      let outcome: SiteOutcome;
      try {
        outcome = dispatch({
          recipeId,
          siteId,
          operation: site.operation,
          effect: site.effect,
          params: args[0],
          body: args[1],
        });
      } catch (error) {
        return { tag: "ExecutionFailure", recipeId, goalId, cause: error };
      }
      pendingOutcomes.set(siteId, outcome);
      const handle = { value: `goal-${handleStep++}` };
      stepResult = E.resume(progress.execution, {
        tag: "Start",
        observation: { tag: "Started", attempt: preparedInput.attempt, handle },
      });
      continue;
    }
    if (progress.instruction.tag === "Observe") {
      const started = progress.instruction.started;
      stepResult = E.resume(progress.execution, {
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
    return { tag: "ExecutionFailure", recipeId, goalId, cause: progress.instruction };
  }
}
