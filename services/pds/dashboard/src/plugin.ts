import { createEffect, createSignal, onCleanup } from "@barineco/basalt-reactive";
import type { AdminClientError, AdminClientResult, PdsAdminClient } from "./pds-admin-client.ts";

export type DashboardTopic = string;

export const TOPIC_CONNECTION: DashboardTopic = "connection";
export const TOPIC_HEALTH: DashboardTopic = "health";
export const TOPIC_STATS: DashboardTopic = "stats";
export const TOPIC_ACCOUNTS: DashboardTopic = "accounts";
export const TOPIC_INVITES: DashboardTopic = "invites";
export const TOPIC_REPOS: DashboardTopic = "repos";

export interface DashboardContext {
  readonly client: PdsAdminClient;
  readonly onInvalidate: (topic: DashboardTopic, listener: () => void) => () => void;
  readonly invalidate: (topics: readonly DashboardTopic[]) => void;
  readonly reportStatus: (message: string) => void;
}

export interface DashboardPanelPlugin {
  readonly id: string;
  readonly label: string;
  readonly group?: string;
  mount(host: HTMLElement, ctx: DashboardContext): () => void;
}

export type VersionedQueryStatus = "loading" | "ready" | "error";

export interface VersionedQuerySnapshot<T> {
  readonly status: VersionedQueryStatus;
  readonly data?: T;
  readonly error?: AdminClientError;
  readonly revision: number;
  readonly refreshing: boolean;
}

export interface VersionedQueryOptions<T> {
  readonly topics?: readonly DashboardTopic[];
  readonly key?: () => unknown;
  readonly fetch: () => Promise<AdminClientResult<T>>;
}

export interface VersionedQueryHandle<T> {
  readonly state: () => VersionedQuerySnapshot<T>;
  readonly refetch: () => void;
}

export function createTopicBus(): {
  readonly onInvalidate: (topic: DashboardTopic, listener: () => void) => () => void;
  readonly invalidate: (topics: readonly DashboardTopic[]) => void;
} {
  const listenersByTopic = new Map<DashboardTopic, Set<() => void>>();

  const onInvalidate = (topic: DashboardTopic, listener: () => void): (() => void) => {
    let bucket = listenersByTopic.get(topic);
    if (!bucket) {
      bucket = new Set();
      listenersByTopic.set(topic, bucket);
    }
    bucket.add(listener);
    return () => {
      const current = listenersByTopic.get(topic);
      if (!current) return;
      current.delete(listener);
      if (current.size === 0) {
        listenersByTopic.delete(topic);
      }
    };
  };

  const invalidate = (topics: readonly DashboardTopic[]): void => {
    const uniqueListeners = new Set<() => void>();
    for (const topic of topics) {
      const bucket = listenersByTopic.get(topic);
      if (!bucket) continue;
      for (const listener of bucket) {
        uniqueListeners.add(listener);
      }
    }
    for (const listener of uniqueListeners) {
      listener();
    }
  };

  return { onInvalidate, invalidate };
}

export function createVersionedQuery<T>(
  ctx: Pick<DashboardContext, "onInvalidate">,
  options: VersionedQueryOptions<T>,
): VersionedQueryHandle<T> {
  const [state, setState] = createSignal<VersionedQuerySnapshot<T>>({
    status: "loading",
    revision: 0,
    refreshing: true,
  });
  const [trigger, setTrigger] = createSignal(0);

  let triggerVersion = 0;
  let latestSequence = 0;
  let latestData: T | undefined;
  let latestRevision = 0;
  let previousKey: unknown;
  let hasPreviousKey = false;
  let clearDataOnNextRun = false;
  let disposed = false;

  const refetch = (): void => {
    if (disposed) return;
    triggerVersion += 1;
    setTrigger(triggerVersion);
  };

  const unsubscribes: Array<() => void> = [];
  unsubscribes.push(
    ctx.onInvalidate(TOPIC_CONNECTION, () => {
      clearDataOnNextRun = true;
      refetch();
    }),
  );
  const subscribedTopics = new Set<DashboardTopic>(options.topics ?? []);
  subscribedTopics.delete(TOPIC_CONNECTION);
  for (const topic of subscribedTopics) {
    unsubscribes.push(ctx.onInvalidate(topic, refetch));
  }

  onCleanup(() => {
    disposed = true;
    for (const unsubscribe of unsubscribes) {
      unsubscribe();
    }
  });

  createEffect(() => {
    trigger();
    const currentKey = options.key ? options.key() : undefined;
    if (disposed) return;

    if (clearDataOnNextRun || (hasPreviousKey && !Object.is(currentKey, previousKey))) {
      latestData = undefined;
      clearDataOnNextRun = false;
    }
    previousKey = currentKey;
    hasPreviousKey = true;

    const sequence = latestSequence + 1;
    latestSequence = sequence;

    setState({
      status: latestData !== undefined ? "ready" : "loading",
      ...(latestData !== undefined ? { data: latestData } : {}),
      revision: latestRevision,
      refreshing: true,
    });

    void (async () => {
      let result: AdminClientResult<T>;
      try {
        result = await options.fetch();
      } catch (cause) {
        result = {
          ok: false,
          error: {
            kind: "NetworkError",
            operation: "versionedQuery",
            endpoint: "",
            message: cause instanceof Error ? cause.message : "Query execution failed",
            cause,
          },
        };
      }
      if (disposed || sequence !== latestSequence) {
        return;
      }
      latestRevision = sequence;
      if (result.ok) {
        latestData = result.value;
        setState({
          status: "ready",
          data: result.value,
          revision: sequence,
          refreshing: false,
        });
      } else {
        setState({
          status: "error",
          ...(latestData !== undefined ? { data: latestData } : {}),
          error: result.error,
          revision: sequence,
          refreshing: false,
        });
      }
    })();
  });

  return { state, refetch };
}
