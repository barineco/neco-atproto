import { createEffect, createSignal, onCleanup } from "@barineco/basalt-reactive";
import { addEventListener, className, setAttribute } from "@barineco/basalt-dom";
import type {
  AccountStatusAction,
  AdminAccountInfo,
  AdminClientError,
  AdminRepoEntry,
  InviteCodeRecord,
} from "./pds-admin-client.ts";
import {
  TOPIC_ACCOUNTS,
  TOPIC_CONNECTION,
  TOPIC_HEALTH,
  TOPIC_INVITES,
  TOPIC_REPOS,
  TOPIC_STATS,
  createVersionedQuery,
  type DashboardContext,
  type DashboardPanelPlugin,
} from "./plugin.ts";

function createElement<K extends keyof HTMLElementTagNameMap>(
  doc: Document,
  tag: K,
  cls?: string,
  text?: string,
): HTMLElementTagNameMap[K] {
  const element = doc.createElement(tag);
  if (cls !== undefined) {
    className(element, cls);
  }
  if (text !== undefined) {
    element.textContent = text;
  }
  return element;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
}

function formatError(error: AdminClientError): string {
  const parts: string[] = [];
  if (error.status !== undefined) {
    parts.push(`HTTP ${error.status}`);
  }
  if (error.xrpcError !== undefined) {
    parts.push(error.xrpcError);
  } else {
    parts.push(error.kind);
  }
  parts.push(error.message);
  return parts.join(" · ");
}

function createErrorBanner(doc: Document, error: AdminClientError): HTMLElement {
  const banner = createElement(doc, "div", "pds-error-banner");
  setAttribute(banner, "role", "alert");
  const title = createElement(doc, "span", "pds-error-label", error.operation);
  const detail = createElement(doc, "span", "pds-error-text", formatError(error));
  banner.append(title, detail);
  return banner;
}

function createMetricStrip(
  doc: Document,
  heading: string,
  items: readonly { readonly label: string; readonly value: string; readonly mono?: boolean }[],
): HTMLElement {
  const section = createElement(doc, "section", "pds-strip-section");
  section.append(createElement(doc, "h3", "pds-strip-heading", heading));
  const list = createElement(doc, "dl", "pds-metrics-strip");
  for (const item of items) {
    const cell = createElement(doc, "div", "pds-metric-cell");
    cell.append(createElement(doc, "dt", "pds-metric-label", item.label));
    cell.append(createElement(doc, "dd", item.mono ? "pds-metric-value pds-mono" : "pds-metric-value", item.value));
    list.append(cell);
  }
  section.append(list);
  return section;
}

function createStatusTag(doc: Document, status: string, active: boolean): HTMLElement {
  const tag = createElement(doc, "span", active ? "pds-status-tag pds-status-active" : "pds-status-tag pds-status-inactive", status);
  setAttribute(tag, "data-status", status);
  return tag;
}

function createSectionHeader(
  doc: Document,
  title: string,
  subtitle: string,
  actions: readonly HTMLElement[],
): HTMLElement {
  const header = createElement(doc, "header", "pds-section-head");
  const titles = createElement(doc, "div", "pds-section-titles");
  titles.append(
    createElement(doc, "h2", "pds-section-title", title),
    createElement(doc, "p", "pds-section-subtitle", subtitle),
  );
  const controls = createElement(doc, "div", "pds-section-actions");
  for (const action of actions) {
    controls.append(action);
  }
  header.append(titles, controls);
  return header;
}

export const overviewPanelPlugin: DashboardPanelPlugin = {
  id: "overview",
  label: "Overview",
  group: "PDS",
  mount(host: HTMLElement, ctx: DashboardContext): () => void {
    const doc = host.ownerDocument;
    const root = createElement(doc, "div", "pds-panel");
    setAttribute(root, "data-panel", "overview");

    const refreshButton = createElement(doc, "button", "pds-btn", "Refresh");
    refreshButton.type = "button";

    const healthQuery = createVersionedQuery(ctx, {
      topics: [TOPIC_HEALTH],
      fetch: () => ctx.client.getHealth(),
    });
    const statsQuery = createVersionedQuery(ctx, {
      topics: [TOPIC_STATS],
      fetch: () => ctx.client.getServerStats(),
    });

    addEventListener(refreshButton, "click", () => {
      healthQuery.refetch();
      statsQuery.refetch();
      ctx.reportStatus("Refreshing server overview");
    });

    const header = createSectionHeader(
      doc,
      "Overview",
      "Live health probe and server operational inventory",
      [refreshButton],
    );
    const body = createElement(doc, "div", "pds-panel-body");
    root.append(header, body);
    host.replaceChildren(root);

    createEffect(() => {
      const health = healthQuery.state();
      const stats = statsQuery.state();
      refreshButton.disabled = health.refreshing || stats.refreshing;

      const nodes: HTMLElement[] = [];

      const healthText =
        health.status === "ready" && health.data
          ? `OK (v${health.data.version})`
          : health.status === "error"
            ? "Unreachable"
            : "Checking...";

      nodes.push(
        createMetricStrip(doc, "Service", [
          { label: "Health", value: healthText },
          { label: "Stats Version", value: stats.data ? `v${stats.data.version}` : "-" },
          { label: "Endpoint", value: ctx.client.endpoint() || "-", mono: true },
          { label: "Revision", value: `#${stats.revision}`, mono: true },
        ]),
      );

      if (health.error) {
        nodes.push(createErrorBanner(doc, health.error));
      }
      if (stats.error) {
        nodes.push(createErrorBanner(doc, stats.error));
      }

      if (stats.data) {
        const data = stats.data;
        nodes.push(
          createMetricStrip(doc, "Accounts", [
            { label: "Total", value: String(data.accounts.total) },
            { label: "Active", value: String(data.accounts.active) },
            { label: "Suspended", value: String(data.accounts.suspended) },
            { label: "Takendown", value: String(data.accounts.takendown) },
            { label: "Deactivated", value: String(data.accounts.deactivated) },
          ]),
        );
        nodes.push(
          createMetricStrip(doc, "Repositories & Blobs", [
            { label: "Repositories", value: String(data.repos.total) },
            { label: "Blob Count", value: String(data.blobs.count) },
            { label: "Blob Volume", value: formatBytes(data.blobs.totalBytes) },
          ]),
        );
        nodes.push(
          createMetricStrip(doc, "Firehose", [
            { label: "Status", value: data.firehose.enabled ? "Enabled" : "Disabled" },
            { label: "Last Seq", value: String(data.firehose.lastSeq), mono: true },
            { label: "Subscribers", value: String(data.firehose.subscriberCount) },
            { label: "History Len", value: String(data.firehose.historyLen) },
          ]),
        );
        nodes.push(
          createMetricStrip(doc, "Storage & Invites", [
            { label: "Tables", value: String(data.storage.tableCount) },
            { label: "Value Bytes", value: formatBytes(data.storage.totalValueBytes) },
            { label: "Invites Required", value: data.invites.required ? "Yes" : "No" },
            { label: "Invites Total", value: String(data.invites.total) },
            { label: "Invites Active", value: String(data.invites.active) },
          ]),
        );
      } else if (stats.status === "loading") {
        nodes.push(createElement(doc, "p", "pds-empty-note", "Loading server statistics..."));
      }

      body.replaceChildren(...nodes);
    });

    return () => {
      root.remove();
    };
  },
};

export const accountsPanelPlugin: DashboardPanelPlugin = {
  id: "accounts",
  label: "Accounts",
  group: "PDS",
  mount(host: HTMLElement, ctx: DashboardContext): () => void {
    const doc = host.ownerDocument;
    const root = createElement(doc, "div", "pds-panel");
    setAttribute(root, "data-panel", "accounts");

    const [cursorHistory, setCursorHistory] = createSignal<readonly (string | undefined)[]>([undefined]);
    const [pageIndex, setPageIndex] = createSignal(0);
    const activeBusyDids = new Set<string>();
    const [busyDids, setBusyDids] = createSignal<ReadonlySet<string>>(new Set());
    const [actionError, setActionError] = createSignal<AdminClientError | null>(null);
    const [inspected, setInspected] = createSignal<
      | { readonly state: "idle" }
      | { readonly state: "loading"; readonly did: string }
      | { readonly state: "ready"; readonly account: AdminAccountInfo }
      | { readonly state: "error"; readonly did: string; readonly error: AdminClientError }
    >({ state: "idle" });

    let inspectSequence = 0;
    let disposed = false;

    const unsubConnection = ctx.onInvalidate(TOPIC_CONNECTION, () => {
      inspectSequence += 1;
      setCursorHistory([undefined]);
      setPageIndex(0);
      setInspected({ state: "idle" });
      setActionError(null);
    });

    onCleanup(() => {
      disposed = true;
      unsubConnection();
    });

    const currentCursor = (): string | undefined => cursorHistory()[pageIndex()];

    const accountsQuery = createVersionedQuery(ctx, {
      topics: [TOPIC_ACCOUNTS],
      key: () => currentCursor() ?? "",
      fetch: () => ctx.client.listAccounts({ limit: 50, cursor: currentCursor() }),
    });

    const inspectAccount = (did: string): void => {
      inspectSequence += 1;
      const sequence = inspectSequence;
      setInspected({ state: "loading", did });
      void ctx.client.getAccountInfo(did).then(result => {
        if (disposed || sequence !== inspectSequence) return;
        if (result.ok) {
          setInspected({ state: "ready", account: result.value });
        } else {
          setInspected({ state: "error", did, error: result.error });
        }
      });
    };

    const runAccountAction = (did: string, action: AccountStatusAction): void => {
      activeBusyDids.add(did);
      setBusyDids(new Set(activeBusyDids));
      setActionError(null);
      void ctx.client.updateAccountStatus({ did, action }).then(result => {
        if (disposed) return;
        activeBusyDids.delete(did);
        setBusyDids(new Set(activeBusyDids));
        if (result.ok) {
          ctx.reportStatus(`Account ${did} -> ${result.value.status}`);
          ctx.invalidate([TOPIC_ACCOUNTS, TOPIC_STATS]);
          const currentInspected = inspected();
          if (currentInspected.state === "ready" && currentInspected.account.did === did) {
            inspectAccount(did);
          }
        } else {
          setActionError(result.error);
          ctx.reportStatus(`Failed to ${action} ${did}`);
        }
      });
    };

    const runDeactivate = (did: string): void => {
      activeBusyDids.add(did);
      setBusyDids(new Set(activeBusyDids));
      setActionError(null);
      void ctx.client.updateSubjectStatus({ did, kind: "deactivated", applied: true }).then(result => {
        if (disposed) return;
        activeBusyDids.delete(did);
        setBusyDids(new Set(activeBusyDids));
        if (result.ok) {
          ctx.reportStatus(`Account ${did} deactivated`);
          ctx.invalidate([TOPIC_ACCOUNTS, TOPIC_STATS]);
          const currentInspected = inspected();
          if (currentInspected.state === "ready" && currentInspected.account.did === did) {
            inspectAccount(did);
          }
        } else {
          setActionError(result.error);
          ctx.reportStatus(`Failed to deactivate ${did}`);
        }
      });
    };

    const refreshButton = createElement(doc, "button", "pds-btn", "Refresh");
    refreshButton.type = "button";
    addEventListener(refreshButton, "click", () => {
      accountsQuery.refetch();
      ctx.reportStatus("Refreshing accounts");
    });

    const header = createSectionHeader(
      doc,
      "Accounts",
      "Paginated account directory, detail inspection, and lifecycle controls",
      [refreshButton],
    );
    const body = createElement(doc, "div", "pds-panel-body");
    root.append(header, body);
    host.replaceChildren(root);

    createEffect(() => {
      const snapshot = accountsQuery.state();
      const currentBusyDids = busyDids();
      const currentError = actionError();
      const currentInspected = inspected();
      const index = pageIndex();
      refreshButton.disabled = snapshot.refreshing;

      const nodes: HTMLElement[] = [];

      if (currentError) {
        nodes.push(createErrorBanner(doc, currentError));
      }
      if (snapshot.error) {
        nodes.push(createErrorBanner(doc, snapshot.error));
      }

      if (snapshot.data) {
        const accounts = snapshot.data.accounts;
        if (accounts.length === 0) {
          nodes.push(createElement(doc, "p", "pds-empty-note", "No accounts found."));
        } else {
          const table = createElement(doc, "table", "pds-table");
          const thead = createElement(doc, "thead");
          const headRow = createElement(doc, "tr");
          for (const label of ["Handle", "DID", "Status", "Revision", "Sessions", "Actions"]) {
            headRow.append(createElement(doc, "th", undefined, label));
          }
          thead.append(headRow);

          const tbody = createElement(doc, "tbody");
          for (const account of accounts) {
            const row = createElement(doc, "tr");
            setAttribute(row, "data-did", account.did);
            row.append(createElement(doc, "td", "pds-cell-strong", account.handle));

            const didCell = createElement(doc, "td");
            didCell.append(createElement(doc, "code", "pds-mono", account.did));
            row.append(didCell);

            const statusCell = createElement(doc, "td");
            statusCell.append(createStatusTag(doc, account.status, account.active));
            row.append(statusCell);

            const revCell = createElement(doc, "td");
            revCell.append(createElement(doc, "code", "pds-mono", account.rev ?? "-"));
            row.append(revCell);

            row.append(createElement(doc, "td", "pds-num", String(account.sessionCount)));

            const actionCell = createElement(doc, "td", "pds-row-actions");
            const isRowBusy = currentBusyDids.has(account.did);

            const inspectBtn = createElement(doc, "button", "pds-btn pds-btn-sm", "Inspect");
            inspectBtn.type = "button";
            addEventListener(inspectBtn, "click", () => inspectAccount(account.did));
            actionCell.append(inspectBtn);

            const activateBtn = createElement(doc, "button", "pds-btn pds-btn-sm", "Activate");
            activateBtn.type = "button";
            activateBtn.disabled = isRowBusy || account.active;
            setAttribute(activateBtn, "data-action", "activate");
            addEventListener(activateBtn, "click", () => runAccountAction(account.did, "activate"));
            actionCell.append(activateBtn);

            const suspendBtn = createElement(doc, "button", "pds-btn pds-btn-sm", "Suspend");
            suspendBtn.type = "button";
            suspendBtn.disabled = isRowBusy || account.status === "suspended";
            setAttribute(suspendBtn, "data-action", "suspend");
            addEventListener(suspendBtn, "click", () => runAccountAction(account.did, "suspend"));
            actionCell.append(suspendBtn);

            const takedownBtn = createElement(doc, "button", "pds-btn pds-btn-sm pds-btn-danger", "Takedown");
            takedownBtn.type = "button";
            takedownBtn.disabled = isRowBusy || account.status === "takendown";
            setAttribute(takedownBtn, "data-action", "takedown");
            addEventListener(takedownBtn, "click", () => runAccountAction(account.did, "takedown"));
            actionCell.append(takedownBtn);

            const deactivateBtn = createElement(doc, "button", "pds-btn pds-btn-sm", "Deactivate");
            deactivateBtn.type = "button";
            deactivateBtn.disabled = isRowBusy || account.status === "deactivated";
            setAttribute(deactivateBtn, "data-action", "deactivate");
            addEventListener(deactivateBtn, "click", () => runDeactivate(account.did));
            actionCell.append(deactivateBtn);

            row.append(actionCell);
            tbody.append(row);
          }

          table.append(thead, tbody);
          nodes.push(table);
        }

        const pager = createElement(doc, "div", "pds-pager");
        const prevBtn = createElement(doc, "button", "pds-btn pds-btn-sm", "Previous");
        prevBtn.type = "button";
        prevBtn.disabled = index === 0;
        addEventListener(prevBtn, "click", () => {
          if (index > 0) setPageIndex(index - 1);
        });

        const pageMeta = createElement(doc, "span", "pds-pager-meta", `Page ${index + 1} · ${accounts.length} shown`);

        const nextCursor = snapshot.data.cursor;
        const nextBtn = createElement(doc, "button", "pds-btn pds-btn-sm", "Next");
        nextBtn.type = "button";
        nextBtn.disabled = nextCursor === undefined;
        addEventListener(nextBtn, "click", () => {
          if (nextCursor === undefined) return;
          const nextHistory = [...cursorHistory().slice(0, index + 1), nextCursor];
          setCursorHistory(nextHistory);
          setPageIndex(index + 1);
        });

        pager.append(prevBtn, pageMeta, nextBtn);
        nodes.push(pager);
      } else if (snapshot.status === "loading") {
        nodes.push(createElement(doc, "p", "pds-empty-note", "Loading accounts..."));
      }

      if (currentInspected.state !== "idle") {
        const detail = createElement(doc, "section", "pds-detail-pane");
        setAttribute(detail, "data-account-detail", "true");
        const detailHeader = createElement(doc, "div", "pds-detail-head");
        detailHeader.append(createElement(doc, "h3", "pds-strip-heading", "Account Detail"));
        const closeBtn = createElement(doc, "button", "pds-btn pds-btn-sm", "Close");
        closeBtn.type = "button";
        addEventListener(closeBtn, "click", () => {
          inspectSequence += 1;
          setInspected({ state: "idle" });
        });
        detailHeader.append(closeBtn);
        detail.append(detailHeader);

        if (currentInspected.state === "loading") {
          detail.append(createElement(doc, "p", "pds-empty-note", `Loading ${currentInspected.did}...`));
        } else if (currentInspected.state === "error") {
          detail.append(createErrorBanner(doc, currentInspected.error));
        } else {
          const info = currentInspected.account;
          detail.append(
            createMetricStrip(doc, info.handle, [
              { label: "DID", value: info.did, mono: true },
              { label: "Status", value: `${info.status} (${info.active ? "active" : "inactive"})` },
              { label: "Revision", value: info.rev ?? "-", mono: true },
              { label: "Sessions", value: String(info.sessionCount) },
              { label: "Indexed At", value: info.indexedAt, mono: true },
            ]),
          );
        }
        nodes.push(detail);
      }

      body.replaceChildren(...nodes);
    });

    return () => {
      root.remove();
    };
  },
};

export const invitesPanelPlugin: DashboardPanelPlugin = {
  id: "invites",
  label: "Invite Codes",
  group: "PDS",
  mount(host: HTMLElement, ctx: DashboardContext): () => void {
    const doc = host.ownerDocument;
    const root = createElement(doc, "div", "pds-panel");
    setAttribute(root, "data-panel", "invites");

    const [submitting, setSubmitting] = createSignal(false);
    const activeBusyCodes = new Set<string>();
    const [busyCodes, setBusyCodes] = createSignal<ReadonlySet<string>>(new Set());
    const [mutationError, setMutationError] = createSignal<AdminClientError | null>(null);

    let disposed = false;
    onCleanup(() => {
      disposed = true;
    });

    const invitesQuery = createVersionedQuery(ctx, {
      topics: [TOPIC_INVITES],
      fetch: () => ctx.client.listInviteCodes(),
    });

    const refreshButton = createElement(doc, "button", "pds-btn", "Refresh");
    refreshButton.type = "button";
    addEventListener(refreshButton, "click", () => {
      invitesQuery.refetch();
      ctx.reportStatus("Refreshing invite codes");
    });

    const header = createSectionHeader(
      doc,
      "Invite Codes",
      "Issue new invite codes and revoke unused allocations",
      [refreshButton],
    );

    const form = createElement(doc, "form", "pds-inline-form");
    const useCountLabel = createElement(doc, "label", "pds-field-inline");
    useCountLabel.append(createElement(doc, "span", "pds-field-label", "Uses"));
    const useCountInput = createElement(doc, "input", "pds-input pds-input-narrow");
    useCountInput.type = "number";
    useCountInput.name = "useCount";
    useCountInput.min = "1";
    useCountInput.step = "1";
    useCountInput.value = "1";
    useCountLabel.append(useCountInput);

    const forAccountLabel = createElement(doc, "label", "pds-field-inline pds-field-grow");
    forAccountLabel.append(createElement(doc, "span", "pds-field-label", "For Account (optional)"));
    const forAccountInput = createElement(doc, "input", "pds-input pds-mono");
    forAccountInput.type = "text";
    forAccountInput.name = "forAccount";
    forAccountInput.placeholder = "did:plc:...";
    forAccountLabel.append(forAccountInput);

    const createButton = createElement(doc, "button", "pds-btn pds-btn-accent", "Create invite");
    createButton.type = "submit";

    form.append(useCountLabel, forAccountLabel, createButton);

    addEventListener(form, "submit", event => {
      event.preventDefault();
      if (submitting()) return;
      const parsedCount = Number.parseInt(useCountInput.value.trim(), 10);
      if (!Number.isInteger(parsedCount) || parsedCount <= 0) {
        setMutationError({
          kind: "ConfigurationError",
          operation: "createInviteCode",
          endpoint: ctx.client.endpoint(),
          message: "useCount must be a positive integer",
          violatedCondition: "useCount >= 1",
        });
        return;
      }
      const forAccount = forAccountInput.value.trim();
      setSubmitting(true);
      setMutationError(null);
      void ctx.client
        .createInviteCode({
          useCount: parsedCount,
          ...(forAccount.length > 0 ? { forAccount } : {}),
        })
        .then(result => {
          if (disposed) return;
          setSubmitting(false);
          if (result.ok) {
            forAccountInput.value = "";
            ctx.reportStatus(`Created invite ${result.value.code}`);
            ctx.invalidate([TOPIC_INVITES, TOPIC_STATS]);
          } else {
            setMutationError(result.error);
            ctx.reportStatus("Invite creation failed");
          }
        });
    });

    const disableCode = (record: InviteCodeRecord): void => {
      activeBusyCodes.add(record.code);
      setBusyCodes(new Set(activeBusyCodes));
      setMutationError(null);
      void ctx.client.disableInviteCodes({ codes: [record.code] }).then(result => {
        if (disposed) return;
        activeBusyCodes.delete(record.code);
        setBusyCodes(new Set(activeBusyCodes));
        if (result.ok) {
          ctx.reportStatus(`Disabled invite ${record.code}`);
          ctx.invalidate([TOPIC_INVITES, TOPIC_STATS]);
        } else {
          setMutationError(result.error);
          ctx.reportStatus(`Failed to disable ${record.code}`);
        }
      });
    };

    const body = createElement(doc, "div", "pds-panel-body");
    root.append(header, form, body);
    host.replaceChildren(root);

    createEffect(() => {
      const snapshot = invitesQuery.state();
      const currentBusyCodes = busyCodes();
      const currentError = mutationError();
      const isSubmitting = submitting();
      refreshButton.disabled = snapshot.refreshing;
      createButton.disabled = isSubmitting;

      const nodes: HTMLElement[] = [];

      if (currentError) {
        nodes.push(createErrorBanner(doc, currentError));
      }
      if (snapshot.error) {
        nodes.push(createErrorBanner(doc, snapshot.error));
      }

      if (snapshot.data) {
        const codes = snapshot.data.codes;
        if (codes.length === 0) {
          nodes.push(createElement(doc, "p", "pds-empty-note", "No invite codes issued."));
        } else {
          const table = createElement(doc, "table", "pds-table");
          const thead = createElement(doc, "thead");
          const headRow = createElement(doc, "tr");
          for (const label of ["Code", "Available", "Reserved", "Consumed", "For Account", "Status", "Created", "Actions"]) {
            headRow.append(createElement(doc, "th", undefined, label));
          }
          thead.append(headRow);

          const tbody = createElement(doc, "tbody");
          for (const record of codes) {
            const row = createElement(doc, "tr");
            setAttribute(row, "data-invite-code", record.code);

            const codeCell = createElement(doc, "td");
            codeCell.append(createElement(doc, "code", "pds-mono", record.code));
            row.append(codeCell);

            const reservedCount = record.uses.filter(use => use.state === "reserved").length;
            const consumedCount = record.uses.filter(use => use.state === "consumed").length;
            row.append(createElement(doc, "td", "pds-num", String(record.available)));
            const reservedCell = createElement(doc, "td", "pds-num", String(reservedCount));
            setAttribute(reservedCell, "data-invite-uses", "reserved");
            row.append(reservedCell);
            const consumedCell = createElement(doc, "td", "pds-num", String(consumedCount));
            setAttribute(consumedCell, "data-invite-uses", "consumed");
            row.append(consumedCell);

            const accountCell = createElement(doc, "td");
            accountCell.append(createElement(doc, "code", "pds-mono", record.forAccount ?? "-"));
            row.append(accountCell);

            const statusLabel = record.disabled ? "disabled" : record.available > 0 ? "active" : "exhausted";
            const statusCell = createElement(doc, "td");
            statusCell.append(createStatusTag(doc, statusLabel, !record.disabled && record.available > 0));
            row.append(statusCell);

            const createdCell = createElement(doc, "td");
            createdCell.append(createElement(doc, "code", "pds-mono", record.createdAt));
            row.append(createdCell);

            const actionCell = createElement(doc, "td", "pds-row-actions");
            const disableBtn = createElement(doc, "button", "pds-btn pds-btn-sm pds-btn-danger", "Disable");
            disableBtn.type = "button";
            disableBtn.disabled = record.disabled || currentBusyCodes.has(record.code);
            setAttribute(disableBtn, "data-action", "disable-invite");
            addEventListener(disableBtn, "click", () => disableCode(record));
            actionCell.append(disableBtn);
            row.append(actionCell);

            tbody.append(row);
          }

          table.append(thead, tbody);
          nodes.push(table);
        }
      } else if (snapshot.status === "loading") {
        nodes.push(createElement(doc, "p", "pds-empty-note", "Loading invite codes..."));
      }

      body.replaceChildren(...nodes);
    });

    return () => {
      root.remove();
    };
  },
};

export const reposPanelPlugin: DashboardPanelPlugin = {
  id: "repos",
  label: "Repositories",
  group: "PDS",
  mount(host: HTMLElement, ctx: DashboardContext): () => void {
    const doc = host.ownerDocument;
    const root = createElement(doc, "div", "pds-panel");
    setAttribute(root, "data-panel", "repos");

    const [cursorHistory, setCursorHistory] = createSignal<readonly (string | undefined)[]>([undefined]);
    const [pageIndex, setPageIndex] = createSignal(0);

    const unsubConnection = ctx.onInvalidate(TOPIC_CONNECTION, () => {
      setCursorHistory([undefined]);
      setPageIndex(0);
    });
    onCleanup(() => {
      unsubConnection();
    });

    const currentCursor = (): string | undefined => cursorHistory()[pageIndex()];

    const reposQuery = createVersionedQuery(ctx, {
      topics: [TOPIC_REPOS, TOPIC_ACCOUNTS],
      key: () => currentCursor() ?? "",
      fetch: () => ctx.client.listRepos({ limit: 50, cursor: currentCursor() }),
    });

    const refreshButton = createElement(doc, "button", "pds-btn", "Refresh");
    refreshButton.type = "button";
    addEventListener(refreshButton, "click", () => {
      reposQuery.refetch();
      ctx.reportStatus("Refreshing repositories");
    });

    const header = createSectionHeader(
      doc,
      "Repositories",
      "Committed repository heads, CIDs, and revisions",
      [refreshButton],
    );
    const body = createElement(doc, "div", "pds-panel-body");
    root.append(header, body);
    host.replaceChildren(root);

    createEffect(() => {
      const snapshot = reposQuery.state();
      const index = pageIndex();
      refreshButton.disabled = snapshot.refreshing;

      const nodes: HTMLElement[] = [];

      if (snapshot.error) {
        nodes.push(createErrorBanner(doc, snapshot.error));
      }

      if (snapshot.data) {
        const repos: readonly AdminRepoEntry[] = snapshot.data.repos;
        if (repos.length === 0) {
          nodes.push(createElement(doc, "p", "pds-empty-note", "No repositories found."));
        } else {
          const table = createElement(doc, "table", "pds-table");
          const thead = createElement(doc, "thead");
          const headRow = createElement(doc, "tr");
          for (const label of ["Handle", "DID", "Head CID", "Revision", "Status"]) {
            headRow.append(createElement(doc, "th", undefined, label));
          }
          thead.append(headRow);

          const tbody = createElement(doc, "tbody");
          for (const repo of repos) {
            const row = createElement(doc, "tr");
            setAttribute(row, "data-repo-did", repo.did);
            row.append(createElement(doc, "td", "pds-cell-strong", repo.handle));

            const didCell = createElement(doc, "td");
            didCell.append(createElement(doc, "code", "pds-mono", repo.did));
            row.append(didCell);

            const headCell = createElement(doc, "td");
            headCell.append(createElement(doc, "code", "pds-mono", repo.head ?? "-"));
            row.append(headCell);

            const revCell = createElement(doc, "td");
            revCell.append(createElement(doc, "code", "pds-mono", repo.rev ?? "-"));
            row.append(revCell);

            const statusCell = createElement(doc, "td");
            statusCell.append(createStatusTag(doc, repo.status, repo.active));
            row.append(statusCell);

            tbody.append(row);
          }

          table.append(thead, tbody);
          nodes.push(table);
        }

        const pager = createElement(doc, "div", "pds-pager");
        const prevBtn = createElement(doc, "button", "pds-btn pds-btn-sm", "Previous");
        prevBtn.type = "button";
        prevBtn.disabled = index === 0;
        addEventListener(prevBtn, "click", () => {
          if (index > 0) setPageIndex(index - 1);
        });

        const pageMeta = createElement(doc, "span", "pds-pager-meta", `Page ${index + 1} · ${repos.length} shown`);

        const nextCursor = snapshot.data.cursor;
        const nextBtn = createElement(doc, "button", "pds-btn pds-btn-sm", "Next");
        nextBtn.type = "button";
        nextBtn.disabled = nextCursor === undefined;
        addEventListener(nextBtn, "click", () => {
          if (nextCursor === undefined) return;
          const nextHistory = [...cursorHistory().slice(0, index + 1), nextCursor];
          setCursorHistory(nextHistory);
          setPageIndex(index + 1);
        });

        pager.append(prevBtn, pageMeta, nextBtn);
        nodes.push(pager);
      } else if (snapshot.status === "loading") {
        nodes.push(createElement(doc, "p", "pds-empty-note", "Loading repositories..."));
      }

      body.replaceChildren(...nodes);
    });

    return () => {
      root.remove();
    };
  },
};

export const defaultPdsPlugins: readonly DashboardPanelPlugin[] = [
  overviewPanelPlugin,
  accountsPanelPlugin,
  invitesPanelPlugin,
  reposPanelPlugin,
];
