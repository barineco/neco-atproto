import type { DpopAdminSession, OAuthClientError } from "./pds-oauth-client.ts";

export type AdminClientErrorKind =
  | "ConfigurationError"
  | "NetworkError"
  | "HttpError"
  | "JsonParseError"
  | "SchemaDecodeError";

export interface AdminClientError {
  readonly kind: AdminClientErrorKind;
  readonly operation: string;
  readonly endpoint: string;
  readonly status?: number;
  readonly xrpcError?: string;
  readonly message: string;
  readonly violatedCondition?: string;
  readonly cause?: unknown;
}

export type AdminClientResult<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly error: AdminClientError };

export interface HealthResponse {
  readonly version: string;
}

export interface ServerStatsAccounts {
  readonly total: number;
  readonly active: number;
  readonly suspended: number;
  readonly takendown: number;
  readonly deactivated: number;
  readonly deleted: number;
}

export interface ServerStatsRepos {
  readonly total: number;
}

export interface ServerStatsBlobs {
  readonly count: number;
  readonly totalBytes: number;
}

export interface ServerStatsFirehose {
  readonly enabled: boolean;
  readonly lastSeq: number;
  readonly subscriberCount: number;
  readonly historyLen: number;
}

export interface ServerStatsStorage {
  readonly tableCount: number;
  readonly totalValueBytes: number;
}

export interface ServerStatsInvites {
  readonly required: boolean;
  readonly total: number;
  readonly active: number;
}

export interface ServerStatsResponse {
  readonly version: string;
  readonly accounts: ServerStatsAccounts;
  readonly repos: ServerStatsRepos;
  readonly blobs: ServerStatsBlobs;
  readonly firehose: ServerStatsFirehose;
  readonly storage: ServerStatsStorage;
  readonly invites: ServerStatsInvites;
}

export interface AdminAccountInfo {
  readonly did: string;
  readonly handle: string;
  readonly indexedAt: string;
  readonly status: string;
  readonly active: boolean;
  readonly rev: string | null;
  readonly sessionCount: number;
}

export interface PaginationParams {
  readonly limit?: number;
  readonly cursor?: string;
}

export interface ListAccountsResponse {
  readonly accounts: readonly AdminAccountInfo[];
  readonly cursor?: string;
}

export type AccountStatusAction = "activate" | "suspend" | "takedown";

export interface UpdateAccountStatusInput {
  readonly did: string;
  readonly action: AccountStatusAction;
}

export interface UpdateAccountStatusResponse {
  readonly did: string;
  readonly status: string;
  readonly active: boolean;
}

export interface SubjectStatusAttr {
  readonly applied: boolean;
  readonly ref?: string;
}

export type UpdateSubjectStatusInput =
  | {
      readonly did: string;
      readonly kind: "takedown";
      readonly applied: boolean;
      readonly ref?: string;
    }
  | {
      readonly did: string;
      readonly kind: "deactivated";
      readonly applied: boolean;
      readonly ref?: string;
    };

export interface SubjectRepoRef {
  readonly $type: "com.atproto.admin.defs#repoRef";
  readonly did: string;
}

export interface UpdateSubjectStatusResponse {
  readonly subject: SubjectRepoRef;
  readonly takedown?: SubjectStatusAttr;
  readonly deactivated?: SubjectStatusAttr;
}

export type InviteUseState = "reserved" | "consumed";

export interface InviteCodeUse {
  readonly usedBy: string;
  readonly usedAt: string;
  readonly state: InviteUseState;
}

export interface InviteCodeRecord {
  readonly code: string;
  readonly available: number;
  readonly disabled: boolean;
  readonly forAccount: string | null;
  readonly uses: readonly InviteCodeUse[];
  readonly createdAt: string;
}

export interface ListInviteCodesResponse {
  readonly codes: readonly InviteCodeRecord[];
}

export interface CreateInviteCodeInput {
  readonly useCount: number;
  readonly forAccount?: string;
}

export interface CreateInviteCodeResponse {
  readonly code: string;
}

export interface DisableInviteCodesInput {
  readonly codes?: readonly string[];
  readonly accounts?: readonly string[];
}

export interface DisableInviteCodesResponse {
  readonly disabledCount: number;
}

export interface AdminRepoEntry {
  readonly did: string;
  readonly handle: string;
  readonly head: string | null;
  readonly rev: string | null;
  readonly active: boolean;
  readonly status: string;
}

export interface ListReposResponse {
  readonly repos: readonly AdminRepoEntry[];
  readonly cursor?: string;
}

export type AdminAuthStrategy =
  | { readonly kind: "none" }
  | { readonly kind: "basic"; readonly password: string }
  | { readonly kind: "dpop"; readonly session: DpopAdminSession };

export interface PdsAdminClientOptions {
  readonly endpoint: string | (() => string);
  readonly password?: string | (() => string);
  readonly auth?: AdminAuthStrategy | (() => AdminAuthStrategy);
  readonly fetchImpl?: typeof fetch;
  readonly onAuthRejected?: (error: AdminClientError) => void;
}

export interface PdsAdminClient {
  endpoint(): string;
  getHealth(): Promise<AdminClientResult<HealthResponse>>;
  getServerStats(): Promise<AdminClientResult<ServerStatsResponse>>;
  listAccounts(params?: PaginationParams): Promise<AdminClientResult<ListAccountsResponse>>;
  getAccountInfo(did: string): Promise<AdminClientResult<AdminAccountInfo>>;
  updateAccountStatus(input: UpdateAccountStatusInput): Promise<AdminClientResult<UpdateAccountStatusResponse>>;
  updateSubjectStatus(input: UpdateSubjectStatusInput): Promise<AdminClientResult<UpdateSubjectStatusResponse>>;
  listInviteCodes(): Promise<AdminClientResult<ListInviteCodesResponse>>;
  createInviteCode(input: CreateInviteCodeInput): Promise<AdminClientResult<CreateInviteCodeResponse>>;
  disableInviteCodes(input: DisableInviteCodesInput): Promise<AdminClientResult<DisableInviteCodesResponse>>;
  listRepos(params?: PaginationParams): Promise<AdminClientResult<ListReposResponse>>;
}

type DecodeResult<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly condition: string };

type JsonRecord = Readonly<Record<string, unknown>>;

function ok<T>(value: T): DecodeResult<T> {
  return { ok: true, value };
}

function fail<T>(condition: string): DecodeResult<T> {
  return { ok: false, condition };
}

function isJsonRecord(value: unknown): value is JsonRecord {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function asRecord(value: unknown, path: string): DecodeResult<JsonRecord> {
  if (!isJsonRecord(value)) {
    return fail(`${path} must be a JSON object`);
  }
  return ok(value);
}

function asString(value: unknown, path: string): DecodeResult<string> {
  if (typeof value !== "string") {
    return fail(`${path} must be a string`);
  }
  return ok(value);
}

function asNullableString(value: unknown, path: string): DecodeResult<string | null> {
  if (value === null || value === undefined) {
    return ok(null);
  }
  if (typeof value !== "string") {
    return fail(`${path} must be a string or null`);
  }
  return ok(value);
}

function asOptionalString(value: unknown, path: string): DecodeResult<string | undefined> {
  if (value === undefined) {
    return ok(undefined);
  }
  if (typeof value !== "string") {
    return fail(`${path} must be a string when present`);
  }
  return ok(value);
}

function asNonNegativeInteger(value: unknown, path: string): DecodeResult<number> {
  if (typeof value !== "number" || !Number.isInteger(value) || value < 0) {
    return fail(`${path} must be a non-negative integer`);
  }
  return ok(value);
}

function asBoolean(value: unknown, path: string): DecodeResult<boolean> {
  if (typeof value !== "boolean") {
    return fail(`${path} must be a boolean`);
  }
  return ok(value);
}

function asArray<T>(
  value: unknown,
  path: string,
  decodeItem: (item: unknown, itemPath: string) => DecodeResult<T>,
): DecodeResult<readonly T[]> {
  if (!Array.isArray(value)) {
    return fail(`${path} must be an array`);
  }
  const decoded: T[] = [];
  for (let index = 0; index < value.length; index += 1) {
    const itemResult = decodeItem(value[index], `${path}[${index}]`);
    if (!itemResult.ok) {
      return itemResult;
    }
    decoded.push(itemResult.value);
  }
  return ok(decoded);
}

function decodeHealthResponse(value: unknown): DecodeResult<HealthResponse> {
  const obj = asRecord(value, "health");
  if (!obj.ok) return obj;
  const version = asString(obj.value.version, "health.version");
  if (!version.ok) return version;
  return ok({ version: version.value });
}

function decodeServerStatsResponse(value: unknown): DecodeResult<ServerStatsResponse> {
  const obj = asRecord(value, "serverStats");
  if (!obj.ok) return obj;
  const version = asString(obj.value.version, "serverStats.version");
  if (!version.ok) return version;

  const accountsObj = asRecord(obj.value.accounts, "serverStats.accounts");
  if (!accountsObj.ok) return accountsObj;
  const accountsTotal = asNonNegativeInteger(accountsObj.value.total, "serverStats.accounts.total");
  if (!accountsTotal.ok) return accountsTotal;
  const accountsActive = asNonNegativeInteger(accountsObj.value.active, "serverStats.accounts.active");
  if (!accountsActive.ok) return accountsActive;
  const accountsSuspended = asNonNegativeInteger(accountsObj.value.suspended, "serverStats.accounts.suspended");
  if (!accountsSuspended.ok) return accountsSuspended;
  const accountsTakendown = asNonNegativeInteger(accountsObj.value.takendown, "serverStats.accounts.takendown");
  if (!accountsTakendown.ok) return accountsTakendown;
  const accountsDeactivated = asNonNegativeInteger(accountsObj.value.deactivated, "serverStats.accounts.deactivated");
  if (!accountsDeactivated.ok) return accountsDeactivated;
  const accountsDeleted = asNonNegativeInteger(accountsObj.value.deleted, "serverStats.accounts.deleted");
  if (!accountsDeleted.ok) return accountsDeleted;

  const reposObj = asRecord(obj.value.repos, "serverStats.repos");
  if (!reposObj.ok) return reposObj;
  const reposTotal = asNonNegativeInteger(reposObj.value.total, "serverStats.repos.total");
  if (!reposTotal.ok) return reposTotal;

  const blobsObj = asRecord(obj.value.blobs, "serverStats.blobs");
  if (!blobsObj.ok) return blobsObj;
  const blobsCount = asNonNegativeInteger(blobsObj.value.count, "serverStats.blobs.count");
  if (!blobsCount.ok) return blobsCount;
  const blobsTotalBytes = asNonNegativeInteger(blobsObj.value.totalBytes, "serverStats.blobs.totalBytes");
  if (!blobsTotalBytes.ok) return blobsTotalBytes;

  const firehoseObj = asRecord(obj.value.firehose, "serverStats.firehose");
  if (!firehoseObj.ok) return firehoseObj;
  const firehoseEnabled = asBoolean(firehoseObj.value.enabled, "serverStats.firehose.enabled");
  if (!firehoseEnabled.ok) return firehoseEnabled;
  const firehoseLastSeq = asNonNegativeInteger(firehoseObj.value.lastSeq, "serverStats.firehose.lastSeq");
  if (!firehoseLastSeq.ok) return firehoseLastSeq;
  const firehoseSubscriberCount = asNonNegativeInteger(firehoseObj.value.subscriberCount, "serverStats.firehose.subscriberCount");
  if (!firehoseSubscriberCount.ok) return firehoseSubscriberCount;
  const firehoseHistoryLen = asNonNegativeInteger(firehoseObj.value.historyLen, "serverStats.firehose.historyLen");
  if (!firehoseHistoryLen.ok) return firehoseHistoryLen;

  const storageObj = asRecord(obj.value.storage, "serverStats.storage");
  if (!storageObj.ok) return storageObj;
  const storageTableCount = asNonNegativeInteger(storageObj.value.tableCount, "serverStats.storage.tableCount");
  if (!storageTableCount.ok) return storageTableCount;
  const storageTotalValueBytes = asNonNegativeInteger(storageObj.value.totalValueBytes, "serverStats.storage.totalValueBytes");
  if (!storageTotalValueBytes.ok) return storageTotalValueBytes;

  const invitesObj = asRecord(obj.value.invites, "serverStats.invites");
  if (!invitesObj.ok) return invitesObj;
  const invitesRequired = asBoolean(invitesObj.value.required, "serverStats.invites.required");
  if (!invitesRequired.ok) return invitesRequired;
  const invitesTotal = asNonNegativeInteger(invitesObj.value.total, "serverStats.invites.total");
  if (!invitesTotal.ok) return invitesTotal;
  const invitesActive = asNonNegativeInteger(invitesObj.value.active, "serverStats.invites.active");
  if (!invitesActive.ok) return invitesActive;

  return ok({
    version: version.value,
    accounts: {
      total: accountsTotal.value,
      active: accountsActive.value,
      suspended: accountsSuspended.value,
      takendown: accountsTakendown.value,
      deactivated: accountsDeactivated.value,
      deleted: accountsDeleted.value,
    },
    repos: {
      total: reposTotal.value,
    },
    blobs: {
      count: blobsCount.value,
      totalBytes: blobsTotalBytes.value,
    },
    firehose: {
      enabled: firehoseEnabled.value,
      lastSeq: firehoseLastSeq.value,
      subscriberCount: firehoseSubscriberCount.value,
      historyLen: firehoseHistoryLen.value,
    },
    storage: {
      tableCount: storageTableCount.value,
      totalValueBytes: storageTotalValueBytes.value,
    },
    invites: {
      required: invitesRequired.value,
      total: invitesTotal.value,
      active: invitesActive.value,
    },
  });
}

function decodeAccountInfo(value: unknown, path = "account"): DecodeResult<AdminAccountInfo> {
  const obj = asRecord(value, path);
  if (!obj.ok) return obj;
  const did = asString(obj.value.did, `${path}.did`);
  if (!did.ok) return did;
  const handle = asString(obj.value.handle, `${path}.handle`);
  if (!handle.ok) return handle;
  const indexedAt = asString(obj.value.indexedAt, `${path}.indexedAt`);
  if (!indexedAt.ok) return indexedAt;
  const status = asString(obj.value.status, `${path}.status`);
  if (!status.ok) return status;
  const active = asBoolean(obj.value.active, `${path}.active`);
  if (!active.ok) return active;
  const rev = asNullableString(obj.value.rev, `${path}.rev`);
  if (!rev.ok) return rev;
  const sessionCount = asNonNegativeInteger(obj.value.sessionCount, `${path}.sessionCount`);
  if (!sessionCount.ok) return sessionCount;
  return ok({
    did: did.value,
    handle: handle.value,
    indexedAt: indexedAt.value,
    status: status.value,
    active: active.value,
    rev: rev.value,
    sessionCount: sessionCount.value,
  });
}

function decodeListAccountsResponse(value: unknown): DecodeResult<ListAccountsResponse> {
  const obj = asRecord(value, "listAccounts");
  if (!obj.ok) return obj;
  const accounts = asArray(obj.value.accounts, "listAccounts.accounts", decodeAccountInfo);
  if (!accounts.ok) return accounts;
  const cursor = asOptionalString(obj.value.cursor, "listAccounts.cursor");
  if (!cursor.ok) return cursor;
  return ok(cursor.value !== undefined ? { accounts: accounts.value, cursor: cursor.value } : { accounts: accounts.value });
}

function decodeUpdateAccountStatusResponse(value: unknown): DecodeResult<UpdateAccountStatusResponse> {
  const obj = asRecord(value, "updateAccountStatus");
  if (!obj.ok) return obj;
  const did = asString(obj.value.did, "updateAccountStatus.did");
  if (!did.ok) return did;
  const status = asString(obj.value.status, "updateAccountStatus.status");
  if (!status.ok) return status;
  const active = asBoolean(obj.value.active, "updateAccountStatus.active");
  if (!active.ok) return active;
  return ok({ did: did.value, status: status.value, active: active.value });
}

function decodeSubjectStatusAttr(value: unknown, path: string): DecodeResult<SubjectStatusAttr> {
  const obj = asRecord(value, path);
  if (!obj.ok) return obj;
  const applied = asBoolean(obj.value.applied, `${path}.applied`);
  if (!applied.ok) return applied;
  const ref = asOptionalString(obj.value.ref, `${path}.ref`);
  if (!ref.ok) return ref;
  return ok(ref.value !== undefined ? { applied: applied.value, ref: ref.value } : { applied: applied.value });
}

function decodeUpdateSubjectStatusResponse(value: unknown): DecodeResult<UpdateSubjectStatusResponse> {
  const obj = asRecord(value, "updateSubjectStatus");
  if (!obj.ok) return obj;
  const subjectObj = asRecord(obj.value.subject, "updateSubjectStatus.subject");
  if (!subjectObj.ok) return subjectObj;
  const subjectType = asString(subjectObj.value.$type, "updateSubjectStatus.subject.$type");
  if (!subjectType.ok) return subjectType;
  if (subjectType.value !== "com.atproto.admin.defs#repoRef") {
    return fail("updateSubjectStatus.subject.$type must be com.atproto.admin.defs#repoRef");
  }
  const did = asString(subjectObj.value.did, "updateSubjectStatus.subject.did");
  if (!did.ok) return did;

  let takedown: SubjectStatusAttr | undefined;
  if (obj.value.takedown !== undefined) {
    const decoded = decodeSubjectStatusAttr(obj.value.takedown, "updateSubjectStatus.takedown");
    if (!decoded.ok) return decoded;
    takedown = decoded.value;
  }

  let deactivated: SubjectStatusAttr | undefined;
  if (obj.value.deactivated !== undefined) {
    const decoded = decodeSubjectStatusAttr(obj.value.deactivated, "updateSubjectStatus.deactivated");
    if (!decoded.ok) return decoded;
    deactivated = decoded.value;
  }

  return ok({
    subject: { $type: "com.atproto.admin.defs#repoRef", did: did.value },
    ...(takedown !== undefined ? { takedown } : {}),
    ...(deactivated !== undefined ? { deactivated } : {}),
  });
}

function decodeInviteUseState(value: unknown, path: string): DecodeResult<InviteUseState> {
  if (value === "reserved" || value === "consumed") {
    return ok(value);
  }
  return fail(`${path} must be "reserved" or "consumed"`);
}

function decodeInviteCodeUse(value: unknown, path: string): DecodeResult<InviteCodeUse> {
  const obj = asRecord(value, path);
  if (!obj.ok) return obj;
  const usedBy = asString(obj.value.usedBy, `${path}.usedBy`);
  if (!usedBy.ok) return usedBy;
  const usedAt = asString(obj.value.usedAt, `${path}.usedAt`);
  if (!usedAt.ok) return usedAt;
  const state = decodeInviteUseState(obj.value.state, `${path}.state`);
  if (!state.ok) return state;
  return ok({ usedBy: usedBy.value, usedAt: usedAt.value, state: state.value });
}

function decodeInviteCodeRecord(value: unknown, path: string): DecodeResult<InviteCodeRecord> {
  const obj = asRecord(value, path);
  if (!obj.ok) return obj;
  const code = asString(obj.value.code, `${path}.code`);
  if (!code.ok) return code;
  const available = asNonNegativeInteger(obj.value.available, `${path}.available`);
  if (!available.ok) return available;
  const disabled = asBoolean(obj.value.disabled, `${path}.disabled`);
  if (!disabled.ok) return disabled;
  const forAccount = asNullableString(obj.value.forAccount, `${path}.forAccount`);
  if (!forAccount.ok) return forAccount;
  const uses = asArray(obj.value.uses, `${path}.uses`, decodeInviteCodeUse);
  if (!uses.ok) return uses;
  const createdAt = asString(obj.value.createdAt, `${path}.createdAt`);
  if (!createdAt.ok) return createdAt;
  return ok({
    code: code.value,
    available: available.value,
    disabled: disabled.value,
    forAccount: forAccount.value,
    uses: uses.value,
    createdAt: createdAt.value,
  });
}

function decodeListInviteCodesResponse(value: unknown): DecodeResult<ListInviteCodesResponse> {
  const obj = asRecord(value, "listInviteCodes");
  if (!obj.ok) return obj;
  const codes = asArray(obj.value.codes, "listInviteCodes.codes", decodeInviteCodeRecord);
  if (!codes.ok) return codes;
  return ok({ codes: codes.value });
}

function decodeCreateInviteCodeResponse(value: unknown): DecodeResult<CreateInviteCodeResponse> {
  const obj = asRecord(value, "createInviteCode");
  if (!obj.ok) return obj;
  const code = asString(obj.value.code, "createInviteCode.code");
  if (!code.ok) return code;
  return ok({ code: code.value });
}

function decodeDisableInviteCodesResponse(value: unknown): DecodeResult<DisableInviteCodesResponse> {
  const obj = asRecord(value, "disableInviteCodes");
  if (!obj.ok) return obj;
  const disabledCount = asNonNegativeInteger(obj.value.disabledCount, "disableInviteCodes.disabledCount");
  if (!disabledCount.ok) return disabledCount;
  return ok({ disabledCount: disabledCount.value });
}

function decodeRepoEntry(value: unknown, path: string): DecodeResult<AdminRepoEntry> {
  const obj = asRecord(value, path);
  if (!obj.ok) return obj;
  const did = asString(obj.value.did, `${path}.did`);
  if (!did.ok) return did;
  const handle = asString(obj.value.handle, `${path}.handle`);
  if (!handle.ok) return handle;
  const head = asNullableString(obj.value.head, `${path}.head`);
  if (!head.ok) return head;
  const rev = asNullableString(obj.value.rev, `${path}.rev`);
  if (!rev.ok) return rev;
  const active = asBoolean(obj.value.active, `${path}.active`);
  if (!active.ok) return active;
  const status = asString(obj.value.status, `${path}.status`);
  if (!status.ok) return status;
  return ok({
    did: did.value,
    handle: handle.value,
    head: head.value,
    rev: rev.value,
    active: active.value,
    status: status.value,
  });
}

function decodeListReposResponse(value: unknown): DecodeResult<ListReposResponse> {
  const obj = asRecord(value, "listRepos");
  if (!obj.ok) return obj;
  const repos = asArray(obj.value.repos, "listRepos.repos", decodeRepoEntry);
  if (!repos.ok) return repos;
  const cursor = asOptionalString(obj.value.cursor, "listRepos.cursor");
  if (!cursor.ok) return cursor;
  return ok(cursor.value !== undefined ? { repos: repos.value, cursor: cursor.value } : { repos: repos.value });
}

function encodeBasicAuth(username: string, password: string): string {
  const bytes = new TextEncoder().encode(`${username}:${password}`);
  let binary = "";
  for (let index = 0; index < bytes.length; index += 1) {
    binary += String.fromCharCode(bytes[index]!);
  }
  return `Basic ${btoa(binary)}`;
}

function normalizeEndpoint(raw: string): string {
  return raw.trim().replace(/\/+$/, "");
}

function appendPaginationQuery(basePath: string, params?: PaginationParams): string {
  if (!params) return basePath;
  const query = new URLSearchParams();
  if (params.limit !== undefined) {
    query.set("limit", String(params.limit));
  }
  if (params.cursor !== undefined && params.cursor.length > 0) {
    query.set("cursor", params.cursor);
  }
  const encoded = query.toString();
  return encoded.length > 0 ? `${basePath}?${encoded}` : basePath;
}

function extractXrpcErrorBody(parsed: unknown): { readonly error?: string; readonly message?: string } {
  if (!isJsonRecord(parsed)) {
    return {};
  }
  const error = typeof parsed.error === "string" ? parsed.error : undefined;
  const message =
    typeof parsed.message === "string"
      ? parsed.message
      : typeof parsed.error_description === "string"
        ? parsed.error_description
        : undefined;
  return {
    ...(error !== undefined ? { error } : {}),
    ...(message !== undefined ? { message } : {}),
  };
}

function mapOAuthErrorToAdminError(operation: string, url: string, error: OAuthClientError): AdminClientError {
  const kind: AdminClientErrorKind =
    error.kind === "NetworkError"
      ? "NetworkError"
      : error.kind === "JsonParseError"
        ? "JsonParseError"
        : error.kind === "SchemaDecodeError"
          ? "SchemaDecodeError"
          : error.kind === "HttpError" || error.kind === "RefreshError"
            ? "HttpError"
            : "ConfigurationError";
  return {
    kind,
    operation,
    endpoint: url,
    ...(error.status !== undefined ? { status: error.status } : error.kind === "RefreshError" ? { status: 401 } : {}),
    ...(error.oauthError !== undefined ? { xrpcError: error.oauthError } : {}),
    message: error.message,
    ...(error.violatedCondition !== undefined ? { violatedCondition: error.violatedCondition } : {}),
    cause: error,
  };
}

function isAuthRejectionError(error: AdminClientError): boolean {
  if (error.kind !== "HttpError") return false;
  if (error.status === 401) return true;
  if (error.status === 403) {
    return (
      error.xrpcError === "insufficient_scope" ||
      error.xrpcError === "AdminAuthorizationRequired"
    );
  }
  return false;
}

export function createPdsAdminClient(options: PdsAdminClientOptions): PdsAdminClient {
  const readEndpoint = (): string => normalizeEndpoint(typeof options.endpoint === "function" ? options.endpoint() : options.endpoint);
  const readAuth = (): AdminAuthStrategy => {
    if (options.auth !== undefined) {
      return typeof options.auth === "function" ? options.auth() : options.auth;
    }
    if (options.password !== undefined) {
      return {
        kind: "basic",
        password: typeof options.password === "function" ? options.password() : options.password,
      };
    }
    return { kind: "none" };
  };
  const fetchFn: typeof fetch = options.fetchImpl ?? ((input, init) => globalThis.fetch(input, init));

  const notifyIfAuthRejected = (requiresAuth: boolean, error: AdminClientError): void => {
    if (!requiresAuth || !options.onAuthRejected) return;
    if (isAuthRejectionError(error)) {
      options.onAuthRejected(error);
    }
  };

  async function requestJson<T>(input: {
    readonly operation: string;
    readonly method: "GET" | "POST";
    readonly path: string;
    readonly requiresAuth: boolean;
    readonly body?: unknown;
    readonly decode: (value: unknown) => DecodeResult<T>;
  }): Promise<AdminClientResult<T>> {
    const base = readEndpoint();
    if (base.length === 0) {
      return {
        ok: false,
        error: {
          kind: "ConfigurationError",
          operation: input.operation,
          endpoint: input.path,
          message: "PDS endpoint URL is empty",
          violatedCondition: "endpoint must be a non-empty URL",
        },
      };
    }

    const url = `${base}${input.path}`;
    const headers: Record<string, string> = {
      accept: "application/json",
    };
    const serializedBody = input.body !== undefined ? JSON.stringify(input.body) : undefined;
    if (serializedBody !== undefined) {
      headers["content-type"] = "application/json";
    }

    let response: Response;
    if (input.requiresAuth) {
      const auth = readAuth();
      if (auth.kind === "none") {
        return {
          ok: false,
          error: {
            kind: "ConfigurationError",
            operation: input.operation,
            endpoint: url,
            message: "Admin authentication is not configured",
            violatedCondition: "requires basic password or DPoP OAuth session",
          },
        };
      }
      if (auth.kind === "dpop") {
        const fetched = await auth.session.authorizedFetch({
          method: input.method,
          path: input.path,
          headers,
          body: serializedBody,
        });
        if (!fetched.ok) {
          const adminError = mapOAuthErrorToAdminError(input.operation, url, fetched.error);
          if (fetched.error.kind === "RefreshError") {
            options.onAuthRejected?.(adminError);
          } else {
            notifyIfAuthRejected(true, adminError);
          }
          return { ok: false, error: adminError };
        }
        response = fetched.value;
      } else {
        headers.authorization = encodeBasicAuth("admin", auth.password);
        try {
          response = await fetchFn(url, {
            method: input.method,
            headers,
            body: serializedBody,
          });
        } catch (cause) {
          return {
            ok: false,
            error: {
              kind: "NetworkError",
              operation: input.operation,
              endpoint: url,
              message: cause instanceof Error ? cause.message : "Network request failed",
              cause,
            },
          };
        }
      }
    } else {
      try {
        response = await fetchFn(url, {
          method: input.method,
          headers,
          body: serializedBody,
        });
      } catch (cause) {
        return {
          ok: false,
          error: {
            kind: "NetworkError",
            operation: input.operation,
            endpoint: url,
            message: cause instanceof Error ? cause.message : "Network request failed",
            cause,
          },
        };
      }
    }

    let rawText: string;
    try {
      rawText = await response.text();
    } catch (cause) {
      return {
        ok: false,
        error: {
          kind: "NetworkError",
          operation: input.operation,
          endpoint: url,
          status: response.status,
          message: cause instanceof Error ? cause.message : "Failed reading response body",
          cause,
        },
      };
    }

    let parsed: unknown;
    try {
      parsed = rawText.length > 0 ? JSON.parse(rawText) : null;
    } catch (cause) {
      if (!response.ok) {
        const httpError: AdminClientError = {
          kind: "HttpError",
          operation: input.operation,
          endpoint: url,
          status: response.status,
          message: rawText.trim().length > 0 ? rawText.trim() : `HTTP ${response.status}`,
          cause,
        };
        notifyIfAuthRejected(input.requiresAuth, httpError);
        return {
          ok: false,
          error: httpError,
        };
      }
      return {
        ok: false,
        error: {
          kind: "JsonParseError",
          operation: input.operation,
          endpoint: url,
          status: response.status,
          message: "Response body is not valid JSON",
          violatedCondition: "response body must be valid JSON",
          cause,
        },
      };
    }

    if (!response.ok) {
      const xrpc = extractXrpcErrorBody(parsed);
      const httpError: AdminClientError = {
        kind: "HttpError",
        operation: input.operation,
        endpoint: url,
        status: response.status,
        ...(xrpc.error !== undefined ? { xrpcError: xrpc.error } : {}),
        message: xrpc.message ?? xrpc.error ?? `HTTP ${response.status}`,
      };
      notifyIfAuthRejected(input.requiresAuth, httpError);
      return {
        ok: false,
        error: httpError,
      };
    }

    const decoded = input.decode(parsed);
    if (!decoded.ok) {
      return {
        ok: false,
        error: {
          kind: "SchemaDecodeError",
          operation: input.operation,
          endpoint: url,
          status: response.status,
          message: `Response schema validation failed: ${decoded.condition}`,
          violatedCondition: decoded.condition,
        },
      };
    }

    return { ok: true, value: decoded.value };
  }

  return {
    endpoint: readEndpoint,

    getHealth() {
      return requestJson({
        operation: "getHealth",
        method: "GET",
        path: "/xrpc/_health",
        requiresAuth: false,
        decode: decodeHealthResponse,
      });
    },

    getServerStats() {
      return requestJson({
        operation: "getServerStats",
        method: "GET",
        path: "/xrpc/neco.pds.admin.getServerStats",
        requiresAuth: true,
        decode: decodeServerStatsResponse,
      });
    },

    listAccounts(params) {
      return requestJson({
        operation: "listAccounts",
        method: "GET",
        path: appendPaginationQuery("/xrpc/neco.pds.admin.listAccounts", params),
        requiresAuth: true,
        decode: decodeListAccountsResponse,
      });
    },

    getAccountInfo(did) {
      const query = new URLSearchParams({ did }).toString();
      return requestJson({
        operation: "getAccountInfo",
        method: "GET",
        path: `/xrpc/com.atproto.admin.getAccountInfo?${query}`,
        requiresAuth: true,
        decode: value => decodeAccountInfo(value, "getAccountInfo"),
      });
    },

    updateAccountStatus(input) {
      return requestJson({
        operation: "updateAccountStatus",
        method: "POST",
        path: "/xrpc/neco.pds.admin.updateAccountStatus",
        requiresAuth: true,
        body: {
          did: input.did,
          action: input.action,
        },
        decode: decodeUpdateAccountStatusResponse,
      });
    },

    updateSubjectStatus(input) {
      const attr: Record<string, unknown> = {
        applied: input.applied,
        ...(input.ref !== undefined ? { ref: input.ref } : {}),
      };
      const body: Record<string, unknown> = {
        subject: {
          $type: "com.atproto.admin.defs#repoRef",
          did: input.did,
        },
        [input.kind]: attr,
      };
      return requestJson({
        operation: "updateSubjectStatus",
        method: "POST",
        path: "/xrpc/com.atproto.admin.updateSubjectStatus",
        requiresAuth: true,
        body,
        decode: decodeUpdateSubjectStatusResponse,
      });
    },

    listInviteCodes() {
      return requestJson({
        operation: "listInviteCodes",
        method: "GET",
        path: "/xrpc/neco.pds.admin.listInviteCodes",
        requiresAuth: true,
        decode: decodeListInviteCodesResponse,
      });
    },

    createInviteCode(input) {
      const body: Record<string, unknown> = {
        useCount: input.useCount,
        ...(input.forAccount !== undefined && input.forAccount.trim().length > 0
          ? { forAccount: input.forAccount.trim() }
          : {}),
      };
      return requestJson({
        operation: "createInviteCode",
        method: "POST",
        path: "/xrpc/com.atproto.server.createInviteCode",
        requiresAuth: true,
        body,
        decode: decodeCreateInviteCodeResponse,
      });
    },

    disableInviteCodes(input) {
      const body: Record<string, unknown> = {
        ...(input.codes !== undefined ? { codes: input.codes } : {}),
        ...(input.accounts !== undefined ? { accounts: input.accounts } : {}),
      };
      return requestJson({
        operation: "disableInviteCodes",
        method: "POST",
        path: "/xrpc/com.atproto.admin.disableInviteCodes",
        requiresAuth: true,
        body,
        decode: decodeDisableInviteCodesResponse,
      });
    },

    listRepos(params) {
      return requestJson({
        operation: "listRepos",
        method: "GET",
        path: appendPaginationQuery("/xrpc/neco.pds.admin.listRepos", params),
        requiresAuth: true,
        decode: decodeListReposResponse,
      });
    },
  };
}
