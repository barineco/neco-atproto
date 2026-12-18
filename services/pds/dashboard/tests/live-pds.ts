import assert from "node:assert/strict";
import type { AddressInfo } from "node:net";
import {
  createPdsAdminClient,
  type AdminClientResult,
  type PdsAdminClient,
} from "../src/pds-admin-client.ts";
import {
  beginAdminOAuth,
  completeAdminOAuthCallback,
  createMemoryOAuthStateStore,
} from "../src/pds-oauth-client.ts";
import { createDashboardProxyServer } from "../scripts/serve.mjs";

const pdsEndpoint = process.env.PDS_ENDPOINT ?? "http://127.0.0.1:2583";
const adminPassword = process.env.PDS_ADMIN_PASSWORD ?? "demo-admin-password";
const adminIdentifier = process.env.ADMIN_IDENTIFIER ?? "admin.test";
const adminAccountPassword = process.env.ADMIN_ACCOUNT_PASSWORD ?? "admin-password";
const memberIdentifier = process.env.MEMBER_IDENTIFIER ?? "demo.test";
const memberAccountPassword = process.env.MEMBER_ACCOUNT_PASSWORD ?? "demo-password";

function expectOk<T>(result: AdminClientResult<T>, operation: string): T {
  if (!result.ok) {
    assert.fail(`${operation} failed: ${JSON.stringify(result.error)}`);
  }
  return result.value;
}

function hiddenField(html: string, name: string): string {
  const match = new RegExp(`name="${name}" value="([^"]*)"`).exec(html);
  if (!match) {
    assert.fail(`authorization page has no hidden field ${name}`);
  }
  return match[1].replaceAll("&amp;", "&").replaceAll("&quot;", '"').replaceAll("&lt;", "<").replaceAll("&gt;", ">");
}

async function responseText(response: Response): Promise<string> {
  const text = await response.clone().text();
  return text
    .replace(/<style[\s\S]*?<\/style>/g, "")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

class CookieJar {
  readonly #cookies = new Map<string, string>();

  absorb(response: Response): void {
    for (const header of response.headers.getSetCookie()) {
      const [pair] = header.split(";");
      const separator = pair.indexOf("=");
      this.#cookies.set(pair.slice(0, separator).trim(), pair.slice(separator + 1).trim());
    }
  }

  header(): string {
    return [...this.#cookies].map(([name, value]) => `${name}=${value}`).join("; ");
  }
}

async function postAuthorizeForm(
  authorizeEndpoint: string,
  jar: CookieJar,
  fields: Readonly<Record<string, string>>,
): Promise<Response> {
  const response = await fetch(authorizeEndpoint, {
    method: "POST",
    redirect: "manual",
    headers: { "content-type": "application/x-www-form-urlencoded", cookie: jar.header() },
    body: new URLSearchParams(fields).toString(),
  });
  jar.absorb(response);
  return response;
}

async function authorizeThroughPdsPages(
  authorizationUrl: string,
  identifier: string,
  password: string,
): Promise<Response> {
  const jar = new CookieJar();
  const signinPage = await fetch(authorizationUrl, { redirect: "manual" });
  jar.absorb(signinPage);
  assert.equal(signinPage.status, 200, "authorization request shows the sign-in page");
  const signinHtml = await signinPage.text();
  const authorizeEndpoint = new URL("/oauth/authorize", authorizationUrl).toString();
  const common = {
    client_id: hiddenField(signinHtml, "client_id"),
    request_uri: hiddenField(signinHtml, "request_uri"),
  };
  const consentPage = await postAuthorizeForm(authorizeEndpoint, jar, {
    ...common,
    csrf_token: hiddenField(signinHtml, "csrf_token"),
    identifier,
    password,
    decision: "signin",
  });
  if (consentPage.status !== 200) {
    return consentPage;
  }
  const consentHtml = await consentPage.text();
  assert.match(consentHtml, /value="approve"/, "signed-in account sees the consent page");
  return postAuthorizeForm(authorizeEndpoint, jar, {
    ...common,
    csrf_token: hiddenField(consentHtml, "csrf_token"),
    decision: "approve",
  });
}

async function startProxy(): Promise<{ origin: string; close: () => Promise<void> }> {
  const server = createDashboardProxyServer({ host: "127.0.0.1", port: 0, pdsEndpoint });
  await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  return {
    origin: `http://127.0.0.1:${port}`,
    close: () => new Promise<void>((resolve, reject) => server.close(error => (error ? reject(error) : resolve()))),
  };
}

async function checkPanels(client: PdsAdminClient, label: string): Promise<void> {
  const health = expectOk(await client.getHealth(), `${label} getHealth`);
  assert.ok(health, `${label}: health responds`);
  const stats = expectOk(await client.getServerStats(), `${label} getServerStats`);
  assert.ok(stats.accounts.total >= 2, `${label}: stats count the demo and admin accounts`);
  const accounts = expectOk(await client.listAccounts({ limit: 50 }), `${label} listAccounts`);
  const handles = accounts.accounts.map(account => account.handle);
  assert.ok(handles.includes(adminIdentifier), `${label}: account list includes ${adminIdentifier}`);
  assert.ok(handles.includes(memberIdentifier), `${label}: account list includes ${memberIdentifier}`);
  const repos = expectOk(await client.listRepos({ limit: 50 }), `${label} listRepos`);
  assert.ok(repos.repos.length >= 2, `${label}: repository list includes both accounts`);
  const created = expectOk(await client.createInviteCode({ useCount: 1 }), `${label} createInviteCode`);
  const invites = expectOk(await client.listInviteCodes(), `${label} listInviteCodes`);
  assert.ok(invites.codes.some(record => record.code === created.code), `${label}: created invite code is listed`);
  expectOk(await client.disableInviteCodes({ codes: [created.code] }), `${label} disableInviteCodes`);
  const afterDisable = expectOk(await client.listInviteCodes(), `${label} listInviteCodes after disable`);
  assert.ok(
    afterDisable.codes.some(record => record.code === created.code && record.disabled),
    `${label}: disabled invite code is marked disabled`,
  );
}

const proxy = await startProxy();
try {
  const page = await fetch(`${proxy.origin}/`);
  assert.equal(page.status, 200, "proxy serves the dashboard page");
  assert.match(await page.text(), /<div id="app">/, "dashboard page has the mount point");
  const bundle = await fetch(`${proxy.origin}/main.js`);
  assert.equal(bundle.status, 200, "proxy serves the dashboard bundle");

  const rejected = await createPdsAdminClient({
    endpoint: proxy.origin,
    auth: { kind: "basic", password: `${adminPassword}-wrong` },
  }).getServerStats();
  assert.equal(rejected.ok, false, "a wrong admin password is rejected");

  await checkPanels(
    createPdsAdminClient({ endpoint: proxy.origin, auth: { kind: "basic", password: adminPassword } }),
    "admin password",
  );

  const redirectUri = `${proxy.origin}/`;
  const adminStore = createMemoryOAuthStateStore();
  const adminBegin = await beginAdminOAuth({
    endpoint: proxy.origin,
    redirectUri,
    loginHint: adminIdentifier,
    store: adminStore,
  });
  if (!adminBegin.ok) assert.fail(`beginAdminOAuth failed: ${JSON.stringify(adminBegin.error)}`);
  const approval = await authorizeThroughPdsPages(
    adminBegin.value.authorizationUrl,
    adminIdentifier,
    adminAccountPassword,
  );
  assert.ok([302, 303].includes(approval.status), "approval redirects back to the dashboard");
  const callbackUrl = new URL(approval.headers.get("location") ?? "", redirectUri).toString();
  assert.ok(callbackUrl.startsWith(redirectUri), "approval returns to the dashboard redirect URI");
  const completed = await completeAdminOAuthCallback({ callbackUrl, store: adminStore });
  if (!completed.ok) assert.fail(`completeAdminOAuthCallback failed: ${JSON.stringify(completed.error)}`);
  const session = completed.value.session;
  await checkPanels(
    createPdsAdminClient({ endpoint: proxy.origin, auth: { kind: "dpop", session } }),
    "admin OAuth",
  );
  const refreshed = await session.refresh();
  assert.equal(refreshed.ok, true, "admin OAuth session refreshes");
  const revoked = await session.revoke();
  assert.equal(revoked.ok, true, "admin OAuth session revokes");

  const memberStore = createMemoryOAuthStateStore();
  const memberBegin = await beginAdminOAuth({
    endpoint: proxy.origin,
    redirectUri,
    loginHint: memberIdentifier,
    store: memberStore,
  });
  if (!memberBegin.ok) assert.fail(`beginAdminOAuth for member failed: ${JSON.stringify(memberBegin.error)}`);
  const memberSignin = await authorizeThroughPdsPages(
    memberBegin.value.authorizationUrl,
    memberIdentifier,
    memberAccountPassword,
  );
  const memberPage = await responseText(memberSignin);
  assert.equal(memberSignin.status, 403, `the sign-in step rejects a non-admin account (${memberPage.slice(0, 400)})`);
  assert.match(
    memberPage,
    /does not have administrator privileges/,
    "the sign-in page tells the account that it lacks administrator privileges",
  );

  console.log(
    `pds-dashboard live: ${pdsEndpoint} through the dashboard proxy; admin password, admin OAuth (sign-in, consent, DPoP, refresh, revoke), 4 panels with invite create/disable, and non-admin sign-in rejection passed`,
  );
} finally {
  await proxy.close();
}
