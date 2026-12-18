import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const DEFAULT_DIST_DIR = fileURLToPath(new URL("../dist", import.meta.url));
const DEFAULT_MAX_REQUEST_BYTES = 1024 * 1024;
const DEFAULT_MAX_RESPONSE_BYTES = 8 * 1024 * 1024;
const DEFAULT_UPSTREAM_TIMEOUT_MS = 15_000;
const CONTROL_CHAR_PATTERN = /[\u0000-\u001f\u007f]/;
const FORBIDDEN_ENCODED_SEPARATOR_PATTERN = /%2f|%5c|%00/i;

const STATIC_FILES = new Map([
  ["/", { file: "index.html", contentType: "text/html; charset=utf-8" }],
  ["/index.html", { file: "index.html", contentType: "text/html; charset=utf-8" }],
  ["/styles.css", { file: "styles.css", contentType: "text/css; charset=utf-8" }],
  ["/main.js", { file: "main.js", contentType: "application/javascript; charset=utf-8" }],
]);

const ALLOWED_OAUTH_PATHS = new Set([
  "/oauth/par",
  "/oauth/authorize",
  "/oauth/token",
  "/oauth/revoke",
]);

const ALLOWED_WELL_KNOWN_PATHS = new Set([
  "/.well-known/oauth-authorization-server",
  "/.well-known/oauth-protected-resource",
]);

const ALLOWED_REQUEST_HEADERS = [
  "authorization",
  "content-type",
  "accept",
  "dpop",
  "cookie",
];

const ALLOWED_RESPONSE_HEADERS = [
  "content-type",
  "cache-control",
  "pragma",
  "dpop-nonce",
  "www-authenticate",
  "location",
];

class PayloadLimitError extends Error {
  constructor(message) {
    super(message);
    this.name = "PayloadLimitError";
  }
}

export function parseProxyPort(raw) {
  const text = String(raw ?? "4173").trim();
  if (!/^\d+$/.test(text)) {
    throw new Error(`Invalid PORT value "${text}": must be an integer between 0 and 65535`);
  }
  const value = Number.parseInt(text, 10);
  if (!Number.isSafeInteger(value) || value < 0 || value > 65535) {
    throw new Error(`Invalid PORT value "${text}": must be between 0 and 65535`);
  }
  return value;
}

export function validatePdsEndpoint(raw) {
  const text = String(raw ?? "http://127.0.0.1:2583").trim();
  if (text.length === 0 || CONTROL_CHAR_PATTERN.test(text)) {
    throw new Error("Invalid PDS_ENDPOINT: must be a non-empty http:// or https:// URL");
  }
  let parsed;
  try {
    parsed = new URL(text);
  } catch (cause) {
    throw new Error(`Invalid PDS_ENDPOINT "${text}": not a valid URL`, { cause });
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`Invalid PDS_ENDPOINT "${text}": scheme must be http: or https:`);
  }
  if (parsed.username.length > 0 || parsed.password.length > 0) {
    throw new Error("Invalid PDS_ENDPOINT: must not contain embedded credentials");
  }
  if (parsed.search.length > 0 || parsed.hash.length > 0 || text.includes("?") || text.includes("#")) {
    throw new Error("Invalid PDS_ENDPOINT: must not contain query or fragment");
  }
  return text.replace(/\/+$/, "");
}

export function isOriginFormTarget(rawUrl) {
  if (typeof rawUrl !== "string" || rawUrl.length === 0) return false;
  if (!rawUrl.startsWith("/") || rawUrl.startsWith("//")) return false;
  if (rawUrl.includes("\\") || CONTROL_CHAR_PATTERN.test(rawUrl)) return false;
  return true;
}

function extractRawPathname(rawUrl) {
  const queryIndex = rawUrl.indexOf("?");
  const hashIndex = rawUrl.indexOf("#");
  let end = rawUrl.length;
  if (queryIndex !== -1 && queryIndex < end) end = queryIndex;
  if (hashIndex !== -1 && hashIndex < end) end = hashIndex;
  return rawUrl.slice(0, end);
}

function hasUnsafePathSegments(rawPathname) {
  if (FORBIDDEN_ENCODED_SEPARATOR_PATTERN.test(rawPathname)) return true;
  const segments = rawPathname.split("/");
  for (const segment of segments) {
    if (segment === "..") return true;
    const lower = segment.toLowerCase();
    if (lower === "%2e%2e" || lower === ".%2e" || lower === "%2e.") return true;
  }
  return false;
}

export function isProxiedPath(rawPathname) {
  if (hasUnsafePathSegments(rawPathname)) return false;
  if (ALLOWED_WELL_KNOWN_PATHS.has(rawPathname)) return true;
  if (ALLOWED_OAUTH_PATHS.has(rawPathname)) return true;
  if (rawPathname.startsWith("/xrpc/") && rawPathname.length > "/xrpc/".length) return true;
  return false;
}

export function isLocalhostHostHeader(hostHeader) {
  if (typeof hostHeader !== "string") return false;
  return /^(?:localhost|[a-z0-9-]+(?:\.[a-z0-9-]+)*\.localhost)(?::\d+)?$/i.test(hostHeader.trim());
}

function formatLoopbackRedirectHost(bindHost) {
  const normalized = bindHost.trim().toLowerCase();
  if (normalized === "::1" || normalized === "[::1]") {
    return "[::1]";
  }
  return "127.0.0.1";
}

async function readRequestBodyWithLimit(req, maxBytes) {
  const declared = req.headers["content-length"];
  if (typeof declared === "string" && /^\d+$/.test(declared.trim())) {
    const declaredSize = Number.parseInt(declared.trim(), 10);
    if (declaredSize > maxBytes) {
      throw new PayloadLimitError(`Request body exceeds ${maxBytes} byte limit`);
    }
  }
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    const buffer = typeof chunk === "string" ? Buffer.from(chunk) : chunk;
    total += buffer.length;
    if (total > maxBytes) {
      throw new PayloadLimitError(`Request body exceeds ${maxBytes} byte limit`);
    }
    chunks.push(buffer);
  }
  return chunks.length > 0 ? Buffer.concat(chunks) : undefined;
}

async function readUpstreamBodyWithLimit(upstream, maxBytes) {
  const declared = upstream.headers.get("content-length");
  if (declared !== null && /^\d+$/.test(declared.trim())) {
    const declaredSize = Number.parseInt(declared.trim(), 10);
    if (declaredSize > maxBytes) {
      await upstream.body?.cancel();
      throw new PayloadLimitError(`Upstream response exceeds ${maxBytes} byte limit`);
    }
  }
  if (!upstream.body) {
    return Buffer.alloc(0);
  }
  const reader = upstream.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      const chunk = Buffer.from(value.buffer, value.byteOffset, value.byteLength);
      total += chunk.length;
      if (total > maxBytes) {
        await reader.cancel();
        throw new PayloadLimitError(`Upstream response exceeds ${maxBytes} byte limit`);
      }
      chunks.push(chunk);
    }
  } finally {
    reader.releaseLock();
  }
  return chunks.length > 0 ? Buffer.concat(chunks) : Buffer.alloc(0);
}

function sendJsonError(res, status, error, message) {
  const payload = JSON.stringify({ error, message });
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "content-length": Buffer.byteLength(payload),
  });
  res.end(payload);
}

export function createDashboardProxyServer(options = {}) {
  const bindHost = options.host ?? "127.0.0.1";
  const configuredPort = parseProxyPort(options.port ?? 4173);
  const pdsEndpoint = validatePdsEndpoint(options.pdsEndpoint ?? "http://127.0.0.1:2583");
  const distDir = resolve(options.distDir ?? DEFAULT_DIST_DIR);
  const maxRequestBytes = options.maxRequestBytes ?? DEFAULT_MAX_REQUEST_BYTES;
  const maxResponseBytes = options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
  const upstreamTimeoutMs = options.upstreamTimeoutMs ?? DEFAULT_UPSTREAM_TIMEOUT_MS;
  const fetchImpl = options.fetchImpl ?? fetch;
  const redirectHost = formatLoopbackRedirectHost(bindHost);

  const server = createServer(async (req, res) => {
    const rawUrl = req.url ?? "";
    const method = req.method ?? "GET";

    if (!isOriginFormTarget(rawUrl)) {
      res.writeHead(400, { "content-type": "text/plain; charset=utf-8" });
      res.end("Bad Request");
      return;
    }

    const rawPathname = extractRawPathname(rawUrl);
    if (hasUnsafePathSegments(rawPathname)) {
      res.writeHead(400, { "content-type": "text/plain; charset=utf-8" });
      res.end("Bad Request");
      return;
    }

    const address = server.address();
    const activePort = typeof address === "object" && address !== null ? address.port : configuredPort;

    let parsed;
    try {
      parsed = new URL(rawUrl, `http://${redirectHost}:${activePort}`);
    } catch {
      res.writeHead(400, { "content-type": "text/plain; charset=utf-8" });
      res.end("Bad Request");
      return;
    }

    if ((method === "GET" || method === "HEAD") && isLocalhostHostHeader(req.headers.host)) {
      const location = `http://${redirectHost}:${activePort}${parsed.pathname}${parsed.search}`;
      res.writeHead(302, {
        location,
        "cache-control": "no-store",
      });
      res.end();
      return;
    }

    if (isProxiedPath(rawPathname)) {
      const targetUrl = `${pdsEndpoint}${rawPathname}${parsed.search}`;
      const forwardHeaders = {};
      for (const name of ALLOWED_REQUEST_HEADERS) {
        const value = req.headers[name];
        if (typeof value === "string") {
          forwardHeaders[name] = value;
        } else if (Array.isArray(value) && value.length > 0) {
          forwardHeaders[name] = name === "cookie" ? value.join("; ") : value.join(", ");
        }
      }

      let body;
      if (method !== "GET" && method !== "HEAD") {
        try {
          body = await readRequestBodyWithLimit(req, maxRequestBytes);
        } catch (error) {
          if (error instanceof PayloadLimitError) {
            sendJsonError(res, 413, "PayloadTooLarge", error.message);
            req.resume();
            return;
          }
          sendJsonError(res, 400, "InvalidRequest", error instanceof Error ? error.message : "Failed reading request body");
          return;
        }
      }

      try {
        const upstream = await fetchImpl(targetUrl, {
          method,
          headers: forwardHeaders,
          body,
          redirect: "manual",
          signal: AbortSignal.timeout(upstreamTimeoutMs),
        });
        let responseBuffer;
        if (method === "HEAD") {
          await upstream.body?.cancel();
          responseBuffer = Buffer.alloc(0);
        } else {
          responseBuffer = await readUpstreamBodyWithLimit(upstream, maxResponseBytes);
        }
        const responseHeaders = {};
        for (const name of ALLOWED_RESPONSE_HEADERS) {
          const value = upstream.headers.get(name);
          if (value !== null) {
            responseHeaders[name] = value;
          }
        }
        if (typeof upstream.headers.getSetCookie === "function") {
          const cookies = upstream.headers.getSetCookie();
          if (cookies.length > 0) {
            responseHeaders["set-cookie"] = cookies;
          }
        } else {
          const singleCookie = upstream.headers.get("set-cookie");
          if (singleCookie !== null) {
            responseHeaders["set-cookie"] = singleCookie;
          }
        }
        if (upstream.status !== 204 && upstream.status !== 304) {
          responseHeaders["content-length"] = responseBuffer.length;
        }
        res.writeHead(upstream.status, responseHeaders);
        res.end(method === "HEAD" ? undefined : responseBuffer);
      } catch (error) {
        sendJsonError(
          res,
          502,
          "ProxyError",
          error instanceof Error ? error.message : "Upstream PDS request failed",
        );
      }
      return;
    }

    const staticEntry = STATIC_FILES.get(parsed.pathname);
    if (staticEntry && (method === "GET" || method === "HEAD")) {
      try {
        const content = await readFile(resolve(distDir, staticEntry.file));
        res.writeHead(200, {
          "content-type": staticEntry.contentType,
          "content-length": content.length,
        });
        res.end(method === "HEAD" ? undefined : content);
      } catch (error) {
        res.writeHead(500, { "content-type": "text/plain; charset=utf-8" });
        res.end(error instanceof Error ? error.message : "Failed to read static asset");
      }
      return;
    }

    res.writeHead(404, { "content-type": "text/plain; charset=utf-8" });
    res.end("Not Found");
  });

  return server;
}

const isMainModule =
  typeof process.argv[1] === "string" &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMainModule) {
  const distDir = DEFAULT_DIST_DIR;
  const bundleFile = resolve(distDir, "main.js");
  if (!existsSync(bundleFile)) {
    execFileSync(process.execPath, [fileURLToPath(new URL("./build.mjs", import.meta.url))], {
      stdio: "inherit",
    });
  }
  const host = process.env.HOST ?? "127.0.0.1";
  const port = parseProxyPort(process.env.PORT ?? "4173");
  const pdsEndpoint = validatePdsEndpoint(process.env.PDS_ENDPOINT ?? "http://127.0.0.1:2583");
  const server = createDashboardProxyServer({ host, port, pdsEndpoint, distDir });
  server.listen(port, host, () => {
    const address = server.address();
    const boundPort = typeof address === "object" && address !== null ? address.port : port;
    const displayHost = formatLoopbackRedirectHost(host);
    console.log(
      `PDS Admin Dashboard listening on http://${displayHost}:${boundPort} (proxying /xrpc/*, /oauth/{par,authorize,token,revoke}, /.well-known/oauth-* -> ${pdsEndpoint})`,
    );
  });
}
