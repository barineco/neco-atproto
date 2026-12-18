import type { Server } from "node:http";

export interface DashboardProxyServerOptions {
  readonly host?: string;
  readonly port?: number | string;
  readonly pdsEndpoint?: string;
  readonly distDir?: string;
  readonly maxRequestBytes?: number;
  readonly maxResponseBytes?: number;
  readonly upstreamTimeoutMs?: number;
  readonly fetchImpl?: typeof fetch;
}

export function parseProxyPort(raw: unknown): number;
export function validatePdsEndpoint(raw: unknown): string;
export function isOriginFormTarget(rawUrl: unknown): boolean;
export function isProxiedPath(rawPathname: string): boolean;
export function isLocalhostHostHeader(hostHeader: unknown): boolean;
export function createDashboardProxyServer(options?: DashboardProxyServerOptions): Server;
