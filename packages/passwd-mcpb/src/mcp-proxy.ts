import { isIP } from "node:net";
import { maskSecrets } from "@passwd/passwd-lib";
import { extractMcpConfig } from "./mcp-config.js";

// --- Approved destinations ---

interface Destination {
  url: URL;
  /** "domain" also covers the subdomains and all paths. All other values mean an exact match. */
  matchType: string;
}

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);
const HAS_SCHEME = /^[a-z][a-z0-9+.-]*:\/\//i;

function parseHttpUrl(value: unknown, requireScheme = false): URL | null {
  if (typeof value !== "string") return null;
  const text = value.trim();
  if (!text) return null;
  if (!HAS_SCHEME.test(text) && requireScheme) return null;
  try {
    const url = new URL(HAS_SCHEME.test(text) ? text : `https://${text}`);
    return url.protocol === "https:" || url.protocol === "http:" ? url : null;
  } catch {
    return null;
  }
}

function pathOf(url: URL): string {
  return url.pathname.replace(/\/+$/, "");
}

/** The URLs of one MCP server definition: the `url` field and each URL in `args`. */
function serverUrls(server: unknown): URL[] {
  if (!server || typeof server !== "object") return [];
  const { url, args } = server as { url?: unknown; args?: unknown };
  const found = [parseHttpUrl(url)];
  if (Array.isArray(args)) {
    for (const arg of args) found.push(parseHttpUrl(arg, true));
  }
  return found.filter((u): u is URL => u !== null);
}

/** The URLs in an MCP config. Supports the `url` + `headers` format and the `mcpServers` format. */
export function mcpConfigUrls(config: Record<string, unknown> | null): URL[] {
  if (!config) return [];
  const urls = serverUrls(config);
  const servers = config.mcpServers;
  if (servers && typeof servers === "object") {
    for (const server of Object.values(servers)) urls.push(...serverUrls(server));
  }
  return urls;
}

/**
 * The destinations that a secret approves for its credentials:
 * - each entry of the URL list (`urls`), with its match type
 * - the legacy `web` field, as an exact match, when the secret has no URL list
 * - each URL in the MCP config of the note, as an exact match
 */
function approvedDestinations(secret: Record<string, unknown>): Destination[] {
  const destinations: Destination[] = [];

  if (Array.isArray(secret.urls)) {
    for (const entry of secret.urls) {
      if (!entry || typeof entry !== "object") continue;
      const { url, matchType } = entry as { url?: unknown; matchType?: unknown };
      const parsed = parseHttpUrl(url);
      if (parsed) destinations.push({ url: parsed, matchType: String(matchType) });
    }
  } else {
    const web = parseHttpUrl(secret.web);
    if (web) destinations.push({ url: web, matchType: "exact" });
  }

  for (const url of mcpConfigUrls(extractMcpConfig(secret.note))) {
    destinations.push({ url, matchType: "exact" });
  }
  return destinations;
}

function matches(target: URL, { url, matchType }: Destination): boolean {
  if (matchType === "domain") {
    if (target.hostname === url.hostname) return true;
    // A subdomain match needs a real domain name: not an IP address, not a bare label like "com".
    const isDomainName = url.hostname.includes(".") && isIP(url.hostname.replace(/^\[|\]$/g, "")) === 0;
    return isDomainName && target.hostname.endsWith(`.${url.hostname}`);
  }
  return target.hostname === url.hostname && target.port === url.port && pathOf(target) === pathOf(url);
}

/**
 * Tell if the credentials of a secret can go to `target`.
 * The scheme must be https. Plain http is valid only for a loopback host.
 */
export function isDestinationAllowed(target: string, secret: Record<string, unknown>): boolean {
  const url = parseHttpUrl(target, true);
  if (!url) return false;
  if (url.protocol !== "https:" && !LOOPBACK_HOSTS.has(url.hostname)) return false;
  return approvedDestinations(secret).some((destination) => matches(url, destination));
}

// --- Output masking ---

/**
 * Mask credential values in text that goes back to the agent.
 * The text is often JSON, so the JSON-escaped form of each value is masked too.
 */
export function maskCredentials(text: string, values: readonly string[]): string {
  const present = values.filter((v) => v.length > 0);
  const jsonEscaped = present.map((v) => JSON.stringify(v).slice(1, -1));
  return maskSecrets(text, [...present, ...jsonEscaped]);
}

// --- HTTP transport ---

let jsonRpcId = 1;

export async function mcpRequest(
  url: string,
  method: string,
  params: unknown,
  headers: Record<string, string>,
  sessionId?: string,
): Promise<{ result: unknown; sessionId?: string }> {
  const id = jsonRpcId++;
  const body = JSON.stringify({ jsonrpc: "2.0", method, params, id });

  const reqHeaders: Record<string, string> = {
    "Content-Type": "application/json",
    Accept: "application/json, text/event-stream",
    ...headers,
  };
  if (sessionId) {
    reqHeaders["mcp-session-id"] = sessionId;
  }

  const resp = await fetch(url, {
    method: "POST",
    headers: reqHeaders,
    body,
    // A redirect sends the credential headers to a destination that the secret does not approve.
    redirect: "error",
  });

  if (!resp.ok) {
    const text = await resp.text();
    throw new Error(`MCP request ${method} failed: ${resp.status} ${text}`);
  }

  const newSessionId = resp.headers.get("mcp-session-id") ?? undefined;
  const contentType = resp.headers.get("content-type") ?? "";

  if (contentType.includes("text/event-stream")) {
    // Parse SSE response — find the JSON-RPC response matching our id
    const text = await resp.text();
    const lines = text.split("\n");
    for (const line of lines) {
      if (line.startsWith("data:")) {
        const data = line.slice(5).trim();
        if (!data || data === "[DONE]") continue;
        try {
          const parsed = JSON.parse(data);
          if (parsed.id === id) {
            if (parsed.error) {
              throw new Error(`MCP error: ${parsed.error.message ?? JSON.stringify(parsed.error)}`);
            }
            return { result: parsed.result, sessionId: newSessionId };
          }
        } catch (e) {
          if (e instanceof SyntaxError) continue;
          throw e;
        }
      }
    }
    throw new Error(`No matching JSON-RPC response found in SSE stream for id ${id}`);
  }

  // Direct JSON response
  const json = await resp.json();
  if (json.error) {
    throw new Error(`MCP error: ${json.error.message ?? JSON.stringify(json.error)}`);
  }
  return { result: json.result, sessionId: newSessionId };
}
