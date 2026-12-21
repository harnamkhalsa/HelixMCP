import { DurableObject } from "cloudflare:workers";

export interface Env {
  TUNNEL_HUB: DurableObjectNamespace<TunnelHub>;
}

const HANDLE_RE = /^[a-z0-9][a-z0-9-]{2,30}$/;
const MIN_SECRET_LENGTH = 24;
const MAX_BODY_BYTES = 4 * 1024 * 1024; // 4 MB
const REQUEST_TIMEOUT_MS = 30_000;
const NULL_BODY_STATUSES = new Set([101, 204, 205, 304]);

const INTERNAL_ACTION_HEADER = "x-helix-internal-action";
const INTERNAL_HANDLE_HEADER = "x-helix-internal-handle";
const INTERNAL_PATH_HEADER = "x-helix-internal-path";
const INTERNAL_HOST_HEADER = "x-helix-internal-host";
const INTERNAL_SECRET_HEADER = "x-helix-internal-secret";

interface PendingRequest {
  resolve: (response: Response) => void;
  timer: ReturnType<typeof setTimeout>;
}

interface RelayHttpResponseMsg {
  type: "http_res";
  id: string;
  status: number;
  headers?: Record<string, string | string[]>;
  body_b64?: string;
}

interface RelayPingMsg {
  type: "ping";
  ts?: number;
}

type RelayIncomingMsg = RelayHttpResponseMsg | RelayPingMsg | { type: string; [key: string]: unknown };

function jsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
    },
  });
}

function jsonError(status: number, error: string, message: string): Response {
  return jsonResponse({ error, message }, status);
}

function isAllowedForwardedPath(path: string): boolean {
  return (
    path === "/mcp" ||
    path.startsWith("/p/") ||
    path.startsWith("/oauth/") ||
    path.startsWith("/.well-known/") ||
    path === "/healthz"
  );
}

function hasPathTraversal(path: string): boolean {
  if (path.includes("..") || path.includes("\\") || path.includes("//")) {
    return true;
  }
  try {
    const decoded = decodeURIComponent(path);
    return decoded.includes("..") || decoded.includes("\\") || decoded.includes("\0");
  } catch {
    return true;
  }
}

function extractRelaySecret(request: Request): string {
  const auth = request.headers.get("authorization") ?? "";
  const match = /^Bearer\s+(.+)$/i.exec(auth.trim());
  if (match && match[1]) {
    return match[1].trim();
  }
  const headerSecret = request.headers.get("x-helix-relay-secret");
  return headerSecret ? headerSecret.trim() : "";
}

async function sha256Hex(input: string): Promise<string> {
  const bytes = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function bytesToBase64(bytes: Uint8Array): string {
  if (bytes.byteLength === 0) return "";
  const chunkSize = 0x8000;
  const parts: string[] = [];
  for (let i = 0; i < bytes.byteLength; i += chunkSize) {
    const slice = bytes.subarray(i, i + chunkSize);
    parts.push(String.fromCharCode(...slice));
  }
  return btoa(parts.join(""));
}

function base64ToBytes(b64: string): Uint8Array {
  if (!b64) return new Uint8Array(0);
  const binary = atob(b64);
  const len = binary.length;
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

async function readBodyWithLimit(request: Request, maxBytes: number): Promise<Uint8Array | null> {
  const contentLenRaw = request.headers.get("content-length");
  if (contentLenRaw !== null) {
    const contentLen = Number(contentLenRaw);
    if (Number.isFinite(contentLen) && contentLen > maxBytes) {
      return null;
    }
  }
  if (!request.body) {
    return new Uint8Array(0);
  }

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value) continue;
    total += value.byteLength;
    if (total > maxBytes) {
      try {
        await reader.cancel();
      } catch {
        // ignore cancel error
      }
      return null;
    }
    chunks.push(value);
  }

  const combined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return combined;
}

function stripInternalHeaders(src: Headers): Headers {
  const out = new Headers(src);
  out.delete(INTERNAL_ACTION_HEADER);
  out.delete(INTERNAL_HANDLE_HEADER);
  out.delete(INTERNAL_PATH_HEADER);
  out.delete(INTERNAL_HOST_HEADER);
  out.delete(INTERNAL_SECRET_HEADER);
  return out;
}

export class TunnelHub extends DurableObject<Env> {
  private pending = new Map<string, PendingRequest>();

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.ctx.blockConcurrencyWhile(async () => {
      this.ctx.storage.sql.exec(
        `CREATE TABLE IF NOT EXISTS owner (
          id INTEGER PRIMARY KEY CHECK (id = 1),
          secret_hash TEXT NOT NULL,
          created_at INTEGER NOT NULL
        );`
      );
    });
  }

  async fetch(request: Request): Promise<Response> {
    const action = request.headers.get(INTERNAL_ACTION_HEADER);
    const handle = request.headers.get(INTERNAL_HANDLE_HEADER) ?? "";

    if (action === "connect") {
      return this.handleConnect(request);
    }

    const forwardedPath = request.headers.get(INTERNAL_PATH_HEADER) ?? "/";
    const forwardedHost = request.headers.get(INTERNAL_HOST_HEADER) ?? new URL(request.url).host;
    return this.handleForward(request, handle, forwardedPath, forwardedHost);
  }

  private async handleConnect(request: Request): Promise<Response> {
    const secret = request.headers.get(INTERNAL_SECRET_HEADER) ?? "";
    if (secret.length < MIN_SECRET_LENGTH) {
      return jsonError(401, "UNAUTHORIZED", "Missing or invalid relay secret (minimum 24 characters).");
    }

    const secretHash = await sha256Hex(secret);
    const existing = this.ctx.storage.sql
      .exec<{ secret_hash: string }>("SELECT secret_hash FROM owner WHERE id = 1")
      .toArray();

    if (existing.length === 0) {
      this.ctx.storage.sql.exec(
        "INSERT INTO owner (id, secret_hash, created_at) VALUES (1, ?, ?)",
        secretHash,
        Date.now()
      );
    } else if (!constantTimeEqual(existing[0].secret_hash, secretHash)) {
      return jsonError(403, "HANDLE_TAKEN", "This handle is already claimed by another device.");
    }

    for (const oldWs of this.ctx.getWebSockets()) {
      try {
        oldWs.close(1000, "Replaced by newer session");
      } catch {
        // ignore close errors on stale sockets
      }
    }
    this.rejectAllPending();

    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1];
    this.ctx.acceptWebSocket(server);

    return new Response(null, {
      status: 101,
      webSocket: client,
    });
  }

  private async handleForward(
    request: Request,
    handle: string,
    forwardedPath: string,
    forwardedHost: string
  ): Promise<Response> {
    const sockets = this.ctx.getWebSockets();
    const ws = sockets.find((s) => s.readyState === WebSocket.OPEN) ?? sockets[sockets.length - 1];
    if (!ws) {
      return jsonError(
        503,
        "TUNNEL_OFFLINE",
        "HelixMCP is not currently connected on your computer. Start HelixMCP locally and try again."
      );
    }

    const bodyBytes = await readBodyWithLimit(request, MAX_BODY_BYTES);
    if (bodyBytes === null) {
      return jsonError(413, "PAYLOAD_TOO_LARGE", "Request body exceeds the 4MB relay limit.");
    }

    const url = new URL(request.url);
    const headersObj: Record<string, string> = {};
    request.headers.forEach((value, key) => {
      const lower = key.toLowerCase();
      if (
        lower === INTERNAL_ACTION_HEADER ||
        lower === INTERNAL_HANDLE_HEADER ||
        lower === INTERNAL_PATH_HEADER ||
        lower === INTERNAL_HOST_HEADER ||
        lower === INTERNAL_SECRET_HEADER ||
        lower === "connection" ||
        lower === "keep-alive" ||
        lower === "transfer-encoding" ||
        lower === "upgrade"
      ) {
        return;
      }
      headersObj[lower] = value;
    });

    headersObj["x-helix-relay"] = "1";
    headersObj["x-helix-base-path"] = `/u/${handle}`;
    headersObj["x-forwarded-proto"] = "https";
    headersObj["x-forwarded-host"] = forwardedHost;

    const reqId = crypto.randomUUID();
    const frame = JSON.stringify({
      type: "http_req",
      id: reqId,
      method: request.method,
      path: forwardedPath,
      raw_query: url.search.replace(/^\?/, ""),
      headers: headersObj,
      body_b64: bytesToBase64(bodyBytes),
    });

    return new Promise<Response>((resolve) => {
      const timer = setTimeout(() => {
        this.pending.delete(reqId);
        resolve(
          jsonError(
            504,
            "GATEWAY_TIMEOUT",
            "Local HelixMCP instance did not respond within 30 seconds."
          )
        );
      }, REQUEST_TIMEOUT_MS);

      this.pending.set(reqId, { resolve, timer });

      try {
        ws.send(frame);
      } catch {
        clearTimeout(timer);
        this.pending.delete(reqId);
        resolve(
          jsonError(
            503,
            "TUNNEL_OFFLINE",
            "HelixMCP is not currently connected on your computer. Start HelixMCP locally and try again."
          )
        );
      }
    });
  }

  async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    let text: string;
    if (typeof message === "string") {
      text = message;
    } else {
      text = new TextDecoder().decode(message);
    }

    let msg: RelayIncomingMsg;
    try {
      msg = JSON.parse(text) as RelayIncomingMsg;
    } catch {
      return;
    }

    if (msg.type === "ping") {
      try {
        ws.send(JSON.stringify({ type: "pong", ts: (msg as RelayPingMsg).ts ?? Date.now() }));
      } catch {
        // ignore send errors
      }
      return;
    }

    if (msg.type === "http_res" && typeof msg.id === "string") {
      const pending = this.pending.get(msg.id);
      if (!pending) return;

      clearTimeout(pending.timer);
      this.pending.delete(msg.id);

      const resMsg = msg as RelayHttpResponseMsg;
      const status =
        typeof resMsg.status === "number" && resMsg.status >= 100 && resMsg.status <= 599
          ? resMsg.status
          : 502;

      const respHeaders = new Headers();
      if (resMsg.headers && typeof resMsg.headers === "object") {
        for (const [k, v] of Object.entries(resMsg.headers)) {
          if (!k) continue;
          if (Array.isArray(v)) {
            for (const item of v) {
              respHeaders.append(k, String(item));
            }
          } else if (v !== undefined && v !== null) {
            respHeaders.set(k, String(v));
          }
        }
      }

      if (NULL_BODY_STATUSES.has(status)) {
        pending.resolve(new Response(null, { status, headers: respHeaders }));
        return;
      }

      let bodyBytes: Uint8Array | null = null;
      try {
        if (resMsg.body_b64) {
          const decoded = base64ToBytes(resMsg.body_b64);
          bodyBytes = decoded.byteLength > 0 ? decoded : null;
        }
      } catch {
        pending.resolve(jsonError(502, "BAD_GATEWAY", "Invalid base64 response body from local client."));
        return;
      }

      try {
        pending.resolve(new Response(bodyBytes, { status, headers: respHeaders }));
      } catch (err) {
        pending.resolve(
          jsonError(502, "BAD_GATEWAY", `Failed to construct relay response: ${err instanceof Error ? err.message : "unknown"}`)
        );
      }
    }
  }

  async webSocketClose(): Promise<void> {
    this.rejectAllPending();
  }

  async webSocketError(): Promise<void> {
    this.rejectAllPending();
  }

  private rejectAllPending(): void {
    for (const [, entry] of this.pending.entries()) {
      clearTimeout(entry.timer);
      entry.resolve(
        jsonError(
          503,
          "TUNNEL_OFFLINE",
          "HelixMCP disconnected before completing the request."
        )
      );
    }
    this.pending.clear();
  }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const pathname = url.pathname;

    if ((request.method === "GET" || request.method === "HEAD") && (pathname === "/" || pathname === "/healthz")) {
      return jsonResponse({
        ok: true,
        service: "HelixMCP Cloud Relay",
        mode: "zero-storage-websocket-bridge",
      });
    }

    // 1. Laptop WebSocket Connect Route: GET /u/:handle/connect
    const connectMatch = /^\/u\/([^/]+)\/connect$/.exec(pathname);
    if (connectMatch) {
      const handle = connectMatch[1];
      if (!HANDLE_RE.test(handle)) {
        return jsonError(
          400,
          "INVALID_HANDLE",
          "Handle must be 3-31 lowercase alphanumeric characters or hyphens, starting with a letter or digit."
        );
      }
      if (request.method !== "GET" || request.headers.get("upgrade")?.toLowerCase() !== "websocket") {
        return jsonError(426, "UPGRADE_REQUIRED", "Expected WebSocket upgrade request.");
      }
      const secret = extractRelaySecret(request);
      if (secret.length < MIN_SECRET_LENGTH) {
        return jsonError(401, "UNAUTHORIZED", "Missing or invalid relay secret (minimum 24 characters).");
      }

      const headers = stripInternalHeaders(request.headers);
      headers.set(INTERNAL_ACTION_HEADER, "connect");
      headers.set(INTERNAL_HANDLE_HEADER, handle);
      headers.set(INTERNAL_SECRET_HEADER, secret);

      const id = env.TUNNEL_HUB.idFromName(handle);
      const stub = env.TUNNEL_HUB.get(id);
      return stub.fetch(new Request(request.url, { method: request.method, headers, redirect: "manual" }));
    }

    // 2. External Gemini / Browser HTTP Forwarding Routes
    let handle = "";
    let forwardedPath = "";

    const wkMatch =
      /^\/\.well-known\/(oauth-protected-resource|oauth-authorization-server|openid-configuration)\/u\/([^/]+)(\/.*)?$/.exec(
        pathname
      );
    if (wkMatch) {
      handle = wkMatch[2];
      forwardedPath = `/.well-known/${wkMatch[1]}${wkMatch[3] ?? ""}`;
    } else {
      const userMatch = /^\/u\/([^/]+)(\/.*)?$/.exec(pathname);
      if (userMatch) {
        handle = userMatch[1];
        forwardedPath = userMatch[2] || "/";
      }
    }

    if (!handle) {
      return jsonError(404, "NOT_FOUND", "Route not found on HelixMCP Cloud Relay.");
    }

    if (!HANDLE_RE.test(handle)) {
      return jsonError(
        400,
        "INVALID_HANDLE",
        "Handle must be 3-31 lowercase alphanumeric characters or hyphens, starting with a letter or digit."
      );
    }

    if (hasPathTraversal(forwardedPath) || !isAllowedForwardedPath(forwardedPath)) {
      return jsonError(404, "NOT_FOUND", "Route not exposed on public relay.");
    }

    const contentLenRaw = request.headers.get("content-length");
    if (contentLenRaw !== null) {
      const contentLen = Number(contentLenRaw);
      if (Number.isFinite(contentLen) && contentLen > MAX_BODY_BYTES) {
        return jsonError(413, "PAYLOAD_TOO_LARGE", "Request body exceeds the 4MB relay limit.");
      }
    }

    const headers = stripInternalHeaders(request.headers);
    headers.set(INTERNAL_ACTION_HEADER, "forward");
    headers.set(INTERNAL_HANDLE_HEADER, handle);
    headers.set(INTERNAL_PATH_HEADER, forwardedPath);
    headers.set(INTERNAL_HOST_HEADER, url.host);

    const id = env.TUNNEL_HUB.idFromName(handle);
    const stub = env.TUNNEL_HUB.get(id);
    const hasBody = request.method !== "GET" && request.method !== "HEAD";
    const init: RequestInit & { duplex?: "half" } = {
      method: request.method,
      headers,
      body: hasBody ? request.body : undefined,
      redirect: "manual",
    };
    if (hasBody && request.body) {
      init.duplex = "half";
    }
    const doRequest = new Request(request.url, init);
    return stub.fetch(doRequest);
  },
};
