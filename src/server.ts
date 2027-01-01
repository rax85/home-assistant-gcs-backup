import fs from "node:fs/promises";
import http from "node:http";
import path from "node:path";
import {
  ActiveBackupConflictError,
  type BackupOrchestrator,
} from "./backup-orchestrator.js";
import type { GcsTokenProvider } from "./gcs-auth.js";
import { GcsHttpError, type GcsClient } from "./gcs-client.js";
import type { HomeAssistantTelemetryPublisher } from "./ha-telemetry.js";
import type { Logger } from "./logger.js";
import { describeSchedule } from "./scheduler.js";
import type { StorageStore } from "./storage.js";
import type { ConfigUpdateInput, VerifyCredentialsInput } from "./types.js";
import {
  ValidationError,
  normalizeBucketName,
  normalizeObjectPrefix,
  parseAndValidateServiceAccount,
} from "./validation.js";

export const MAX_API_BODY_BYTES = 64 * 1024;
export const CSRF_HEADER_NAME = "x-requested-with";
export const CSRF_HEADER_VALUE = "ha-gcs-backup";

const INGRESS_ONLY_IPS = new Set<string>([
  "172.30.32.2",
  "::ffff:172.30.32.2",
]);

const LOOPBACK_IPS = new Set<string>([
  "127.0.0.1",
  "::1",
  "::ffff:127.0.0.1",
]);

const STATIC_FILES: Record<string, { file: string; contentType: string }> = {
  "/": { file: "index.html", contentType: "text/html; charset=utf-8" },
  "/index.html": { file: "index.html", contentType: "text/html; charset=utf-8" },
  "/styles.css": { file: "styles.css", contentType: "text/css; charset=utf-8" },
  "/app.js": {
    file: "app.js",
    contentType: "application/javascript; charset=utf-8",
  },
  "/favicon.svg": {
    file: "favicon.svg",
    contentType: "image/svg+xml; charset=utf-8",
  },
};

const CSP_HEADER = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "connect-src 'self'",
  "base-uri 'none'",
  "form-action 'self'",
  "frame-ancestors 'self'",
].join("; ");

export interface ServerDependencies {
  store: StorageStore;
  orchestrator: BackupOrchestrator;
  tokenProvider: GcsTokenProvider;
  gcsClient: GcsClient;
  logger: Logger;
  publicDir: string;
  appVersion: string;
  telemetry?: HomeAssistantTelemetryPublisher;
  allowedIps?: Set<string>;
  allowLocalhost?: boolean;
}

class HttpRequestError extends Error {
  constructor(
    public readonly statusCode: number,
    message: string,
  ) {
    super(message);
    this.name = "HttpRequestError";
  }
}

export function createAddonServer(deps: ServerDependencies): http.Server {
  const allowLocalhost =
    deps.allowLocalhost ?? process.env.ALLOW_LOCALHOST === "true";
  const allowedIps =
    deps.allowedIps ??
    (allowLocalhost
      ? new Set([...INGRESS_ONLY_IPS, ...LOOPBACK_IPS])
      : INGRESS_ONLY_IPS);
  const allowLoopbackHealth = deps.allowedIps === undefined;

  const server = http.createServer((req, res) => {
    void handleRequest(req, res, deps, allowedIps, allowLoopbackHealth).catch(
      (err) => {
      deps.logger.error("Unhandled HTTP server error", {
        error: err instanceof Error ? err.message : String(err),
      });
      if (!res.headersSent) {
        sendJson(res, 500, { error: "Internal server error." });
      } else {
        res.end();
      }
    });
  });

  server.requestTimeout = 30_000;
  server.headersTimeout = 15_000;
  return server;
}

function setSecurityHeaders(res: http.ServerResponse, isApi: boolean): void {
  res.setHeader("Content-Security-Policy", CSP_HEADER);
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");
  if (isApi) {
    res.setHeader("Cache-Control", "no-store");
  }
}

function sendJson(
  res: http.ServerResponse,
  statusCode: number,
  payload: unknown,
): void {
  const body = Buffer.from(JSON.stringify(payload), "utf8");
  setSecurityHeaders(res, true);
  res.statusCode = statusCode;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Content-Length", String(body.length));
  res.end(body);
}

async function readJsonBody(
  req: http.IncomingMessage,
): Promise<Record<string, unknown>> {
  const contentType = String(req.headers["content-type"] ?? "").toLowerCase();
  if (!contentType.startsWith("application/json")) {
    throw new HttpRequestError(
      415,
      'Content-Type must be "application/json".',
    );
  }

  const csrfHeader = String(req.headers[CSRF_HEADER_NAME] ?? "");
  if (csrfHeader !== CSRF_HEADER_VALUE) {
    throw new HttpRequestError(
      403,
      `Missing or invalid ${CSRF_HEADER_NAME} header.`,
    );
  }

  const chunks: Buffer[] = [];
  let total = 0;

  for await (const rawChunk of req) {
    const chunk = Buffer.isBuffer(rawChunk)
      ? rawChunk
      : Buffer.from(rawChunk as Uint8Array);
    total += chunk.length;
    if (total > MAX_API_BODY_BYTES) {
      throw new HttpRequestError(
        413,
        `Request body exceeds the ${MAX_API_BODY_BYTES} byte limit.`,
      );
    }
    chunks.push(chunk);
  }

  if (total === 0) {
    return {};
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw new HttpRequestError(400, "Malformed JSON request body.");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new HttpRequestError(400, "JSON request body must be an object.");
  }
  return parsed as Record<string, unknown>;
}

async function handleRequest(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  deps: ServerDependencies,
  allowedIps: Set<string>,
  allowLoopbackHealth: boolean,
): Promise<void> {
  const method = (req.method ?? "GET").toUpperCase();
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(req.url ?? "/", "http://127.0.0.1");
  } catch {
    sendJson(res, 400, { error: "Malformed request URL." });
    return;
  }
  const pathname = parsedUrl.pathname;

  const remoteIp = req.socket.remoteAddress ?? "";
  const isHealthFromLoopback =
    allowLoopbackHealth &&
    method === "GET" &&
    pathname === "/api/health" &&
    LOOPBACK_IPS.has(remoteIp);

  if (!allowedIps.has(remoteIp) && !isHealthFromLoopback) {
    deps.logger.warn("Blocked request from non-Ingress IP", { remoteIp });
    sendJson(res, 403, {
      error: "Access denied. This add-on is reachable only through Home Assistant Ingress.",
    });
    return;
  }

  // Static UI routes
  if (method === "GET" && STATIC_FILES[pathname]) {
    const asset = STATIC_FILES[pathname]!;
    const assetPath = path.join(deps.publicDir, asset.file);
    try {
      const data = await fs.readFile(assetPath);
      setSecurityHeaders(res, false);
      res.setHeader("Cache-Control", "no-cache");
      res.statusCode = 200;
      res.setHeader("Content-Type", asset.contentType);
      res.setHeader("Content-Length", String(data.length));
      res.end(data);
    } catch {
      sendJson(res, 404, { error: "Asset not found." });
    }
    return;
  }

  // API routes
  if (method === "GET" && pathname === "/api/health") {
    sendJson(res, 200, {
      ok: true,
      version: deps.appVersion,
      configured: deps.store.getPublicConfig().configured,
    });
    return;
  }

  if (method === "GET" && pathname === "/api/config") {
    sendJson(res, 200, deps.store.getPublicConfig());
    return;
  }

  if (method === "GET" && pathname === "/api/status") {
    const publicConfig = deps.store.getPublicConfig();
    sendJson(res, 200, {
      version: deps.appVersion,
      config: publicConfig,
      activeJob: deps.orchestrator.getActiveJob(),
      nextScheduledDescription: describeSchedule(publicConfig.schedule),
      receipts: deps.store.getHistory(),
    });
    return;
  }

  if (method === "POST" && pathname === "/api/config") {
    try {
      const body = (await readJsonBody(req)) as unknown as ConfigUpdateInput;
      await deps.store.saveConfig(body);
      deps.tokenProvider.invalidate();
      deps.telemetry?.notifyChange(true);
      sendJson(res, 200, {
        ok: true,
        config: deps.store.getPublicConfig(),
      });
    } catch (err) {
      handleApiError(res, err);
    }
    return;
  }

  if (method === "POST" && pathname === "/api/verify") {
    try {
      const body = (await readJsonBody(req)) as unknown as VerifyCredentialsInput;
      const saved = deps.store.getConfig();

      const bucketInput =
        typeof body.bucketName === "string" && body.bucketName.trim().length > 0
          ? body.bucketName
          : saved?.bucketName;
      const bucketName = normalizeBucketName(bucketInput);

      const prefixInput =
        typeof body.objectPrefix === "string"
          ? body.objectPrefix
          : saved?.objectPrefix ?? "";
      const objectPrefix = normalizeObjectPrefix(prefixInput);

      const rawSa =
        typeof body.serviceAccountJson === "string" &&
        body.serviceAccountJson.trim().length > 0
          ? body.serviceAccountJson
          : saved?.serviceAccountJson;
      const sa = parseAndValidateServiceAccount(rawSa);

      const token = await deps.tokenProvider.getAccessToken(sa);
      try {
        await deps.gcsClient.verifyWriteAccess({
          bucketName,
          objectPrefix,
          token,
          serviceAccountEmail: sa.client_email,
        });
      } catch (err) {
        if (err instanceof GcsHttpError && err.statusCode === 401) {
          deps.tokenProvider.invalidate();
          const freshToken = await deps.tokenProvider.getAccessToken(sa);
          await deps.gcsClient.verifyWriteAccess({
            bucketName,
            objectPrefix,
            token: freshToken,
            serviceAccountEmail: sa.client_email,
          });
        } else {
          throw err;
        }
      }

      const verifiedAt = new Date().toISOString();
      const matchesSaved =
        saved &&
        saved.bucketName === bucketName &&
        saved.objectPrefix === objectPrefix &&
        saved.serviceAccountEmail === sa.client_email &&
        (!body.serviceAccountJson ||
          body.serviceAccountJson.trim().length === 0 ||
          saved.serviceAccountJson === JSON.stringify(sa));
      if (matchesSaved) {
        await deps.store.markVerified(verifiedAt);
        deps.telemetry?.notifyChange(true);
      }

      sendJson(res, 200, {
        ok: true,
        verifiedAt,
        bucketName,
        objectPrefix,
        serviceAccountEmail: sa.client_email,
        projectId: sa.project_id,
        message: `Verified write-only GCS access to gs://${bucketName}/${objectPrefix} as ${sa.client_email} (zero objects created).`,
      });
    } catch (err) {
      handleApiError(res, err);
    }
    return;
  }

  if (method === "POST" && pathname === "/api/backups/run") {
    try {
      const body = await readJsonBody(req);
      const note = typeof body.note === "string" ? body.note : "";
      const excludeDatabase =
        typeof body.excludeDatabase === "boolean"
          ? body.excludeDatabase
          : undefined;
      const status = deps.orchestrator.startBackup({
        trigger: "manual",
        note,
        excludeDatabase,
      });
      sendJson(res, 202, {
        ok: true,
        jobId: status.jobId,
        status,
      });
    } catch (err) {
      handleApiError(res, err);
    }
    return;
  }

  sendJson(res, 404, { error: "Not found." });
}

function handleApiError(res: http.ServerResponse, err: unknown): void {
  if (err instanceof HttpRequestError) {
    if (err.statusCode === 413) {
      res.setHeader("Connection", "close");
    }
    sendJson(res, err.statusCode, { error: err.message });
    return;
  }
  if (err instanceof ValidationError) {
    sendJson(res, 400, { error: err.message });
    return;
  }
  if (err instanceof ActiveBackupConflictError) {
    sendJson(res, 409, { error: err.message });
    return;
  }
  const message = err instanceof Error ? err.message : "Operation failed.";
  sendJson(res, 502, { error: message });
}
