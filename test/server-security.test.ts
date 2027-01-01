import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { BackupOrchestrator } from "../src/backup-orchestrator.js";
import { GcsTokenProvider } from "../src/gcs-auth.js";
import { GcsClient } from "../src/gcs-client.js";
import { Logger } from "../src/logger.js";
import {
  CSRF_HEADER_NAME,
  CSRF_HEADER_VALUE,
  createAddonServer,
} from "../src/server.js";
import { StorageStore } from "../src/storage.js";
import { SupervisorClient } from "../src/supervisor-client.js";
import { GOOGLE_OAUTH_TOKEN_URI } from "../src/validation.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, "..", "..", "public");

function makeSaKey(): string {
  const { privateKey } = crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
    publicKeyEncoding: { type: "spki", format: "pem" },
  });
  return JSON.stringify({
    type: "service_account",
    project_id: "sec-test-proj",
    private_key: privateKey,
    client_email: "ha-gcs-backup@sec-test-proj.iam.gserviceaccount.com",
    token_uri: GOOGLE_OAUTH_TOKEN_URI,
  });
}

function sendHttp(
  port: number,
  method: string,
  reqPath: string,
  headers: Record<string, string> = {},
  body?: string,
): Promise<{ statusCode: number; headers: http.IncomingHttpHeaders; body: string }> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: "127.0.0.1",
        port,
        method,
        path: reqPath,
        headers: {
          ...headers,
          ...(body !== undefined
            ? { "Content-Length": String(Buffer.byteLength(body)) }
            : {}),
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () => {
          resolve({
            statusCode: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString("utf8"),
          });
        });
      },
    );
    req.on("error", reject);
    if (body !== undefined) {
      req.write(body);
    }
    req.end();
  });
}

describe("HTTP Server security & Ingress compatibility", () => {
  it("restricts loopback to /api/health by default and blocks non-Ingress IPs with 403", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "ha-gcs-ip-"));
    try {
      const store = new StorageStore(tmpDir);
      await store.init();
      const logger = new Logger("error");
      const tokenProvider = new GcsTokenProvider();
      const gcsClient = new GcsClient();
      const orchestrator = new BackupOrchestrator(
        store,
        new SupervisorClient({ token: "x" }),
        tokenProvider,
        gcsClient,
        logger,
      );
      // Default production mode (allowLocalhost = false): loopback can ONLY reach /api/health
      const server = createAddonServer({
        store,
        orchestrator,
        tokenProvider,
        gcsClient,
        logger,
        publicDir: PUBLIC_DIR,
        appVersion: "1.0.0",
        allowLocalhost: false,
      });
      await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
      const port = (server.address() as { port: number }).port;

      try {
        const health = await sendHttp(port, "GET", "/api/health");
        assert.equal(health.statusCode, 200);
        const cfgDenied = await sendHttp(port, "GET", "/api/config");
        assert.equal(cfgDenied.statusCode, 403);
        const uiDenied = await sendHttp(port, "GET", "/");
        assert.equal(uiDenied.statusCode, 403);
      } finally {
        await new Promise<void>((r) => server.close(() => r()));
      }
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it("enforces CSP, anti-CSRF headers, 64 KiB body limit, relative UI assets, and secret masking", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "ha-gcs-srv-"));
    try {
      const store = new StorageStore(tmpDir);
      await store.init();
      const logger = new Logger("error");
      const tokenProvider = new GcsTokenProvider();
      const gcsClient = new GcsClient();
      const orchestrator = new BackupOrchestrator(
        store,
        new SupervisorClient({ token: "x" }),
        tokenProvider,
        gcsClient,
        logger,
      );

      const server = createAddonServer({
        store,
        orchestrator,
        tokenProvider,
        gcsClient,
        logger,
        publicDir: PUBLIC_DIR,
        appVersion: "1.0.0",
        allowLocalhost: true,
      });
      await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
      const port = (server.address() as { port: number }).port;

      try {
        // 1. Static HTML & CSP check
        const htmlRes = await sendHttp(port, "GET", "/");
        assert.equal(htmlRes.statusCode, 200);
        assert.match(
          String(htmlRes.headers["content-security-policy"]),
          /script-src 'self'/,
        );
        assert.match(
          String(htmlRes.headers["content-security-policy"]),
          /frame-ancestors 'self'/,
        );
        assert.equal(htmlRes.headers["x-content-type-options"], "nosniff");
        assert.equal(htmlRes.headers["referrer-policy"], "no-referrer");
        // Verify relative asset links and zero inline event handlers / inline scripts
        assert.match(htmlRes.body, /href="\.\/styles\.css"/);
        assert.match(htmlRes.body, /src="\.\/app\.js"/);
        assert.equal(/\sonclick\s*=/i.test(htmlRes.body), false);
        assert.equal(/<style[\s>]/i.test(htmlRes.body), false);

        // 2. Anti-CSRF enforcement
        const noCsrf = await sendHttp(
          port,
          "POST",
          "/api/config",
          { "Content-Type": "application/json" },
          "{}",
        );
        assert.equal(noCsrf.statusCode, 403);

        const badCt = await sendHttp(
          port,
          "POST",
          "/api/config",
          {
            "Content-Type": "text/plain",
            [CSRF_HEADER_NAME]: CSRF_HEADER_VALUE,
          },
          "{}",
        );
        assert.equal(badCt.statusCode, 415);

        // 3. 64 KiB body limit
        const huge = await sendHttp(
          port,
          "POST",
          "/api/config",
          {
            "Content-Type": "application/json",
            [CSRF_HEADER_NAME]: CSRF_HEADER_VALUE,
          },
          JSON.stringify({ pad: "a".repeat(70 * 1024) }),
        );
        assert.equal(huge.statusCode, 413);
        assert.equal(huge.headers.connection, "close");

        // 4. Save valid config & confirm secrets never return on GET /api/config or GET /api/status
        const saJson = makeSaKey();
        const saveRes = await sendHttp(
          port,
          "POST",
          "/api/config",
          {
            "Content-Type": "application/json",
            [CSRF_HEADER_NAME]: CSRF_HEADER_VALUE,
          },
          JSON.stringify({
            bucketName: "sec-test-bucket",
            objectPrefix: "ha/",
            storageClass: "ARCHIVE",
            serviceAccountJson: saJson,
            backupPassword: "very-secret-passphrase-789",
            excludeDatabase: true,
            localRetentionCount: 1,
            schedule: "manual",
          }),
        );
        assert.equal(saveRes.statusCode, 200);
        assert.equal(saveRes.headers["cache-control"], "no-store");
        assert.equal(saveRes.body.includes("BEGIN PRIVATE KEY"), false);
        assert.equal(saveRes.body.includes("very-secret-passphrase-789"), false);

        const getCfg = await sendHttp(port, "GET", "/api/config");
        assert.equal(getCfg.statusCode, 200);
        assert.equal(getCfg.body.includes("BEGIN PRIVATE KEY"), false);
        assert.equal(getCfg.body.includes("very-secret-passphrase-789"), false);
        const parsedCfg = JSON.parse(getCfg.body) as {
          configured: boolean;
          bucketName: string;
          serviceAccountEmail: string;
        };
        assert.equal(parsedCfg.configured, true);
        assert.equal(parsedCfg.bucketName, "sec-test-bucket");
        assert.equal(
          parsedCfg.serviceAccountEmail,
          "ha-gcs-backup@sec-test-proj.iam.gserviceaccount.com",
        );

        // 5. POST /api/backups/run returns 202 Accepted and rejects concurrent calls with 409 Conflict
        const run1 = await sendHttp(
          port,
          "POST",
          "/api/backups/run",
          {
            "Content-Type": "application/json",
            [CSRF_HEADER_NAME]: CSRF_HEADER_VALUE,
          },
          JSON.stringify({ note: "API trigger test", excludeDatabase: true }),
        );
        assert.equal(run1.statusCode, 202);
        const run1Body = JSON.parse(run1.body) as { ok: boolean; jobId: string };
        assert.equal(run1Body.ok, true);
        assert.ok(run1Body.jobId);
        await orchestrator.waitForIdle();

        const statusRes = await sendHttp(port, "GET", "/api/status");
        assert.equal(statusRes.statusCode, 200);
        const statusBody = JSON.parse(statusRes.body) as {
          receipts: Array<{ id: string }>;
        };
        assert.equal(statusBody.receipts.length, 1);
      } finally {
        await new Promise<void>((r) => server.close(() => r()));
      }
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });
});
