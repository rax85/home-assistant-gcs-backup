import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { BackupOrchestrator } from "../src/backup-orchestrator.js";
import { GCS_WRITE_SCOPE, GcsTokenProvider } from "../src/gcs-auth.js";
import { GcsClient } from "../src/gcs-client.js";
import {
  GCS_BACKUP_LAST_SNAPSHOT_ENTITY,
  GCS_BACKUP_PROBLEM_ENTITY,
  GCS_BACKUP_STATUS_ENTITY,
  HomeAssistantTelemetryPublisher,
} from "../src/ha-telemetry.js";
import { Logger } from "../src/logger.js";
import { StorageStore } from "../src/storage.js";
import { SupervisorClient } from "../src/supervisor-client.js";
import { GOOGLE_OAUTH_TOKEN_URI, parseAndValidateServiceAccount } from "../src/validation.js";

interface MockGcsSession {
  bucket: string;
  objectName: string;
  expectedMd5?: string;
  storageClass?: string;
  chunks: Buffer[];
  canceled: boolean;
  finalized: boolean;
  totalBytesReceived: number;
}

describe("GCS auth, resumable uploads, and BackupOrchestrator", () => {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
    publicKeyEncoding: { type: "spki", format: "pem" },
  });

  const saEmail = "ha-gcs-backup@test-project.iam.gserviceaccount.com";
  const saJson = JSON.stringify({
    type: "service_account",
    project_id: "test-project",
    private_key_id: "test-kid",
    private_key: privateKey,
    client_email: saEmail,
    token_uri: GOOGLE_OAUTH_TOKEN_URI,
  });

  let oauthServer: http.Server;
  let oauthUrl = "";
  let gcsServer: http.Server;
  let gcsUrl = "";
  let supervisorServer: http.Server;
  let supervisorUrl = "";

  const gcsSessions = new Map<string, MockGcsSession>();
  const finalizedObjects = new Map<string, Buffer>();
  let failFirstChunkPutOnce = false;
  let partialAcceptFirstChunkOnce = false;
  let statusQueriesCount = 0;
  let receivedChunkPutRanges: string[] = [];

  // Supervisor mock state
  let nextCreateProtected = true;
  let nextBackupPayload = Buffer.alloc(0);
  let backupSeq = 0;
  const supervisorBackups = new Map<
    string,
    { slug: string; name: string; date: string; protected: boolean; payload: Buffer }
  >();
  const deletedSupervisorSlugs: string[] = [];
  const notifications: Array<{ title: string; message: string }> = [];
  const publishedStates = new Map<
    string,
    { state: string; attributes: Record<string, unknown> }
  >();

  before(async () => {
    // 1. Mock Google OAuth2 Token Server (verifies RS256 JWT signature!)
    oauthServer = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        const params = new URLSearchParams(Buffer.concat(chunks).toString("utf8"));
        const assertion = params.get("assertion") ?? "";
        const parts = assertion.split(".");
        if (parts.length !== 3) {
          res.writeHead(400, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "invalid_grant" }));
          return;
        }
        const [hdr, pay, sig] = parts as [string, string, string];
        const validSig = crypto.verify(
          "RSA-SHA256",
          Buffer.from(`${hdr}.${pay}`, "utf8"),
          publicKey,
          Buffer.from(sig, "base64url"),
        );
        const claims = JSON.parse(
          Buffer.from(pay, "base64url").toString("utf8"),
        ) as Record<string, unknown>;
        if (
          !validSig ||
          claims.iss !== saEmail ||
          claims.scope !== GCS_WRITE_SCOPE ||
          claims.aud !== GOOGLE_OAUTH_TOKEN_URI
        ) {
          res.writeHead(401, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "invalid_signature" }));
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ access_token: "mock-gcs-token-xyz", expires_in: 3600 }));
      });
    });

    // 2. Mock GCS Resumable Upload Server (enforces 308 Resume Incomplete, ifGenerationMatch=0, md5Hash, DELETE -> 499)
    gcsServer = http.createServer((req, res) => {
      const url = new URL(req.url ?? "/", gcsUrl);

      // Initiate resumable upload
      if (req.method === "POST" && url.pathname.startsWith("/upload/storage/v1/b/")) {
        if (req.headers.authorization !== "Bearer mock-gcs-token-xyz") {
          res.writeHead(401, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: { message: "Unauthorized" } }));
          return;
        }
        const bucket = decodeURIComponent(url.pathname.split("/")[5] ?? "");
        const objectName = url.searchParams.get("name") ?? "";
        const ifGen = url.searchParams.get("ifGenerationMatch");
        if (ifGen !== "0") {
          res.writeHead(400, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: { message: "Missing ifGenerationMatch=0" } }));
          return;
        }
        if (bucket === "forbidden-bucket") {
          res.writeHead(403, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              error: { message: "storage.objects.create access denied" },
            }),
          );
          return;
        }
        if (finalizedObjects.has(`${bucket}/${objectName}`)) {
          res.writeHead(412, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: { message: "Precondition Failed" } }));
          return;
        }

        const chunks: Buffer[] = [];
        req.on("data", (c: Buffer) => chunks.push(c));
        req.on("end", () => {
          const meta = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}") as {
            md5Hash?: string;
            storageClass?: string;
          };
          const sessionId = crypto.randomUUID();
          gcsSessions.set(sessionId, {
            bucket,
            objectName,
            expectedMd5: meta.md5Hash,
            storageClass: meta.storageClass,
            chunks: [],
            canceled: false,
            finalized: false,
            totalBytesReceived: 0,
          });
          res.writeHead(200, {
            Location: `${gcsUrl}/upload-session/${sessionId}`,
          });
          res.end();
        });
        return;
      }

      // Cancel resumable session
      if (req.method === "DELETE" && url.pathname.startsWith("/upload-session/")) {
        const sessionId = url.pathname.slice("/upload-session/".length);
        const session = gcsSessions.get(sessionId);
        if (session) {
          session.canceled = true;
        }
        res.writeHead(499);
        res.end();
        return;
      }

      // PUT resumable chunk or status query (bytes */total)
      if (req.method === "PUT" && url.pathname.startsWith("/upload-session/")) {
        const sessionId = url.pathname.slice("/upload-session/".length);
        const session = gcsSessions.get(sessionId);
        if (!session || session.canceled || session.finalized) {
          res.writeHead(410);
          res.end();
          return;
        }

        const rangeHeader = String(req.headers["content-range"] ?? "");
        if (/^bytes \*\/\d+$/.test(rangeHeader)) {
          statusQueriesCount += 1;
          if (session.totalBytesReceived > 0) {
            res.writeHead(308, {
              Range: `bytes=0-${session.totalBytesReceived - 1}`,
            });
          } else {
            res.writeHead(308);
          }
          res.end();
          return;
        }

        const match = /^bytes (\d+)-(\d+)\/(\d+)$/.exec(rangeHeader);
        if (!match) {
          res.writeHead(400);
          res.end("Bad Content-Range");
          return;
        }
        const start = Number(match[1]);
        const end = Number(match[2]);
        const total = Number(match[3]);

        const bodyChunks: Buffer[] = [];
        req.on("data", (c: Buffer) => bodyChunks.push(c));
        req.on("end", () => {
          if (failFirstChunkPutOnce) {
            failFirstChunkPutOnce = false;
            res.writeHead(503, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: { message: "Transient GCS backend error" } }));
            return;
          }

          receivedChunkPutRanges.push(rangeHeader);
          const chunk = Buffer.concat(bodyChunks);
          assert.equal(start, session.totalBytesReceived);
          assert.equal(chunk.length, end - start + 1);

          if (partialAcceptFirstChunkOnce && chunk.length > 256 * 1024) {
            partialAcceptFirstChunkOnce = false;
            const committed = chunk.subarray(0, 256 * 1024);
            session.chunks.push(committed);
            session.totalBytesReceived += committed.length;
            res.writeHead(308, {
              Range: `bytes=0-${session.totalBytesReceived - 1}`,
            });
            res.end();
            return;
          }

          session.chunks.push(chunk);
          session.totalBytesReceived += chunk.length;

          if (session.totalBytesReceived < total) {
            res.writeHead(308, {
              Range: `bytes=0-${session.totalBytesReceived - 1}`,
            });
            res.end();
            return;
          }

          const fullObj = Buffer.concat(session.chunks);
          const actualMd5 = crypto.createHash("md5").update(fullObj).digest("base64");
          if (session.expectedMd5 && actualMd5 !== session.expectedMd5) {
            res.writeHead(400, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: { message: "MD5 mismatch" } }));
            return;
          }
          session.finalized = true;
          finalizedObjects.set(`${session.bucket}/${session.objectName}`, fullObj);
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              name: session.objectName,
              bucket: session.bucket,
              generation: "1700000000001",
              size: String(fullObj.length),
              md5Hash: actualMd5,
              storageClass: session.storageClass ?? "ARCHIVE",
            }),
          );
        });
        return;
      }

      res.writeHead(404);
      res.end();
    });

    // 3. Mock Home Assistant Supervisor API
    supervisorServer = http.createServer((req, res) => {
      if (req.headers.authorization !== "Bearer test-supervisor-token") {
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ result: "error", message: "Unauthorized" }));
        return;
      }
      const url = new URL(req.url ?? "/", supervisorUrl);

      if (req.method === "POST" && url.pathname === "/backups/new/full") {
        const chunks: Buffer[] = [];
        req.on("data", (c: Buffer) => chunks.push(c));
        req.on("end", () => {
          const body = JSON.parse(Buffer.concat(chunks).toString("utf8")) as {
            name: string;
            password?: string;
            homeassistant_exclude_database?: boolean;
          };
          assert.ok(body.password && body.password.length >= 12);
          backupSeq += 1;
          const slug = `snap000${backupSeq}`;
          supervisorBackups.set(slug, {
            slug,
            name: body.name,
            date: new Date().toISOString(),
            protected: nextCreateProtected,
            payload: nextBackupPayload,
          });
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ result: "ok", data: { slug } }));
        });
        return;
      }

      const infoMatch = /^\/backups\/([^/]+)\/info$/.exec(url.pathname);
      if (req.method === "GET" && infoMatch) {
        const b = supervisorBackups.get(infoMatch[1]!);
        if (!b) {
          res.writeHead(404, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ result: "error", message: "Not found" }));
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            result: "ok",
            data: {
              slug: b.slug,
              name: b.name,
              date: b.date,
              protected: b.protected,
              size: b.payload.length,
              compressed: true,
            },
          }),
        );
        return;
      }

      const dlMatch = /^\/backups\/([^/]+)\/download$/.exec(url.pathname);
      if (req.method === "GET" && dlMatch) {
        const b = supervisorBackups.get(dlMatch[1]!);
        if (!b) {
          res.writeHead(404);
          res.end("Not found");
          return;
        }
        res.writeHead(200, { "Content-Type": "application/x-tar" });
        res.end(b.payload);
        return;
      }

      if (req.method === "GET" && url.pathname === "/backups") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            result: "ok",
            data: {
              backups: [...supervisorBackups.values()].map((b) => ({
                slug: b.slug,
                name: b.name,
                date: b.date,
                protected: b.protected,
                size: b.payload.length,
              })),
            },
          }),
        );
        return;
      }

      const delMatch = /^\/backups\/([^/]+)$/.exec(url.pathname);
      if (req.method === "DELETE" && delMatch) {
        const slug = delMatch[1]!;
        supervisorBackups.delete(slug);
        deletedSupervisorSlugs.push(slug);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ result: "ok" }));
        return;
      }

      if (
        req.method === "POST" &&
        url.pathname === "/core/api/services/persistent_notification/create"
      ) {
        const chunks: Buffer[] = [];
        req.on("data", (c: Buffer) => chunks.push(c));
        req.on("end", () => {
          const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8")) as {
            title: string;
            message: string;
          };
          notifications.push(parsed);
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end("[]");
        });
        return;
      }

      const stateMatch = /^\/core\/api\/states\/([^/]+)$/.exec(url.pathname);
      if (req.method === "POST" && stateMatch) {
        const entityId = decodeURIComponent(stateMatch[1]!);
        const chunks: Buffer[] = [];
        req.on("data", (c: Buffer) => chunks.push(c));
        req.on("end", () => {
          const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8")) as {
            state: string;
            attributes: Record<string, unknown>;
          };
          publishedStates.set(entityId, parsed);
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ entity_id: entityId, ...parsed }));
        });
        return;
      }

      res.writeHead(404);
      res.end();
    });

    await new Promise<void>((r) => oauthServer.listen(0, "127.0.0.1", r));
    await new Promise<void>((r) => gcsServer.listen(0, "127.0.0.1", r));
    await new Promise<void>((r) => supervisorServer.listen(0, "127.0.0.1", r));

    const oAddr = oauthServer.address() as { port: number };
    const gAddr = gcsServer.address() as { port: number };
    const sAddr = supervisorServer.address() as { port: number };
    oauthUrl = `http://127.0.0.1:${oAddr.port}/token`;
    gcsUrl = `http://127.0.0.1:${gAddr.port}`;
    supervisorUrl = `http://127.0.0.1:${sAddr.port}`;
  });

  after(async () => {
    await Promise.all([
      new Promise<void>((r) => oauthServer.close(() => r())),
      new Promise<void>((r) => gcsServer.close(() => r())),
      new Promise<void>((r) => supervisorServer.close(() => r())),
    ]);
  });

  it("verifies write-only bucket access via resumable initiate + DELETE cancel (zero objects created)", async () => {
    const tokenProvider = new GcsTokenProvider({ tokenEndpointOverride: oauthUrl });
    const gcsClient = new GcsClient({ apiBaseUrlOverride: gcsUrl });
    const sa = parseAndValidateServiceAccount(saJson);
    const token = await tokenProvider.getAccessToken(sa);

    const beforeCount = finalizedObjects.size;
    await gcsClient.verifyWriteAccess({
      bucketName: "test-ha-backups",
      objectPrefix: "ha/",
      token,
      serviceAccountEmail: sa.client_email,
    });
    assert.equal(finalizedObjects.size, beforeCount);
    const probeSession = [...gcsSessions.values()].find((s) =>
      s.objectName.includes(".ha-gcs-backup-probe-"),
    );
    assert.ok(probeSession);
    assert.equal(probeSession.canceled, true);
    assert.equal(probeSession.finalized, false);

    // 403 maps to actionable IAM message
    await assert.rejects(
      () =>
        gcsClient.verifyWriteAccess({
          bucketName: "forbidden-bucket",
          objectPrefix: "",
          token,
          serviceAccountEmail: sa.client_email,
        }),
      /roles\/storage\.objectCreator/,
    );
  });

  it("runs multi-chunk (>8 MiB) streaming backup with 308 Resume Incomplete, transient retry, and scoped local retention pruning", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "ha-gcs-orch-"));
    try {
      const store = new StorageStore(tmpDir);
      await store.init();
      await store.saveConfig({
        bucketName: "test-ha-backups",
        objectPrefix: "home-assistant/",
        storageClass: "ARCHIVE",
        serviceAccountJson: saJson,
        backupPassword: "my-very-strong-password-456",
        excludeDatabase: true,
        localRetentionCount: 1,
        schedule: "manual",
      });

      // Seed an unrelated manual backup in Supervisor that MUST NEVER be deleted
      supervisorBackups.set("user_manual_backup_01", {
        slug: "user_manual_backup_01",
        name: "User Manual Backup",
        date: new Date().toISOString(),
        protected: true,
        payload: Buffer.from("unrelated-user-backup"),
      });

      const supervisor = new SupervisorClient({
        baseUrl: supervisorUrl,
        token: "test-supervisor-token",
      });
      const tokenProvider = new GcsTokenProvider({ tokenEndpointOverride: oauthUrl });
      const gcsClient = new GcsClient({
        apiBaseUrlOverride: gcsUrl,
        retryBaseDelayMs: 10,
      });
      const orchestrator = new BackupOrchestrator(
        store,
        supervisor,
        tokenProvider,
        gcsClient,
        new Logger("error"),
      );

      // Run 1: > 8 MiB payload to exercise true 8 MiB multi-chunk streaming + transient 503 retry + status query
      nextCreateProtected = true;
      nextBackupPayload = crypto.randomBytes(8 * 1024 * 1024 + 123_456);
      failFirstChunkPutOnce = true;
      statusQueriesCount = 0;
      receivedChunkPutRanges = [];

      orchestrator.startBackup({ trigger: "manual", note: "Added Zooz ZSE44 sensors" });
      await orchestrator.waitForIdle();

      const active1 = orchestrator.getActiveJob();
      assert.equal(active1?.phase, "done");
      assert.equal(statusQueriesCount, 1);
      assert.deepEqual(receivedChunkPutRanges, [
        `bytes 0-${8 * 1024 * 1024 - 1}/${nextBackupPayload.length}`,
        `bytes ${8 * 1024 * 1024}-${nextBackupPayload.length - 1}/${nextBackupPayload.length}`,
      ]);

      const history1 = store.getHistory();
      assert.equal(history1.length, 1);
      const r1 = history1[0]!;
      assert.equal(r1.status, "verified");
      assert.equal(r1.localDeleted, false);
      assert.equal(r1.sizeBytes, nextBackupPayload.length);
      const storedBytes = finalizedObjects.get(`test-ha-backups/${r1.objectName}`);
      assert.ok(storedBytes);
      assert.equal(Buffer.compare(storedBytes, nextBackupPayload), 0);

      // Run 2: smaller payload; localRetentionCount=1 should prune r1.slug ONLY and keep r2 + user_manual_backup_01
      nextBackupPayload = crypto.randomBytes(64 * 1024);
      deletedSupervisorSlugs.length = 0;

      orchestrator.startBackup({ trigger: "manual", note: "Second config snapshot" });
      await orchestrator.waitForIdle();

      const history2 = store.getHistory();
      assert.equal(history2.length, 2);
      assert.equal(history2[0]!.status, "verified");
      assert.equal(history2[0]!.localDeleted, false);
      assert.equal(history2[1]!.localDeleted, true);
      assert.deepEqual(deletedSupervisorSlugs, [r1.slug]);
      assert.equal(supervisorBackups.has("user_manual_backup_01"), true);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it("refuses to upload an unencrypted backup (protected: false) and notifies on scheduled failure", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "ha-gcs-unenc-"));
    try {
      const store = new StorageStore(tmpDir);
      await store.init();
      await store.saveConfig({
        bucketName: "test-ha-backups",
        objectPrefix: "home-assistant/",
        storageClass: "DEFAULT",
        serviceAccountJson: saJson,
        backupPassword: "my-very-strong-password-456",
        excludeDatabase: true,
        localRetentionCount: 1,
        schedule: "weekly",
      });

      const supervisor = new SupervisorClient({
        baseUrl: supervisorUrl,
        token: "test-supervisor-token",
      });
      const tokenProvider = new GcsTokenProvider({ tokenEndpointOverride: oauthUrl });
      const gcsClient = new GcsClient({ apiBaseUrlOverride: gcsUrl });
      const orchestrator = new BackupOrchestrator(
        store,
        supervisor,
        tokenProvider,
        gcsClient,
        new Logger("error"),
      );

      const finalizedBefore = finalizedObjects.size;
      notifications.length = 0;
      nextCreateProtected = false;
      nextBackupPayload = Buffer.from("should-never-be-uploaded");

      orchestrator.startBackup({ trigger: "scheduled", note: "Scheduled safety snapshot" });
      await orchestrator.waitForIdle();

      assert.equal(finalizedObjects.size, finalizedBefore);
      const latest = store.getHistory()[0]!;
      assert.equal(latest.status, "failed");
      assert.equal(latest.localDeleted, true);
      assert.match(latest.error ?? "", /NOT encrypted/i);
      assert.equal(notifications.length, 1);
      assert.match(notifications[0]!.title, /Failed/i);
    } finally {
      nextCreateProtected = true;
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it("handles exact chunk-multiple sizes, partial 308 Range acceptance, and localRetentionCount=0 / -1", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "ha-gcs-edge-"));
    try {
      const store = new StorageStore(tmpDir);
      await store.init();
      await store.saveConfig({
        bucketName: "test-ha-backups",
        objectPrefix: "edge/",
        storageClass: "DEFAULT",
        serviceAccountJson: saJson,
        backupPassword: "my-very-strong-password-456",
        excludeDatabase: true,
        localRetentionCount: 0,
        schedule: "manual",
      });

      const supervisor = new SupervisorClient({
        baseUrl: supervisorUrl,
        token: "test-supervisor-token",
      });
      const tokenProvider = new GcsTokenProvider({ tokenEndpointOverride: oauthUrl });
      const gcsClient = new GcsClient({
        apiBaseUrlOverride: gcsUrl,
        chunkSizeBytes: 512 * 1024, // 512 KiB (2 * 256 KiB)
        retryBaseDelayMs: 10,
      });
      const orchestrator = new BackupOrchestrator(
        store,
        supervisor,
        tokenProvider,
        gcsClient,
        new Logger("error"),
      );

      // Exact 2x chunk multiple (1 MiB) with partial 308 acceptance on chunk 1
      nextCreateProtected = true;
      nextBackupPayload = crypto.randomBytes(1024 * 1024);
      partialAcceptFirstChunkOnce = true;
      receivedChunkPutRanges = [];
      deletedSupervisorSlugs.length = 0;

      orchestrator.startBackup({ trigger: "manual", note: "Exact multiple + partial 308" });
      await orchestrator.waitForIdle();

      const r0 = store.getHistory()[0]!;
      assert.equal(r0.status, "verified");
      assert.equal(r0.localDeleted, true); // localRetentionCount = 0 deletes immediately after GCS verify
      assert.deepEqual(deletedSupervisorSlugs, [r0.slug]);
      assert.deepEqual(receivedChunkPutRanges, [
        `bytes 0-${512 * 1024 - 1}/${1024 * 1024}`,
        `bytes ${256 * 1024}-${512 * 1024 - 1}/${1024 * 1024}`,
        `bytes ${512 * 1024}-${1024 * 1024 - 1}/${1024 * 1024}`,
      ]);
      const stored = finalizedObjects.get(`test-ha-backups/${r0.objectName}`);
      assert.ok(stored);
      assert.equal(Buffer.compare(stored, nextBackupPayload), 0);

      // Now switch to localRetentionCount = -1 (never delete) and upload exact 1x chunk size (512 KiB)
      await store.saveConfig({
        bucketName: "test-ha-backups",
        objectPrefix: "edge/",
        storageClass: "DEFAULT",
        localRetentionCount: -1,
        schedule: "manual",
      });
      nextBackupPayload = crypto.randomBytes(512 * 1024);
      receivedChunkPutRanges = [];
      deletedSupervisorSlugs.length = 0;

      orchestrator.startBackup({ trigger: "manual", note: "Unlimited retention" });
      await orchestrator.waitForIdle();

      const r1 = store.getHistory()[0]!;
      assert.equal(r1.status, "verified");
      assert.equal(r1.localDeleted, false);
      assert.deepEqual(deletedSupervisorSlugs, []);
      assert.deepEqual(receivedChunkPutRanges, [
        `bytes 0-${512 * 1024 - 1}/${512 * 1024}`,
      ]);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it("publishes Visual-UI dashboard entities to Home Assistant across setup, verified snapshot, and failure", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "ha-gcs-tele-"));
    try {
      publishedStates.clear();
      const store = new StorageStore(tmpDir);
      await store.init();
      const supervisor = new SupervisorClient({
        baseUrl: supervisorUrl,
        token: "test-supervisor-token",
      });
      const tokenProvider = new GcsTokenProvider({ tokenEndpointOverride: oauthUrl });
      const gcsClient = new GcsClient({ apiBaseUrlOverride: gcsUrl });
      const logger = new Logger("error");
      const orchestrator = new BackupOrchestrator(
        store,
        supervisor,
        tokenProvider,
        gcsClient,
        logger,
      );
      const telemetry = new HomeAssistantTelemetryPublisher(
        store,
        orchestrator,
        supervisor,
        logger,
        "1.0.2",
        60_000,
        0,
      );
      orchestrator.onTelemetryChange = (immediate) => telemetry.notifyChange(immediate);

      // 1. Unconfigured initial state
      await telemetry.publishNow();
      assert.equal(publishedStates.get(GCS_BACKUP_STATUS_ENTITY)?.state, "Setup Required");
      assert.equal(publishedStates.get(GCS_BACKUP_LAST_SNAPSHOT_ENTITY)?.state, "unknown");
      assert.equal(publishedStates.get(GCS_BACKUP_PROBLEM_ENTITY)?.state, "on");

      // 2. Save valid config -> Ready
      await store.saveConfig({
        bucketName: "test-ha-backups",
        objectPrefix: "ha/",
        storageClass: "ARCHIVE",
        serviceAccountJson: saJson,
        backupPassword: "my-very-strong-password-456",
        excludeDatabase: true,
        localRetentionCount: 1,
        schedule: "manual",
      });
      await telemetry.publishNow();
      assert.equal(publishedStates.get(GCS_BACKUP_STATUS_ENTITY)?.state, "Ready · 0 snapshots");
      assert.equal(publishedStates.get(GCS_BACKUP_PROBLEM_ENTITY)?.state, "off");

      // 3. Successful verified snapshot
      nextCreateProtected = true;
      nextBackupPayload = crypto.randomBytes(64 * 1024);
      orchestrator.startBackup({ trigger: "manual", note: "Added dashboard tiles" });
      await orchestrator.waitForIdle();
      await telemetry.publishNow();

      assert.equal(publishedStates.get(GCS_BACKUP_STATUS_ENTITY)?.state, "Verified · 1 snapshot");
      assert.equal(
        publishedStates.get(GCS_BACKUP_STATUS_ENTITY)?.attributes.last_snapshot_note,
        "Added dashboard tiles",
      );
      assert.equal(
        publishedStates.get(GCS_BACKUP_LAST_SNAPSHOT_ENTITY)?.attributes.device_class,
        "timestamp",
      );
      assert.notEqual(
        publishedStates.get(GCS_BACKUP_LAST_SNAPSHOT_ENTITY)?.state,
        "unknown",
      );
      assert.equal(publishedStates.get(GCS_BACKUP_PROBLEM_ENTITY)?.state, "off");

      // 4. Failed snapshot flips status to Failed and problem to on
      nextCreateProtected = false;
      orchestrator.startBackup({ trigger: "manual", note: "Should fail" });
      await orchestrator.waitForIdle();
      await telemetry.publishNow();

      assert.equal(publishedStates.get(GCS_BACKUP_STATUS_ENTITY)?.state, "Failed");
      assert.equal(publishedStates.get(GCS_BACKUP_PROBLEM_ENTITY)?.state, "on");
    } finally {
      nextCreateProtected = true;
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });
});
