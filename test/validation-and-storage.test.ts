import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { StorageStore } from "../src/storage.js";
import {
  GOOGLE_OAUTH_TOKEN_URI,
  ValidationError,
  buildGcsObjectName,
  normalizeBucketName,
  normalizeObjectPrefix,
  parseAndValidateServiceAccount,
  validateBackupPassword,
} from "../src/validation.js";

function makeValidServiceAccountJson(overrides: Record<string, unknown> = {}): string {
  const { privateKey } = crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
    publicKeyEncoding: { type: "spki", format: "pem" },
  });
  return JSON.stringify({
    type: "service_account",
    project_id: "my-gcp-project",
    private_key_id: "key-123",
    private_key: privateKey,
    client_email: "ha-gcs-backup@my-gcp-project.iam.gserviceaccount.com",
    token_uri: GOOGLE_OAUTH_TOKEN_URI,
    ...overrides,
  });
}

describe("validation", () => {
  it("normalizes valid GCS bucket names and rejects invalid ones", () => {
    assert.equal(normalizeBucketName("gs://my-proj-ha-backups/"), "my-proj-ha-backups");
    assert.equal(normalizeBucketName("  ha_backup.bucket-1  "), "ha_backup.bucket-1");

    assert.throws(() => normalizeBucketName("My-Upper-Bucket"), ValidationError);
    assert.throws(() => normalizeBucketName("192.168.1.10"), ValidationError);
    assert.throws(() => normalizeBucketName("bad..bucket"), ValidationError);
    assert.throws(() => normalizeBucketName("ab"), ValidationError);
  });

  it("normalizes object prefixes and blocks path traversal", () => {
    assert.equal(normalizeObjectPrefix(""), "");
    assert.equal(normalizeObjectPrefix("///home-assistant//pi"), "home-assistant/pi/");
    assert.equal(normalizeObjectPrefix("ha-snapshots/"), "ha-snapshots/");

    assert.throws(() => normalizeObjectPrefix("../escape"), ValidationError);
    assert.throws(() => normalizeObjectPrefix("foo\\bar"), ValidationError);
  });

  it("validates RSA service account JSON and blocks SSRF token_uri", () => {
    const valid = parseAndValidateServiceAccount(makeValidServiceAccountJson());
    assert.equal(valid.client_email, "ha-gcs-backup@my-gcp-project.iam.gserviceaccount.com");
    assert.equal(valid.token_uri, GOOGLE_OAUTH_TOKEN_URI);

    // Reject untrusted token_uri (SSRF defense)
    assert.throws(
      () =>
        parseAndValidateServiceAccount(
          makeValidServiceAccountJson({ token_uri: "https://evil.example/token" }),
        ),
      /untrusted token endpoint/i,
    );

    // Reject non-RSA EC key
    const ec = crypto.generateKeyPairSync("ec", {
      namedCurve: "prime256v1",
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
      publicKeyEncoding: { type: "spki", format: "pem" },
    });
    assert.throws(
      () =>
        parseAndValidateServiceAccount(
          makeValidServiceAccountJson({ private_key: ec.privateKey }),
        ),
      /RSA private key/i,
    );

    // Reject corrupted PEM
    assert.throws(
      () =>
        parseAndValidateServiceAccount(
          makeValidServiceAccountJson({
            private_key: "-----BEGIN PRIVATE KEY-----\nnot-valid\n-----END PRIVATE KEY-----",
          }),
        ),
      ValidationError,
    );
  });

  it("enforces minimum 12-character backup password", () => {
    assert.throws(() => validateBackupPassword("short"), ValidationError);
    assert.throws(() => validateBackupPassword("12345678901"), ValidationError);
    assert.equal(validateBackupPassword("correct-horse-battery"), "correct-horse-battery");
  });

  it("builds safe deterministic GCS object names", () => {
    const name = buildGcsObjectName({
      objectPrefix: "home-assistant/",
      slug: "ab12cd34",
      note: "Added Zooz ZSE44 & Alarmo!",
      now: new Date("2027-01-01T16:30:45.123Z"),
    });
    assert.equal(
      name,
      "home-assistant/ha-snapshot-2027-01-01T16-30-45Z-ab12cd34-added-zooz-zse44-alarmo.tar",
    );
  });
});

describe("StorageStore", () => {
  it("persists config atomically with 0600 permissions, masks secrets, and preserves secrets on partial updates", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "ha-gcs-store-"));
    try {
      const store = new StorageStore(tmpDir);
      await store.init();
      assert.equal(store.getPublicConfig().configured, false);

      const saJson = makeValidServiceAccountJson();
      await store.saveConfig({
        bucketName: "gs://my-gcp-project-ha-backups/",
        objectPrefix: "ha",
        storageClass: "ARCHIVE",
        serviceAccountJson: saJson,
        backupPassword: "super-strong-backup-password-123",
        excludeDatabase: true,
        localRetentionCount: 1,
        schedule: "manual",
      });

      const cfgStat = await fs.stat(path.join(tmpDir, "config.json"));
      assert.equal(cfgStat.mode & 0o777, 0o600);

      const pub = store.getPublicConfig();
      assert.equal(pub.configured, true);
      assert.equal(pub.bucketName, "my-gcp-project-ha-backups");
      assert.equal(pub.objectPrefix, "ha/");
      assert.equal(pub.storageClass, "ARCHIVE");
      assert.equal(pub.hasServiceAccount, true);
      assert.equal(pub.hasBackupPassword, true);
      assert.equal("serviceAccountJson" in pub, false);
      assert.equal("backupPassword" in pub, false);

      // Update schedule & retention without re-entering secrets
      await store.saveConfig({
        bucketName: "my-gcp-project-ha-backups",
        objectPrefix: "ha/",
        storageClass: "COLDLINE",
        serviceAccountJson: "",
        backupPassword: "",
        excludeDatabase: false,
        localRetentionCount: 2,
        schedule: "monthly",
      });

      const reloaded = new StorageStore(tmpDir);
      await reloaded.init();
      const loadedCfg = reloaded.getConfig();
      assert.ok(loadedCfg);
      assert.equal(loadedCfg.backupPassword, "super-strong-backup-password-123");
      assert.equal(
        loadedCfg.serviceAccountEmail,
        "ha-gcs-backup@my-gcp-project.iam.gserviceaccount.com",
      );
      assert.equal(loadedCfg.storageClass, "COLDLINE");
      assert.equal(loadedCfg.localRetentionCount, 2);
      assert.equal(loadedCfg.schedule, "monthly");
      assert.equal(loadedCfg.excludeDatabase, false);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it("backs up corrupt config.json before falling back cleanly", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "ha-gcs-corrupt-"));
    try {
      await fs.writeFile(path.join(tmpDir, "config.json"), "{not-valid-json", {
        mode: 0o644,
      });
      const store = new StorageStore(tmpDir);
      await store.init();
      assert.equal(store.getPublicConfig().configured, false);

      const files = await fs.readdir(tmpDir);
      const corruptBackup = files.find((f) => f.startsWith("config.json.corrupt-"));
      assert.ok(corruptBackup, "Expected corrupt config backup file to be preserved");
      const st = await fs.stat(path.join(tmpDir, corruptBackup));
      assert.equal(st.mode & 0o777, 0o600);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });
});
