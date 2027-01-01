import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import type { Logger } from "./logger.js";
import type {
  AddonConfig,
  BackupReceipt,
  ConfigUpdateInput,
  PublicConfig,
} from "./types.js";
import {
  ValidationError,
  normalizeBucketName,
  normalizeObjectPrefix,
  parseAndValidateServiceAccount,
  validateBackupPassword,
  validateLocalRetentionCount,
  validateSchedule,
  validateStorageClass,
} from "./validation.js";

const MAX_HISTORY_ENTRIES = 100;

export class StorageStore {
  private readonly configPath: string;
  private readonly historyPath: string;
  private config: AddonConfig | null = null;
  private history: BackupReceipt[] = [];
  private writeChain: Promise<void> = Promise.resolve();

  constructor(
    private readonly dataDir: string,
    private readonly logger?: Logger,
  ) {
    this.configPath = path.join(dataDir, "config.json");
    this.historyPath = path.join(dataDir, "history.json");
  }

  async init(): Promise<void> {
    await fs.mkdir(this.dataDir, { recursive: true, mode: 0o700 });
    try {
      await fs.chmod(this.dataDir, 0o700);
    } catch {
      // Best-effort on filesystems that restrict chmod
    }
    await this.enforceFileMode(this.configPath);
    await this.enforceFileMode(this.historyPath);

    this.config = await this.readJsonSafe<AddonConfig | null>(
      this.configPath,
      null,
    );
    const loadedHistory = await this.readJsonSafe<unknown>(
      this.historyPath,
      [],
    );
    this.history = Array.isArray(loadedHistory)
      ? (loadedHistory as BackupReceipt[]).slice(0, MAX_HISTORY_ENTRIES)
      : [];
  }

  getConfig(): AddonConfig | null {
    return this.config ? { ...this.config } : null;
  }

  getPublicConfig(): PublicConfig {
    const cfg = this.config;
    if (!cfg) {
      return {
        configured: false,
        hasServiceAccount: false,
        serviceAccountEmail: "",
        projectId: "",
        hasBackupPassword: false,
        bucketName: "",
        objectPrefix: "home-assistant/",
        storageClass: "DEFAULT",
        excludeDatabase: true,
        localRetentionCount: 1,
        schedule: "manual",
      };
    }

    const hasServiceAccount = Boolean(
      cfg.serviceAccountJson && cfg.serviceAccountEmail,
    );
    const hasBackupPassword = Boolean(cfg.backupPassword);
    const configured = Boolean(
      cfg.bucketName && hasServiceAccount && hasBackupPassword,
    );

    return {
      configured,
      hasServiceAccount,
      serviceAccountEmail: cfg.serviceAccountEmail,
      projectId: cfg.projectId,
      hasBackupPassword,
      bucketName: cfg.bucketName,
      objectPrefix: cfg.objectPrefix,
      storageClass: cfg.storageClass,
      excludeDatabase: cfg.excludeDatabase,
      localRetentionCount: cfg.localRetentionCount,
      schedule: cfg.schedule,
      lastVerifiedAt: cfg.lastVerifiedAt,
    };
  }

  async saveConfig(input: ConfigUpdateInput): Promise<AddonConfig> {
    return this.enqueueWrite(async () => {
      const existing = this.config;

      const bucketName = normalizeBucketName(input.bucketName);
      const objectPrefix = normalizeObjectPrefix(input.objectPrefix ?? "");
      const storageClass = validateStorageClass(input.storageClass);
      const excludeDatabase =
        typeof input.excludeDatabase === "boolean"
          ? input.excludeDatabase
          : existing?.excludeDatabase ?? true;
      const localRetentionCount = validateLocalRetentionCount(
        input.localRetentionCount ?? existing?.localRetentionCount ?? 1,
      );
      const schedule = validateSchedule(
        input.schedule ?? existing?.schedule ?? "manual",
      );

      const rawSa =
        typeof input.serviceAccountJson === "string"
          ? input.serviceAccountJson.trim()
          : "";
      let serviceAccountJson: string;
      let serviceAccountEmail: string;
      let projectId: string;
      let credentialsChanged = false;

      if (rawSa.length > 0) {
        const parsed = parseAndValidateServiceAccount(rawSa);
        serviceAccountJson = JSON.stringify(parsed);
        serviceAccountEmail = parsed.client_email;
        projectId = parsed.project_id;
        credentialsChanged =
          existing?.serviceAccountJson !== serviceAccountJson ||
          existing?.bucketName !== bucketName ||
          existing?.objectPrefix !== objectPrefix;
      } else if (existing?.serviceAccountJson) {
        const parsed = parseAndValidateServiceAccount(
          existing.serviceAccountJson,
        );
        serviceAccountJson = existing.serviceAccountJson;
        serviceAccountEmail = parsed.client_email;
        projectId = parsed.project_id;
        credentialsChanged =
          existing.bucketName !== bucketName ||
          existing.objectPrefix !== objectPrefix;
      } else {
        throw new ValidationError("GCP Service Account Key JSON is required.");
      }

      const rawPassword =
        typeof input.backupPassword === "string" ? input.backupPassword : "";
      let backupPassword: string;
      if (rawPassword.length > 0) {
        backupPassword = validateBackupPassword(rawPassword);
      } else if (existing?.backupPassword) {
        backupPassword = validateBackupPassword(existing.backupPassword);
      } else {
        throw new ValidationError(
          "Backup encryption password is required (minimum 12 characters).",
        );
      }

      const nextConfig: AddonConfig = {
        bucketName,
        objectPrefix,
        storageClass,
        serviceAccountJson,
        serviceAccountEmail,
        projectId,
        backupPassword,
        excludeDatabase,
        localRetentionCount,
        schedule,
        lastVerifiedAt: credentialsChanged
          ? undefined
          : existing?.lastVerifiedAt,
      };

      await this.writeJsonAtomic(this.configPath, nextConfig);
      this.config = nextConfig;
      return { ...nextConfig };
    });
  }

  async markVerified(verifiedAtIso: string): Promise<void> {
    return this.enqueueWrite(async () => {
      if (!this.config) {
        return;
      }
      const updated: AddonConfig = {
        ...this.config,
        lastVerifiedAt: verifiedAtIso,
      };
      await this.writeJsonAtomic(this.configPath, updated);
      this.config = updated;
    });
  }

  getHistory(): BackupReceipt[] {
    return this.history.map((r) => ({ ...r }));
  }

  async prependReceipt(receipt: BackupReceipt): Promise<void> {
    return this.enqueueWrite(async () => {
      this.history = [receipt, ...this.history].slice(0, MAX_HISTORY_ENTRIES);
      await this.writeJsonAtomic(this.historyPath, this.history);
    });
  }

  async markSlugsLocalDeleted(deletedSlugs: Set<string>): Promise<void> {
    if (deletedSlugs.size === 0) {
      return;
    }
    return this.enqueueWrite(async () => {
      let changed = false;
      this.history = this.history.map((entry) => {
        if (deletedSlugs.has(entry.slug) && !entry.localDeleted) {
          changed = true;
          return { ...entry, localDeleted: true };
        }
        return entry;
      });
      if (changed) {
        await this.writeJsonAtomic(this.historyPath, this.history);
      }
    });
  }

  private enqueueWrite<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.writeChain.then(fn, fn);
    this.writeChain = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  private async enforceFileMode(filePath: string): Promise<void> {
    try {
      await fs.chmod(filePath, 0o600);
    } catch {
      // File may not exist yet or filesystem restricts chmod
    }
  }

  private async readJsonSafe<T>(filePath: string, fallback: T): Promise<T> {
    try {
      const text = await fs.readFile(filePath, "utf8");
      return JSON.parse(text) as T;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === "ENOENT") {
        return fallback;
      }
      this.logger?.error("Failed to load persisted state file; backing up corrupt file", {
        file: path.basename(filePath),
        error: err instanceof Error ? err.message : String(err),
      });
      try {
        const corruptBackup = `${filePath}.corrupt-${Date.now()}`;
        await fs.rename(filePath, corruptBackup);
        await this.enforceFileMode(corruptBackup);
      } catch {
        // Best-effort backup of unreadable/corrupt file
      }
      return fallback;
    }
  }

  private async writeJsonAtomic(
    filePath: string,
    value: unknown,
  ): Promise<void> {
    const tmpName = `${filePath}.tmp-${process.pid}-${crypto.randomBytes(6).toString("hex")}`;
    const payload = JSON.stringify(value, null, 2);
    try {
      const handle = await fs.open(tmpName, "w", 0o600);
      try {
        await handle.writeFile(payload, "utf8");
        await handle.sync();
      } finally {
        await handle.close();
      }
      try {
        await fs.chmod(tmpName, 0o600);
      } catch {
        // Best-effort chmod
      }
      await fs.rename(tmpName, filePath);
    } catch (err) {
      await fs.unlink(tmpName).catch(() => undefined);
      throw err;
    }
  }
}
