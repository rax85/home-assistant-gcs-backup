import crypto from "node:crypto";
import type { GcsTokenProvider } from "./gcs-auth.js";
import { GcsHttpError, type GcsClient } from "./gcs-client.js";
import type { Logger } from "./logger.js";
import type { StorageStore } from "./storage.js";
import type { SupervisorClient } from "./supervisor-client.js";
import type {
  ActiveJobStatus,
  BackupReceipt,
  BackupTrigger,
} from "./types.js";
import {
  MIN_BACKUP_PASSWORD_LENGTH,
  ValidationError,
  buildGcsObjectName,
  parseAndValidateServiceAccount,
  sanitizeNote,
} from "./validation.js";

export class ActiveBackupConflictError extends Error {
  constructor(message = "A snapshot backup is already in progress.") {
    super(message);
    this.name = "ActiveBackupConflictError";
  }
}

export interface StartBackupInput {
  trigger: BackupTrigger;
  note?: string;
  excludeDatabase?: boolean;
}

export class BackupOrchestrator {
  private inFlight = false;
  private activeJob: ActiveJobStatus | null = null;
  private currentPromise: Promise<BackupReceipt> | null = null;
  public onTelemetryChange?: (immediate: boolean) => void;

  constructor(
    private readonly store: StorageStore,
    private readonly supervisor: SupervisorClient,
    private readonly tokenProvider: GcsTokenProvider,
    private readonly gcsClient: GcsClient,
    private readonly logger: Logger,
  ) {}

  isRunning(): boolean {
    return this.inFlight;
  }

  getActiveJob(): ActiveJobStatus | null {
    return this.activeJob ? { ...this.activeJob } : null;
  }

  /** Wait for an active job to settle (primarily for tests & graceful shutdown). */
  async waitForIdle(): Promise<void> {
    if (this.currentPromise) {
      await this.currentPromise.catch(() => undefined);
    }
  }

  startBackup(input: StartBackupInput): ActiveJobStatus {
    if (this.inFlight) {
      throw new ActiveBackupConflictError();
    }

    const config = this.store.getConfig();
    if (
      !config ||
      !config.bucketName ||
      !config.serviceAccountJson ||
      !config.backupPassword
    ) {
      throw new ValidationError(
        "GCS backup is not configured yet. Save your bucket, Service Account key, and encryption password first.",
      );
    }
    if (config.backupPassword.length < MIN_BACKUP_PASSWORD_LENGTH) {
      throw new ValidationError(
        `Backup encryption password must be at least ${MIN_BACKUP_PASSWORD_LENGTH} characters.`,
      );
    }

    const note = sanitizeNote(input.note ?? "");
    const excludeDatabase =
      typeof input.excludeDatabase === "boolean"
        ? input.excludeDatabase
        : config.excludeDatabase;

    const jobId = crypto.randomUUID();
    const startedAt = new Date().toISOString();

    this.inFlight = true;
    this.activeJob = {
      jobId,
      trigger: input.trigger,
      note,
      phase: "creating_snapshot",
      message: excludeDatabase
        ? "1/4 Creating encrypted, database-free Home Assistant snapshot..."
        : "1/4 Creating full encrypted Home Assistant snapshot...",
      bytesUploaded: 0,
      totalBytes: 0,
      startedAt,
    };
    this.onTelemetryChange?.(true);

    this.currentPromise = this.runPipeline({
      jobId,
      trigger: input.trigger,
      note,
      excludeDatabase,
      startedAt,
    }).finally(() => {
      this.inFlight = false;
    });

    return { ...this.activeJob };
  }

  private async runPipeline(ctx: {
    jobId: string;
    trigger: BackupTrigger;
    note: string;
    excludeDatabase: boolean;
    startedAt: string;
  }): Promise<BackupReceipt> {
    const config = this.store.getConfig()!;
    let slug = "";
    let backupName = "";
    let objectName = "";
    let gcsUri = "";
    let sizeBytes = 0;
    let md5Base64 = "";
    let sha256Hex = "";
    let gcsGeneration = "";
    let localDeleted = false;

    try {
      const sa = parseAndValidateServiceAccount(config.serviceAccountJson);
      const stamp = ctx.startedAt.slice(0, 16).replace("T", " ");
      backupName = ctx.note
        ? `GCS Snapshot (${stamp}) - ${ctx.note}`
        : `GCS Snapshot (${stamp})`;

      this.logger.info("Starting Home Assistant snapshot creation", {
        jobId: ctx.jobId,
        trigger: ctx.trigger,
        excludeDatabase: ctx.excludeDatabase,
      });

      slug = await this.supervisor.createFullBackup({
        name: backupName,
        password: config.backupPassword,
        excludeDatabase: ctx.excludeDatabase,
      });

      const info = await this.supervisor.getBackupInfo(slug);
      if (info.protected !== true) {
        // Remove the unencrypted local snapshot we just created so plaintext archives do not linger
        try {
          await this.supervisor.deleteBackup(slug);
          localDeleted = true;
        } catch {
          // Best-effort cleanup
        }
        throw new Error(
          `Security check failed: Supervisor backup "${slug}" is NOT encrypted (protected=${String(info.protected)}). Refusing to upload to GCS.`,
        );
      }

      this.updateActiveJob({
        phase: "hashing",
        message: "2/4 Computing MD5 and SHA-256 checksums of encrypted snapshot...",
      }, true);

      const hashes = await this.supervisor.hashBackupStream(slug);
      if (hashes.totalBytes <= 0) {
        throw new Error(
          `Supervisor returned an empty archive (0 bytes) for backup "${slug}".`,
        );
      }
      sizeBytes = hashes.totalBytes;
      md5Base64 = hashes.md5Base64;
      sha256Hex = hashes.sha256Hex;

      objectName = buildGcsObjectName({
        objectPrefix: config.objectPrefix,
        slug,
        note: ctx.note,
        now: new Date(ctx.startedAt),
      });
      gcsUri = `gs://${config.bucketName}/${objectName}`;

      this.updateActiveJob({
        phase: "uploading",
        message: `3/4 Streaming encrypted snapshot to ${gcsUri}...`,
        bytesUploaded: 0,
        totalBytes: sizeBytes,
      }, true);

      const uploadWithTokenRefresh = async () => {
        const token = await this.tokenProvider.getAccessToken(sa);
        try {
          return await this.gcsClient.uploadStreamResumable({
            bucketName: config.bucketName,
            objectName,
            storageClass: config.storageClass,
            totalBytes: sizeBytes,
            md5Base64,
            metadata: {
              haBackupSlug: slug,
              sha256: sha256Hex,
              note: ctx.note,
              excludeDatabase: String(ctx.excludeDatabase),
              trigger: ctx.trigger,
              createdAt: ctx.startedAt,
            },
            token,
            openStream: () => this.supervisor.openBackupDownloadStream(slug),
            onProgress: (bytesUploaded, totalBytes) => {
              const pct = Math.min(
                100,
                Math.round((bytesUploaded / Math.max(1, totalBytes)) * 100),
              );
              this.updateActiveJob({
                phase: "uploading",
                message: `3/4 Streaming encrypted snapshot to GCS (${pct}%)...`,
                bytesUploaded,
                totalBytes,
              }, false);
            },
          });
        } catch (err) {
          if (err instanceof GcsHttpError && err.statusCode === 401) {
            this.tokenProvider.invalidate();
            const freshToken = await this.tokenProvider.getAccessToken(sa);
            return await this.gcsClient.uploadStreamResumable({
              bucketName: config.bucketName,
              objectName,
              storageClass: config.storageClass,
              totalBytes: sizeBytes,
              md5Base64,
              metadata: {
                haBackupSlug: slug,
                sha256: sha256Hex,
                note: ctx.note,
                excludeDatabase: String(ctx.excludeDatabase),
                trigger: ctx.trigger,
                createdAt: ctx.startedAt,
              },
              token: freshToken,
              openStream: () => this.supervisor.openBackupDownloadStream(slug),
              onProgress: (bytesUploaded, totalBytes) => {
                const pct = Math.min(
                  100,
                  Math.round((bytesUploaded / Math.max(1, totalBytes)) * 100),
                );
                this.updateActiveJob({
                  phase: "uploading",
                  message: `3/4 Streaming encrypted snapshot to GCS (${pct}%)...`,
                  bytesUploaded,
                  totalBytes,
                }, false);
              },
            });
          }
          throw err;
        }
      };

      const uploadResult = await uploadWithTokenRefresh();

      if (uploadResult.pass2Sha256Hex !== sha256Hex) {
        throw new Error(
          "Integrity check failed: archive SHA-256 changed between hashing and GCS upload.",
        );
      }
      gcsGeneration = uploadResult.gcsGeneration;

      // Phase 4: Local SD-card retention pruning (ONLY after verified GCS upload!)
      this.updateActiveJob({
        phase: "pruning",
        message: "4/4 Verified in GCS. Applying local SD-card retention policy...",
        bytesUploaded: sizeBytes,
        totalBytes: sizeBytes,
      }, true);

      const prunedSlugs = await this.applyLocalRetention(
        slug,
        config.localRetentionCount,
      );
      localDeleted = prunedSlugs.has(slug);
      await this.store.markSlugsLocalDeleted(prunedSlugs);

      const finishedAt = new Date().toISOString();
      const receipt: BackupReceipt = {
        id: ctx.jobId,
        slug,
        name: backupName,
        note: ctx.note,
        trigger: ctx.trigger,
        excludeDatabase: ctx.excludeDatabase,
        objectName,
        gcsUri,
        sizeBytes,
        md5Base64,
        sha256Hex,
        gcsGeneration,
        status: "verified",
        localDeleted,
        createdByAddon: true,
        startedAt: ctx.startedAt,
        finishedAt,
      };
      await this.store.prependReceipt(receipt);

      this.updateActiveJob({
        phase: "done",
        message: `Verified in GCS (${gcsUri}).`,
        bytesUploaded: sizeBytes,
        totalBytes: sizeBytes,
        finishedAt,
      }, true);

      this.logger.info("Archived and verified Home Assistant snapshot in GCS", {
        jobId: ctx.jobId,
        slug,
        gcsUri,
        sizeBytes,
        prunedLocalCount: prunedSlugs.size,
      });
      return receipt;
    } catch (err) {
      const errorMessage = err instanceof Error ? err.message : String(err);
      const finishedAt = new Date().toISOString();
      this.logger.error("Snapshot backup failed", {
        jobId: ctx.jobId,
        slug,
        error: errorMessage,
      });

      const receipt: BackupReceipt = {
        id: ctx.jobId,
        slug,
        name: backupName,
        note: ctx.note,
        trigger: ctx.trigger,
        excludeDatabase: ctx.excludeDatabase,
        objectName,
        gcsUri,
        sizeBytes,
        md5Base64,
        sha256Hex,
        gcsGeneration,
        status: "failed",
        localDeleted,
        createdByAddon: Boolean(slug),
        startedAt: ctx.startedAt,
        finishedAt,
        error: errorMessage,
      };
      await this.store.prependReceipt(receipt);

      this.updateActiveJob({
        phase: "failed",
        message: `Backup failed: ${errorMessage}`,
        finishedAt,
        error: errorMessage,
      }, true);

      if (ctx.trigger === "scheduled") {
        await this.supervisor.notifyFailure(
          "GCS Archival Snapshot Backup Failed",
          `Scheduled snapshot backup failed: ${errorMessage}`,
        );
      }
      return receipt;
    }
  }

  private async applyLocalRetention(
    currentSlug: string,
    localRetentionCount: number,
  ): Promise<Set<string>> {
    const deleted = new Set<string>();
    if (localRetentionCount < 0) {
      return deleted; // -1 = never delete local backups
    }

    // Collect verified add-on-created slugs, newest first (currentSlug is newest)
    const history = this.store.getHistory();
    const priorAddonSlugs = history
      .filter(
        (entry) =>
          entry.createdByAddon &&
          entry.status === "verified" &&
          !entry.localDeleted &&
          entry.slug &&
          entry.slug !== currentSlug,
      )
      .map((entry) => entry.slug);

    // Also prune stale failed local snapshots created by this add-on once a new verified backup succeeds
    const staleFailedSlugs = history
      .filter(
        (entry) =>
          entry.createdByAddon &&
          entry.status === "failed" &&
          !entry.localDeleted &&
          entry.slug &&
          entry.slug !== currentSlug,
      )
      .map((entry) => entry.slug);

    const orderedAddonSlugs = [currentSlug, ...priorAddonSlugs];
    const slugsToDelete = [
      ...new Set([...orderedAddonSlugs.slice(localRetentionCount), ...staleFailedSlugs]),
    ];
    if (slugsToDelete.length === 0) {
      return deleted;
    }

    let existingLocalSlugs: Set<string>;
    try {
      const backups = await this.supervisor.listBackups();
      existingLocalSlugs = new Set(backups.map((b) => b.slug));
    } catch (err) {
      this.logger.warn("Could not list local backups for retention pruning", {
        error: err instanceof Error ? err.message : String(err),
      });
      return deleted;
    }

    for (const oldSlug of slugsToDelete) {
      if (!existingLocalSlugs.has(oldSlug)) {
        deleted.add(oldSlug);
        continue;
      }
      try {
        await this.supervisor.deleteBackup(oldSlug);
        deleted.add(oldSlug);
      } catch (err) {
        this.logger.warn("Failed to delete expired local add-on backup", {
          slug: oldSlug,
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }
    return deleted;
  }

  private updateActiveJob(
    patch: Partial<ActiveJobStatus>,
    immediateTelemetry = false,
  ): void {
    if (!this.activeJob) {
      return;
    }
    this.activeJob = {
      ...this.activeJob,
      ...patch,
    };
    this.onTelemetryChange?.(immediateTelemetry);
  }
}
