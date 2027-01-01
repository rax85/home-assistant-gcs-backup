import type { BackupOrchestrator } from "./backup-orchestrator.js";
import type { Logger } from "./logger.js";
import { describeSchedule } from "./scheduler.js";
import type { StorageStore } from "./storage.js";
import type { SupervisorClient } from "./supervisor-client.js";
import type { ActiveJobStatus, BackupReceipt, PublicConfig } from "./types.js";

export const GCS_BACKUP_STATUS_ENTITY = "sensor.gcs_backup_status";
export const GCS_BACKUP_LAST_SNAPSHOT_ENTITY = "sensor.gcs_backup_last_snapshot";
export const GCS_BACKUP_PROBLEM_ENTITY = "binary_sensor.gcs_backup_problem";

export interface TelemetrySnapshot {
  statusState: string;
  statusAttributes: Record<string, unknown>;
  lastSnapshotState: string;
  lastSnapshotAttributes: Record<string, unknown>;
  problemState: "on" | "off";
  problemAttributes: Record<string, unknown>;
}

function describeLocalRetention(count: number): string {
  if (count < 0) return "Never auto-delete";
  if (count === 0) return "Delete immediately after verify";
  return count === 1 ? "Keep latest 1" : `Keep latest ${count}`;
}

function roundMb(sizeBytes: number): number {
  return Math.round((sizeBytes / (1024 * 1024)) * 100) / 100;
}

export function buildGcsTelemetrySnapshot(params: {
  config: PublicConfig;
  activeJob: ActiveJobStatus | null;
  receipts: BackupReceipt[];
  appVersion: string;
}): TelemetrySnapshot {
  const { config, activeJob, receipts, appVersion } = params;
  const mostRecent = receipts[0] ?? null;
  const verifiedReceipts = receipts.filter((r) => r.status === "verified");
  const latestVerified = verifiedReceipts[0] ?? null;
  const verifiedCount = verifiedReceipts.length;

  const isRunning =
    activeJob !== null &&
    activeJob.phase !== "done" &&
    activeJob.phase !== "failed";

  let statusState: string;
  let statusIcon: string;

  if (!config.configured) {
    statusState = "Setup Required";
    statusIcon = "mdi:cloud-question";
  } else if (isRunning) {
    switch (activeJob.phase) {
      case "creating_snapshot":
        statusState = "Creating Snapshot...";
        statusIcon = "mdi:cloud-sync";
        break;
      case "hashing":
        statusState = "Verifying Checksums...";
        statusIcon = "mdi:shield-sync";
        break;
      case "uploading": {
        const pct =
          activeJob.totalBytes > 0
            ? Math.min(
                100,
                Math.round(
                  (activeJob.bytesUploaded / activeJob.totalBytes) * 100,
                ),
              )
            : 0;
        statusState = `Archiving (${pct}%)`;
        statusIcon = "mdi:cloud-upload";
        break;
      }
      case "pruning":
        statusState = "Cleaning Local Cache...";
        statusIcon = "mdi:broom";
        break;
      default:
        statusState = "Archiving...";
        statusIcon = "mdi:cloud-upload";
    }
  } else if (mostRecent?.status === "failed") {
    statusState = "Failed";
    statusIcon = "mdi:cloud-alert";
  } else if (verifiedCount > 0) {
    statusState = `Verified · ${verifiedCount} ${verifiedCount === 1 ? "snapshot" : "snapshots"}`;
    statusIcon = "mdi:cloud-check";
  } else {
    statusState = "Ready · 0 snapshots";
    statusIcon = "mdi:cloud-lock";
  }

  const statusAttributes: Record<string, unknown> = {
    friendly_name: "GCS Backup Status",
    icon: statusIcon,
    configured: config.configured,
    bucket: config.bucketName,
    object_prefix: config.objectPrefix,
    schedule: describeSchedule(config.schedule),
    local_retention: describeLocalRetention(config.localRetentionCount),
    archived_snapshots: verifiedCount,
    last_snapshot_note: latestVerified?.note ?? "",
    last_snapshot_size_mb: latestVerified ? roundMb(latestVerified.sizeBytes) : null,
    last_gcs_uri: latestVerified?.gcsUri ?? "",
    last_verified_at: config.lastVerifiedAt ?? null,
    last_error: mostRecent?.status === "failed" ? (mostRecent.error ?? "Backup failed") : null,
    addon_version: appVersion,
  };

  const lastSnapshotState = latestVerified ? latestVerified.finishedAt : "unknown";
  const lastSnapshotAttributes: Record<string, unknown> = {
    friendly_name: "GCS Backup Last Snapshot",
    device_class: "timestamp",
    icon: "mdi:cloud-clock",
    note: latestVerified?.note ?? "",
    size_mb: latestVerified ? roundMb(latestVerified.sizeBytes) : null,
    gcs_uri: latestVerified?.gcsUri ?? "",
    exclude_database: latestVerified ? latestVerified.excludeDatabase : config.excludeDatabase,
    trigger: latestVerified?.trigger ?? null,
    sha256: latestVerified?.sha256Hex ?? "",
  };

  let hasProblem = false;
  let problemReason = "OK";
  if (!config.configured) {
    hasProblem = true;
    problemReason = "Credentials or encryption password not configured";
  } else if (mostRecent?.status === "failed") {
    hasProblem = true;
    problemReason = mostRecent.error ?? "Most recent snapshot backup failed";
  }

  const problemState: "on" | "off" = hasProblem ? "on" : "off";
  const problemAttributes: Record<string, unknown> = {
    friendly_name: "GCS Backup Health",
    device_class: "problem",
    icon: hasProblem ? "mdi:alert-circle" : "mdi:check-circle",
    reason: problemReason,
  };

  return {
    statusState,
    statusAttributes,
    lastSnapshotState,
    lastSnapshotAttributes,
    problemState,
    problemAttributes,
  };
}

export class HomeAssistantTelemetryPublisher {
  private timer: NodeJS.Timeout | null = null;
  private lastProgressPublishMs = 0;
  private inFlight: Promise<void> | null = null;
  private pendingResync = false;

  constructor(
    private readonly store: StorageStore,
    private readonly orchestrator: BackupOrchestrator,
    private readonly supervisor: SupervisorClient,
    private readonly logger: Logger,
    private readonly appVersion: string,
    private readonly heartbeatIntervalMs: number = 60_000,
    private readonly progressThrottleMs: number = 2_000,
  ) {}

  start(): void {
    if (this.timer) {
      return;
    }
    void this.publishNow();
    this.timer = setInterval(() => {
      void this.publishNow();
    }, this.heartbeatIntervalMs);
    this.timer.unref();
  }

  stop(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  notifyChange(immediate: boolean): void {
    const now = Date.now();
    if (!immediate && now - this.lastProgressPublishMs < this.progressThrottleMs) {
      return;
    }
    this.lastProgressPublishMs = now;
    void this.publishNow();
  }

  async publishNow(): Promise<void> {
    if (this.inFlight) {
      this.pendingResync = true;
      return this.inFlight;
    }
    this.inFlight = this.doPublish().finally(() => {
      this.inFlight = null;
      if (this.pendingResync) {
        this.pendingResync = false;
        void this.publishNow();
      }
    });
    return this.inFlight;
  }

  private async doPublish(): Promise<void> {
    const snapshot = buildGcsTelemetrySnapshot({
      config: this.store.getPublicConfig(),
      activeJob: this.orchestrator.getActiveJob(),
      receipts: this.store.getHistory(),
      appVersion: this.appVersion,
    });

    const results = await Promise.all([
      this.supervisor.setEntityState(
        GCS_BACKUP_STATUS_ENTITY,
        snapshot.statusState,
        snapshot.statusAttributes,
      ),
      this.supervisor.setEntityState(
        GCS_BACKUP_LAST_SNAPSHOT_ENTITY,
        snapshot.lastSnapshotState,
        snapshot.lastSnapshotAttributes,
      ),
      this.supervisor.setEntityState(
        GCS_BACKUP_PROBLEM_ENTITY,
        snapshot.problemState,
        snapshot.problemAttributes,
      ),
    ]);

    if (results.every(Boolean)) {
      this.logger.debug("Published GCS Backup dashboard entities to Home Assistant", {
        status: snapshot.statusState,
        problem: snapshot.problemState,
      });
    }
  }
}
