import path from "node:path";
import { fileURLToPath } from "node:url";
import { BackupOrchestrator } from "./backup-orchestrator.js";
import { GcsTokenProvider } from "./gcs-auth.js";
import { GcsClient } from "./gcs-client.js";
import { HomeAssistantTelemetryPublisher } from "./ha-telemetry.js";
import { Logger } from "./logger.js";
import { BackupScheduler } from "./scheduler.js";
import { createAddonServer } from "./server.js";
import { StorageStore } from "./storage.js";
import { SupervisorClient } from "./supervisor-client.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

async function main(): Promise<void> {
  const logger = new Logger(process.env.LOG_LEVEL ?? "info");
  const dataDir = process.env.DATA_DIR ?? "/data";
  const publicDir =
    process.env.PUBLIC_DIR ?? path.resolve(__dirname, "..", "public");
  const port = Number.parseInt(process.env.INGRESS_PORT ?? "8099", 10);
  const appVersion = process.env.APP_VERSION ?? "1.0.0";

  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid INGRESS_PORT: ${process.env.INGRESS_PORT}`);
  }

  const store = new StorageStore(dataDir, logger);
  await store.init();

  const supervisor = new SupervisorClient();
  const tokenProvider = new GcsTokenProvider();
  const gcsClient = new GcsClient();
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
    appVersion,
  );
  orchestrator.onTelemetryChange = (immediate) => {
    telemetry.notifyChange(immediate);
  };
  const scheduler = new BackupScheduler(store, orchestrator, logger);

  const server = createAddonServer({
    store,
    orchestrator,
    tokenProvider,
    gcsClient,
    logger,
    publicDir,
    appVersion,
    telemetry,
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "0.0.0.0", () => {
      server.off("error", reject);
      resolve();
    });
  });

  scheduler.start();
  telemetry.start();
  logger.info("GCS Archival Snapshot Backup listening for Home Assistant Ingress", {
    port,
    version: appVersion,
    configured: store.getPublicConfig().configured,
  });

  let shuttingDown = false;
  const shutdown = (signal: string) => {
    if (shuttingDown) {
      return;
    }
    shuttingDown = true;
    logger.info(`Received ${signal}, shutting down gracefully...`);
    scheduler.stop();
    telemetry.stop();
    const forceTimer = setTimeout(() => {
      logger.warn("Graceful shutdown timed out; exiting.");
      process.exit(0);
    }, 10_000);
    forceTimer.unref();

    server.close(() => {
      void orchestrator.waitForIdle().finally(() => {
        clearTimeout(forceTimer);
        process.exit(0);
      });
    });
    server.closeIdleConnections();
  };

  process.on("SIGTERM", () => shutdown("SIGTERM"));
  process.on("SIGINT", () => shutdown("SIGINT"));
}

main().catch((err) => {
  console.error(
    `Fatal startup error: ${err instanceof Error ? err.stack ?? err.message : String(err)}`,
  );
  process.exit(1);
});
