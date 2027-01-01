import type { BackupOrchestrator } from "./backup-orchestrator.js";
import type { Logger } from "./logger.js";
import type { StorageStore } from "./storage.js";
import type { BackupReceipt, ScheduleChoice } from "./types.js";

/**
 * Computes ISO week key (e.g. "2027-W01") in local time.
 */
export function getIsoWeekKey(date: Date): string {
  const copy = new Date(
    Date.UTC(date.getFullYear(), date.getMonth(), date.getDate()),
  );
  const dayNum = copy.getUTCDay() || 7;
  copy.setUTCDate(copy.getUTCDate() + 4 - dayNum);
  const yearStart = new Date(Date.UTC(copy.getUTCFullYear(), 0, 1));
  const weekNo = Math.ceil(
    ((copy.getTime() - yearStart.getTime()) / 86_400_000 + 1) / 7,
  );
  return `${copy.getUTCFullYear()}-W${String(weekNo).padStart(2, "0")}`;
}

export function getMonthKey(date: Date): string {
  return `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, "0")}`;
}

export function getSchedulePeriodKey(
  schedule: ScheduleChoice,
  date: Date,
): string | null {
  if (schedule === "weekly") {
    return getIsoWeekKey(date);
  }
  if (schedule === "monthly") {
    return getMonthKey(date);
  }
  return null;
}

export function isScheduleWindowOpen(
  schedule: ScheduleChoice,
  now: Date,
): boolean {
  if (schedule === "weekly") {
    return now.getDay() === 0 && now.getHours() >= 3;
  }
  if (schedule === "monthly") {
    return now.getDate() === 1 && now.getHours() >= 3;
  }
  return false;
}

const MAX_SCHEDULED_FAILURES_PER_PERIOD = 2;
const SCHEDULED_RETRY_COOLDOWN_MS = 60 * 60 * 1000; // 1 hour

export function shouldTriggerScheduledBackup(params: {
  schedule: ScheduleChoice;
  now: Date;
  history: BackupReceipt[];
  lastAttemptPeriodKey: string | null;
}): { trigger: boolean; periodKey: string | null } {
  const { schedule, now, history, lastAttemptPeriodKey } = params;
  if (schedule === "manual") {
    return { trigger: false, periodKey: null };
  }
  if (!isScheduleWindowOpen(schedule, now)) {
    return { trigger: false, periodKey: null };
  }
  const periodKey = getSchedulePeriodKey(schedule, now);
  if (!periodKey || lastAttemptPeriodKey === periodKey) {
    return { trigger: false, periodKey };
  }

  const periodScheduledReceipts = history.filter((entry) => {
    if (entry.trigger !== "scheduled") {
      return false;
    }
    const entryDate = new Date(entry.startedAt);
    if (Number.isNaN(entryDate.getTime())) {
      return false;
    }
    return getSchedulePeriodKey(schedule, entryDate) === periodKey;
  });

  if (periodScheduledReceipts.some((entry) => entry.status === "verified")) {
    return { trigger: false, periodKey };
  }

  // Bound repeated failed attempts across add-on restarts with max retries + cooldown
  const failedThisPeriod = periodScheduledReceipts.filter(
    (entry) => entry.status === "failed",
  );
  if (failedThisPeriod.length >= MAX_SCHEDULED_FAILURES_PER_PERIOD) {
    return { trigger: false, periodKey };
  }
  const mostRecentFailure = failedThisPeriod[0];
  if (mostRecentFailure) {
    const lastMs = Date.parse(mostRecentFailure.finishedAt || mostRecentFailure.startedAt);
    if (!Number.isNaN(lastMs) && now.getTime() - lastMs < SCHEDULED_RETRY_COOLDOWN_MS) {
      return { trigger: false, periodKey };
    }
  }

  return {
    trigger: true,
    periodKey,
  };
}

export function describeSchedule(schedule: ScheduleChoice): string {
  if (schedule === "weekly") {
    return "Weekly safety snapshot (Sundays at 03:00)";
  }
  if (schedule === "monthly") {
    return "Monthly safety snapshot (1st of each month at 03:00)";
  }
  return "Manual on-demand only";
}

export class BackupScheduler {
  private timer: NodeJS.Timeout | null = null;
  private lastAttemptPeriodKey: string | null = null;

  constructor(
    private readonly store: StorageStore,
    private readonly orchestrator: BackupOrchestrator,
    private readonly logger: Logger,
    private readonly intervalMs: number = 60_000,
    private readonly clock: () => Date = () => new Date(),
  ) {}

  start(): void {
    if (this.timer) {
      return;
    }
    this.timer = setInterval(() => {
      this.tick();
    }, this.intervalMs);
    this.timer.unref();
  }

  stop(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  tick(): boolean {
    const publicCfg = this.store.getPublicConfig();
    if (!publicCfg.configured || this.orchestrator.isRunning()) {
      return false;
    }

    const decision = shouldTriggerScheduledBackup({
      schedule: publicCfg.schedule,
      now: this.clock(),
      history: this.store.getHistory(),
      lastAttemptPeriodKey: this.lastAttemptPeriodKey,
    });

    if (!decision.trigger || !decision.periodKey) {
      return false;
    }

    this.lastAttemptPeriodKey = decision.periodKey;
    try {
      this.orchestrator.startBackup({
        trigger: "scheduled",
        note: `Scheduled ${publicCfg.schedule} safety snapshot`,
      });
      this.logger.info("Triggered scheduled safety snapshot", {
        schedule: publicCfg.schedule,
        periodKey: decision.periodKey,
      });
      return true;
    } catch (err) {
      this.logger.warn("Skipped scheduled backup trigger", {
        error: err instanceof Error ? err.message : String(err),
      });
      return false;
    }
  }
}
