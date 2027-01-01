import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  getSchedulePeriodKey,
  shouldTriggerScheduledBackup,
} from "../src/scheduler.js";
import type { BackupReceipt } from "../src/types.js";

function makeReceipt(overrides: Partial<BackupReceipt>): BackupReceipt {
  return {
    id: "r1",
    slug: "abc12345",
    name: "Scheduled Snapshot",
    note: "",
    trigger: "scheduled",
    excludeDatabase: true,
    objectName: "ha/snap.tar",
    gcsUri: "gs://b/ha/snap.tar",
    sizeBytes: 1024,
    md5Base64: "abc==",
    sha256Hex: "deadbeef",
    gcsGeneration: "1",
    status: "verified",
    localDeleted: false,
    createdByAddon: true,
    startedAt: "2027-01-03T03:05:00.000Z",
    finishedAt: "2027-01-03T03:05:10.000Z",
    ...overrides,
  };
}

describe("BackupScheduler decision logic", () => {
  it("never triggers when schedule is manual", () => {
    const res = shouldTriggerScheduledBackup({
      schedule: "manual",
      now: new Date(2027, 0, 3, 3, 15, 0), // Sunday 03:15
      history: [],
      lastAttemptPeriodKey: null,
    });
    assert.equal(res.trigger, false);
  });

  it("triggers weekly only on Sundays >= 03:00 and deduplicates within the same ISO week", () => {
    const saturday = new Date(2027, 0, 2, 12, 0, 0);
    assert.equal(
      shouldTriggerScheduledBackup({
        schedule: "weekly",
        now: saturday,
        history: [],
        lastAttemptPeriodKey: null,
      }).trigger,
      false,
    );

    const sundayEarly = new Date(2027, 0, 3, 2, 59, 0);
    assert.equal(
      shouldTriggerScheduledBackup({
        schedule: "weekly",
        now: sundayEarly,
        history: [],
        lastAttemptPeriodKey: null,
      }).trigger,
      false,
    );

    const sundayOk = new Date(2027, 0, 3, 3, 10, 0);
    const first = shouldTriggerScheduledBackup({
      schedule: "weekly",
      now: sundayOk,
      history: [],
      lastAttemptPeriodKey: null,
    });
    assert.equal(first.trigger, true);
    assert.ok(first.periodKey);

    // Same week blocked by lastAttemptPeriodKey
    assert.equal(
      shouldTriggerScheduledBackup({
        schedule: "weekly",
        now: new Date(2027, 0, 3, 4, 0, 0),
        history: [],
        lastAttemptPeriodKey: first.periodKey,
      }).trigger,
      false,
    );

    // Same week blocked by existing verified scheduled receipt in history
    assert.equal(
      shouldTriggerScheduledBackup({
        schedule: "weekly",
        now: new Date(2027, 0, 3, 5, 0, 0),
        history: [makeReceipt({ startedAt: sundayOk.toISOString() })],
        lastAttemptPeriodKey: null,
      }).trigger,
      false,
    );

    // Manual backup in the same week does NOT suppress scheduled safety snapshot
    assert.equal(
      shouldTriggerScheduledBackup({
        schedule: "weekly",
        now: new Date(2027, 0, 3, 5, 0, 0),
        history: [
          makeReceipt({ trigger: "manual", startedAt: sundayOk.toISOString() }),
        ],
        lastAttemptPeriodKey: null,
      }).trigger,
      true,
    );
  });

  it("triggers monthly only on the 1st >= 03:00 and deduplicates within YYYY-MM", () => {
    const firstOfMonth = new Date(2027, 1, 1, 3, 5, 0); // Feb 1 03:05
    const secondOfMonth = new Date(2027, 1, 2, 3, 5, 0);

    assert.equal(
      shouldTriggerScheduledBackup({
        schedule: "monthly",
        now: secondOfMonth,
        history: [],
        lastAttemptPeriodKey: null,
      }).trigger,
      false,
    );

    const decision = shouldTriggerScheduledBackup({
      schedule: "monthly",
      now: firstOfMonth,
      history: [],
      lastAttemptPeriodKey: null,
    });
    assert.equal(decision.trigger, true);
    assert.equal(decision.periodKey, getSchedulePeriodKey("monthly", firstOfMonth));
    assert.equal(decision.periodKey, "2027-02");

    assert.equal(
      shouldTriggerScheduledBackup({
        schedule: "monthly",
        now: new Date(2027, 1, 1, 8, 0, 0),
        history: [makeReceipt({ startedAt: firstOfMonth.toISOString() })],
        lastAttemptPeriodKey: null,
      }).trigger,
      false,
    );
  });

  it("bounds repeated failed scheduled attempts across restarts with cooldown and max retries", () => {
    const firstFailAt = new Date(2027, 0, 3, 3, 10, 0);
    // Within 1-hour cooldown after 1st failure: do not retry immediately after restart
    assert.equal(
      shouldTriggerScheduledBackup({
        schedule: "weekly",
        now: new Date(2027, 0, 3, 3, 40, 0),
        history: [
          makeReceipt({
            status: "failed",
            startedAt: firstFailAt.toISOString(),
            finishedAt: firstFailAt.toISOString(),
          }),
        ],
        lastAttemptPeriodKey: null,
      }).trigger,
      false,
    );

    // After 1-hour cooldown: allow 2nd attempt
    assert.equal(
      shouldTriggerScheduledBackup({
        schedule: "weekly",
        now: new Date(2027, 0, 3, 4, 15, 0),
        history: [
          makeReceipt({
            status: "failed",
            startedAt: firstFailAt.toISOString(),
            finishedAt: firstFailAt.toISOString(),
          }),
        ],
        lastAttemptPeriodKey: null,
      }).trigger,
      true,
    );

    // After 2 failed attempts in the same period: stop retrying for that period
    const secondFailAt = new Date(2027, 0, 3, 4, 16, 0);
    assert.equal(
      shouldTriggerScheduledBackup({
        schedule: "weekly",
        now: new Date(2027, 0, 3, 8, 0, 0),
        history: [
          makeReceipt({
            id: "r2",
            status: "failed",
            startedAt: secondFailAt.toISOString(),
            finishedAt: secondFailAt.toISOString(),
          }),
          makeReceipt({
            id: "r1",
            status: "failed",
            startedAt: firstFailAt.toISOString(),
            finishedAt: firstFailAt.toISOString(),
          }),
        ],
        lastAttemptPeriodKey: null,
      }).trigger,
      false,
    );
  });
});
