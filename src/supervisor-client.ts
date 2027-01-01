import crypto from "node:crypto";
import http from "node:http";
import https from "node:https";
import type { Readable } from "node:stream";
import type { SupervisorBackupInfo } from "./types.js";
import {
  MIN_BACKUP_PASSWORD_LENGTH,
  validateBackupPassword,
  validateBackupSlug,
} from "./validation.js";

export interface SupervisorClientOptions {
  baseUrl?: string;
  token?: string;
  createTimeoutMs?: number;
  requestTimeoutMs?: number;
  downloadTimeoutMs?: number;
}

export interface CreateBackupParams {
  name: string;
  password: string;
  excludeDatabase: boolean;
}

export interface BackupHashSummary {
  totalBytes: number;
  md5Base64: string;
  sha256Hex: string;
}

interface SupervisorEnvelope<T> {
  result?: string;
  message?: string;
  data?: T;
}

export class SupervisorClient {
  private readonly baseUrl: string;
  private readonly token: string;
  private readonly createTimeoutMs: number;
  private readonly requestTimeoutMs: number;
  private readonly downloadTimeoutMs: number;

  constructor(options: SupervisorClientOptions = {}) {
    this.baseUrl = (
      options.baseUrl ??
      process.env.SUPERVISOR_URL ??
      "http://supervisor"
    ).replace(/\/+$/, "");
    this.token =
      options.token ??
      process.env.SUPERVISOR_TOKEN ??
      process.env.HASSIO_TOKEN ??
      "";
    this.createTimeoutMs = options.createTimeoutMs ?? 1_800_000;
    this.requestTimeoutMs = options.requestTimeoutMs ?? 30_000;
    this.downloadTimeoutMs = options.downloadTimeoutMs ?? 600_000;
  }

  async createFullBackup(params: CreateBackupParams): Promise<string> {
    const password = validateBackupPassword(params.password);
    if (password.length < MIN_BACKUP_PASSWORD_LENGTH) {
      throw new Error("Refusing to create an unencrypted backup.");
    }

    const payload = {
      name: params.name,
      password,
      compressed: true,
      homeassistant_exclude_database: params.excludeDatabase,
      background: false,
    };

    const res = await this.requestJson<{ slug?: string }>(
      "POST",
      "/backups/new/full",
      payload,
      this.createTimeoutMs,
    );

    if (res.data?.slug) {
      return validateBackupSlug(res.data.slug);
    }

    // Fallback: look up the most recently created backup matching our name
    const backups = await this.listBackups();
    const match = backups
      .filter((b) => b.name === params.name)
      .sort((a, b) => Date.parse(b.date) - Date.parse(a.date))[0];
    if (!match) {
      throw new Error(
        "Home Assistant Supervisor created a backup but did not return a slug.",
      );
    }
    return validateBackupSlug(match.slug);
  }

  async getBackupInfo(slug: string): Promise<SupervisorBackupInfo> {
    const safeSlug = validateBackupSlug(slug);
    const res = await this.requestJson<SupervisorBackupInfo>(
      "GET",
      `/backups/${encodeURIComponent(safeSlug)}/info`,
      undefined,
      this.requestTimeoutMs,
    );
    if (!res.data || typeof res.data.protected !== "boolean") {
      throw new Error(
        `Supervisor returned incomplete metadata for backup "${safeSlug}".`,
      );
    }
    return res.data;
  }

  async listBackups(): Promise<SupervisorBackupInfo[]> {
    const res = await this.requestJson<{ backups?: SupervisorBackupInfo[] }>(
      "GET",
      "/backups",
      undefined,
      this.requestTimeoutMs,
    );
    return Array.isArray(res.data?.backups) ? res.data.backups : [];
  }

  async deleteBackup(slug: string): Promise<void> {
    const safeSlug = validateBackupSlug(slug);
    await this.requestJson<unknown>(
      "DELETE",
      `/backups/${encodeURIComponent(safeSlug)}`,
      undefined,
      this.requestTimeoutMs,
    );
  }

  async openBackupDownloadStream(slug: string): Promise<Readable> {
    const safeSlug = validateBackupSlug(slug);
    this.assertToken();
    const url = new URL(
      `${this.baseUrl}/backups/${encodeURIComponent(safeSlug)}/download`,
    );
    const client = url.protocol === "http:" ? http : https;

    return new Promise<Readable>((resolve, reject) => {
      const req = client.request(
        url,
        {
          method: "GET",
          timeout: this.downloadTimeoutMs,
          headers: {
            Authorization: `Bearer ${this.token}`,
          },
        },
        (res) => {
          if (res.statusCode !== 200) {
            const chunks: Buffer[] = [];
            res.on("data", (c: Buffer) => {
              if (chunks.length < 16) chunks.push(c);
            });
            res.on("error", reject);
            res.on("end", () => {
              const detail = Buffer.concat(chunks).toString("utf8").slice(0, 240);
              reject(
                new Error(
                  `Supervisor backup download failed for "${safeSlug}" (HTTP ${res.statusCode}): ${detail}`,
                ),
              );
            });
            return;
          }
          resolve(res);
        },
      );
      req.on("timeout", () => {
        req.destroy(new Error(`Timed out downloading backup "${safeSlug}" from Supervisor.`));
      });
      req.on("error", reject);
      req.end();
    });
  }

  async hashBackupStream(slug: string): Promise<BackupHashSummary> {
    const stream = await this.openBackupDownloadStream(slug);
    const md5 = crypto.createHash("md5");
    const sha256 = crypto.createHash("sha256");
    let totalBytes = 0;

    for await (const rawChunk of stream) {
      const chunk = Buffer.isBuffer(rawChunk)
        ? rawChunk
        : Buffer.from(rawChunk as Uint8Array);
      totalBytes += chunk.length;
      md5.update(chunk);
      sha256.update(chunk);
    }

    return {
      totalBytes,
      md5Base64: md5.digest("base64"),
      sha256Hex: sha256.digest("hex"),
    };
  }

  async notifyFailure(title: string, message: string): Promise<void> {
    if (!this.token) {
      return;
    }
    try {
      await this.rawJsonRequest(
        "POST",
        "/core/api/services/persistent_notification/create",
        {
          title,
          message,
          notification_id: "gcs_backup_failure",
        },
        10_000,
      );
    } catch {
      // Best-effort notification: never fail the backup lifecycle if Core API is unreachable
    }
  }

  async setEntityState(
    entityId: string,
    state: string,
    attributes: Record<string, unknown>,
  ): Promise<boolean> {
    if (!this.token) {
      return false;
    }
    if (!/^(sensor|binary_sensor)\.gcs_backup_[a-z0-9_]+$/.test(entityId)) {
      throw new Error(`Invalid telemetry entity ID: "${entityId}"`);
    }
    try {
      const res = await this.rawJsonRequest(
        "POST",
        `/core/api/states/${encodeURIComponent(entityId)}`,
        { state, attributes },
        10_000,
      );
      return res.statusCode >= 200 && res.statusCode < 300;
    } catch {
      // Best-effort telemetry: never crash or block backups if HA Core is restarting
      return false;
    }
  }

  private assertToken(): void {
    if (!this.token) {
      throw new Error(
        "SUPERVISOR_TOKEN is not set. This add-on must run inside Home Assistant Supervisor.",
      );
    }
  }

  private async requestJson<T>(
    method: string,
    endpointPath: string,
    body: unknown,
    timeoutMs: number,
  ): Promise<SupervisorEnvelope<T>> {
    this.assertToken();
    const res = await this.rawJsonRequest(method, endpointPath, body, timeoutMs);

    let parsed: SupervisorEnvelope<T>;
    try {
      parsed = JSON.parse(res.body) as SupervisorEnvelope<T>;
    } catch {
      throw new Error(
        `Supervisor ${method} ${endpointPath} returned non-JSON response (HTTP ${res.statusCode}): ${res.body.slice(0, 200)}`,
      );
    }

    if (res.statusCode < 200 || res.statusCode >= 300 || parsed.result === "error") {
      throw new Error(
        `Supervisor ${method} ${endpointPath} failed (HTTP ${res.statusCode}): ${parsed.message ?? res.body.slice(0, 240)}`,
      );
    }
    return parsed;
  }

  private rawJsonRequest(
    method: string,
    endpointPath: string,
    body: unknown,
    timeoutMs: number,
  ): Promise<{ statusCode: number; body: string }> {
    return new Promise((resolve, reject) => {
      const url = new URL(`${this.baseUrl}${endpointPath}`);
      const client = url.protocol === "http:" ? http : https;
      const serialized =
        body !== undefined ? Buffer.from(JSON.stringify(body), "utf8") : undefined;

      const headers: Record<string, string> = {
        Authorization: `Bearer ${this.token}`,
        Accept: "application/json",
      };
      if (serialized) {
        headers["Content-Type"] = "application/json";
        headers["Content-Length"] = String(serialized.length);
      }

      const req = client.request(
        url,
        {
          method,
          headers,
          timeout: timeoutMs,
        },
        (res) => {
          const chunks: Buffer[] = [];
          let total = 0;
          res.on("data", (chunk: Buffer) => {
            total += chunk.length;
            if (total <= 1024 * 1024) {
              chunks.push(chunk);
            }
          });
          res.on("end", () => {
            resolve({
              statusCode: res.statusCode ?? 0,
              body: Buffer.concat(chunks).toString("utf8"),
            });
          });
          res.on("error", reject);
        },
      );
      req.on("timeout", () => {
        req.destroy(
          new Error(`Supervisor ${method} ${endpointPath} timed out after ${timeoutMs}ms.`),
        );
      });
      req.on("error", reject);
      if (serialized) {
        req.write(serialized);
      }
      req.end();
    });
  }
}
