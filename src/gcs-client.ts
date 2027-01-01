import crypto from "node:crypto";
import http from "node:http";
import https from "node:https";
import type { Readable } from "node:stream";
import type { StorageClassChoice } from "./types.js";

export const DEFAULT_GCS_API_BASE = "https://storage.googleapis.com";
export const GCS_CHUNK_GRANULARITY = 256 * 1024; // 256 KiB required by GCS resumable uploads
export const DEFAULT_CHUNK_SIZE_BYTES = 8 * 1024 * 1024; // 8 MiB (32 * 256 KiB)

export interface GcsClientOptions {
  /** Override GCS API base URL ONLY in automated tests */
  apiBaseUrlOverride?: string;
  chunkSizeBytes?: number;
  requestTimeoutMs?: number;
  maxChunkRetries?: number;
  retryBaseDelayMs?: number;
}

export interface VerifyWriteAccessParams {
  bucketName: string;
  objectPrefix: string;
  token: string;
  serviceAccountEmail: string;
}

export interface UploadStreamParams {
  bucketName: string;
  objectName: string;
  storageClass: StorageClassChoice;
  totalBytes: number;
  md5Base64: string;
  metadata: Record<string, string>;
  token: string;
  openStream: () => Promise<Readable>;
  onProgress?: (bytesUploaded: number, totalBytes: number) => void;
}

export interface UploadStreamResult {
  pass2Sha256Hex: string;
  gcsGeneration: string;
  gcsMd5Hash?: string;
  gcsSize?: number;
}

export class GcsHttpError extends Error {
  constructor(
    public readonly statusCode: number,
    message: string,
  ) {
    super(message);
    this.name = "GcsHttpError";
  }
}

interface RawHttpResponse {
  statusCode: number;
  headers: http.IncomingHttpHeaders;
  body: string;
}

function sleepWithJitter(baseMs: number, attempt: number): Promise<void> {
  const exp = baseMs * 2 ** Math.max(0, attempt - 1);
  const jitter = Math.floor(Math.random() * Math.max(1, baseMs));
  return new Promise((resolve) => setTimeout(resolve, exp + jitter));
}

function isRetryableStatus(statusCode: number): boolean {
  return (
    statusCode === 429 ||
    statusCode === 500 ||
    statusCode === 502 ||
    statusCode === 503 ||
    statusCode === 504
  );
}

function isRetryableNetworkError(err: unknown): boolean {
  const code = (err as NodeJS.ErrnoException)?.code;
  return (
    code === "ECONNRESET" ||
    code === "ETIMEDOUT" ||
    code === "EPIPE" ||
    code === "EAI_AGAIN" ||
    code === "ECONNREFUSED" ||
    code === "ECONNABORTED"
  );
}

function parseCommittedEndFromRange(
  rangeHeader: string | string[] | undefined,
): number {
  const raw = Array.isArray(rangeHeader) ? rangeHeader[0] : rangeHeader;
  if (!raw) {
    return -1;
  }
  const match = /^bytes=0-(\d+)$/i.exec(raw.trim());
  if (!match) {
    return -1;
  }
  return Number.parseInt(match[1]!, 10);
}

export class GcsClient {
  private readonly apiBaseUrl: string;
  private readonly isDefaultGoogleApi: boolean;
  private readonly chunkSizeBytes: number;
  private readonly requestTimeoutMs: number;
  private readonly maxChunkRetries: number;
  private readonly retryBaseDelayMs: number;

  constructor(options: GcsClientOptions = {}) {
    this.apiBaseUrl = (options.apiBaseUrlOverride ?? DEFAULT_GCS_API_BASE).replace(
      /\/+$/,
      "",
    );
    this.isDefaultGoogleApi = this.apiBaseUrl === DEFAULT_GCS_API_BASE;
    const chunkSize = options.chunkSizeBytes ?? DEFAULT_CHUNK_SIZE_BYTES;
    if (chunkSize <= 0 || chunkSize % GCS_CHUNK_GRANULARITY !== 0) {
      throw new Error(
        `chunkSizeBytes must be a positive multiple of ${GCS_CHUNK_GRANULARITY} bytes.`,
      );
    }
    this.chunkSizeBytes = chunkSize;
    this.requestTimeoutMs = options.requestTimeoutMs ?? 120_000;
    this.maxChunkRetries = options.maxChunkRetries ?? 3;
    this.retryBaseDelayMs = options.retryBaseDelayMs ?? 500;
  }

  /**
   * Verifies that the Service Account has storage.objects.create on the target bucket
   * WITHOUT creating any object in the bucket: initiates a resumable upload session
   * and immediately cancels it via DELETE (HTTP 499).
   */
  async verifyWriteAccess(params: VerifyWriteAccessParams): Promise<void> {
    const probeName = `${params.objectPrefix}.ha-gcs-backup-probe-${crypto.randomUUID()}.tmp`;
    const initUrl = this.buildResumableInitUrl(params.bucketName, probeName);
    const body = Buffer.from(
      JSON.stringify({ contentType: "application/octet-stream" }),
      "utf8",
    );

    const res = await this.initiateResumableWithRetry(
      initUrl,
      {
        Authorization: `Bearer ${params.token}`,
        "Content-Type": "application/json; charset=UTF-8",
        "Content-Length": String(body.length),
        "X-Upload-Content-Type": "application/octet-stream",
      },
      body,
    );

    if (res.statusCode !== 200) {
      throw new GcsHttpError(
        res.statusCode,
        this.formatGcsError(
          res.statusCode,
          res.body,
          params.bucketName,
          params.serviceAccountEmail,
        ),
      );
    }

    const sessionUri = this.extractAndValidateSessionUri(res.headers);
    await this.cancelUploadSession(sessionUri);
  }

  async uploadStreamResumable(
    params: UploadStreamParams,
  ): Promise<UploadStreamResult> {
    if (params.totalBytes <= 0) {
      throw new Error("Cannot upload an empty backup archive (0 bytes).");
    }

    const initUrl = this.buildResumableInitUrl(
      params.bucketName,
      params.objectName,
    );
    const metadataBody: Record<string, unknown> = {
      name: params.objectName,
      contentType: "application/x-tar",
      md5Hash: params.md5Base64,
      metadata: params.metadata,
    };
    if (params.storageClass !== "DEFAULT") {
      metadataBody.storageClass = params.storageClass;
    }
    const initPayload = Buffer.from(JSON.stringify(metadataBody), "utf8");

    const initRes = await this.initiateResumableWithRetry(
      initUrl,
      {
        Authorization: `Bearer ${params.token}`,
        "Content-Type": "application/json; charset=UTF-8",
        "Content-Length": String(initPayload.length),
        "X-Upload-Content-Type": "application/x-tar",
        "X-Upload-Content-Length": String(params.totalBytes),
      },
      initPayload,
    );

    if (initRes.statusCode !== 200) {
      throw new GcsHttpError(
        initRes.statusCode,
        `Failed to initiate GCS resumable upload (HTTP ${initRes.statusCode}): ${this.extractErrorMessage(initRes.body)}`,
      );
    }

    const sessionUri = this.extractAndValidateSessionUri(initRes.headers);
    const pass2Sha = crypto.createHash("sha256");

    let offset = 0;
    let bufferedPieces: Buffer[] = [];
    let bufferedLen = 0;
    let finalResponse: RawHttpResponse | null = null;

    const takeChunk = (size: number): Buffer => {
      if (bufferedPieces.length === 1 && bufferedPieces[0]!.length === size) {
        const single = bufferedPieces[0]!;
        bufferedPieces = [];
        bufferedLen = 0;
        return single;
      }
      const combined = Buffer.concat(bufferedPieces, bufferedLen);
      const out = combined.subarray(0, size);
      if (combined.length > size) {
        const remainder = combined.subarray(size);
        bufferedPieces = [remainder];
        bufferedLen = remainder.length;
      } else {
        bufferedPieces = [];
        bufferedLen = 0;
      }
      return out;
    };

    try {
      const stream = await params.openStream();

      for await (const rawPiece of stream) {
        const piece = Buffer.isBuffer(rawPiece)
          ? rawPiece
          : Buffer.from(rawPiece as Uint8Array);
        if (piece.length === 0) {
          continue;
        }
        pass2Sha.update(piece);
        bufferedPieces.push(piece);
        bufferedLen += piece.length;

        if (offset + bufferedLen > params.totalBytes) {
          throw new Error(
            "Backup archive size grew during streaming upload; aborting upload for integrity.",
          );
        }

        // Flush full intermediate chunks whenever strictly before the final byte
        while (
          bufferedLen >= this.chunkSizeBytes &&
          offset + this.chunkSizeBytes < params.totalBytes
        ) {
          const chunk = takeChunk(this.chunkSizeBytes);
          const start = offset;
          const end = offset + chunk.length - 1;
          await this.putChunkWithRetry(
            sessionUri,
            chunk,
            start,
            end,
            params.totalBytes,
            false,
          );
          offset += chunk.length;
          params.onProgress?.(offset, params.totalBytes);
        }
      }

      if (offset + bufferedLen !== params.totalBytes) {
        throw new Error(
          `Unexpected EOF while streaming backup archive: expected ${params.totalBytes} bytes, read ${offset + bufferedLen} bytes.`,
        );
      }

      // Flush final chunk (guaranteed <= chunkSizeBytes)
      const finalChunk = takeChunk(bufferedLen);
      const start = offset;
      const end = offset + finalChunk.length - 1;
      finalResponse = await this.putChunkWithRetry(
        sessionUri,
        finalChunk,
        start,
        end,
        params.totalBytes,
        true,
      );
      offset += finalChunk.length;
      params.onProgress?.(offset, params.totalBytes);
    } catch (err) {
      await this.cancelUploadSession(sessionUri);
      throw err;
    }

    const pass2Sha256Hex = pass2Sha.digest("hex");
    let gcsGeneration = "";
    let gcsMd5Hash: string | undefined;
    let gcsSize: number | undefined;

    if (finalResponse.body.trim().length > 0) {
      try {
        const parsed = JSON.parse(finalResponse.body) as {
          generation?: string | number;
          md5Hash?: string;
          size?: string | number;
        };
        if (parsed.generation !== undefined) {
          gcsGeneration = String(parsed.generation);
        }
        if (typeof parsed.md5Hash === "string") {
          gcsMd5Hash = parsed.md5Hash;
          if (gcsMd5Hash !== params.md5Base64) {
            throw new Error(
              `GCS returned mismatched MD5 hash (${gcsMd5Hash} !== ${params.md5Base64}).`,
            );
          }
        }
        if (parsed.size !== undefined) {
          gcsSize = Number(parsed.size);
          if (gcsSize !== params.totalBytes) {
            throw new Error(
              `GCS returned mismatched object size (${gcsSize} !== ${params.totalBytes}).`,
            );
          }
        }
      } catch (err) {
        if (
          err instanceof Error &&
          err.message.startsWith("GCS returned mismatched")
        ) {
          throw err;
        }
        // Ignore non-JSON empty body on minimal 200 responses
      }
    }

    return {
      pass2Sha256Hex,
      gcsGeneration,
      gcsMd5Hash,
      gcsSize,
    };
  }

  private async initiateResumableWithRetry(
    initUrl: string,
    headers: Record<string, string>,
    body: Buffer,
  ): Promise<RawHttpResponse> {
    let attempt = 0;
    while (true) {
      try {
        const res = await this.rawRequest(initUrl, "POST", headers, body);
        if (isRetryableStatus(res.statusCode) && attempt < this.maxChunkRetries) {
          attempt += 1;
          await sleepWithJitter(this.retryBaseDelayMs, attempt);
          continue;
        }
        return res;
      } catch (err) {
        if (isRetryableNetworkError(err) && attempt < this.maxChunkRetries) {
          attempt += 1;
          await sleepWithJitter(this.retryBaseDelayMs, attempt);
          continue;
        }
        throw err;
      }
    }
  }

  private async queryUploadStatus(
    sessionUri: string,
    totalBytes: number,
  ): Promise<RawHttpResponse> {
    return this.rawRequest(
      sessionUri,
      "PUT",
      {
        "Content-Length": "0",
        "Content-Range": `bytes */${totalBytes}`,
      },
      undefined,
    );
  }

  private async putChunkWithRetry(
    sessionUri: string,
    chunk: Buffer,
    start: number,
    end: number,
    totalBytes: number,
    isFinal: boolean,
  ): Promise<RawHttpResponse> {
    let cursor = start;
    let attempt = 0;
    let partialAccepts = 0;
    const maxPartialAccepts = 16;

    while (true) {
      const slice = chunk.subarray(cursor - start);
      try {
        const res = await this.rawRequest(
          sessionUri,
          "PUT",
          {
            "Content-Length": String(slice.length),
            "Content-Range": `bytes ${cursor}-${end}/${totalBytes}`,
            "Content-Type": "application/x-tar",
          },
          slice,
        );

        if (isFinal && (res.statusCode === 200 || res.statusCode === 201)) {
          return res;
        }

        if (res.statusCode === 308) {
          const committedEnd = parseCommittedEndFromRange(res.headers.range);
          if (!isFinal && committedEnd >= end) {
            return res;
          }
          if (committedEnd >= cursor && committedEnd < end) {
            // GCS committed a prefix of this chunk on a 256 KiB boundary; advance and send remainder
            partialAccepts += 1;
            if (partialAccepts > maxPartialAccepts) {
              throw new Error(
                `GCS accepted too many partial chunks at bytes ${cursor}-${end}/${totalBytes}.`,
              );
            }
            cursor = committedEnd + 1;
            attempt = 0;
            continue;
          }
          if (!isFinal && committedEnd === -1 && res.headers.range === undefined) {
            // Some minimal mock/proxy responses return bare 308 when full intermediate chunk accepted
            return res;
          }
        }

        if (isRetryableStatus(res.statusCode) && attempt < this.maxChunkRetries) {
          attempt += 1;
          await sleepWithJitter(this.retryBaseDelayMs, attempt);
          const recovered = await this.syncCursorFromGcsStatus(
            sessionUri,
            start,
            end,
            totalBytes,
            isFinal,
          );
          if (recovered.finalResponse) {
            return recovered.finalResponse;
          }
          if (recovered.completedChunk) {
            return recovered.completedChunk;
          }
          cursor = recovered.nextCursor;
          continue;
        }

        if (res.statusCode === 412) {
          throw new GcsHttpError(
            412,
            "GCS rejected upload with HTTP 412 Precondition Failed (an object with this exact name already exists).",
          );
        }
        throw new GcsHttpError(
          res.statusCode,
          `GCS chunk upload failed at bytes ${cursor}-${end}/${totalBytes} (HTTP ${res.statusCode}): ${this.extractErrorMessage(res.body)}`,
        );
      } catch (err) {
        if (isRetryableNetworkError(err) && attempt < this.maxChunkRetries) {
          attempt += 1;
          await sleepWithJitter(this.retryBaseDelayMs, attempt);
          try {
            const recovered = await this.syncCursorFromGcsStatus(
              sessionUri,
              start,
              end,
              totalBytes,
              isFinal,
            );
            if (recovered.finalResponse) {
              return recovered.finalResponse;
            }
            if (recovered.completedChunk) {
              return recovered.completedChunk;
            }
            cursor = recovered.nextCursor;
          } catch (statusErr) {
            if (!isRetryableNetworkError(statusErr)) {
              throw statusErr;
            }
          }
          continue;
        }
        throw err;
      }
    }
  }

  private async syncCursorFromGcsStatus(
    sessionUri: string,
    chunkStart: number,
    chunkEnd: number,
    totalBytes: number,
    isFinal: boolean,
  ): Promise<{
    nextCursor: number;
    finalResponse?: RawHttpResponse;
    completedChunk?: RawHttpResponse;
  }> {
    const statusRes = await this.queryUploadStatus(sessionUri, totalBytes);
    if (isFinal && (statusRes.statusCode === 200 || statusRes.statusCode === 201)) {
      return { nextCursor: chunkEnd + 1, finalResponse: statusRes };
    }
    if (statusRes.statusCode === 308) {
      const committedEnd = parseCommittedEndFromRange(statusRes.headers.range);
      const nextCursor = committedEnd >= 0 ? committedEnd + 1 : 0;
      if (!isFinal && committedEnd >= chunkEnd) {
        return { nextCursor, completedChunk: statusRes };
      }
      if (nextCursor < chunkStart || nextCursor > chunkEnd) {
        throw new Error(
          `GCS upload offset (${nextCursor}) is outside current chunk window [${chunkStart}, ${chunkEnd}].`,
        );
      }
      return { nextCursor };
    }
    if (isRetryableStatus(statusRes.statusCode)) {
      return { nextCursor: chunkStart };
    }
    throw new GcsHttpError(
      statusRes.statusCode,
      `GCS upload status query failed (HTTP ${statusRes.statusCode}): ${this.extractErrorMessage(statusRes.body)}`,
    );
  }

  private async cancelUploadSession(sessionUri: string): Promise<void> {
    try {
      await this.rawRequest(
        sessionUri,
        "DELETE",
        {
          "Content-Length": "0",
        },
        undefined,
      );
    } catch {
      // Best-effort cancellation (GCS returns 499 when canceled)
    }
  }

  private buildResumableInitUrl(bucketName: string, objectName: string): string {
    const encodedBucket = encodeURIComponent(bucketName);
    const encodedName = encodeURIComponent(objectName);
    return `${this.apiBaseUrl}/upload/storage/v1/b/${encodedBucket}/o?uploadType=resumable&ifGenerationMatch=0&name=${encodedName}`;
  }

  private extractAndValidateSessionUri(
    headers: http.IncomingHttpHeaders,
  ): string {
    const rawLocation = headers.location;
    const location = Array.isArray(rawLocation) ? rawLocation[0] : rawLocation;
    if (!location) {
      throw new Error(
        "GCS resumable upload response did not include a Location header.",
      );
    }
    let parsed: URL;
    try {
      parsed = new URL(location);
    } catch {
      throw new Error("GCS returned an invalid resumable session URI.");
    }

    if (this.isDefaultGoogleApi) {
      const trustedHost =
        parsed.hostname === "storage.googleapis.com" ||
        parsed.hostname.endsWith(".storage.googleapis.com") ||
        parsed.hostname === "www.googleapis.com";
      const validPort = parsed.port === "" || parsed.port === "443";
      const noUserInfo = parsed.username === "" && parsed.password === "";
      if (parsed.protocol !== "https:" || !trustedHost || !validPort || !noUserInfo) {
        throw new Error(
          `Refusing untrusted GCS resumable session URI host: ${parsed.hostname}`,
        );
      }
    } else {
      const expectedOrigin = new URL(this.apiBaseUrl).origin;
      if (parsed.origin !== expectedOrigin) {
        throw new Error(
          `Refusing unexpected resumable session origin: ${parsed.origin}`,
        );
      }
    }
    return parsed.toString();
  }

  private formatGcsError(
    statusCode: number,
    body: string,
    bucketName: string,
    serviceAccountEmail: string,
  ): string {
    const detail = this.extractErrorMessage(body);
    if (statusCode === 404) {
      return `Bucket "${bucketName}" was not found (HTTP 404). Verify the bucket name in your GCP project.`;
    }
    if (statusCode === 403) {
      return `Permission denied on bucket "${bucketName}" (HTTP 403). Grant role "roles/storage.objectCreator" on gs://${bucketName} to ${serviceAccountEmail}. (${detail})`;
    }
    if (statusCode === 401) {
      return `Authentication rejected by Google Cloud Storage (HTTP 401). Check that the Service Account key has not been revoked. (${detail})`;
    }
    return `GCS returned HTTP ${statusCode}: ${detail}`;
  }

  private extractErrorMessage(body: string): string {
    if (!body) {
      return "empty response";
    }
    try {
      const parsed = JSON.parse(body) as { error?: { message?: string } };
      if (parsed.error?.message) {
        return parsed.error.message;
      }
    } catch {
      // Fallback to raw truncated text
    }
    return body.replace(/\s+/g, " ").trim().slice(0, 280);
  }

  private rawRequest(
    targetUrl: string,
    method: string,
    headers: Record<string, string>,
    body?: Buffer,
  ): Promise<RawHttpResponse> {
    return new Promise((resolve, reject) => {
      const url = new URL(targetUrl);
      const client = url.protocol === "http:" ? http : https;
      const req = client.request(
        url,
        {
          method,
          headers,
          timeout: this.requestTimeoutMs,
        },
        (res) => {
          const chunks: Buffer[] = [];
          let total = 0;
          res.on("data", (chunk: Buffer) => {
            total += chunk.length;
            if (total <= 128 * 1024) {
              chunks.push(chunk);
            }
          });
          res.on("end", () => {
            resolve({
              statusCode: res.statusCode ?? 0,
              headers: res.headers,
              body: Buffer.concat(chunks).toString("utf8"),
            });
          });
          res.on("error", reject);
        },
      );
      req.on("timeout", () => {
        const timeoutErr = new Error(
          `GCS ${method} request timed out.`,
        ) as NodeJS.ErrnoException;
        timeoutErr.code = "ETIMEDOUT";
        req.destroy(timeoutErr);
      });
      req.on("error", reject);
      if (body && body.length > 0) {
        req.write(body);
      }
      req.end();
    });
  }
}
