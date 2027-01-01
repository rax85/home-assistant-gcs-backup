import crypto from "node:crypto";
import http from "node:http";
import https from "node:https";
import type { ParsedServiceAccount } from "./types.js";
import { GOOGLE_OAUTH_TOKEN_URI } from "./validation.js";

export const GCS_WRITE_SCOPE =
  "https://www.googleapis.com/auth/devstorage.read_write";

interface CachedToken {
  cacheKey: string;
  accessToken: string;
  expiresAtMs: number;
}

export interface TokenProviderOptions {
  /** Override token endpoint ONLY in automated tests */
  tokenEndpointOverride?: string;
  timeoutMs?: number;
}

function base64UrlEncode(input: Buffer | string): string {
  const buf = typeof input === "string" ? Buffer.from(input, "utf8") : input;
  return buf
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

export class GcsTokenProvider {
  private cached: CachedToken | null = null;
  private readonly tokenEndpoint: string;
  private readonly timeoutMs: number;

  constructor(options: TokenProviderOptions = {}) {
    this.tokenEndpoint =
      options.tokenEndpointOverride ?? GOOGLE_OAUTH_TOKEN_URI;
    this.timeoutMs = options.timeoutMs ?? 15_000;
  }

  invalidate(): void {
    this.cached = null;
  }

  async getAccessToken(sa: ParsedServiceAccount): Promise<string> {
    const cacheKey = crypto
      .createHash("sha256")
      .update(`${sa.client_email}\n${sa.private_key}`)
      .digest("hex");

    const nowMs = Date.now();
    if (
      this.cached &&
      this.cached.cacheKey === cacheKey &&
      this.cached.expiresAtMs - 300_000 > nowMs
    ) {
      return this.cached.accessToken;
    }

    const assertion = this.createSignedJwt(sa, Math.floor(nowMs / 1000));
    const formBody = new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion,
    }).toString();

    const response = await this.postForm(this.tokenEndpoint, formBody);
    if (response.statusCode !== 200) {
      let detail = response.body.slice(0, 300);
      try {
        const parsed = JSON.parse(response.body) as {
          error?: string;
          error_description?: string;
        };
        if (parsed.error_description || parsed.error) {
          detail = `${parsed.error ?? "oauth_error"}: ${parsed.error_description ?? ""}`.trim();
        }
      } catch {
        // Keep truncated raw detail
      }
      throw new Error(
        `Google OAuth token exchange failed (HTTP ${response.statusCode}): ${detail}`,
      );
    }

    let tokenJson: { access_token?: unknown; expires_in?: unknown };
    try {
      tokenJson = JSON.parse(response.body) as {
        access_token?: unknown;
        expires_in?: unknown;
      };
    } catch {
      throw new Error("Google OAuth token endpoint returned malformed JSON.");
    }

    if (
      typeof tokenJson.access_token !== "string" ||
      tokenJson.access_token.length === 0
    ) {
      throw new Error(
        "Google OAuth token endpoint response did not include an access_token.",
      );
    }

    const expiresInSec =
      typeof tokenJson.expires_in === "number" && tokenJson.expires_in > 0
        ? tokenJson.expires_in
        : 3600;

    this.cached = {
      cacheKey,
      accessToken: tokenJson.access_token,
      expiresAtMs: nowMs + expiresInSec * 1000,
    };
    return tokenJson.access_token;
  }

  private createSignedJwt(sa: ParsedServiceAccount, iatSec: number): string {
    const header = base64UrlEncode(JSON.stringify({ alg: "RS256", typ: "JWT" }));
    const claims = base64UrlEncode(
      JSON.stringify({
        iss: sa.client_email,
        scope: GCS_WRITE_SCOPE,
        aud: GOOGLE_OAUTH_TOKEN_URI,
        iat: iatSec,
        exp: iatSec + 3600,
      }),
    );
    const signingInput = `${header}.${claims}`;
    const signature = crypto.sign(
      "RSA-SHA256",
      Buffer.from(signingInput, "utf8"),
      sa.private_key,
    );
    return `${signingInput}.${base64UrlEncode(signature)}`;
  }

  private postForm(
    endpoint: string,
    body: string,
  ): Promise<{ statusCode: number; body: string }> {
    return new Promise((resolve, reject) => {
      const url = new URL(endpoint);
      const client = url.protocol === "http:" ? http : https;
      const req = client.request(
        url,
        {
          method: "POST",
          timeout: this.timeoutMs,
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
            "Content-Length": Buffer.byteLength(body),
            Accept: "application/json",
          },
        },
        (res) => {
          const chunks: Buffer[] = [];
          let total = 0;
          res.on("data", (chunk: Buffer) => {
            total += chunk.length;
            if (total <= 64 * 1024) {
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
        req.destroy(new Error("Google OAuth token request timed out."));
      });
      req.on("error", reject);
      req.write(body);
      req.end();
    });
  }
}
