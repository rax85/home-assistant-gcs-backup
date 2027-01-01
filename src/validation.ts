import crypto from "node:crypto";
import type {
  ParsedServiceAccount,
  ScheduleChoice,
  StorageClassChoice,
} from "./types.js";

export const GOOGLE_OAUTH_TOKEN_URI = "https://oauth2.googleapis.com/token";
export const MIN_BACKUP_PASSWORD_LENGTH = 12;
export const MAX_NOTE_LENGTH = 120;

const VALID_STORAGE_CLASSES = new Set<StorageClassChoice>([
  "DEFAULT",
  "ARCHIVE",
  "COLDLINE",
  "NEARLINE",
  "STANDARD",
]);

const VALID_SCHEDULES = new Set<ScheduleChoice>([
  "manual",
  "weekly",
  "monthly",
]);

const BUCKET_NAME_RE = /^[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]$/;
const IPV4_RE = /^\d{1,3}(\.\d{1,3}){3}$/;
const BACKUP_SLUG_RE = /^[a-zA-Z0-9_-]{4,64}$/;

export class ValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ValidationError";
  }
}

export function normalizeBucketName(input: unknown): string {
  if (typeof input !== "string") {
    throw new ValidationError("GCS bucket name is required.");
  }
  let name = input.trim();
  if (name.startsWith("gs://")) {
    name = name.slice(5);
  }
  name = name.replace(/\/+$/, "");

  if (
    !BUCKET_NAME_RE.test(name) ||
    name.includes("..") ||
    name.includes("._") ||
    name.includes("_.") ||
    IPV4_RE.test(name)
  ) {
    throw new ValidationError(
      "Invalid GCS bucket name. Use 3–222 lowercase letters, digits, hyphens, dots, or underscores (for example: my-project-ha-backups).",
    );
  }
  return name;
}

export function normalizeObjectPrefix(input: unknown): string {
  if (input === undefined || input === null || input === "") {
    return "";
  }
  if (typeof input !== "string") {
    throw new ValidationError("Object prefix must be a string.");
  }
  let prefix = input.trim();
  if (prefix.length === 0) {
    return "";
  }
  if (/[\x00-\x1f\x7f\\]/.test(prefix)) {
    throw new ValidationError(
      "Object prefix cannot contain control characters or backslashes.",
    );
  }
  prefix = prefix.replace(/^\/+/, "").replace(/\/{2,}/g, "/");
  if (prefix.split("/").some((segment) => segment === "..")) {
    throw new ValidationError("Object prefix cannot contain '..' path segments.");
  }
  if (prefix.length > 200) {
    throw new ValidationError("Object prefix must be 200 characters or fewer.");
  }
  if (prefix.length > 0 && !prefix.endsWith("/")) {
    prefix = `${prefix}/`;
  }
  return prefix;
}

export function validateStorageClass(input: unknown): StorageClassChoice {
  if (input === undefined || input === null || input === "") {
    return "DEFAULT";
  }
  if (
    typeof input !== "string" ||
    !VALID_STORAGE_CLASSES.has(input as StorageClassChoice)
  ) {
    throw new ValidationError(
      "Invalid storage class. Choose DEFAULT, ARCHIVE, COLDLINE, NEARLINE, or STANDARD.",
    );
  }
  return input as StorageClassChoice;
}

export function validateSchedule(input: unknown): ScheduleChoice {
  if (input === undefined || input === null || input === "") {
    return "manual";
  }
  if (
    typeof input !== "string" ||
    !VALID_SCHEDULES.has(input as ScheduleChoice)
  ) {
    throw new ValidationError(
      "Invalid schedule. Choose manual, weekly, or monthly.",
    );
  }
  return input as ScheduleChoice;
}

export function validateLocalRetentionCount(input: unknown): number {
  if (input === undefined || input === null) {
    return 1;
  }
  const n = typeof input === "string" ? Number.parseInt(input, 10) : Number(input);
  if (!Number.isInteger(n) || n < -1 || n > 20) {
    throw new ValidationError(
      "Local retention count must be -1 (unlimited), 0 (delete immediately), or an integer between 1 and 20.",
    );
  }
  return n;
}

export function validateBackupPassword(password: unknown): string {
  if (typeof password !== "string") {
    throw new ValidationError("Backup encryption password is required.");
  }
  if (password.length < MIN_BACKUP_PASSWORD_LENGTH) {
    throw new ValidationError(
      `Backup encryption password must be at least ${MIN_BACKUP_PASSWORD_LENGTH} characters long.`,
    );
  }
  if (password.length > 256) {
    throw new ValidationError(
      "Backup encryption password must be 256 characters or fewer.",
    );
  }
  if (/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(password)) {
    throw new ValidationError(
      "Backup encryption password contains unsupported control characters.",
    );
  }
  return password;
}

export function parseAndValidateServiceAccount(
  rawJson: unknown,
): ParsedServiceAccount {
  if (typeof rawJson !== "string" || rawJson.trim().length === 0) {
    throw new ValidationError("GCP Service Account Key JSON is required.");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    throw new ValidationError(
      "GCP Service Account Key is not valid JSON. Paste the full downloaded .json key file.",
    );
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new ValidationError("GCP Service Account Key must be a JSON object.");
  }

  const obj = parsed as Record<string, unknown>;
  if (obj.type !== "service_account") {
    throw new ValidationError(
      'Invalid GCP key: expected "type": "service_account".',
    );
  }
  if (
    typeof obj.client_email !== "string" ||
    !obj.client_email.includes("@") ||
    obj.client_email.trim().length < 5
  ) {
    throw new ValidationError(
      'Invalid GCP key: missing valid "client_email".',
    );
  }
  if (
    typeof obj.project_id !== "string" ||
    obj.project_id.trim().length === 0
  ) {
    throw new ValidationError('Invalid GCP key: missing "project_id".');
  }
  if (
    typeof obj.private_key !== "string" ||
    !obj.private_key.includes("BEGIN PRIVATE KEY")
  ) {
    throw new ValidationError(
      'Invalid GCP key: missing PEM-encoded "private_key".',
    );
  }

  const tokenUri =
    obj.token_uri === undefined || obj.token_uri === ""
      ? GOOGLE_OAUTH_TOKEN_URI
      : obj.token_uri;
  if (typeof tokenUri !== "string" || tokenUri !== GOOGLE_OAUTH_TOKEN_URI) {
    throw new ValidationError(
      `Invalid GCP key: "token_uri" must be "${GOOGLE_OAUTH_TOKEN_URI}" (rejected untrusted token endpoint).`,
    );
  }

  try {
    const keyObj = crypto.createPrivateKey(obj.private_key);
    if (keyObj.asymmetricKeyType !== "rsa") {
      throw new ValidationError(
        "Invalid GCP key: private_key must be an RSA private key.",
      );
    }
  } catch (err) {
    if (err instanceof ValidationError) {
      throw err;
    }
    throw new ValidationError(
      "Invalid GCP key: private_key could not be parsed as a valid PEM RSA private key.",
    );
  }

  return {
    type: "service_account",
    project_id: obj.project_id.trim(),
    private_key_id:
      typeof obj.private_key_id === "string" ? obj.private_key_id : undefined,
    private_key: obj.private_key,
    client_email: obj.client_email.trim(),
    token_uri: tokenUri,
  };
}

export function sanitizeNote(note: unknown): string {
  if (typeof note !== "string") {
    return "";
  }
  return note
    .replace(/[\x00-\x1f\x7f]/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, MAX_NOTE_LENGTH);
}

export function sanitizeLabelSlug(note: string): string {
  return note
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 40)
    .replace(/-+$/g, "");
}

export function validateBackupSlug(slug: unknown): string {
  if (typeof slug !== "string" || !BACKUP_SLUG_RE.test(slug)) {
    throw new ValidationError(`Invalid Home Assistant backup slug: "${String(slug)}"`);
  }
  return slug;
}

export function buildGcsObjectName(params: {
  objectPrefix: string;
  slug: string;
  note: string;
  now?: Date;
}): string {
  const safeSlug = validateBackupSlug(params.slug);
  const ts = (params.now ?? new Date())
    .toISOString()
    .replace(/\.\d{3}Z$/, "Z")
    .replace(/:/g, "-");
  const noteSlug = sanitizeLabelSlug(params.note);
  const suffix = noteSlug ? `-${noteSlug}` : "";
  return `${params.objectPrefix}ha-snapshot-${ts}-${safeSlug}${suffix}.tar`;
}
