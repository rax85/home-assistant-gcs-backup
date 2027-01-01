export type StorageClassChoice =
  | "DEFAULT"
  | "ARCHIVE"
  | "COLDLINE"
  | "NEARLINE"
  | "STANDARD";

export type ScheduleChoice = "manual" | "weekly" | "monthly";

export type BackupTrigger = "manual" | "scheduled";

export interface ParsedServiceAccount {
  type: "service_account";
  project_id: string;
  private_key_id?: string;
  private_key: string;
  client_email: string;
  token_uri: string;
}

export interface AddonConfig {
  bucketName: string;
  objectPrefix: string;
  storageClass: StorageClassChoice;
  serviceAccountJson: string;
  serviceAccountEmail: string;
  projectId: string;
  backupPassword: string;
  excludeDatabase: boolean;
  localRetentionCount: number;
  schedule: ScheduleChoice;
  lastVerifiedAt?: string;
}

export interface PublicConfig {
  configured: boolean;
  hasServiceAccount: boolean;
  serviceAccountEmail: string;
  projectId: string;
  hasBackupPassword: boolean;
  bucketName: string;
  objectPrefix: string;
  storageClass: StorageClassChoice;
  excludeDatabase: boolean;
  localRetentionCount: number;
  schedule: ScheduleChoice;
  lastVerifiedAt?: string;
}

export interface ConfigUpdateInput {
  bucketName: string;
  objectPrefix?: string;
  storageClass?: StorageClassChoice;
  serviceAccountJson?: string;
  backupPassword?: string;
  excludeDatabase?: boolean;
  localRetentionCount?: number;
  schedule?: ScheduleChoice;
}

export interface VerifyCredentialsInput {
  bucketName?: string;
  objectPrefix?: string;
  serviceAccountJson?: string;
}

export interface BackupReceipt {
  id: string;
  slug: string;
  name: string;
  note: string;
  trigger: BackupTrigger;
  excludeDatabase: boolean;
  objectName: string;
  gcsUri: string;
  sizeBytes: number;
  md5Base64: string;
  sha256Hex: string;
  gcsGeneration: string;
  status: "verified" | "failed";
  localDeleted: boolean;
  createdByAddon: boolean;
  startedAt: string;
  finishedAt: string;
  error?: string;
}

export type JobPhase =
  | "creating_snapshot"
  | "hashing"
  | "uploading"
  | "pruning"
  | "done"
  | "failed";

export interface ActiveJobStatus {
  jobId: string;
  trigger: BackupTrigger;
  note: string;
  phase: JobPhase;
  message: string;
  bytesUploaded: number;
  totalBytes: number;
  startedAt: string;
  finishedAt?: string;
  error?: string;
}

export interface SupervisorBackupInfo {
  slug: string;
  name: string;
  date: string;
  protected: boolean;
  size: number;
  compressed?: boolean;
}
