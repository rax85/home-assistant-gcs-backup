# GCS Archival Snapshot Backup

A hardened, zero-runtime-dependency Home Assistant add-on that creates **password-encrypted, database-free** Home Assistant snapshots and streams them directly into a **write-only Google Cloud Storage (GCS)** archival bucket.

## Security Model

- **Write-only GCS vault (`roles/storage.objectCreator`):** Grant the add-on's Service Account only `storage.objects.create` on a dedicated backup bucket (separate from other buckets like photo archives). Uploads enforce `ifGenerationMatch=0`, so even if the Home Assistant host were compromised, an attacker cannot list, read, overwrite, or delete previously archived snapshots.
- **Mandatory encryption:** Every snapshot is encrypted locally by Home Assistant Supervisor using a >=12-character password before upload. The add-on verifies `protected: true` via Supervisor before streaming any bytes to GCS.
- **End-to-end integrity:** Computes `MD5` and `SHA-256` locally in constant memory and sends `md5Hash` in the GCS resumable upload metadata so GCS rejects corrupted uploads atomically.
- **Zero runtime npm dependencies:** Built strictly on Node.js standard library modules, running as non-root `UID 10001` under a strict AppArmor profile behind authenticated Home Assistant Ingress only.

## Setup Instructions

Full step-by-step `gcloud` CLI and GCP Console setup instructions, credential verification, and bare-metal SD-card restore instructions are built directly into the add-on's **Ingress Web UI** (**Open Web UI** after starting the add-on).

## Bare-Metal SD-Card Recovery

1. Flash a fresh Home Assistant OS image onto your new SD card or SSD and boot it.
2. On your computer, open `https://console.cloud.google.com/storage/browser/<your-bucket>` and download the latest `.tar` snapshot.
3. On Home Assistant's first-boot onboarding screen, select **Restore from Backup** and upload the `.tar` file.
4. Enter your Backup Encryption Password to restore your configuration, automations, Z-Wave JS UI keys, Matter Hub bridges, and add-ons.
