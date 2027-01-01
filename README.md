# Hardened Home Assistant GCS Archival Snapshot Backup

A clean-room, zero-runtime-dependency, security-hardened Home Assistant add-on for archiving **password-encrypted, database-free** Home Assistant configuration snapshots to a **write-only Google Cloud Storage (GCS)** archival bucket.

## Key Features

- **Database-free config snapshots (`homeassistant_exclude_database: true`):** Skips `home-assistant_v2.db` historical sensor bloat while preserving all HA configs, Device/Area registries, automations, Z-Wave S2 keys, Matter Hub bridges, Matter Server fabrics, and add-on settings (~15–50 MB per snapshot).
- **Write-only, ransomware-proof GCS uploads:** Works with a dedicated GCP Service Account granted **only `roles/storage.objectCreator`** (`storage.objects.create` — no `get`, `list`, or `delete`) plus `ifGenerationMatch=0` and server-verified `md5Hash`.
- **Zero-object connection verification:** Tests your GCP Service Account key and bucket write permissions by opening and immediately canceling (`DELETE` -> `499`) a resumable upload session without creating any object or incurring archival early-deletion fees.
- **Built-in Setup Guide & Credentials UI:** Ingress-only Web UI with step-by-step `gcloud` CLI and GCP Console setup instructions, write-only secret storage (`0600`), local SD-card retention pruning (strictly scoped to snapshots created by this add-on), optional weekly/monthly safety schedule, and bare-metal SD-card recovery steps.
- **Hardened container:** Zero external runtime npm dependencies, no `node_modules`/`npm`/`npx` in the final image, non-root `UID 10001`, strict Home Assistant `apparmor.txt`, `hassio_role: backup`, `host_network: false`, zero exposed LAN ports, and SHA256-pinned base images.

## Installation in Home Assistant

1. In Home Assistant, go to **Settings → Add-ons → Add-on Store**.
2. Click the **⋮** menu (top right) → **Repositories**.
3. Add `https://github.com/rax85/home-assistant-gcs-backup` and click **Add**.
4. Install **GCS Archival Snapshot Backup**, click **Start**, and click **Open Web UI** (or enable **Show in sidebar**).
5. Follow the built-in **Step-by-Step GCP Setup Guide** inside the UI to create a dedicated bucket and write-only Service Account, paste your credentials, click **Verify Credentials & Write Access**, and save.

## Local Development

```bash
npm ci
npm run typecheck
npm test
```
