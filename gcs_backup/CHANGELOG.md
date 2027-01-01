# Changelog

## 1.0.2

- Added native Home Assistant dashboard entities (`sensor.gcs_backup_status`, `sensor.gcs_backup_last_snapshot`, and `binary_sensor.gcs_backup_problem`) optimized for visual Tile cards, updating live on backup/config events with a 60s HA Core restart heartbeat.

## 1.0.1

- Added transparent Home Assistant Add-on Store presentation graphics (`icon.png` 128×128 and `logo.png` 512×512) and matching Ingress UI favicon.
- Added CI/Release validation checks for `icon.png` and `logo.png`.

## 1.0.0

- Initial hardened release (`ghcr.io/rax85/home-assistant-gcs-backup-addon`).
- On-demand and optional weekly/monthly encrypted, database-free (`homeassistant_exclude_database: true`) Home Assistant snapshots streamed directly to write-only Google Cloud Storage (`roles/storage.objectCreator`, `ifGenerationMatch=0`, server-enforced `md5Hash`).
- Built-in Ingress-only Web UI with Credentials & Bucket setup form, zero-object GCS write verification, step-by-step GCP & SD-card recovery instructions, configurable local retention, and snapshot receipt history.
- Zero external runtime npm dependencies, non-root `UID 10001`, strict `apparmor.txt`, and multi-arch (`aarch64`, `amd64`) GHCR images.
