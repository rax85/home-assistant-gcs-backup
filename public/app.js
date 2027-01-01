"use strict";

(() => {
  const CSRF_HEADERS = {
    "Content-Type": "application/json",
    "X-Requested-With": "ha-gcs-backup",
  };

  let currentConfig = null;
  let pollTimer = null;
  let initialLoadDone = false;

  const els = {
    readinessBadge: document.getElementById("readiness-badge"),
    versionBadge: document.getElementById("version-badge"),
    scheduleSummary: document.getElementById("schedule-summary"),
    verifiedTimestamp: document.getElementById("verified-timestamp"),
    setupGuide: document.getElementById("setup-guide"),

    jobSection: document.getElementById("job-section"),
    jobPhaseBadge: document.getElementById("job-phase-badge"),
    jobMessage: document.getElementById("job-message"),
    jobProgress: document.getElementById("job-progress"),
    jobBytes: document.getElementById("job-bytes"),

    backupForm: document.getElementById("backup-form"),
    snapshotNote: document.getElementById("snapshot-note"),
    runExcludeDb: document.getElementById("run-exclude-db"),
    runBackupBtn: document.getElementById("run-backup-btn"),
    runDisabledHint: document.getElementById("run-disabled-hint"),
    backupFeedback: document.getElementById("backup-feedback"),

    configForm: document.getElementById("config-form"),
    bucketName: document.getElementById("bucket-name"),
    objectPrefix: document.getElementById("object-prefix"),
    saJson: document.getElementById("service-account-json"),
    saFileInput: document.getElementById("sa-file-input"),
    saFileName: document.getElementById("sa-file-name"),
    saSavedBanner: document.getElementById("sa-saved-banner"),
    saRequiredMark: document.getElementById("sa-required-mark"),
    backupPassword: document.getElementById("backup-password"),
    pwSavedBanner: document.getElementById("pw-saved-banner"),
    pwRequiredMark: document.getElementById("pw-required-mark"),
    togglePassword: document.getElementById("toggle-password"),
    cfgExcludeDb: document.getElementById("cfg-exclude-db"),
    localRetention: document.getElementById("local-retention"),
    verifyBtn: document.getElementById("verify-btn"),
    saveConfigBtn: document.getElementById("save-config-btn"),
    configFeedback: document.getElementById("config-feedback"),

    receiptsCount: document.getElementById("receipts-count"),
    receiptsEmpty: document.getElementById("receipts-empty"),
    receiptsTableWrap: document.getElementById("receipts-table-wrap"),
    receiptsTbody: document.getElementById("receipts-tbody"),
  };

  // Polite live region for field validation announcements
  const announcer = document.createElement("div");
  announcer.setAttribute("aria-live", "polite");
  announcer.className = "visually-hidden";
  document.body.append(announcer);
  let announceTimer = null;

  function linkError(el, shown) {
    const errorId = el.dataset.error;
    if (!errorId) return;
    const ids = (el.getAttribute("aria-describedby") || "")
      .split(/\s+/)
      .filter((id) => id && id !== errorId);
    if (shown) ids.push(errorId);
    if (ids.length) el.setAttribute("aria-describedby", ids.join(" "));
    else el.removeAttribute("aria-describedby");
  }

  function announceFieldError(el) {
    const errorEl = el.dataset.error ? document.getElementById(el.dataset.error) : null;
    if (!errorEl) return;
    clearTimeout(announceTimer);
    announcer.textContent = "";
    announceTimer = setTimeout(() => {
      announcer.textContent = errorEl.textContent.replace(/\s+/g, " ").trim();
    }, 350);
  }

  const supportsUserInvalid =
    typeof CSS !== "undefined" &&
    typeof CSS.supports === "function" &&
    CSS.supports("selector(:user-invalid)");

  function syncFieldValidity(el, announce) {
    if (!el || !el.matches || !el.matches("input, textarea, select")) return;
    validateCustomField(el);
    const invalid =
      (supportsUserInvalid && el.matches(":user-invalid")) ||
      (!el.validity.valid && el.classList.contains("user-invalid-fallback"));
    el.setAttribute("aria-invalid", invalid ? "true" : "false");
    linkError(el, invalid);
    if (invalid && announce) {
      announceFieldError(el);
    }
  }

  function validateCustomField(el) {
    if (el === els.bucketName) {
      const cleaned = el.value.trim().replace(/^gs:\/\//, "").replace(/\/+$/, "");
      if (cleaned !== el.value) {
        el.value = cleaned;
      }
      if (!cleaned) {
        el.setCustomValidity("GCS bucket name is required.");
      } else if (!/^[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]$/.test(cleaned) || cleaned.includes("..")) {
        el.setCustomValidity("Use 3-222 lowercase letters, numbers, hyphens, dots, or underscores.");
      } else {
        el.setCustomValidity("");
      }
    } else if (el === els.objectPrefix) {
      const val = el.value.trim();
      if (val.includes("..") || val.includes("\\")) {
        el.setCustomValidity("Object prefix cannot contain '..' or backslashes.");
      } else {
        el.setCustomValidity("");
      }
    } else if (el === els.saJson) {
      const raw = el.value.trim();
      if (!raw) {
        if (currentConfig && currentConfig.hasServiceAccount) {
          el.setCustomValidity("");
        } else {
          el.setCustomValidity("GCP Service Account Key JSON is required.");
        }
        return;
      }
      try {
        const parsed = JSON.parse(raw);
        if (
          !parsed ||
          parsed.type !== "service_account" ||
          typeof parsed.client_email !== "string" ||
          typeof parsed.private_key !== "string" ||
          !parsed.private_key.includes("BEGIN PRIVATE KEY")
        ) {
          el.setCustomValidity("Paste a valid GCP Service Account JSON key.");
        } else if (
          parsed.token_uri &&
          parsed.token_uri !== "https://oauth2.googleapis.com/token"
        ) {
          el.setCustomValidity("token_uri must be https://oauth2.googleapis.com/token.");
        } else {
          el.setCustomValidity("");
        }
      } catch {
        el.setCustomValidity("Service Account Key must be valid JSON.");
      }
    } else if (el === els.backupPassword) {
      const val = el.value;
      if (!val && currentConfig && currentConfig.hasBackupPassword) {
        el.setCustomValidity("");
      } else if (val.length < 12) {
        el.setCustomValidity("Encryption password must be at least 12 characters.");
      } else {
        el.setCustomValidity("");
      }
    }
  }

  function showBanner(el, kind, message) {
    el.hidden = false;
    el.className = `banner banner-${kind}`;
    el.textContent = message;
  }

  function hideBanner(el) {
    el.hidden = true;
    el.textContent = "";
  }

  function formatBytes(bytes) {
    if (!bytes || bytes <= 0) return "0 B";
    const units = ["B", "KB", "MB", "GB"];
    let idx = 0;
    let value = bytes;
    while (value >= 1024 && idx < units.length - 1) {
      value /= 1024;
      idx += 1;
    }
    return `${value.toFixed(idx === 0 ? 0 : 1)} ${units[idx]}`;
  }

  function formatDate(iso) {
    if (!iso) return "";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toLocaleString();
  }

  async function apiRequest(path, options) {
    const res = await fetch(path, options);
    let data = {};
    try {
      data = await res.json();
    } catch {
      // Non-JSON response
    }
    if (!res.ok) {
      throw new Error(data.error || `Request failed with HTTP ${res.status}`);
    }
    return data;
  }

  function applyConfigToForm(cfg) {
    currentConfig = cfg;

    if (!initialLoadDone) {
      els.bucketName.value = cfg.bucketName || "";
      els.objectPrefix.value = cfg.objectPrefix || "";
      els.cfgExcludeDb.checked = cfg.excludeDatabase !== false;
      els.runExcludeDb.checked = cfg.excludeDatabase !== false;
      els.localRetention.value = String(
        cfg.localRetentionCount !== undefined ? cfg.localRetentionCount : 1,
      );

      const storageTarget = cfg.storageClass || "DEFAULT";
      els.configForm
        .querySelectorAll('input[name="storageClass"]')
        .forEach((radio) => {
          radio.checked = radio.value === storageTarget;
        });

      const scheduleTarget = cfg.schedule || "manual";
      els.configForm
        .querySelectorAll('input[name="schedule"]')
        .forEach((radio) => {
          radio.checked = radio.value === scheduleTarget;
        });

      // Collapse setup guide automatically once already configured
      els.setupGuide.open = !cfg.configured;
      initialLoadDone = true;
    }

    if (cfg.hasServiceAccount) {
      els.saSavedBanner.hidden = false;
      els.saSavedBanner.textContent = `Saved key: ${cfg.serviceAccountEmail} (project: ${cfg.projectId}) — leave blank to keep current key`;
      els.saRequiredMark.hidden = true;
      els.saJson.required = false;
    } else {
      els.saSavedBanner.hidden = true;
      els.saRequiredMark.hidden = false;
      els.saJson.required = true;
    }

    if (cfg.hasBackupPassword) {
      els.pwSavedBanner.hidden = false;
      els.pwSavedBanner.textContent =
        "Encryption password is saved (write-only) — leave blank to keep current password";
      els.pwRequiredMark.hidden = true;
      els.backupPassword.required = false;
    } else {
      els.pwSavedBanner.hidden = true;
      els.pwRequiredMark.hidden = false;
      els.backupPassword.required = true;
    }

    if (cfg.lastVerifiedAt) {
      els.verifiedTimestamp.textContent = `Last GCS check: ${formatDate(cfg.lastVerifiedAt)}`;
    } else {
      els.verifiedTimestamp.textContent = "Not yet verified";
    }

    if (cfg.configured && cfg.lastVerifiedAt) {
      els.readinessBadge.className = "badge badge-ok";
      els.readinessBadge.textContent = "Ready & Verified";
    } else if (cfg.configured) {
      els.readinessBadge.className = "badge badge-info";
      els.readinessBadge.textContent = "Configured";
    } else {
      els.readinessBadge.className = "badge badge-warn";
      els.readinessBadge.textContent = "Setup Required";
    }
  }

  function renderActiveJob(activeJob, configured) {
    const running =
      activeJob &&
      activeJob.phase !== "done" &&
      activeJob.phase !== "failed";

    els.runBackupBtn.disabled = !configured || Boolean(running);
    els.runDisabledHint.hidden = configured && !running;
    if (!configured) {
      els.runDisabledHint.textContent =
        "Save valid GCS credentials and encryption password below to enable backups.";
    } else if (running) {
      els.runDisabledHint.textContent = "A snapshot job is currently running...";
    }

    if (!activeJob) {
      els.jobSection.hidden = true;
      stopPolling();
      return;
    }

    els.jobSection.hidden = false;
    els.jobMessage.textContent = activeJob.message || "";

    if (activeJob.phase === "done") {
      els.jobPhaseBadge.className = "badge badge-ok";
      els.jobPhaseBadge.textContent = "Verified";
      els.jobProgress.value = 100;
      els.jobBytes.textContent = activeJob.totalBytes
        ? `${formatBytes(activeJob.totalBytes)} verified in GCS`
        : "";
      stopPolling();
    } else if (activeJob.phase === "failed") {
      els.jobPhaseBadge.className = "badge badge-err";
      els.jobPhaseBadge.textContent = "Failed";
      els.jobProgress.value = 0;
      els.jobBytes.textContent = "";
      stopPolling();
    } else {
      els.jobPhaseBadge.className = "badge badge-info";
      els.jobPhaseBadge.textContent = "In Progress";
      if (activeJob.phase === "uploading" && activeJob.totalBytes > 0) {
        const pct = Math.min(
          100,
          Math.round((activeJob.bytesUploaded / activeJob.totalBytes) * 100),
        );
        els.jobProgress.value = pct;
        els.jobBytes.textContent = `${formatBytes(activeJob.bytesUploaded)} / ${formatBytes(activeJob.totalBytes)} (${pct}%)`;
      } else if (activeJob.phase === "pruning") {
        els.jobProgress.value = 95;
        els.jobBytes.textContent = "Applying local retention...";
      } else if (activeJob.phase === "hashing") {
        els.jobProgress.value = 25;
        els.jobBytes.textContent = "Computing MD5 & SHA-256...";
      } else {
        els.jobProgress.removeAttribute("value");
        els.jobBytes.textContent = "Waiting for Home Assistant Supervisor...";
      }
      startPolling();
    }
  }

  function renderReceipts(receipts) {
    const list = Array.isArray(receipts) ? receipts : [];
    els.receiptsCount.textContent = `${list.length} snapshot${list.length === 1 ? "" : "s"}`;

    if (list.length === 0) {
      els.receiptsEmpty.hidden = false;
      els.receiptsTableWrap.hidden = true;
      return;
    }

    els.receiptsEmpty.hidden = true;
    els.receiptsTableWrap.hidden = false;
    els.receiptsTbody.replaceChildren();

    for (const r of list) {
      const tr = document.createElement("tr");

      // Column 1: Date & Trigger
      const tdDate = document.createElement("td");
      const dateStrong = document.createElement("strong");
      dateStrong.textContent = formatDate(r.startedAt);
      const triggerMeta = document.createElement("div");
      triggerMeta.className = "hint-inline";
      triggerMeta.textContent = `${r.trigger === "scheduled" ? "Scheduled" : "Manual"} · ${r.excludeDatabase ? "DB excluded" : "Full w/ DB"}`;
      tdDate.append(dateStrong, triggerMeta);

      // Column 2: Note & GCS URI
      const tdUri = document.createElement("td");
      const uriBox = document.createElement("div");
      uriBox.className = "uri-cell";
      const noteDiv = document.createElement("div");
      noteDiv.textContent = r.note || "(No note)";
      uriBox.append(noteDiv);
      if (r.gcsUri) {
        const uriCode = document.createElement("code");
        uriCode.textContent = r.gcsUri;
        const copyBtn = document.createElement("button");
        copyBtn.type = "button";
        copyBtn.className = "btn btn-copy btn-small";
        copyBtn.textContent = "Copy URI";
        copyBtn.addEventListener("click", () => copyText(r.gcsUri, copyBtn));
        uriBox.append(uriCode, copyBtn);
      }
      tdUri.append(uriBox);

      // Column 3: Size & Checksums
      const tdHash = document.createElement("td");
      const sizeDiv = document.createElement("div");
      sizeDiv.textContent = r.sizeBytes ? formatBytes(r.sizeBytes) : "—";
      tdHash.append(sizeDiv);
      if (r.sha256Hex) {
        const shaSpan = document.createElement("span");
        shaSpan.className = "hash-line";
        shaSpan.textContent = `SHA256: ${r.sha256Hex.slice(0, 16)}…`;
        tdHash.append(shaSpan);
      }
      if (r.md5Base64) {
        const md5Span = document.createElement("span");
        md5Span.className = "hash-line";
        md5Span.textContent = `MD5: ${r.md5Base64}`;
        tdHash.append(md5Span);
      }

      // Column 4: Local SD Copy
      const tdLocal = document.createElement("td");
      if (!r.slug) {
        tdLocal.textContent = "—";
      } else if (r.localDeleted) {
        tdLocal.textContent = "Pruned after verify";
      } else {
        tdLocal.textContent = `Kept (${r.slug})`;
      }

      // Column 5: Status
      const tdStatus = document.createElement("td");
      const badge = document.createElement("span");
      if (r.status === "verified") {
        badge.className = "badge badge-ok";
        badge.textContent = "Verified in GCS";
      } else {
        badge.className = "badge badge-err";
        badge.textContent = "Failed";
      }
      tdStatus.append(badge);
      if (r.error) {
        const errSpan = document.createElement("span");
        errSpan.className = "error-detail";
        errSpan.textContent = r.error;
        tdStatus.append(errSpan);
      }

      tr.append(tdDate, tdUri, tdHash, tdLocal, tdStatus);
      els.receiptsTbody.append(tr);
    }
  }

  async function refreshStatus() {
    try {
      const data = await apiRequest("./api/status", { method: "GET" });
      els.versionBadge.textContent = `v${data.version || "1.0.0"}`;
      els.scheduleSummary.textContent = `Schedule: ${data.nextScheduledDescription || "Manual on-demand only"}`;
      applyConfigToForm(data.config);
      renderActiveJob(data.activeJob, Boolean(data.config && data.config.configured));
      renderReceipts(data.receipts);
    } catch (err) {
      showBanner(
        els.configFeedback,
        "err",
        `Could not load add-on status: ${err.message}`,
      );
    }
  }

  function startPolling() {
    if (pollTimer !== null) return;
    pollTimer = setInterval(() => {
      void refreshStatus();
    }, 1500);
  }

  function stopPolling() {
    if (pollTimer !== null) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
  }

  function fallbackCopyText(text) {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.className = "visually-hidden";
    document.body.append(ta);
    ta.select();
    let ok = false;
    try {
      ok = document.execCommand("copy");
    } catch {
      ok = false;
    } finally {
      ta.remove();
    }
    return ok;
  }

  async function copyText(text, buttonEl) {
    const original = buttonEl.textContent;
    let copied = false;
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      try {
        await navigator.clipboard.writeText(text);
        copied = true;
      } catch {
        copied = fallbackCopyText(text);
      }
    } else {
      copied = fallbackCopyText(text);
    }
    buttonEl.textContent = copied ? "Copied" : "Copy failed";
    setTimeout(() => {
      buttonEl.textContent = original;
    }, 1600);
  }

  function readSelectedRadio(name, fallback) {
    const checked = els.configForm.querySelector(`input[name="${name}"]:checked`);
    return checked ? checked.value : fallback;
  }

  function buildConfigPayload() {
    return {
      bucketName: els.bucketName.value.trim(),
      objectPrefix: els.objectPrefix.value.trim(),
      storageClass: readSelectedRadio("storageClass", "DEFAULT"),
      serviceAccountJson: els.saJson.value.trim(),
      backupPassword: els.backupPassword.value,
      excludeDatabase: els.cfgExcludeDb.checked,
      localRetentionCount: Number.parseInt(els.localRetention.value, 10),
      schedule: readSelectedRadio("schedule", "manual"),
    };
  }

  // Copy buttons for setup guide code blocks
  document.querySelectorAll(".btn-copy[data-copy-target='prev']").forEach((btn) => {
    btn.addEventListener("click", () => {
      const pre = btn.previousElementSibling;
      if (pre && pre.textContent) {
        void copyText(pre.textContent.trim(), btn);
      }
    });
  });

  // Load GCP Service Account .json locally in browser memory
  els.saFileInput.addEventListener("change", async () => {
    const file = els.saFileInput.files && els.saFileInput.files[0];
    if (!file) return;
    els.saFileName.textContent = file.name;
    try {
      const text = await file.text();
      els.saJson.value = text.trim();
      els.saJson.classList.remove("user-invalid-fallback");
      syncFieldValidity(els.saJson, false);
    } catch {
      showBanner(els.configFeedback, "err", "Failed to read the selected JSON file.");
    }
  });

  // Password show/hide toggle
  els.togglePassword.addEventListener("click", () => {
    const isPassword = els.backupPassword.type === "password";
    els.backupPassword.type = isPassword ? "text" : "password";
    els.togglePassword.setAttribute("aria-pressed", isPassword ? "true" : "false");
    els.togglePassword.textContent = isPassword ? "Hide" : "Show";
  });

  // Validation wiring (blur validates, input clears, submit checks all)
  const validatedFields = [
    els.bucketName,
    els.objectPrefix,
    els.saJson,
    els.backupPassword,
  ];
  for (const field of validatedFields) {
    field.setAttribute("aria-invalid", "false");
    field.addEventListener("blur", () => {
      validateCustomField(field);
      if (!supportsUserInvalid && !field.validity.valid) {
        field.classList.add("user-invalid-fallback");
      }
      syncFieldValidity(field, true);
    });
    field.addEventListener("input", () => {
      validateCustomField(field);
      if (field.validity.valid) {
        field.classList.remove("user-invalid-fallback");
      }
      syncFieldValidity(field, false);
    });
  }

  // Verify credentials & bucket write access without creating an object
  els.verifyBtn.addEventListener("click", async () => {
    hideBanner(els.configFeedback);
    validateCustomField(els.bucketName);
    validateCustomField(els.objectPrefix);
    validateCustomField(els.saJson);

    for (const f of [els.bucketName, els.objectPrefix, els.saJson]) {
      if (!f.validity.valid) {
        f.classList.add("user-invalid-fallback");
        syncFieldValidity(f, true);
        f.focus();
        return;
      }
    }

    els.verifyBtn.disabled = true;
    showBanner(
      els.configFeedback,
      "info",
      "Testing Service Account key and GCS write-only access (zero objects created)...",
    );
    try {
      const result = await apiRequest("./api/verify", {
        method: "POST",
        headers: CSRF_HEADERS,
        body: JSON.stringify({
          bucketName: els.bucketName.value.trim(),
          objectPrefix: els.objectPrefix.value.trim(),
          serviceAccountJson: els.saJson.value.trim(),
        }),
      });
      showBanner(els.configFeedback, "ok", result.message);
      await refreshStatus();
    } catch (err) {
      showBanner(els.configFeedback, "err", err.message);
    } finally {
      els.verifyBtn.disabled = false;
    }
  });

  // Save configuration
  els.configForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    hideBanner(els.configFeedback);

    let firstInvalid = null;
    for (const field of validatedFields) {
      validateCustomField(field);
      if (!field.validity.valid) {
        field.classList.add("user-invalid-fallback");
        syncFieldValidity(field, false);
        if (!firstInvalid) firstInvalid = field;
      }
    }
    if (firstInvalid) {
      firstInvalid.focus();
      announceFieldError(firstInvalid);
      return;
    }

    els.saveConfigBtn.disabled = true;
    try {
      const payload = buildConfigPayload();
      const result = await apiRequest("./api/config", {
        method: "POST",
        headers: CSRF_HEADERS,
        body: JSON.stringify(payload),
      });
      // Clear secret inputs after saving so they do not stay in DOM
      els.saJson.value = "";
      els.backupPassword.value = "";
      els.backupPassword.type = "password";
      els.togglePassword.textContent = "Show";
      els.togglePassword.setAttribute("aria-pressed", "false");
      els.saFileInput.value = "";
      els.saFileName.textContent = "No file loaded";
      els.runExcludeDb.checked = result.config.excludeDatabase !== false;

      showBanner(
        els.configFeedback,
        "ok",
        `Configuration saved for gs://${result.config.bucketName}/${result.config.objectPrefix}. Click "Verify Credentials & Write Access" to confirm IAM permissions.`,
      );
      await refreshStatus();
    } catch (err) {
      showBanner(els.configFeedback, "err", err.message);
    } finally {
      els.saveConfigBtn.disabled = false;
    }
  });

  // Run Snapshot & Archive Now
  els.backupForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    hideBanner(els.backupFeedback);
    els.runBackupBtn.disabled = true;

    try {
      const res = await apiRequest("./api/backups/run", {
        method: "POST",
        headers: CSRF_HEADERS,
        body: JSON.stringify({
          note: els.snapshotNote.value.trim(),
          excludeDatabase: els.runExcludeDb.checked,
        }),
      });
      els.snapshotNote.value = "";
      renderActiveJob(res.status, true);
      startPolling();
    } catch (err) {
      showBanner(els.backupFeedback, "err", err.message);
      await refreshStatus();
    }
  });

  void refreshStatus();
})();
