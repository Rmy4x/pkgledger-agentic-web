import { ManifestParser } from "./manifest-parser.js";
import { RegistryClient } from "./registry-client.js";
import { PolicyEngine } from "./policy-engine.js";
import { sealReceipt, verifyReceipt } from "../lib/receipt-chain.mjs";

/**
 * Shared reactive controller for the PkgLedger workbench.
 * Exported as App.page so manual UI controls and WebMCP/agent site actions share one state & rule set.
 */
export class PkgLedgerPage {
  constructor() {
    const initialPreset = ManifestParser.PRESETS["js-vulnerable"];
    this.state = {
      version: 1,
      presetId: initialPreset.id,
      manifestText: initialPreset.content,
      manifestFormat: "package.json",
      defaultEcosystem: initialPreset.defaultEcosystem,
      policy: {
        targetLicense: initialPreset.targetLicense,
        strictness: "standard",
      },
      scanReport: null,
      receipts: [],
      errorBanner: "",
      lastWalkthroughSteps: [],
    };
    this.scanning = false;
  }

  /**
   * Return plain JSON snapshot of workspace state for the agent runtime and bridge inspection.
   */
  getState() {
    return {
      version: this.state.version,
      presetId: this.state.presetId,
      manifestFormat: this.state.manifestFormat,
      manifestText: this.state.manifestText,
      policy: { ...this.state.policy },
      scanning: this.scanning,
      scanReport: this.state.scanReport ? JSON.parse(JSON.stringify(this.state.scanReport)) : null,
      receiptCount: this.state.receipts.length,
      latestReceipt: this.state.receipts.length
        ? JSON.parse(JSON.stringify(this.state.receipts[this.state.receipts.length - 1]))
        : null,
      receiptIds: this.state.receipts.map((r) => r.receiptId),
      unsupportedNote: this.readUnsupportedNote(),
    };
  }

  readUnsupportedNote() {
    if (typeof document === "undefined") return "";
    const el = document.querySelector("#unsupported-note");
    return el?.textContent?.trim() || "";
  }

  bumpVersion() {
    this.state.version += 1;
    return this.state.version;
  }

  clearError() {
    this.state.errorBanner = "";
    this.setText("#workspace-error", "");
  }

  setError(msg) {
    this.state.errorBanner = msg;
    this.setText("#workspace-error", msg);
  }

  setText(selector, text) {
    if (typeof document === "undefined") return;
    const el = document.querySelector(selector);
    if (el) el.textContent = text;
  }

  /**
   * Load one of the built-in real-world dependency presets.
   *
   * @param {string} presetId
   */
  loadPreset(presetId) {
    const preset = ManifestParser.PRESETS[presetId];
    if (!preset) {
      return {
        ok: false,
        field: "presetId",
        reason: `Unknown preset "${presetId}". Choose one of: ${Object.keys(ManifestParser.PRESETS).join(", ")}.`,
      };
    }
    this.clearError();
    this.state.presetId = preset.id;
    this.state.manifestText = preset.content;
    this.state.defaultEcosystem = preset.defaultEcosystem;
    this.state.policy.targetLicense = preset.targetLicense;
    this.state.scanReport = null;
    this.bumpVersion();
    this.syncDomInputs();
    this.render();
    return {
      ok: true,
      version: this.state.version,
      presetId: preset.id,
      targetLicense: this.state.policy.targetLicense,
      manifestText: this.state.manifestText,
    };
  }

  /**
   * Validate and store custom package.json or requirements.txt manifest text.
   *
   * @param {string} manifestText
   * @param {"npm"|"PyPI"} defaultEcosystem
   */
  setManifestText(manifestText, defaultEcosystem = this.state.defaultEcosystem) {
    const parsed = ManifestParser.parseManifest(manifestText, defaultEcosystem);
    if (!parsed.ok) {
      return parsed;
    }
    this.clearError();
    this.state.presetId = "custom";
    this.state.manifestText = manifestText;
    this.state.manifestFormat = parsed.format;
    this.state.defaultEcosystem = defaultEcosystem === "PyPI" ? "PyPI" : "npm";
    this.state.scanReport = null;
    this.bumpVersion();
    this.syncDomInputs();
    this.render();
    return {
      ok: true,
      version: this.state.version,
      format: parsed.format,
      packageCount: parsed.packages.length,
      packages: parsed.packages,
    };
  }

  /**
   * Update target distribution SPDX license or gate strictness mode.
   *
   * @param {{ targetLicense?: string, strictness?: string }} args
   */
  setPolicyConfig(args = {}) {
    const nextLicense = args.targetLicense ?? this.state.policy.targetLicense;
    const nextStrictness = args.strictness ?? this.state.policy.strictness;

    if (!PolicyEngine.TARGET_LICENSES.includes(nextLicense)) {
      return {
        ok: false,
        field: "targetLicense",
        reason: `Unsupported targetLicense "${nextLicense}". Allowed: ${PolicyEngine.TARGET_LICENSES.join(", ")}.`,
      };
    }
    if (!PolicyEngine.STRICTNESS_MODES.includes(nextStrictness)) {
      return {
        ok: false,
        field: "strictness",
        reason: `Unsupported strictness "${nextStrictness}". Allowed: ${PolicyEngine.STRICTNESS_MODES.join(", ")}.`,
      };
    }

    this.clearError();
    this.state.policy = {
      targetLicense: nextLicense,
      strictness: nextStrictness,
    };
    if (this.state.scanReport) {
      const reEvaluated = this.state.scanReport.packages.map((p) =>
        PolicyEngine.evaluatePackage(p, this.state.policy)
      );
      this.state.scanReport = {
        ...this.state.scanReport,
        summary: PolicyEngine.summarizeScan(reEvaluated, this.state.policy),
        packages: reEvaluated,
      };
    }
    this.bumpVersion();
    this.syncDomInputs();
    this.render();
    return {
      ok: true,
      version: this.state.version,
      policy: { ...this.state.policy },
      verdict: this.state.scanReport?.summary?.verdict || null,
    };
  }

  /**
   * Parse current workspace manifest and execute live parallel OSV.dev + npm/PyPI inspection.
   *
   * @param {typeof fetch} fetchFn
   */
  async runFullScan(fetchFn = globalThis.fetch) {
    const parsed = ManifestParser.parseManifest(
      this.state.manifestText,
      this.state.defaultEcosystem
    );
    if (!parsed.ok) {
      this.setError(parsed.reason);
      return parsed;
    }

    this.clearError();
    this.scanning = true;
    this.setText("#scan-status", `Querying OSV.dev & registries for ${parsed.packages.length} packages…`);
    this.render();

    try {
      const rawResults = await Promise.all(
        parsed.packages.map((pkg) => RegistryClient.inspectPackage(pkg, fetchFn))
      );
      const evaluated = rawResults.map((r) =>
        PolicyEngine.evaluatePackage(r, this.state.policy)
      );
      const summary = PolicyEngine.summarizeScan(evaluated, this.state.policy);
      this.state.manifestFormat = parsed.format;
      this.state.scanReport = {
        manifestFormat: parsed.format,
        summary,
        packages: evaluated,
      };
      this.bumpVersion();
      this.setText(
        "#scan-status",
        `Scan complete · ${summary.verdict} (${summary.complianceScore}/100) across ${summary.totalPackages} packages`
      );
      return {
        ok: true,
        version: this.state.version,
        summary,
        packages: evaluated.map((p) => ({
          ecosystem: p.ecosystem,
          name: p.name,
          version: p.resolvedVersion,
          spdx: p.spdx,
          status: p.status,
          vulnCount: p.vulnCount,
          maxSeverity: p.maxSeverity,
          remediation: p.remediation,
          reasons: p.reasons,
        })),
      };
    } finally {
      this.scanning = false;
      this.render();
    }
  }

  /**
   * Read-only single-package vulnerability check (shared with site-actions & peer bridge).
   */
  async scanSinglePackage(ecosystem, name, version = "", fetchFn = globalThis.fetch) {
    if (!name || typeof name !== "string" || !name.trim()) {
      return { ok: false, field: "name", reason: "Package name is required." };
    }
    const cleanEco = ecosystem === "PyPI" ? "PyPI" : "npm";
    const scan = await RegistryClient.inspectPackage(
      { ecosystem: cleanEco, name: name.trim(), version: ManifestParser.normalizeVersion(version) },
      fetchFn
    );
    const evaluated = PolicyEngine.evaluatePackage(scan, this.state.policy);
    return {
      ok: true,
      ecosystem: evaluated.ecosystem,
      name: evaluated.name,
      version: evaluated.resolvedVersion,
      osvOk: evaluated.osvOk,
      vulnCount: evaluated.vulnCount,
      maxSeverity: evaluated.maxSeverity,
      vulnerabilities: evaluated.vulnerabilities,
      remediation: evaluated.remediation,
      status: evaluated.status,
    };
  }

  /**
   * Read-only SPDX license check (shared with site-actions & peer bridge).
   */
  async inspectPackageLicense(ecosystem, name, version = "", targetLicense = "MIT", fetchFn = globalThis.fetch) {
    if (!name || typeof name !== "string" || !name.trim()) {
      return { ok: false, field: "name", reason: "Package name is required." };
    }
    const target = PolicyEngine.TARGET_LICENSES.includes(targetLicense) ? targetLicense : "MIT";
    const cleanEco = ecosystem === "PyPI" ? "PyPI" : "npm";
    const meta = await RegistryClient.fetchPackageMetadata(
      cleanEco,
      name.trim(),
      ManifestParser.normalizeVersion(version),
      fetchFn
    );
    const spdx = PolicyEngine.normalizeSpdx(meta.licenseRaw);
    const compat = PolicyEngine.evaluateLicenseCompatibility(target, spdx);
    return {
      ok: true,
      ecosystem: cleanEco,
      name: name.trim(),
      version: meta.resolvedVersion || version || "latest",
      metaOk: meta.ok,
      licenseRaw: meta.licenseRaw,
      spdx,
      targetLicense: target,
      verdict: compat.verdict,
      reason: compat.reason,
      homepage: meta.homepage || "",
    };
  }

  /**
   * Read-only pre-check for sealing an immutable SHA-256 clearance receipt.
   * Called by both site.js reviewDetails() and sealClearanceReceipt() before mutating state.
   */
  checkSealReceipt(args = {}) {
    if (!this.state.scanReport) {
      return {
        ok: false,
        field: "scanReport",
        reason: "Run a dependency scan first before sealing a clearance receipt.",
      };
    }
    const signoffBy = String(args.signoffBy || "").trim();
    if (!signoffBy) {
      return {
        ok: false,
        field: "signoffBy",
        reason: "Reviewer name or handle (signoffBy) is required to seal a clearance receipt.",
      };
    }
    if (
      args.expectedVersion !== undefined &&
      Number(args.expectedVersion) !== this.state.version
    ) {
      return {
        ok: false,
        field: "expectedVersion",
        reason: `Workspace changed since last read (expected version ${args.expectedVersion}, current ${this.state.version}). Re-read state and review updated scan before sealing.`,
      };
    }
    return {
      ok: true,
      signoffBy,
      note: String(args.note || "").trim(),
      summary: this.state.scanReport.summary,
    };
  }

  /**
   * Irreversible operation: seal an immutable SHA-256 hash-chained clearance receipt.
   */
  async sealClearanceReceipt(args = {}) {
    const check = this.checkSealReceipt(args);
    if (!check.ok) {
      return check;
    }
    const prevHash = this.state.receipts.length
      ? this.state.receipts[this.state.receipts.length - 1].payloadHash
      : "GENESIS";

    const receipt = await sealReceipt(this.state.scanReport, {
      signoffBy: check.signoffBy,
      note: check.note,
      prevHash,
      index: this.state.receipts.length,
    });
    this.state.receipts.push(receipt);
    this.bumpVersion();
    this.clearError();
    this.render();
    return {
      ok: true,
      version: this.state.version,
      receipt,
    };
  }

  /**
   * Verify any receipt JSON string or object via SHA-256 digest recomputation.
   */
  async verifyReceiptJson(input) {
    let parsed = input;
    if (typeof input === "string") {
      try {
        parsed = JSON.parse(input);
      } catch (err) {
        return { ok: false, valid: false, reason: `Invalid receipt JSON: ${err.message}` };
      }
    }
    const res = await verifyReceipt(parsed);
    return { ok: true, ...res, receiptId: parsed?.receiptId || "unknown" };
  }

  /**
   * Run a transparent, zero-API-key deterministic 3-agent walkthrough on real APIs.
   */
  async runZeroKeyWalkthrough() {
    const steps = [];
    const logEl = typeof document !== "undefined" ? document.querySelector("#walkthrough-log") : null;
    const appendLog = (agent, msg) => {
      steps.push({ agent, msg, time: new Date().toLocaleTimeString() });
      if (logEl) {
        logEl.innerHTML = steps
          .map(
            (s) =>
              `<div class="trace-step"><span class="trace-agent">${s.agent}</span><span class="trace-msg">${escapeHtml(s.msg)}</span></div>`
          )
          .join("");
      }
    };

    appendLog("Clearance Coordinator", "Reading active manifest & policy configuration...");
    const scanRes = await this.runFullScan();
    if (!scanRes.ok) {
      appendLog("Clearance Coordinator", `Manifest refused: ${scanRes.reason}`);
      return scanRes;
    }

    const blocked = scanRes.packages.filter((p) => p.status === "BLOCK");
    appendLog(
      "Vuln Scout (OSV.dev)",
      `Inspected ${scanRes.summary.totalPackages} packages live. Found ${scanRes.summary.totalVulnerabilities} OSV advisories.`
    );
    appendLog(
      "License Arbiter (SPDX)",
      `Checked against target license ${scanRes.summary.targetLicense}: ${scanRes.summary.licenseConflicts} conflict/warning item(s). Verdict = ${scanRes.summary.verdict} (${scanRes.summary.complianceScore}/100).`
    );

    if (blocked.length) {
      const fixTips = blocked
        .map((p) => `${p.name}@${p.version} -> ${p.remediation || "Review policy/license"}`)
        .join(" | ");
      appendLog("Clearance Coordinator", `Blocked remediation plan: ${fixTips}`);
    } else {
      appendLog("Clearance Coordinator", "All packages passed release gates. Ready to seal SHA-256 clearance receipt.");
    }
    this.state.lastWalkthroughSteps = steps;
    return { ok: true, steps, summary: scanRes.summary };
  }

  syncDomInputs() {
    if (typeof document === "undefined") return;
    const presetSel = document.querySelector("#preset-select");
    if (presetSel && presetSel.value !== this.state.presetId) {
      presetSel.value = this.state.presetId;
    }
    const manifestEl = document.querySelector("#manifest-input");
    if (manifestEl && manifestEl.value !== this.state.manifestText) {
      manifestEl.value = this.state.manifestText;
    }
    const licEl = document.querySelector("#target-license");
    if (licEl) licEl.value = this.state.policy.targetLicense;
    const strictEl = document.querySelector("#strictness-select");
    if (strictEl) strictEl.value = this.state.policy.strictness;
  }

  render() {
    if (typeof document === "undefined") return;
    const report = this.state.scanReport;
    const summary = report?.summary;

    const verdictEl = document.querySelector("#kpi-verdict");
    if (verdictEl) {
      const verdict = summary ? summary.verdict : "READY";
      verdictEl.textContent = verdict;
      verdictEl.className = `kpi-value verdict-${verdict.toLowerCase()}`;
    }
    this.setText("#kpi-score", summary ? `${summary.complianceScore} / 100` : "--");
    this.setText("#kpi-vulns", summary ? String(summary.totalVulnerabilities) : "--");
    this.setText("#kpi-receipts", String(this.state.receipts.length));

    const tbody = document.querySelector("#results-tbody");
    if (tbody) {
      if (!report) {
        tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">Click <strong>Run Live OSV Scan</strong> to query OSV.dev, npm, and PyPI directly from your browser.</td></tr>`;
      } else {
        tbody.innerHTML = report.packages
          .map((pkg) => {
            const topVulns = pkg.vulnerabilities.slice(0, 3);
            const vulnHtml =
              pkg.vulnCount === 0
                ? `<span class="muted">0 advisories</span>`
                : `<ul class="vuln-list">${topVulns
                    .map(
                      (v) =>
                        `<li><a href="${v.referenceUrl}" target="_blank" rel="noopener">${escapeHtml(v.cve || v.id)}</a> <span class="sev sev-${v.severity.toLowerCase()}">${v.severity}</span></li>`
                    )
                    .join("")}${pkg.vulnCount > 3 ? `<li class="muted">+${pkg.vulnCount - 3} more</li>` : ""}</ul>`;
            const fixHtml = pkg.remediation
              ? `<code>${escapeHtml(pkg.remediation)}</code>`
              : `<span class="muted">${escapeHtml(pkg.reasons[0] || "OK")}</span>`;
            return `
              <tr>
                <td><span class="eco-pill">${pkg.ecosystem}</span> <strong>${escapeHtml(pkg.name)}</strong><div class="subline">@${escapeHtml(pkg.resolvedVersion)}</div></td>
                <td><span class="spdx-pill spdx-${pkg.licenseVerdict.toLowerCase()}">${escapeHtml(pkg.spdx)}</span></td>
                <td><span class="status-pill status-${pkg.status.toLowerCase()}">${pkg.status}</span></td>
                <td>${pkg.maxSeverity} (${pkg.vulnCount})</td>
                <td>${vulnHtml}</td>
                <td>${fixHtml}</td>
              </tr>
            `;
          })
          .join("");
      }
    }

    const recEl = document.querySelector("#receipts-list");
    if (recEl) {
      if (!this.state.receipts.length) {
        recEl.innerHTML = `<p class="muted">No clearance receipts sealed yet. Run a scan, enter reviewer name, and click <strong>Seal SHA-256 Receipt</strong>.</p>`;
      } else {
        recEl.innerHTML = [...this.state.receipts]
          .reverse()
          .map(
            (r) => `
              <article class="receipt-card">
                <header>
                  <strong>${escapeHtml(r.receiptId)}</strong>
                  <span class="status-pill status-${r.summary.verdict.toLowerCase()}">${r.summary.verdict} · ${r.summary.complianceScore}/100</span>
                </header>
                <div class="receipt-meta">Signed by <strong>${escapeHtml(r.signoffBy)}</strong> · ${r.summary.totalPackages} pkgs · ${r.summary.totalVulnerabilities} vulns</div>
                <div class="hash-line"><span>SHA-256:</span> <code>${r.payloadHash}</code></div>
                <div class="hash-line"><span>Prev:</span> <code>${r.prevHash}</code></div>
              </article>
            `
          )
          .join("");
      }
    }

    const sealBtn = document.querySelector("#seal-btn");
    if (sealBtn) {
      sealBtn.disabled = !this.state.scanReport || this.scanning;
    }
  }

  bindDom() {
    if (typeof document === "undefined") return;
    const presetEl = document.querySelector("#preset-select");
    presetEl?.addEventListener("change", (e) => {
      if (e.target.value !== "custom") {
        this.loadPreset(e.target.value);
      }
    });

    const manifestEl = document.querySelector("#manifest-input");
    manifestEl?.addEventListener("change", () => {
      const res = this.setManifestText(manifestEl.value);
      if (!res.ok) this.setError(res.reason);
    });

    const licEl = document.querySelector("#target-license");
    licEl?.addEventListener("change", () => {
      const res = this.setPolicyConfig({ targetLicense: licEl.value });
      if (!res.ok) this.setError(res.reason);
    });

    const strictEl = document.querySelector("#strictness-select");
    strictEl?.addEventListener("change", () => {
      const res = this.setPolicyConfig({ strictness: strictEl.value });
      if (!res.ok) this.setError(res.reason);
    });

    const scanBtn = document.querySelector("#scan-btn");
    scanBtn?.addEventListener("click", async () => {
      if (manifestEl && manifestEl.value !== this.state.manifestText) {
        const res = this.setManifestText(manifestEl.value);
        if (!res.ok) {
          this.setError(res.reason);
          return;
        }
      }
      await this.runFullScan();
    });

    const sealBtn = document.querySelector("#seal-btn");
    sealBtn?.addEventListener("click", async () => {
      const signoff = document.querySelector("#seal-signoff")?.value || "";
      const note = document.querySelector("#seal-note")?.value || "";
      const check = this.checkSealReceipt({ signoffBy: signoff, note, expectedVersion: this.state.version });
      if (!check.ok) {
        this.setError(check.reason);
        return;
      }
      const res = await this.sealClearanceReceipt({
        signoffBy: check.signoffBy,
        note: check.note,
        expectedVersion: this.state.version,
      });
      if (!res.ok) {
        this.setError(res.reason);
      } else {
        const verifyBox = document.querySelector("#verify-input");
        if (verifyBox) verifyBox.value = JSON.stringify(res.receipt, null, 2);
      }
    });

    document.querySelector("#verify-btn")?.addEventListener("click", async () => {
      const raw = document.querySelector("#verify-input")?.value || "";
      const res = await this.verifyReceiptJson(raw);
      const outEl = document.querySelector("#verify-result");
      if (outEl) {
        outEl.className = `verify-banner ${res.valid ? "verify-ok" : "verify-bad"}`;
        outEl.textContent = res.valid
          ? `VALID RECEIPT (${res.receiptId}): ${res.reason}`
          : `INVALID / TAMPERED: ${res.reason}`;
      }
    });

    document.querySelector("#load-latest-btn")?.addEventListener("click", () => {
      const latest = this.state.receipts[this.state.receipts.length - 1];
      const verifyBox = document.querySelector("#verify-input");
      if (latest && verifyBox) {
        verifyBox.value = JSON.stringify(latest, null, 2);
      }
    });

    document.querySelector("#tamper-test-btn")?.addEventListener("click", async () => {
      const latest = this.state.receipts[this.state.receipts.length - 1];
      const verifyBox = document.querySelector("#verify-input");
      if (!latest || !verifyBox) return;
      const tampered = JSON.parse(JSON.stringify(latest));
      tampered.summary.complianceScore = 100;
      tampered.summary.verdict = "PASS";
      verifyBox.value = JSON.stringify(tampered, null, 2);
      const res = await this.verifyReceiptJson(tampered);
      const outEl = document.querySelector("#verify-result");
      if (outEl) {
        outEl.className = `verify-banner ${res.valid ? "verify-ok" : "verify-bad"}`;
        outEl.textContent = `INVALID / TAMPERED: ${res.reason}`;
      }
    });

    document.querySelector("#demo-walkthrough-btn")?.addEventListener("click", async () => {
      await this.runZeroKeyWalkthrough();
    });
  }
}

function escapeHtml(str) {
  return String(str ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

export const App = {
  page: new PkgLedgerPage(),
};

if (typeof document !== "undefined") {
  App.page.syncDomInputs();
  App.page.bindDom();
  App.page.render();
}
