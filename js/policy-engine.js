/**
 * Deterministic SPDX license compatibility and CVE release-gate policy engine.
 * Runs identically in the browser UI, agent actions, and cross-site bridge.
 */
export class PolicyEngine {
  static TARGET_LICENSES = [
    "MIT",
    "Apache-2.0",
    "BSD-3-Clause",
    "GPL-3.0",
    "Internal-Only",
  ];

  static STRICTNESS_MODES = ["standard", "strict", "permissive"];

  static SEVERITY_RANK = {
    CRITICAL: 4,
    HIGH: 3,
    MEDIUM: 2,
    LOW: 1,
    NONE: 0,
  };

  /**
   * Normalize messy npm/PyPI license labels into canonical SPDX tokens.
   *
   * @param {string} raw
   * @returns {string}
   */
  static normalizeSpdx(raw) {
    const val = String(raw || "").trim();
    if (!val || /^unknown$/i.test(val)) return "UNKNOWN";
    const low = val.toLowerCase();
    if (low === "mit" || low.includes("mit license")) return "MIT";
    if (low.includes("apache") && low.includes("2")) return "Apache-2.0";
    if (low.includes("bsd-3") || low.includes("bsd 3") || low === "bsd license") return "BSD-3-Clause";
    if (low.includes("bsd-2") || low.includes("bsd 2")) return "BSD-2-Clause";
    if (low === "isc") return "ISC";
    if (low.includes("mpl-2") || low.includes("mozilla public license 2")) return "MPL-2.0";
    if (low.includes("agpl")) return "AGPL-3.0";
    if (low.includes("lgpl")) return "LGPL-3.0";
    if (low.includes("gpl-3") || low.includes("gplv3") || low.includes("gpl 3")) return "GPL-3.0";
    if (low.includes("gpl-2") || low.includes("gplv2")) return "GPL-2.0";
    if (low.includes("sspl")) return "SSPL-1.0";
    if (low.includes("unlicensed") || low.includes("proprietary")) return "UNLICENSED";
    if (low.includes("0bsd")) return "0BSD";
    if (low.includes("cc0")) return "CC0-1.0";
    return val;
  }

  /**
   * Evaluate SPDX license compatibility against the project's distribution license.
   *
   * @param {string} targetLicense
   * @param {string} packageSpdx
   * @returns {{ verdict: "PASS"|"WARN"|"BLOCK", reason: string }}
   */
  static evaluateLicenseCompatibility(targetLicense, packageSpdx) {
    if (packageSpdx === "UNKNOWN") {
      return {
        verdict: "WARN",
        reason: "Package SPDX license could not be confirmed from registry metadata.",
      };
    }

    if (packageSpdx === "UNLICENSED" || packageSpdx === "SSPL-1.0") {
      if (targetLicense === "Internal-Only") {
        return {
          verdict: "WARN",
          reason: `${packageSpdx} license requires legal review even for internal services.`,
        };
      }
      return {
        verdict: "BLOCK",
        reason: `${packageSpdx} is incompatible with ${targetLicense} distribution.`,
      };
    }

    if (targetLicense === "Internal-Only") {
      if (packageSpdx === "AGPL-3.0") {
        return {
          verdict: "WARN",
          reason: "AGPL-3.0 triggers network source-disclosure obligations if exposed over HTTP.",
        };
      }
      return { verdict: "PASS", reason: `Permitted for internal-only deployment (${packageSpdx}).` };
    }

    const permissiveProject = ["MIT", "Apache-2.0", "BSD-3-Clause"].includes(targetLicense);
    if (permissiveProject) {
      if (["AGPL-3.0", "GPL-3.0", "GPL-2.0"].includes(packageSpdx)) {
        return {
          verdict: "BLOCK",
          reason: `Strong copyleft ${packageSpdx} dependency conflicts with ${targetLicense} target license.`,
        };
      }
      if (["MPL-2.0", "LGPL-3.0"].includes(packageSpdx)) {
        return {
          verdict: "WARN",
          reason: `Weak copyleft ${packageSpdx} requires file-level notice or dynamic linking review under ${targetLicense}.`,
        };
      }
      return { verdict: "PASS", reason: `Compatible permissive license (${packageSpdx} -> ${targetLicense}).` };
    }

    if (targetLicense === "GPL-3.0") {
      if (packageSpdx === "AGPL-3.0") {
        return {
          verdict: "WARN",
          reason: "AGPL-3.0 adds network-interaction disclosure obligations beyond GPL-3.0.",
        };
      }
      return { verdict: "PASS", reason: `Compatible with GPL-3.0 (${packageSpdx}).` };
    }

    return { verdict: "PASS", reason: `License ${packageSpdx} recorded.` };
  }

  /**
   * Compute suggested safe upgrade target and CLI install command from OSV fixed versions.
   *
   * @param {object} scanResult
   * @returns {string|null}
   */
  static suggestUpgradeCommand(scanResult) {
    const fixedVersions = scanResult.vulnerabilities
      .map((v) => v.fixedVersion)
      .filter(Boolean);
    if (!fixedVersions.length) return null;
    // Choose highest lexical/semver candidate among minimum fixed versions
    const sorted = [...fixedVersions].sort((a, b) =>
      a.localeCompare(b, undefined, { numeric: true, sensitivity: "base" })
    );
    const targetVer = sorted[sorted.length - 1];
    if (scanResult.ecosystem === "PyPI") {
      return `pip install "${scanResult.name}>=${targetVer}"`;
    }
    return `npm install ${scanResult.name}@${targetVer}`;
  }

  /**
   * Evaluate one inspected package against vulnerability and license gates.
   *
   * @param {object} scanResult
   * @param {{ targetLicense: string, strictness: "standard"|"strict"|"permissive" }} policy
   */
  static evaluatePackage(scanResult, policy) {
    const spdx = PolicyEngine.normalizeSpdx(scanResult.licenseRaw);
    const licenseCheck = PolicyEngine.evaluateLicenseCompatibility(
      policy.targetLicense || "MIT",
      spdx
    );

    const vulns = Array.isArray(scanResult.vulnerabilities) ? scanResult.vulnerabilities : [];
    let maxRank = 0;
    let maxSeverity = "NONE";
    for (const v of vulns) {
      const rank = PolicyEngine.SEVERITY_RANK[v.severity] || 0;
      if (rank > maxRank) {
        maxRank = rank;
        maxSeverity = v.severity;
      }
    }

    const strictness = policy.strictness || "standard";
    const reasons = [];
    let status = "PASS";

    if (!scanResult.osvOk) {
      reasons.push(`Advisory check incomplete: ${scanResult.osvError}`);
      if (strictness === "strict") status = "BLOCK";
      else if (status === "PASS") status = "WARN";
    }

    if (vulns.length > 0) {
      reasons.push(`${vulns.length} known OSV advisory(s), highest severity ${maxSeverity}.`);
      if (strictness === "strict" && maxRank >= 1) {
        status = "BLOCK";
      } else if (strictness === "standard" && maxRank >= 3) {
        status = "BLOCK";
      } else if (strictness === "permissive" && maxRank >= 4) {
        status = "BLOCK";
      } else if (status === "PASS") {
        status = "WARN";
      }
    }

    if (licenseCheck.verdict === "BLOCK") {
      status = "BLOCK";
      reasons.push(licenseCheck.reason);
    } else if (licenseCheck.verdict === "WARN") {
      if (strictness === "strict" && spdx === "UNKNOWN") {
        status = "BLOCK";
      } else if (status === "PASS") {
        status = "WARN";
      }
      reasons.push(licenseCheck.reason);
    }

    if (scanResult.deprecated) {
      if (status === "PASS") status = "WARN";
      reasons.push(`Deprecated package: ${scanResult.deprecated}`);
    }

    if (!reasons.length) {
      reasons.push("Zero OSV advisories found and SPDX license passed policy.");
    }

    const remediation = PolicyEngine.suggestUpgradeCommand(scanResult);
    return {
      ...scanResult,
      spdx,
      licenseVerdict: licenseCheck.verdict,
      licenseReason: licenseCheck.reason,
      vulnCount: vulns.length,
      maxSeverity,
      status,
      reasons,
      remediation,
    };
  }

  /**
   * Aggregate package verdicts into an overall release-clearance summary.
   *
   * @param {Array<object>} evaluatedPackages
   * @param {{ targetLicense: string, strictness: string }} policy
   */
  static summarizeScan(evaluatedPackages, policy) {
    let blockedCount = 0;
    let warnCount = 0;
    let passCount = 0;
    let totalVulnerabilities = 0;
    let licenseConflicts = 0;

    for (const pkg of evaluatedPackages) {
      totalVulnerabilities += pkg.vulnCount;
      if (pkg.licenseVerdict === "BLOCK" || pkg.licenseVerdict === "WARN") {
        licenseConflicts += 1;
      }
      if (pkg.status === "BLOCK") blockedCount += 1;
      else if (pkg.status === "WARN") warnCount += 1;
      else passCount += 1;
    }

    const verdict = blockedCount > 0 ? "BLOCK" : warnCount > 0 ? "WARN" : "PASS";
    const total = evaluatedPackages.length;
    const rawScore =
      total === 0
        ? 100
        : Math.max(0, 100 - blockedCount * 35 - warnCount * 15 - totalVulnerabilities * 5);

    return {
      verdict,
      targetLicense: policy.targetLicense,
      strictness: policy.strictness,
      totalPackages: total,
      totalVulnerabilities,
      blockedCount,
      warnCount,
      passCount,
      licenseConflicts,
      complianceScore: rawScore,
      scannedAt: new Date().toISOString(),
    };
  }
}
