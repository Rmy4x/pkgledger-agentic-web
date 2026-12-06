/**
 * Public cross-origin read-only actions shared with peer Open Agentic Websites via action-bridge.html.
 * Never imports DOM-mutating page scripts (linking.md rule).
 */
import { ManifestParser } from "../js/manifest-parser.js";
import { RegistryClient } from "../js/registry-client.js";
import { PolicyEngine } from "../js/policy-engine.js";
import { verifyReceipt } from "../lib/receipt-chain.mjs";

class BridgeActions {
  static EVERY_SITE = ["*"];

  static registerActions(actions) {
    actions.register(BridgeActions.scanPackageOsvAction());
    actions.register(BridgeActions.inspectPackageLicenseAction());
    actions.register(BridgeActions.verifyClearanceReceiptAction());
  }

  static scanPackageOsvAction() {
    return {
      name: "scan_package_osv",
      description:
        "Query live Google OSV.dev advisories and registry fix version for one npm or PyPI package. Read-only, changes nothing.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["ecosystem", "name"],
        properties: {
          ecosystem: {
            type: "string",
            enum: ["npm", "PyPI"],
            description: "Package registry ecosystem.",
          },
          name: {
            type: "string",
            minLength: 1,
            maxLength: 120,
            description: "Package name.",
          },
          version: {
            type: "string",
            maxLength: 40,
            description: "Optional pinned version string.",
          },
        },
      },
      execute: async (args) => {
        const cleanEco = args.ecosystem === "PyPI" ? "PyPI" : "npm";
        const scan = await RegistryClient.inspectPackage({
          ecosystem: cleanEco,
          name: String(args.name || "").trim(),
          version: ManifestParser.normalizeVersion(args.version || ""),
        });
        const evaluated = PolicyEngine.evaluatePackage(scan, {
          targetLicense: "MIT",
          strictness: "standard",
        });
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
      },
    };
  }

  static inspectPackageLicenseAction() {
    return {
      name: "inspect_package_license",
      description:
        "Fetch live package SPDX license from npm or PyPI and evaluate compatibility against targetLicense. Read-only.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["ecosystem", "name", "targetLicense"],
        properties: {
          ecosystem: {
            type: "string",
            enum: ["npm", "PyPI"],
            description: "Package registry ecosystem.",
          },
          name: {
            type: "string",
            minLength: 1,
            maxLength: 120,
            description: "Package name.",
          },
          version: {
            type: "string",
            maxLength: 40,
            description: "Optional version string.",
          },
          targetLicense: {
            type: "string",
            enum: PolicyEngine.TARGET_LICENSES,
            description: "Project target distribution license.",
          },
        },
      },
      execute: async (args) => {
        const cleanEco = args.ecosystem === "PyPI" ? "PyPI" : "npm";
        const target = PolicyEngine.TARGET_LICENSES.includes(args.targetLicense)
          ? args.targetLicense
          : "MIT";
        const meta = await RegistryClient.fetchPackageMetadata(
          cleanEco,
          String(args.name || "").trim(),
          ManifestParser.normalizeVersion(args.version || "")
        );
        const spdx = PolicyEngine.normalizeSpdx(meta.licenseRaw);
        const compat = PolicyEngine.evaluateLicenseCompatibility(target, spdx);
        return {
          ok: true,
          ecosystem: cleanEco,
          name: String(args.name || "").trim(),
          version: meta.resolvedVersion || args.version || "latest",
          metaOk: meta.ok,
          licenseRaw: meta.licenseRaw,
          spdx,
          targetLicense: target,
          verdict: compat.verdict,
          reason: compat.reason,
        };
      },
    };
  }

  static verifyClearanceReceiptAction() {
    return {
      name: "verify_clearance_receipt",
      description:
        "Verify a PkgLedger SHA-256 clearance receipt JSON string by recomputing its canonical digest. Read-only.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["receiptJson"],
        properties: {
          receiptJson: {
            type: "string",
            minLength: 2,
            maxLength: 40000,
            description: "Full JSON string of a sealed PkgLedger receipt.",
          },
        },
      },
      execute: async (args) => {
        let parsed;
        try {
          parsed = JSON.parse(args.receiptJson);
        } catch (err) {
          return { ok: false, valid: false, reason: `Invalid JSON: ${err.message}` };
        }
        const check = await verifyReceipt(parsed);
        return { ok: true, ...check, receiptId: parsed?.receiptId || "unknown" };
      },
    };
  }
}

export const registerActions = BridgeActions.registerActions;
