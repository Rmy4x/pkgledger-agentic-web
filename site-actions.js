import { App } from "./js/app.js";
import { ManifestParser } from "./js/manifest-parser.js";
import { PolicyEngine } from "./js/policy-engine.js";

/**
 * Registers PkgLedger workspace actions as website_* tools for the browser agent network.
 * Shares state and validation rules with manual UI buttons via App.page.
 */
class SiteActions {
  static registerActions(actions) {
    actions.register(SiteActions.getWorkspaceStateAction());
    actions.register(SiteActions.loadManifestPresetAction());
    actions.register(SiteActions.setPolicyConfigAction());
    actions.register(SiteActions.scanPackageOsvAction());
    actions.register(SiteActions.inspectPackageLicenseAction());
    actions.register(SiteActions.runFullClearanceScanAction());
    actions.register(SiteActions.verifyClearanceReceiptAction());
    actions.register(SiteActions.sealClearanceReceiptAction());
  }

  static getWorkspaceStateAction() {
    return {
      name: "get_workspace_state",
      description:
        "Read current manifest text, policy (targetLicense, strictness), workspace version, latest scan summary, sealed receipt IDs, and scope limits. Call before answering workspace questions or sealing a receipt.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: () => App.page.getState(),
    };
  }

  static loadManifestPresetAction() {
    return {
      name: "load_manifest_preset",
      description:
        "Call only when visitor asks to load a sample stack. Switches the manifest editor to a preset and returns new state version.",
      effect: "write",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["presetId"],
        properties: {
          presetId: {
            type: "string",
            enum: Object.keys(ManifestParser.PRESETS),
            description: "Built-in dependency preset ID.",
          },
        },
      },
      execute: (args) => App.page.loadPreset(args.presetId),
    };
  }

  static setPolicyConfigAction() {
    return {
      name: "set_policy_config",
      description:
        "Call only when visitor asks to change the target license or strictness gate. Updates policy and re-scores any active scan.",
      effect: "write",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          targetLicense: {
            type: "string",
            enum: PolicyEngine.TARGET_LICENSES,
            description: "Project distribution SPDX target license.",
          },
          strictness: {
            type: "string",
            enum: PolicyEngine.STRICTNESS_MODES,
            description: "Gate blocking threshold.",
          },
        },
      },
      execute: (args) => App.page.setPolicyConfig(args),
    };
  }

  static scanPackageOsvAction() {
    return {
      name: "scan_package_osv",
      description:
        "Query live Google OSV.dev advisories and registry fix version for one package without changing workspace state.",
      effect: "read",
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
            description: "Package name, e.g. lodash or requests.",
          },
          version: {
            type: "string",
            maxLength: 40,
            description: "Optional pinned version string.",
          },
        },
      },
      execute: (args) => App.page.scanSinglePackage(args.ecosystem, args.name, args.version || ""),
    };
  }

  static inspectPackageLicenseAction() {
    return {
      name: "inspect_package_license",
      description:
        "Fetch live package SPDX license from npm or PyPI and evaluate compatibility against targetLicense without changing workspace state.",
      effect: "read",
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
            description: "Project target license to check compatibility against.",
          },
        },
      },
      execute: (args) =>
        App.page.inspectPackageLicense(
          args.ecosystem,
          args.name,
          args.version || "",
          args.targetLicense
        ),
    };
  }

  static runFullClearanceScanAction() {
    return {
      name: "run_full_clearance_scan",
      description:
        "Call when visitor wants to scan the active workspace manifest. Queries OSV.dev & registries live, updates the page table, and returns new state version and summary.",
      effect: "write",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: () => App.page.runFullScan(),
    };
  }

  static verifyClearanceReceiptAction() {
    return {
      name: "verify_clearance_receipt",
      description:
        "Verify a PkgLedger SHA-256 clearance receipt JSON string by recomputing its canonical payload digest. Changes nothing.",
      effect: "read",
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
      execute: (args) => App.page.verifyReceiptJson(args.receiptJson),
    };
  }

  static sealClearanceReceiptAction() {
    return {
      name: "seal_clearance_receipt",
      description:
        "Seal an immutable SHA-256 hash-chained clearance receipt for the latest scan. First ask for reviewer signoffBy if not given, read website_get_workspace_state in this turn to get current version, and pass expectedVersion. Browser opens confirmation dialog first.",
      effect: "irreversible",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["signoffBy", "expectedVersion"],
        properties: {
          signoffBy: {
            type: "string",
            minLength: 1,
            maxLength: 80,
            description: "Reviewer name or handle provided by visitor.",
          },
          note: {
            type: "string",
            maxLength: 200,
            description: "Optional release clearance note.",
          },
          expectedVersion: {
            type: "integer",
            minimum: 1,
            description: "Latest workspace version from website_get_workspace_state or scan in this turn.",
          },
        },
      },
      execute: (args) => App.page.sealClearanceReceipt(args),
    };
  }
}

export const registerActions = SiteActions.registerActions;
