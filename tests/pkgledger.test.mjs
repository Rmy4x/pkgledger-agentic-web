import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { ActionRegistry } from "../runtime/actions.js";
import { AgentNetwork, validateNetwork } from "../runtime/kernel.js";
import { buildToolTable, runAgent } from "../runtime/runner.js";
import { TraceBus } from "../runtime/trace.js";
import { ManifestParser } from "../js/manifest-parser.js";
import { PolicyEngine } from "../js/policy-engine.js";
import { RegistryClient } from "../js/registry-client.js";
import { sealReceipt, verifyChain, verifyReceipt } from "../lib/receipt-chain.mjs";
import { StubDocument } from "./stub_document.mjs";
import { StubOption } from "./stub_option.mjs";
import { ScriptedModel } from "./scripted_model.mjs";

const NETWORK_NAME = "pkg_ledger";
const BASE = "http://localhost:8091";
const CALL_BUDGET = 16000;

globalThis.document = StubDocument.fromHtml(
  await readFile(new URL("../index.html", import.meta.url), "utf8"),
  `${BASE}/`
);
globalThis.Option = StubOption;

const { App } = await import("../js/app.js");
const { registerActions } = await import("../site-actions.js");
const { AssistantMount } = await import("../site.js");
const bridgeMod = await import("../bridge/bridge-actions.js");

async function loadNetworkArtifacts() {
  const config = JSON.parse(
    await readFile(new URL(`../${NETWORK_NAME}.network.json`, import.meta.url), "utf8")
  );
  const manifest = JSON.parse(
    await readFile(new URL("../agent-manifest.json", import.meta.url), "utf8")
  );
  return {
    config,
    manifest,
    network: new AgentNetwork(config, NETWORK_NAME),
  };
}

async function createSiteRegistry() {
  const registry = new ActionRegistry();
  await registerActions({
    register: registry.register.bind(registry, { base: BASE, network: NETWORK_NAME }),
  });
  return registry;
}

test("ManifestParser handles package.json, requirements.txt, and invalid inputs", () => {
  const pkgRes = ManifestParser.parseManifest(
    JSON.stringify({ dependencies: { lodash: "^4.17.20", react: "~19.0.0" } })
  );
  assert.equal(pkgRes.ok, true);
  assert.equal(pkgRes.format, "package.json");
  assert.deepEqual(pkgRes.packages, [
    { ecosystem: "npm", name: "lodash", version: "4.17.20" },
    { ecosystem: "npm", name: "react", version: "19.0.0" },
  ]);

  const pyRes = ManifestParser.parseManifest("# comment\nrequests==2.19.1\npyyaml>=5.3.1", "PyPI");
  assert.equal(pyRes.ok, true);
  assert.equal(pyRes.format, "requirements.txt");
  assert.equal(pyRes.packages.length, 2);
  assert.equal(pyRes.packages[0].ecosystem, "PyPI");
  assert.equal(pyRes.packages[0].version, "2.19.1");

  const badRes = ManifestParser.parseManifest("   ");
  assert.equal(badRes.ok, false);
  assert.equal(badRes.field, "manifest");
});

test("PolicyEngine evaluates SPDX matrix, CVE severity thresholds, and upgrade commands", () => {
  assert.equal(
    PolicyEngine.evaluateLicenseCompatibility("MIT", "Apache-2.0").verdict,
    "PASS"
  );
  assert.equal(
    PolicyEngine.evaluateLicenseCompatibility("MIT", "AGPL-3.0").verdict,
    "BLOCK"
  );
  assert.equal(
    PolicyEngine.evaluateLicenseCompatibility("Internal-Only", "GPL-3.0").verdict,
    "PASS"
  );

  const mockScan = {
    ecosystem: "npm",
    name: "lodash",
    requestedVersion: "4.17.20",
    resolvedVersion: "4.17.20",
    osvOk: true,
    osvError: null,
    metaOk: true,
    licenseRaw: "MIT",
    vulnerabilities: [
      { id: "GHSA-35jh-r3h4-6jhm", severity: "HIGH", fixedVersion: "4.17.21" },
    ],
  };

  const stdEval = PolicyEngine.evaluatePackage(mockScan, {
    targetLicense: "MIT",
    strictness: "standard",
  });
  assert.equal(stdEval.status, "BLOCK");
  assert.equal(stdEval.remediation, "npm install lodash@4.17.21");

  const permEval = PolicyEngine.evaluatePackage(mockScan, {
    targetLicense: "MIT",
    strictness: "permissive",
  });
  assert.equal(permEval.status, "WARN");
});

test("Web Crypto SHA-256 receipt sealing, chain linkage, and tamper rejection", async () => {
  const report1 = {
    manifestFormat: "package.json",
    summary: {
      verdict: "BLOCK",
      targetLicense: "MIT",
      strictness: "standard",
      totalPackages: 1,
      totalVulnerabilities: 1,
      blockedCount: 1,
      warnCount: 0,
      passCount: 0,
      complianceScore: 60,
    },
    packages: [
      {
        ecosystem: "npm",
        name: "lodash",
        resolvedVersion: "4.17.20",
        spdx: "MIT",
        status: "BLOCK",
        vulnerabilities: [{ id: "GHSA-35jh-r3h4-6jhm" }],
      },
    ],
  };

  const rec1 = await sealReceipt(report1, { signoffBy: "Rmy4x", index: 0, prevHash: "GENESIS" });
  assert.ok(rec1.receiptId.startsWith("PKGL-"));
  assert.equal(rec1.payloadHash.length, 64);

  const validCheck = await verifyReceipt(rec1);
  assert.equal(validCheck.valid, true);

  const rec2 = await sealReceipt(report1, {
    signoffBy: "Rmy4x",
    index: 1,
    prevHash: rec1.payloadHash,
  });
  const chainCheck = await verifyChain([rec1, rec2]);
  assert.equal(chainCheck.valid, true);
  assert.equal(chainCheck.checked, 2);

  // Tamper compliance score and ensure verification catches it
  const tampered = JSON.parse(JSON.stringify(rec1));
  tampered.summary.complianceScore = 100;
  tampered.summary.verdict = "PASS";
  const tamperCheck = await verifyReceipt(tampered);
  assert.equal(tamperCheck.valid, false);
  assert.match(tamperCheck.reason, /Tamper detected/i);
});

test("Published Open Agentic Web network validates cleanly within CALL_BUDGET", async () => {
  const loaded = await loadNetworkArtifacts();
  const validation = validateNetwork(loaded.network);
  assert.deepEqual(validation.errors, []);
  assert.deepEqual(validation.warnings, []);

  const registry = await createSiteRegistry();
  const spec = loaded.network.getAgentSpec(loaded.network.findFrontMan());
  const ctx = {
    network: loaded.network,
    manifest: loaded.manifest,
    actions: registry,
    baseOrigin: BASE,
    displayOrigin: new URL(BASE).host,
    trace: new TraceBus(),
    isTop: true,
    frontMan: loaded.network.findFrontMan(),
    history: [],
    llm: new ScriptedModel([]),
    confirmWebsiteActions: async () => false,
  };
  const table = await buildToolTable(ctx, spec, [], null);
  for (const name of loaded.manifest.actions.agentTools) {
    assert.ok(table.toolByName.has(`website_${name}`), `Missing tool website_${name}`);
  }

  const promptPayloadSize =
    spec.instructions.length +
    JSON.stringify(
      [...table.toolByName.values()].map((t) => ({ name: t.name, desc: t.description, schema: t.parameters }))
    ).length;
  assert.ok(
    promptPayloadSize <= CALL_BUDGET,
    `Prompt + tool schemas (${promptPayloadSize}) exceeded CALL_BUDGET (${CALL_BUDGET})`
  );
});

test("Site actions enforce confirmation gating, stale version checks, and scripted agent execution", async () => {
  RegistryClient.clearCache();
  const fakeFetch = async (url, init) => {
    const u = String(url);
    if (u.startsWith("https://api.osv.dev/v1/query")) {
      const req = JSON.parse(init.body);
      if (req.package.name === "lodash") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            vulns: [
              {
                id: "GHSA-35jh-r3h4-6jhm",
                aliases: ["CVE-2021-23337"],
                summary: "Command injection in lodash",
                database_specific: { severity: "HIGH", cvss_score: 7.2 },
                affected: [{ package: { name: "lodash" }, ranges: [{ events: [{ fixed: "4.17.21" }] }] }],
              },
            ],
          }),
        };
      }
      return { ok: true, status: 200, json: async () => ({ vulns: [] }) };
    }
    if (u.startsWith("https://registry.npmjs.org/")) {
      return {
        ok: true,
        status: 200,
        json: async () => ({ version: "4.17.20", license: "MIT", description: "Mock npm pkg" }),
      };
    }
    throw new Error(`Unexpected fetch in unit test: ${u}`);
  };

  App.page.loadPreset("js-vulnerable");
  const scanRes = await App.page.runFullScan(fakeFetch);
  assert.equal(scanRes.ok, true);
  assert.equal(scanRes.summary.verdict, "BLOCK");
  assert.equal(scanRes.summary.totalVulnerabilities, 1);

  const staleCheck = App.page.checkSealReceipt({
    signoffBy: "Rmy4x",
    expectedVersion: scanRes.version - 1,
  });
  assert.equal(staleCheck.ok, false);
  assert.equal(staleCheck.field, "expectedVersion");

  const dialog = AssistantMount.dialogContent({
    action: "seal_clearance_receipt",
    origin: BASE,
    effect: "irreversible",
    arguments: { signoffBy: "Rmy4x", expectedVersion: scanRes.version, note: "Gate check" },
  });
  assert.equal(dialog.refusal, undefined);
  assert.equal(dialog.details.Reviewer, "Rmy4x");
  assert.match(dialog.details.Verdict, /^BLOCK/);

  // Exercise real runner.js loop with ScriptedModel reading state + refusing unconfirmed seal
  const loaded = await loadNetworkArtifacts();
  const registry = await createSiteRegistry();
  const scripted = new ScriptedModel([
    {
      tool: "website_get_workspace_state",
      arguments: {},
    },
    {
      text: "The active scan is BLOCKED because lodash@4.17.20 has 1 advisory.",
    },
  ]);
  const ctx = {
    network: loaded.network,
    manifest: loaded.manifest,
    actions: registry,
    baseOrigin: BASE,
    displayOrigin: new URL(BASE).host,
    trace: new TraceBus(),
    isTop: true,
    frontMan: loaded.network.findFrontMan(),
    history: [],
    llm: scripted,
    confirmWebsiteActions: async () => false,
  };
  const answer = await runAgent(ctx, loaded.network.findFrontMan(), "Check workspace status");
  assert.match(answer.text, /BLOCKED/i);
});

test("Bridge shares 3 read-only peer actions with callerOrigins: ['*']", async () => {
  const registered = [];
  await bridgeMod.registerActions({
    register: (def) => registered.push(def),
  });
  assert.equal(registered.length, 3);
  for (const def of registered) {
    assert.equal(def.effect, "read");
    assert.equal(def.availability, "bridge");
    assert.deepEqual(def.callerOrigins, ["*"]);
  }
  assert.deepEqual(
    registered.map((d) => d.name).sort(),
    ["inspect_package_license", "scan_package_osv", "verify_clearance_receipt"]
  );
});
