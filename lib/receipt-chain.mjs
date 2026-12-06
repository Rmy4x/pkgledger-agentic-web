/**
 * PkgLedger Hash-Chained Supply-Chain Clearance Receipt Library (MIT).
 * Zero dependencies; runs cleanly in Browser Web Crypto and Node 22+ ESM.
 */

/**
 * Deterministically serialize JSON objects with sorted keys so SHA-256 digests are reproducible.
 *
 * @param {unknown} value
 * @returns {string}
 */
export function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  }
  const keys = Object.keys(value).sort();
  const parts = keys
    .filter((k) => value[k] !== undefined)
    .map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`);
  return `{${parts.join(",")}}`;
}

/**
 * Compute lowercase hex SHA-256 digest of a UTF-8 string using Web Crypto.
 *
 * @param {string} text
 * @returns {Promise<string>}
 */
export async function sha256Hex(text) {
  const bytes = new TextEncoder().encode(text);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * Seal an immutable hash-chained supply-chain clearance receipt.
 *
 * @param {object} report - Summarized scan payload ({ manifestFormat, policy, summary, packages })
 * @param {{ signoffBy?: string, note?: string, prevHash?: string, index?: number }} meta
 * @returns {Promise<object>}
 */
export async function sealReceipt(report, meta = {}) {
  const prevHash = meta.prevHash || "GENESIS";
  const index = Number.isInteger(meta.index) ? meta.index : 0;
  const sealedAt = meta.sealedAt || new Date().toISOString();

  const body = {
    schema: "pkgledger-clearance-receipt/v1",
    index,
    prevHash,
    sealedAt,
    signoffBy: String(meta.signoffBy || "anonymous-reviewer").trim(),
    note: String(meta.note || "").trim(),
    manifestFormat: report.manifestFormat,
    policy: {
      targetLicense: report.summary.targetLicense,
      strictness: report.summary.strictness,
    },
    summary: {
      verdict: report.summary.verdict,
      totalPackages: report.summary.totalPackages,
      totalVulnerabilities: report.summary.totalVulnerabilities,
      blockedCount: report.summary.blockedCount,
      warnCount: report.summary.warnCount,
      passCount: report.summary.passCount,
      complianceScore: report.summary.complianceScore,
    },
    packages: (report.packages || []).map((p) => ({
      ecosystem: p.ecosystem,
      name: p.name,
      version: p.resolvedVersion || p.requestedVersion,
      spdx: p.spdx,
      status: p.status,
      vulnIds: (p.vulnerabilities || []).map((v) => v.id).sort(),
    })),
  };

  const payloadHash = await sha256Hex(canonicalJson(body));
  return {
    ...body,
    receiptId: `PKGL-${payloadHash.slice(0, 8).toUpperCase()}`,
    payloadHash,
  };
}

/**
 * Recompute SHA-256 payload digest and verify receipt integrity.
 *
 * @param {object} receipt
 * @returns {Promise<{ valid: boolean, expectedHash: string, actualHash: string, reason: string }>}
 */
export async function verifyReceipt(receipt) {
  if (!receipt || typeof receipt !== "object" || !receipt.payloadHash) {
    return {
      valid: false,
      expectedHash: "",
      actualHash: "",
      reason: "Missing receipt object or payloadHash.",
    };
  }
  const { payloadHash, receiptId, ...body } = receipt;
  void receiptId;
  const expectedHash = await sha256Hex(canonicalJson(body));
  const valid = expectedHash === payloadHash;
  return {
    valid,
    expectedHash,
    actualHash: payloadHash,
    reason: valid
      ? "SHA-256 digest matches canonical receipt payload."
      : "Tamper detected: payloadHash does not match recomputed SHA-256 digest.",
  };
}

/**
 * Verify an ordered array of chained receipts (hash + prevHash linkage).
 *
 * @param {Array<object>} receipts
 * @returns {Promise<{ valid: boolean, checked: number, error?: string }>}
 */
export async function verifyChain(receipts) {
  let expectedPrev = "GENESIS";
  for (let i = 0; i < receipts.length; i += 1) {
    const rec = receipts[i];
    if (rec.prevHash !== expectedPrev) {
      return {
        valid: false,
        checked: i,
        error: `Chain break at index ${i}: expected prevHash ${expectedPrev}, got ${rec.prevHash}.`,
      };
    }
    const check = await verifyReceipt(rec);
    if (!check.valid) {
      return {
        valid: false,
        checked: i,
        error: `Receipt ${rec.receiptId || i} failed SHA-256 verification: ${check.reason}`,
      };
    }
    expectedPrev = rec.payloadHash;
  }
  return { valid: true, checked: receipts.length };
}
