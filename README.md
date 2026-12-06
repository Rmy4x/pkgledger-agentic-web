# PkgLedger — Open Agentic Supply-Chain & License Clearance Desk

Built natively on the **Open Agentic Web (Worldwide Agentic Web MVP Spec)** and `nsDeploy` browser runtime for the **Open Agentic Web Challenge** (`https://cognizant-agenticweb.devpost.com/`).

## What PkgLedger Does
PkgLedger runs **100% in the browser** with zero centralized backend, querying **Google OSV.dev**, **npm Registry**, and **PyPI** directly over HTTPS CORS:
1. **Live Dependency Vulnerability & License Gate (`js/manifest-parser.js`, `js/registry-client.js`, `js/policy-engine.js`)**:
   - Parses `package.json`, `requirements.txt`, or explicit `ecosystem:pkg@version` lists.
   - Evaluates OSV advisories (`CRITICAL`/`HIGH`/`MEDIUM`/`LOW`), extracts exact fixed upgrade commands (`npm install pkg@fixed` / `pip install "pkg>=fixed"`), and scores SPDX compatibility (`MIT`, `Apache-2.0`, `BSD-3-Clause`, `GPL-3.0`, `Internal-Only`).
2. **Cryptographic Hash-Chained Clearance Receipts (`lib/receipt-chain.mjs` — Reusable MIT Library)**:
   - Deterministic canonical JSON serialization + **Web Crypto `SHA-256`** chained receipts (`sealReceipt`, `verifyReceipt`, `verifyChain`), usable in both Browser and Node 22+.
   - Sealing a receipt is marked `effect: "irreversible"` and protected by an explicit visitor confirmation dialog (`site.js`) with stale-version checks (`expectedVersion`).
3. **Reusable Community Web Component (`components/pkg-clearance-badge.js`)**:
   - Drop `<pkg-clearance-badge ecosystem="npm" pkg="lodash" version="4.17.20"></pkg-clearance-badge>` into any web page to display live OSV.dev advisory count and SPDX license status.
4. **Grounded 3-Agent Browser Network (`pkg_ledger.hocon` -> `pkg_ledger.network.json`)**:
   - `clearance_coordinator` (front agent with CRUSE UI rules), `vuln_scout`, and `license_arbiter`.
   - Public cross-origin read bridge (`bridge/bridge-actions.js`, `callerOrigins: ["*"]`) shares `scan_package_osv`, `inspect_package_license`, and `verify_clearance_receipt` with any peer Open Agentic Website.
   - Optional consent-gated peer delegation to **Open Agentic Guard** (`https://xgbtxy.github.io/open-agentic-guard/open_agentic_guard`) for untrusted prompt/manifest verification.

## Agent Network URL & Actions
- **Published Manifest**: `./agent-manifest.json`
- **Network Definition**: `./pkg_ledger.network.json` (front agent: `clearance_coordinator`)
- **Workspace Actions (`site-actions.js`)**:
  - `get_workspace_state` (`read`), `load_manifest_preset` (`write`), `set_policy_config` (`write`), `scan_package_osv` (`read`), `inspect_package_license` (`read`), `run_full_clearance_scan` (`write`), `verify_clearance_receipt` (`read`), `seal_clearance_receipt` (`irreversible`)
- **Public Peer Bridge Actions (`bridge/bridge-actions.js`, `callerOrigins: ["*"]`)**:
  - `scan_package_osv`, `inspect_package_license`, `verify_clearance_receipt`

## Verification & Local Serving
```bash
# 1. Validate & build published network + discovery files
node ../agentic-web-spec/skills/agentify-website/scripts/build_network.mjs pkg_ledger.hocon --manifest agent-manifest.json

# 2. Run automated Node tests (engines, SHA-256 chain, runtime action schemas & CALL_BUDGET)
node --test tests/pkgledger.test.mjs

# 3. Serve locally with Open Agentic Web CORS headers
node ../agentic-web-spec/skills/agentify-website/scripts/serve_site.mjs . --port 8091
```

## Limits
- Inspects explicit packages against public `api.osv.dev`, `registry.npmjs.org`, and `pypi.org`; does not resolve private company registries, transitive lockfiles, publish packages, or sign with hardware HSM keys.
- `write` actions update the visible workspace immediately without a dialog (only `seal_clearance_receipt` is `irreversible` and opens the confirmation dialog).
- Visitor LLM keys stay client-side (BYOK); zero-key deterministic walkthrough & full manual workbench operate with no API key required.
