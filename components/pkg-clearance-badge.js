/**
 * Embeddable zero-dependency <pkg-clearance-badge> Web Component (MIT).
 * Displays live OSV.dev advisory count and SPDX license status for any npm or PyPI package.
 */
import { RegistryClient } from "../js/registry-client.js";
import { PolicyEngine } from "../js/policy-engine.js";

export class PkgClearanceBadge extends HTMLElement {
  static get observedAttributes() {
    return ["ecosystem", "pkg", "version", "target-license"];
  }

  constructor() {
    super();
    this.attachShadow({ mode: "open" });
    this._renderLoading();
  }

  connectedCallback() {
    this._refresh();
  }

  attributeChangedCallback() {
    if (this.isConnected) this._refresh();
  }

  _renderLoading() {
    const pkg = this.getAttribute("pkg") || "package";
    const eco = this.getAttribute("ecosystem") || "npm";
    this.shadowRoot.innerHTML = `
      <style>
        :host { display: inline-block; font-family: system-ui, sans-serif; }
        .badge {
          display: inline-flex; align-items: center; gap: 8px;
          padding: 6px 12px; border-radius: 999px; font-size: 12px; font-weight: 600;
          border: 1px solid #334155; background: #0f172a; color: #e2e8f0;
        }
        .pill { padding: 2px 7px; border-radius: 999px; font-size: 11px; }
        .pass { background: #064e3b; color: #6ee7b7; }
        .warn { background: #78350f; color: #fcd34d; }
        .block { background: #7f1d1d; color: #fca5a5; }
        .muted { color: #94a3b8; font-weight: 500; }
      </style>
      <span class="badge">
        <span class="muted">${eco}</span>
        <span>${pkg}</span>
        <span class="pill">checking OSV…</span>
      </span>
    `;
  }

  async _refresh() {
    const ecosystem = this.getAttribute("ecosystem") === "PyPI" ? "PyPI" : "npm";
    const name = (this.getAttribute("pkg") || "").trim();
    const version = (this.getAttribute("version") || "").trim();
    const targetLicense = this.getAttribute("target-license") || "MIT";
    if (!name) return;

    this._renderLoading();
    const scan = await RegistryClient.inspectPackage({ ecosystem, name, version });
    const evaluated = PolicyEngine.evaluatePackage(scan, {
      targetLicense,
      strictness: "standard",
    });

    const cls = evaluated.status === "PASS" ? "pass" : evaluated.status === "WARN" ? "warn" : "block";
    const cveText = evaluated.vulnCount === 0 ? "0 CVEs" : `${evaluated.vulnCount} CVE(s)`;
    this.shadowRoot.innerHTML = `
      <style>
        :host { display: inline-block; font-family: system-ui, sans-serif; }
        .badge {
          display: inline-flex; align-items: center; gap: 8px;
          padding: 6px 12px; border-radius: 999px; font-size: 12px; font-weight: 600;
          border: 1px solid #334155; background: #0f172a; color: #e2e8f0;
        }
        .pill { padding: 2px 8px; border-radius: 999px; font-size: 11px; }
        .pass { background: #064e3b; color: #6ee7b7; }
        .warn { background: #78350f; color: #fcd34d; }
        .block { background: #7f1d1d; color: #fca5a5; }
        .muted { color: #94a3b8; font-weight: 500; }
      </style>
      <span class="badge" title="${evaluated.reasons.join(" ")}">
        <span class="muted">${evaluated.ecosystem}</span>
        <span>${evaluated.name}@${evaluated.resolvedVersion}</span>
        <span class="muted">${evaluated.spdx}</span>
        <span class="pill ${cls}">${evaluated.status} · ${cveText}</span>
      </span>
    `;
  }
}

if (typeof customElements !== "undefined" && !customElements.get("pkg-clearance-badge")) {
  customElements.define("pkg-clearance-badge", PkgClearanceBadge);
}
