/**
 * Deterministic manifest parser and preset catalog for PkgLedger.
 * Supports package.json JSON, requirements.txt lines, and ecosystem:name@version specs.
 */
export class ManifestParser {
  static MAX_PACKAGES = 25;

  static PRESETS = {
    "js-vulnerable": {
      id: "js-vulnerable",
      label: "Node.js Legacy Stack (CVE + Fixes)",
      defaultEcosystem: "npm",
      targetLicense: "MIT",
      content: JSON.stringify(
        {
          name: "legacy-checkout-service",
          version: "1.4.2",
          license: "MIT",
          dependencies: {
            lodash: "4.17.20",
            axios: "0.21.1",
            react: "19.0.0",
          },
        },
        null,
        2
      ),
    },
    "py-ml-stack": {
      id: "py-ml-stack",
      label: "Python ML API (PyPI OSV Scan)",
      defaultEcosystem: "PyPI",
      targetLicense: "Apache-2.0",
      content: [
        "# Core inference microservice dependencies",
        "requests==2.19.1",
        "pyyaml==5.3.1",
        "fastapi==0.115.0",
      ].join("\n"),
    },
    "clean-modern": {
      id: "clean-modern",
      label: "Clean Modern Edge Stack (PASS)",
      defaultEcosystem: "npm",
      targetLicense: "MIT",
      content: JSON.stringify(
        {
          name: "clean-edge-worker",
          version: "2.0.0",
          license: "MIT",
          dependencies: {
            hono: "4.13.17",
            react: "19.3.1",
          },
        },
        null,
        2
      ),
    },
  };

  /**
   * Parse a single dependency token such as "npm:lodash@4.17.20" or "requests==2.19.1".
   *
   * @param {string} line
   * @param {string} defaultEcosystem
   * @returns {{ ecosystem: "npm"|"PyPI", name: string, version: string } | null}
   */
  static parseLine(line, defaultEcosystem = "npm") {
    const cleaned = line.split("#")[0].trim();
    if (!cleaned || cleaned.startsWith("-")) return null;

    let ecosystem = defaultEcosystem === "PyPI" ? "PyPI" : "npm";
    let expr = cleaned;

    const ecoMatch = /^(npm|pypi):(.+)$/i.exec(expr);
    if (ecoMatch) {
      ecosystem = ecoMatch[1].toLowerCase() === "pypi" ? "PyPI" : "npm";
      expr = ecoMatch[2].trim();
    }

    // Handle PyPI "pkg==1.2.3" or "pkg>=1.2.3"
    const pyEqMatch = /^([A-Za-z0-9_.\-[\]]+)\s*(?:===?|~=|>=|<=)\s*([^\s,;]+).*$/.exec(expr);
    if (pyEqMatch) {
      return {
        ecosystem: ecoMatch ? ecosystem : "PyPI",
        name: pyEqMatch[1].replace(/\[.*\]$/, "").trim(),
        version: pyEqMatch[2].trim(),
      };
    }

    // Handle scoped or unscoped npm "pkg@1.2.3" or "@scope/pkg@1.2.3"
    const lastAt = expr.lastIndexOf("@");
    if (lastAt > 0) {
      const name = expr.slice(0, lastAt).trim();
      const rawVer = expr.slice(lastAt + 1).trim();
      const version = ManifestParser.normalizeVersion(rawVer);
      if (name) {
        return { ecosystem, name, version };
      }
    }

    // Bare package name without pinned version
    const bare = expr.split(/\s+/)[0].trim();
    if (/^(@[A-Za-z0-9._-]+\/)?[A-Za-z0-9._-]+$/.test(bare)) {
      return { ecosystem, name: bare, version: "" };
    }
    return null;
  }

  /**
   * Strip leading semver range operators (^, ~, >=, =, v) to inspect concrete version.
   *
   * @param {string} raw
   * @returns {string}
   */
  static normalizeVersion(raw) {
    if (!raw || typeof raw !== "string") return "";
    const trimmed = raw.trim().replace(/^[\^~>=<v\s]+/i, "");
    if (!trimmed || trimmed === "*" || trimmed === "latest") return "";
    return trimmed.split(/\s+/)[0];
  }

  /**
   * Parse raw package.json or requirements/text manifest into normalized package entries.
   *
   * @param {string} rawText
   * @param {"npm"|"PyPI"} defaultEcosystem
   * @returns {{ ok: true, format: string, packages: Array<{ecosystem: "npm"|"PyPI", name: string, version: string}> } | { ok: false, reason: string, field: string }}
   */
  static parseManifest(rawText, defaultEcosystem = "npm") {
    if (typeof rawText !== "string" || !rawText.trim()) {
      return { ok: false, field: "manifest", reason: "Manifest text cannot be empty." };
    }

    const trimmed = rawText.trim();
    const packages = [];
    const seen = new Set();

    const pushPkg = (ecosystem, name, version) => {
      if (!name) return;
      const key = `${ecosystem}:${name.toLowerCase()}@${version || "*"}`;
      if (seen.has(key)) return;
      seen.add(key);
      packages.push({ ecosystem, name, version });
    };

    if (trimmed.startsWith("{")) {
      let parsed;
      try {
        parsed = JSON.parse(trimmed);
      } catch (err) {
        return {
          ok: false,
          field: "manifest",
          reason: `Invalid package.json JSON: ${err.message}`,
        };
      }
      for (const section of ["dependencies", "devDependencies", "peerDependencies"]) {
        const deps = parsed?.[section];
        if (deps && typeof deps === "object" && !Array.isArray(deps)) {
          for (const [name, ver] of Object.entries(deps)) {
            pushPkg("npm", name, ManifestParser.normalizeVersion(String(ver ?? "")));
          }
        }
      }
      if (!packages.length) {
        return {
          ok: false,
          field: "manifest",
          reason: "JSON manifest has no dependencies, devDependencies, or peerDependencies.",
        };
      }
      if (packages.length > ManifestParser.MAX_PACKAGES) {
        return {
          ok: false,
          field: "manifest",
          reason: `Too many dependencies (${packages.length}). Keep scans under ${ManifestParser.MAX_PACKAGES} packages.`,
        };
      }
      return { ok: true, format: "package.json", packages };
    }

    const lines = trimmed.split(/\r?\n/);
    for (const line of lines) {
      const parsed = ManifestParser.parseLine(line, defaultEcosystem);
      if (parsed) {
        pushPkg(parsed.ecosystem, parsed.name, parsed.version);
      }
    }

    if (!packages.length) {
      return {
        ok: false,
        field: "manifest",
        reason: "Could not find any valid packages (try package.json or lines like lodash@4.17.20 or requests==2.19.1).",
      };
    }
    if (packages.length > ManifestParser.MAX_PACKAGES) {
      return {
        ok: false,
        field: "manifest",
        reason: `Too many dependencies (${packages.length}). Keep scans under ${ManifestParser.MAX_PACKAGES} packages.`,
      };
    }

    const format = packages.some((p) => p.ecosystem === "PyPI") ? "requirements.txt" : "package-list";
    return { ok: true, format, packages };
  }
}
