/**
 * Zero-backend CORS browser client for Google OSV.dev, npm Registry, and PyPI.
 * Never invents advisories or licenses; reports upstream HTTP/network status transparently.
 */
export class RegistryClient {
  static TIMEOUT_MS = 10000;
  static #osvCache = new Map();
  static #metaCache = new Map();

  static clearCache() {
    RegistryClient.#osvCache.clear();
    RegistryClient.#metaCache.clear();
  }

  /**
   * Convert OSV CVSS/database severity into normalized severity label and numeric CVSS score.
   *
   * @param {object} vuln
   * @returns {{ label: "CRITICAL"|"HIGH"|"MEDIUM"|"LOW"|"UNKNOWN", score: number|null }}
   */
  static extractSeverity(vuln) {
    const rawScore = Number(vuln?.database_specific?.cvss_score);
    if (Number.isFinite(rawScore) && rawScore > 0) {
      return { label: RegistryClient.scoreToLabel(rawScore), score: rawScore };
    }
    const dbSev = String(vuln?.database_specific?.severity || "").toUpperCase();
    if (["CRITICAL", "HIGH", "MEDIUM", "LOW"].includes(dbSev)) {
      return { label: dbSev, score: null };
    }
    const ecoSev = String(vuln?.severity?.[0]?.score || "");
    if (ecoSev.startsWith("CVSS:3")) {
      return { label: "HIGH", score: null };
    }
    return { label: "MEDIUM", score: null };
  }

  static scoreToLabel(score) {
    if (score >= 9.0) return "CRITICAL";
    if (score >= 7.0) return "HIGH";
    if (score >= 4.0) return "MEDIUM";
    return "LOW";
  }

  /**
   * Extract earliest fixed version string from an OSV vulnerability entry.
   *
   * @param {object} vuln
   * @param {string} packageName
   * @returns {string|null}
   */
  static extractFixedVersion(vuln, packageName) {
    const affected = Array.isArray(vuln?.affected) ? vuln.affected : [];
    for (const item of affected) {
      if (
        item?.package?.name &&
        item.package.name.toLowerCase() !== packageName.toLowerCase()
      ) {
        continue;
      }
      const ranges = Array.isArray(item?.ranges) ? item.ranges : [];
      for (const range of ranges) {
        const events = Array.isArray(range?.events) ? range.events : [];
        for (const ev of events) {
          if (ev?.fixed) return String(ev.fixed);
        }
      }
    }
    return null;
  }

  /**
   * Query OSV.dev for known advisories affecting a package (+ optional version).
   *
   * @param {"npm"|"PyPI"} ecosystem
   * @param {string} name
   * @param {string} version
   * @param {typeof fetch} fetchFn
   */
  static async queryOsv(ecosystem, name, version, fetchFn = globalThis.fetch) {
    const cleanEco = ecosystem === "PyPI" ? "PyPI" : "npm";
    const key = `${cleanEco}:${name}@${version || "*"}`;
    if (RegistryClient.#osvCache.has(key)) {
      return RegistryClient.#osvCache.get(key);
    }

    const payload = {
      package: { name, ecosystem: cleanEco },
      ...(version ? { version } : {}),
    };

    try {
      const res = await fetchFn("https://api.osv.dev/v1/query", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(RegistryClient.TIMEOUT_MS),
      });
      if (!res.ok) {
        return {
          ok: false,
          error: `OSV.dev returned HTTP ${res.status}`,
          vulnerabilities: [],
        };
      }
      const data = await res.json();
      const rawVulns = Array.isArray(data?.vulns) ? data.vulns : [];
      const vulnerabilities = rawVulns.map((v) => {
        const sev = RegistryClient.extractSeverity(v);
        const fixedVersion = RegistryClient.extractFixedVersion(v, name);
        const aliases = Array.isArray(v.aliases) ? v.aliases : [];
        const cve = aliases.find((a) => String(a).startsWith("CVE-")) || null;
        return {
          id: v.id,
          cve,
          summary: String(v.summary || v.details || "Security advisory").slice(0, 180),
          severity: sev.label,
          cvssScore: sev.score,
          fixedVersion,
          referenceUrl: `https://osv.dev/vulnerability/${encodeURIComponent(v.id)}`,
        };
      });
      const result = { ok: true, vulnerabilities };
      RegistryClient.#osvCache.set(key, result);
      return result;
    } catch (err) {
      return {
        ok: false,
        error: `OSV.dev network error: ${err.message}`,
        vulnerabilities: [],
      };
    }
  }

  /**
   * Normalize npm license field (string or { type } object).
   *
   * @param {unknown} raw
   * @returns {string}
   */
  static normalizeRegistryLicense(raw) {
    if (!raw) return "UNKNOWN";
    if (typeof raw === "string") return raw.trim() || "UNKNOWN";
    if (Array.isArray(raw)) {
      return raw.map((x) => RegistryClient.normalizeRegistryLicense(x)).join(" OR ");
    }
    if (typeof raw === "object" && raw.type) {
      return String(raw.type).trim() || "UNKNOWN";
    }
    return "UNKNOWN";
  }

  /**
   * Infer SPDX identifier from PyPI classifiers when info.license is verbose or blank.
   *
   * @param {object} info
   * @returns {string}
   */
  static extractPypiLicense(info) {
    const rawLic = String(info?.license || "").trim();
    if (rawLic && rawLic.length <= 40 && !/^unknown$/i.test(rawLic)) {
      return rawLic;
    }
    const classifiers = Array.isArray(info?.classifiers) ? info.classifiers : [];
    for (const c of classifiers) {
      const m = /License :: OSI Approved :: (.+)$/.exec(String(c));
      if (m) return m[1].trim();
    }
    return rawLic ? rawLic.slice(0, 40) : "UNKNOWN";
  }

  /**
   * Fetch package metadata & license from npm Registry or PyPI JSON API over HTTPS CORS.
   *
   * @param {"npm"|"PyPI"} ecosystem
   * @param {string} name
   * @param {string} version
   * @param {typeof fetch} fetchFn
   */
  static async fetchPackageMetadata(ecosystem, name, version, fetchFn = globalThis.fetch) {
    const cleanEco = ecosystem === "PyPI" ? "PyPI" : "npm";
    const key = `${cleanEco}:${name}@${version || "*"}`;
    if (RegistryClient.#metaCache.has(key)) {
      return RegistryClient.#metaCache.get(key);
    }

    try {
      if (cleanEco === "npm") {
        const encodedName = name.startsWith("@")
          ? `@${encodeURIComponent(name.slice(1))}`
          : encodeURIComponent(name);
        const verUrl = version
          ? `https://registry.npmjs.org/${encodedName}/${encodeURIComponent(version)}`
          : `https://registry.npmjs.org/${encodedName}/latest`;
        let res = await fetchFn(verUrl, {
          signal: AbortSignal.timeout(RegistryClient.TIMEOUT_MS),
        });
        if (!res.ok && version) {
          res = await fetchFn(`https://registry.npmjs.org/${encodedName}/latest`, {
            signal: AbortSignal.timeout(RegistryClient.TIMEOUT_MS),
          });
        }
        if (!res.ok) {
          return { ok: false, error: `npm registry HTTP ${res.status}`, licenseRaw: "UNKNOWN" };
        }
        const data = await res.json();
        const result = {
          ok: true,
          resolvedVersion: data.version || version || "latest",
          licenseRaw: RegistryClient.normalizeRegistryLicense(data.license),
          description: String(data.description || "").slice(0, 160),
          deprecated: data.deprecated ? String(data.deprecated).slice(0, 140) : null,
          homepage: typeof data.homepage === "string" ? data.homepage : `https://www.npmjs.com/package/${name}`,
        };
        RegistryClient.#metaCache.set(key, result);
        return result;
      }

      // PyPI metadata lookup
      const encodedPy = encodeURIComponent(name);
      const pyUrl = version
        ? `https://pypi.org/pypi/${encodedPy}/${encodeURIComponent(version)}/json`
        : `https://pypi.org/pypi/${encodedPy}/json`;
      let res = await fetchFn(pyUrl, {
        signal: AbortSignal.timeout(RegistryClient.TIMEOUT_MS),
      });
      if (!res.ok && version) {
        res = await fetchFn(`https://pypi.org/pypi/${encodedPy}/json`, {
          signal: AbortSignal.timeout(RegistryClient.TIMEOUT_MS),
        });
      }
      if (!res.ok) {
        return { ok: false, error: `PyPI returned HTTP ${res.status}`, licenseRaw: "UNKNOWN" };
      }
      const data = await res.json();
      const info = data?.info || {};
      const result = {
        ok: true,
        resolvedVersion: info.version || version || "latest",
        licenseRaw: RegistryClient.extractPypiLicense(info),
        description: String(info.summary || "").slice(0, 160),
        deprecated: null,
        homepage: info.home_page || info.project_url || `https://pypi.org/project/${name}/`,
      };
      RegistryClient.#metaCache.set(key, result);
      return result;
    } catch (err) {
      return { ok: false, error: `Registry network error: ${err.message}`, licenseRaw: "UNKNOWN" };
    }
  }

  /**
   * Run parallel live OSV vulnerability check + Registry metadata check for one package.
   *
   * @param {{ ecosystem: "npm"|"PyPI", name: string, version: string }} pkg
   * @param {typeof fetch} fetchFn
   */
  static async inspectPackage(pkg, fetchFn = globalThis.fetch) {
    const [osv, meta] = await Promise.all([
      RegistryClient.queryOsv(pkg.ecosystem, pkg.name, pkg.version, fetchFn),
      RegistryClient.fetchPackageMetadata(pkg.ecosystem, pkg.name, pkg.version, fetchFn),
    ]);

    return {
      ecosystem: pkg.ecosystem,
      name: pkg.name,
      requestedVersion: pkg.version || meta.resolvedVersion || "latest",
      resolvedVersion: meta.resolvedVersion || pkg.version || "latest",
      osvOk: osv.ok,
      osvError: osv.error || null,
      vulnerabilities: osv.vulnerabilities,
      metaOk: meta.ok,
      metaError: meta.error || null,
      licenseRaw: meta.licenseRaw,
      description: meta.description || "",
      deprecated: meta.deprecated || null,
      homepage: meta.homepage || "",
    };
  }
}
