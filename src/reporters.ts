// SPDX-License-Identifier: MIT

import { randomUUID } from "node:crypto";
import { basename } from "node:path";
import type { AuditReport, BatchAuditReport, Finding, Severity } from "./types.ts";
import { VERSION } from "./version.ts";

const STATIC_RULE_DESCRIPTIONS: Record<string, string> = {
  "FUSE-000": "Truncated or malformed Electron Fuse v1 wire block.",
  "FUSE-001": "Electron RunAsNode fuse is enabled (ELECTRON_RUN_AS_NODE=1 execution allowed).",
  "FUSE-002": "Electron EnableNodeCliInspectArguments fuse is enabled (--inspect allowed).",
  "FUSE-003": "Electron EnableNodeOptionsEnvironmentVariable fuse is enabled (NODE_OPTIONS preload allowed).",
  "FUSE-004": "Electron EnableCookieEncryption fuse is disabled (unencrypted cookie store).",
  "FUSE-005": "Electron EnableEmbeddedAsarIntegrityValidation fuse is disabled (app.asar tampering unchecked).",
  "FUSE-006": "Electron OnlyLoadAppFromAsar fuse is disabled (unpacked resources/app can shadow app.asar).",
  "FUSE-007": "Universal binary Electron fuse vectors diverge across architecture slices.",
  "MACHO-001": "Mach-O Hardened Runtime allows both DYLD environment injection and unsigned library loading.",
  "MACHO-002": "Mach-O entitlement com.apple.security.cs.allow-dyld-environment-variables is enabled.",
  "MACHO-003": "Mach-O entitlement com.apple.security.cs.disable-library-validation is enabled with TCC privileges.",
  "MACHO-004": "Mach-O debugger or get-task-allow entitlement is enabled in release binary.",
  "MACHO-005": "Electron Node execution/preload fuse is enabled alongside macOS TCC entitlements.",
  "ASAR-000": "ASAR archive header could not be parsed (encrypted or non-standard archive).",
  "ASAR-001": "Path traversal segment detected inside ASAR archive header tree.",
  "ASAR-002": "ASAR archive lacks complete per-file SHA-256 block integrity metadata.",
  "ASAR-003": "Embedded native binary addons detected inside ASAR archive (inventory).",
  "BUNDLE-001": "Undeclared phantom package recovered from compiled bundle or SourceMap.",
};

export function isBatchReport(report: AuditReport | BatchAuditReport): report is BatchAuditReport {
  return "apps" in report && Array.isArray(report.apps);
}

function displayTargetLabel(report: AuditReport): string {
  if (report.app?.name) return report.app.name;
  const base = basename(report.target.replace(/[\\/]+$/, ""));
  return base || report.target;
}

function escapeMarkdownCell(value: string): string {
  return value
    .replace(/\|/g, "\\|")
    .replace(/\r?\n/g, " ")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function fuseStateCell(report: AuditReport, fuseName: string): string {
  const f = report.fuses?.fuses.find((x) => x.name === fuseName);
  if (!f) return "-";
  if (f.state === "enabled") return "ON";
  if (f.state === "disabled") return "OFF";
  return f.state.toUpperCase();
}

function asarIntegrityCell(report: AuditReport): string {
  const fuse = fuseStateCell(report, "EnableEmbeddedAsarIntegrityValidation");
  if (!report.asar) return fuse;
  const hdr = report.asar.hasIntegrityBlocks ? "hdr:YES" : "hdr:NO";
  return `${fuse} (${hdr})`;
}

function collectAppTccKeys(report: AuditReport): string[] {
  const keys = new Set<string>();
  for (const k of report.macho?.tccEntitlements ?? []) {
    keys.add(k.replace(/^com\.apple\.security\.(device|automation|personal-information)\./, ""));
  }
  for (const h of report.machoHelpers ?? []) {
    for (const k of h.tccEntitlements) {
      keys.add(k.replace(/^com\.apple\.security\.(device|automation|personal-information)\./, ""));
    }
  }
  return Array.from(keys).toSorted();
}

function countRiskFindings(findings: Finding[]): {
  critical: number;
  high: number;
  medium: number;
  low: number;
  riskTotal: number;
} {
  let critical = 0;
  let high = 0;
  let medium = 0;
  let low = 0;
  for (const f of findings) {
    if (f.severity === "CRITICAL") critical++;
    else if (f.severity === "HIGH") high++;
    else if (f.severity === "MEDIUM") medium++;
    else low++;
  }
  return { critical, high, medium, low, riskTotal: critical + high + medium };
}

function formatRiskCell(findings: Finding[]): string {
  const c = countRiskFindings(findings);
  if (c.riskTotal === 0) return "0";
  const parts: string[] = [];
  if (c.critical > 0) parts.push(`${c.critical}C`);
  if (c.high > 0) parts.push(`${c.high}H`);
  if (c.medium > 0) parts.push(`${c.medium}M`);
  return `${c.riskTotal} (${parts.join("/")})`;
}

export function formatCycloneDx(report: AuditReport): string {
  const components = report.packages.map((pkg) => {
    const comp: Record<string, unknown> = {
      type: "library",
      name: pkg.name,
      version: pkg.version,
      purl: pkg.purl,
      properties: [
        { name: "bundle-provenance:origin", value: pkg.origin },
        { name: "bundle-provenance:sourcePath", value: pkg.sourcePath },
      ],
    };
    if (pkg.license) {
      comp.licenses = [{ license: { id: pkg.license } }];
    }
    if (pkg.sha256) {
      comp.hashes = [{ alg: "SHA-256", content: pkg.sha256 }];
    }
    if (pkg.undeclared) {
      (comp.properties as Array<{ name: string; value: string }>).push({
        name: "bundle-provenance:undeclared",
        value: "true",
      });
    }
    return comp;
  });

  const bom = {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: `urn:uuid:${randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: report.timestamp,
      tools: {
        components: [
          {
            type: "application",
            name: "bundle-provenance",
            version: VERSION,
            supplier: { name: "KoodiKiht" },
          },
        ],
      },
      component: {
        type: "application",
        name: displayTargetLabel(report),
        ...(report.app?.version ? { version: report.app.version } : {}),
      },
    },
    components,
  };

  return JSON.stringify(bom, null, 2);
}

function sarifLevel(sev: Severity): "error" | "warning" | "note" {
  if (sev === "CRITICAL" || sev === "HIGH") return "error";
  if (sev === "MEDIUM") return "warning";
  return "note";
}

function normalizeSarifUri(raw: string): string {
  const normalized = raw.replace(/\\/g, "/");
  if (/^https?:\/\//i.test(normalized)) {
    try {
      const u = new URL(normalized);
      const joined = `${u.host}${u.pathname}`.replace(/^\/+/, "");
      return joined || u.host || "artifact";
    } catch {
      return normalized.replace(/^https?:\/\//i, "").replace(/^\/+/, "") || "artifact";
    }
  }
  const cwdPrefix = `${process.cwd().replace(/\\/g, "/").replace(/\/+$/, "")}/`;
  let relative = normalized.startsWith(cwdPrefix)
    ? normalized.slice(cwdPrefix.length)
    : normalized;
  relative = relative.replace(/^[a-zA-Z]:\/+/, "").replace(/^\/+/, "");
  return relative || "artifact";
}

export function formatSarif(report: AuditReport | BatchAuditReport): string {
  const rulesMap = new Map<
    string,
    {
      id: string;
      shortDescription: { text: string };
      defaultConfiguration: { level: "error" | "warning" | "note" };
    }
  >();
  for (const f of report.findings) {
    if (!rulesMap.has(f.ruleId)) {
      rulesMap.set(f.ruleId, {
        id: f.ruleId,
        shortDescription: { text: STATIC_RULE_DESCRIPTIONS[f.ruleId] ?? f.message },
        defaultConfiguration: { level: sarifLevel(f.severity) },
      });
    }
  }

  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "bundle-provenance",
            version: VERSION,
            informationUri: "https://github.com/koodikiht/bundle-provenance",
            rules: Array.from(rulesMap.values()),
          },
        },
        results: report.findings.map((f) => ({
          ruleId: f.ruleId,
          level: sarifLevel(f.severity),
          message: { text: f.message },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: normalizeSarifUri(f.location ?? report.target) },
                region: { startLine: 1 },
              },
            },
          ],
          properties: f.offsetHex ? { offsetHex: f.offsetHex, severity: f.severity } : { severity: f.severity },
        })),
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}

function buildAppRow(report: AuditReport): string[] {
  const name = displayTargetLabel(report);
  const version = report.app?.version ?? "-";
  const runAsNode = fuseStateCell(report, "RunAsNode");
  const nodeOpts = fuseStateCell(report, "EnableNodeOptionsEnvironmentVariable");
  const asarInt = asarIntegrityCell(report);
  const onlyAsar = fuseStateCell(report, "OnlyLoadAppFromAsar");
  const cookieEnc = fuseStateCell(report, "EnableCookieEncryption");
  const sandbox = report.macho?.found ? (report.macho.sandboxed ? "YES" : "NO") : "-";
  const tccKeys = collectAppTccKeys(report);
  const tcc = tccKeys.length > 0 ? tccKeys.join(", ") : "-";
  const risk = formatRiskCell(report.findings);
  return [name, version, runAsNode, nodeOpts, asarInt, onlyAsar, cookieEnc, sandbox, tcc, risk];
}

function collectLabeledRiskFindings(
  report: AuditReport | BatchAuditReport,
): Array<{ appName?: string; finding: Finding }> {
  if (!isBatchReport(report)) {
    return report.findings
      .filter((f) => f.severity !== "LOW")
      .map((finding) => ({ finding }));
  }
  const out: Array<{ appName?: string; finding: Finding }> = [];
  for (const app of report.apps) {
    const appName = displayTargetLabel(app);
    for (const finding of app.findings) {
      if (finding.severity !== "LOW") {
        out.push({ appName, finding });
      }
    }
  }
  return out;
}

export function formatMarkdown(report: AuditReport | BatchAuditReport): string {
  const apps = isBatchReport(report) ? report.apps : [report];
  const headers = [
    "App",
    "Version",
    "RunAsNode",
    "NODE_OPTIONS",
    "ASAR Integrity",
    "OnlyAsar",
    "CookieEnc",
    "Sandbox",
    "TCC",
    "Risk Findings",
  ];
  const lines: string[] = [];
  lines.push(`| ${headers.join(" | ")} |`);
  lines.push(`| ${headers.map(() => "---").join(" | ")} |`);

  for (const app of apps) {
    const row = buildAppRow(app).map(escapeMarkdownCell);
    lines.push(`| ${row.join(" | ")} |`);
  }

  const riskEntries = collectLabeledRiskFindings(report);
  if (riskEntries.length > 0) {
    lines.push("");
    lines.push("### Findings");
    for (const { appName, finding: f } of riskEntries) {
      const bin = f.location ? basename(f.location) : "";
      const locParts = [appName, bin].filter(Boolean);
      const loc = locParts.length > 0 ? ` (${escapeMarkdownCell(locParts.join(" / "))})` : "";
      lines.push(`- \`[${f.severity}] ${f.ruleId}\`${loc}: ${escapeMarkdownCell(f.message)}`);
    }
  }

  return lines.join("\n");
}

function formatAlignedTable(headers: string[], rows: string[][]): string[] {
  const widths = headers.map((h, i) =>
    Math.max(h.length, ...rows.map((r) => (r[i] ?? "").length)),
  );
  const fmtRow = (cols: string[]) => cols.map((c, i) => c.padEnd(widths[i])).join("  ");
  return [
    fmtRow(headers),
    widths.map((w) => "-".repeat(w)).join("  "),
    ...rows.map(fmtRow),
  ];
}

export function formatBatchTextSummary(report: BatchAuditReport): string {
  const lines: string[] = [];
  lines.push(`=== bundle-provenance v${VERSION} | multi-app scan: ${report.target} ===`);
  lines.push("");

  const headers = [
    "App",
    "Version",
    "RunAsNode",
    "NODE_OPTIONS",
    "ASAR Integrity",
    "OnlyAsar",
    "CookieEnc",
    "Sandbox",
    "TCC",
    "Risk",
  ];
  const rows = report.apps.map(buildAppRow);
  lines.push(...formatAlignedTable(headers, rows));
  lines.push("");

  const s = report.summary;
  lines.push(
    `Scanned: ${s.scannedApps} Electron app(s) | Skipped: ${s.skippedEntries} | Risk findings: ${s.critical} critical, ${s.high} high, ${s.medium} medium (${s.low} low inventory)`,
  );

  const riskEntries = collectLabeledRiskFindings(report);
  if (riskEntries.length > 0) {
    lines.push("");
    lines.push("[FINDINGS]");
    for (const { appName, finding: f } of riskEntries) {
      const bin = f.location ? basename(f.location) : "";
      const locParts = [appName, bin].filter(Boolean);
      const loc = locParts.length > 0 ? ` [${locParts.join(" / ")}]` : "";
      lines.push(`  - [${f.severity}] ${f.ruleId}${loc}: ${f.message}`);
    }
  }

  return lines.join("\n");
}

export function formatTextSummary(report: AuditReport): string {
  const lines: string[] = [];
  const label = report.app?.version
    ? `${displayTargetLabel(report)} v${report.app.version}`
    : displayTargetLabel(report);
  lines.push(`=== bundle-provenance v${VERSION} | target: ${label} ===`);

  if (report.fuses?.found) {
    lines.push(
      `[FUSES] Sentinel @ ${report.fuses.sentinelOffsetHex} (v${report.fuses.version}, ${report.fuses.wireLength} slots)`,
    );
    for (const f of report.fuses.fuses) {
      lines.push(`  - ${f.name.padEnd(40)} : ${f.state.toUpperCase()}`);
    }
  }

  if (report.macho?.found) {
    lines.push(
      `[MACHO] Embedded Entitlements @ ${report.macho.blobOffsetHex} (Sandbox: ${report.macho.sandboxed ? "YES" : "NO"}, ${report.macho.enabledEntitlements.length} enabled, ${report.macho.tccEntitlements.length} TCC)`,
    );
    for (const ent of report.macho.enabledEntitlements) {
      lines.push(`  - ${ent}`);
    }
  }

  if (report.machoHelpers && report.machoHelpers.length > 0) {
    const withFindings = report.machoHelpers.filter((h) => h.findings.length > 0);
    lines.push(
      `[HELPERS] Scanned ${report.machoHelpers.length} helper executable(s) (${withFindings.length} with findings)`,
    );
    for (const h of withFindings) {
      lines.push(
        `  - ${basename(h.binaryPath ?? "Helper")}: ${h.findings.map((f) => `${f.ruleId}(${f.severity})`).join(", ")}`,
      );
    }
  }

  if (report.asar) {
    lines.push(
      `[ASAR]  Header: ${report.asar.headerSize}B | Files: ${report.asar.totalFiles} | BlockIntegrity: ${report.asar.hasIntegrityBlocks ? "YES" : "NO"} | NativeAddons: ${report.asar.nativeBinaries.length}`,
    );
  }

  lines.push(`[PURL]  Discovered embedded packages: ${report.packages.length}`);
  for (const p of report.packages) {
    const flag = p.undeclared ? " [UNDECLARED]" : "";
    lines.push(`  - ${p.purl} (${p.origin})${flag}`);
  }

  if (report.endpoints.length > 0) {
    lines.push(`[NET]   Hardcoded external endpoints: ${report.endpoints.length}`);
    for (const ep of report.endpoints) {
      lines.push(`  - ${ep}`);
    }
  }

  const c = countRiskFindings(report.findings);
  lines.push(
    `[AUDIT] Findings: ${c.riskTotal} risk (${c.critical} critical, ${c.high} high, ${c.medium} medium) + ${c.low} low inventory`,
  );
  for (const finding of report.findings) {
    lines.push(`  - [${finding.severity}] ${finding.ruleId}: ${finding.message}`);
  }

  return lines.join("\n");
}
