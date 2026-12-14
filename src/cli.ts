// SPDX-License-Identifier: MIT

import {
  closeSync,
  existsSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  readSync,
  realpathSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { basename, dirname, join } from "node:path";
import { inspectAsarBuffer, inspectAsarFile } from "./asar.ts";
import { inspectElectronFuses, inspectElectronFusesFile } from "./fuses.ts";
import { inspectMachoEntitlements } from "./macho.ts";
import { readAppInfoPlist } from "./plist.ts";
import {
  formatBatchTextSummary,
  formatCycloneDx,
  formatMarkdown,
  formatSarif,
  formatTextSummary,
  isBatchReport,
} from "./reporters.ts";
import { inspectBundleAndSourceMap } from "./sourcemap.ts";
import type {
  AuditReport,
  BatchAuditReport,
  DiscoveredPackage,
  Finding,
  MachoEntitlementsAuditResult,
  SkippedTarget,
} from "./types.ts";
import { VERSION } from "./version.ts";

const SKIPPED_HELPERS = new Set([
  "chrome-sandbox",
  "chrome_crashpad_handler",
  "crashpad_handler",
  "squirrel.exe",
]);

const VALID_FORMATS = new Set(["text", "markdown", "json", "cyclonedx", "sarif"]);

const SEVERITY_RANK: Record<string, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
  INFO: 0,
};

function hasNativeExecutableMagic(filePath: string): boolean {
  let fd = -1;
  try {
    fd = openSync(filePath, "r");
    const hdr = new Uint8Array(4);
    if (readSync(fd, hdr, 0, 4, 0) < 4) return false;
    if (hdr[0] === 0x7f && hdr[1] === 0x45 && hdr[2] === 0x4c && hdr[3] === 0x46) return true;
    if (hdr[0] === 0x4d && hdr[1] === 0x5a) return true;
    const be = ((hdr[0] << 24) | (hdr[1] << 16) | (hdr[2] << 8) | hdr[3]) >>> 0;
    return (
      be === 0xfeedface ||
      be === 0xfeedfacf ||
      be === 0xcefaedfe ||
      be === 0xcffaedfe ||
      be === 0xcafebabe
    );
  } catch {
    return false;
  } finally {
    if (fd >= 0) closeSync(fd);
  }
}

function safeIsFile(filePath: string): boolean {
  try {
    return statSync(filePath).isFile();
  } catch {
    return false;
  }
}

function safeIsDir(dirPath: string): boolean {
  try {
    return statSync(dirPath).isDirectory();
  } catch {
    return false;
  }
}

function hasAsarInDir(dirPath: string): boolean {
  if (!safeIsDir(dirPath)) return false;
  if (safeIsFile(join(dirPath, "app.asar")) || safeIsFile(join(dirPath, "app/node_modules.asar"))) {
    return true;
  }
  try {
    return readdirSync(dirPath).some((entry) => entry.endsWith(".asar"));
  } catch {
    return false;
  }
}

export function isElectronAppDirectory(appDir: string): boolean {
  if (safeIsDir(join(appDir, "Contents/Frameworks/Electron Framework.framework"))) {
    return true;
  }
  if (hasAsarInDir(join(appDir, "Contents/Resources"))) {
    return true;
  }
  if (hasAsarInDir(join(appDir, "resources"))) {
    return true;
  }
  return false;
}

function isSingleAppDirectory(dirPath: string): boolean {
  if (dirPath.replace(/[\\/]+$/, "").toLowerCase().endsWith(".app")) return true;
  if (safeIsFile(join(dirPath, "Contents/Info.plist"))) return true;
  if (safeIsDir(join(dirPath, "Contents/MacOS"))) return true;
  if (isElectronAppDirectory(dirPath)) return true;
  return false;
}

function scanHelperApps(
  appDir: string,
  fusesResult?: AuditReport["fuses"],
): { helpers: MachoEntitlementsAuditResult[]; findings: Finding[] } {
  const helpers: MachoEntitlementsAuditResult[] = [];
  const findings: Finding[] = [];
  const fwDir = join(appDir, "Contents/Frameworks");
  if (!safeIsDir(fwDir)) return { helpers, findings };

  let entries: string[];
  try {
    entries = readdirSync(fwDir).toSorted();
  } catch {
    return { helpers, findings };
  }

  for (const entry of entries) {
    if (!entry.toLowerCase().endsWith(".app") || !entry.toLowerCase().includes("helper")) {
      continue;
    }
    const helperDir = join(fwDir, entry);
    if (!safeIsDir(helperDir)) continue;
    const helperMeta = readAppInfoPlist(join(helperDir, "Contents/Info.plist"), helperDir);
    const macosDir = join(helperDir, "Contents/MacOS");
    if (!safeIsDir(macosDir)) continue;

    let execPath: string | null = null;
    if (helperMeta.executable) {
      const candidate = join(macosDir, helperMeta.executable);
      if (safeIsFile(candidate) && hasNativeExecutableMagic(candidate)) {
        execPath = candidate;
      }
    }
    if (!execPath) {
      try {
        for (const name of readdirSync(macosDir).toSorted()) {
          const candidate = join(macosDir, name);
          if (safeIsFile(candidate) && hasNativeExecutableMagic(candidate)) {
            execPath = candidate;
            break;
          }
        }
      } catch {
        continue;
      }
    }
    if (!execPath) continue;

    try {
      const buf = readFileSync(execPath);
      const res = inspectMachoEntitlements(buf, execPath, fusesResult, {
        allowRawPlistFallback: false,
        emitFuseCorrelation: false,
      });
      if (res.found) {
        helpers.push(res);
        findings.push(...res.findings);
      }
    } catch {
    }
  }

  return { helpers, findings };
}

export function scanAppBundleDirectory(appDir: string): AuditReport {
  const packages: DiscoveredPackage[] = [];
  const findings: Finding[] = [];
  const endpoints: string[] = [];
  const plistPath = join(appDir, "Contents/Info.plist");
  const appMeta = existsSync(plistPath) ? readAppInfoPlist(plistPath, appDir) : undefined;

  const report: AuditReport = {
    target: appDir,
    timestamp: new Date().toISOString(),
    ...(appMeta ? { app: appMeta } : {}),
    packages,
    endpoints,
    findings,
  };

  const fuseCandidates = [
    join(appDir, "Contents/Frameworks/Electron Framework.framework/Versions/A/Electron Framework"),
    join(appDir, "Contents/Frameworks/Electron Framework.framework/Versions/Current/Electron Framework"),
    join(appDir, "Contents/Frameworks/Electron Framework.framework/Electron Framework"),
  ];

  if (safeIsDir(appDir)) {
    try {
      for (const entry of readdirSync(appDir).toSorted()) {
        const lower = entry.toLowerCase();
        if (
          SKIPPED_HELPERS.has(lower) ||
          lower.startsWith("lib") ||
          /\.(asar|pak|dat|bin|json|txt|md|html|icns|ico|png|dll|so|dylib)$/i.test(lower) ||
          /\.so\.\d+$/i.test(lower)
        ) {
          continue;
        }
        const full = join(appDir, entry);
        if (safeIsFile(full) && hasNativeExecutableMagic(full)) {
          fuseCandidates.push(full);
        }
      }
    } catch {
    }
  }

  for (const cand of fuseCandidates) {
    if (safeIsFile(cand)) {
      const fuseRes = inspectElectronFusesFile(cand, cand);
      if (fuseRes.found) {
        report.fuses = fuseRes;
        findings.push(...fuseRes.findings);
        break;
      }
    }
  }

  const macosDir = join(appDir, "Contents/MacOS");
  if (safeIsDir(macosDir)) {
    const machoCandidates: string[] = [];
    if (appMeta?.executable) {
      machoCandidates.push(join(macosDir, appMeta.executable));
    }
    try {
      for (const entry of readdirSync(macosDir).toSorted()) {
        const fullExec = join(macosDir, entry);
        if (!machoCandidates.includes(fullExec)) {
          machoCandidates.push(fullExec);
        }
      }
    } catch {
    }

    for (const fullExec of machoCandidates) {
      if (safeIsFile(fullExec) && hasNativeExecutableMagic(fullExec)) {
        const machoRes = inspectMachoEntitlements(readFileSync(fullExec), fullExec, report.fuses, {
          allowRawPlistFallback: false,
          emitFuseCorrelation: true,
        });
        if (machoRes.found) {
          report.macho = machoRes;
          findings.push(...machoRes.findings);
          break;
        }
      }
    }
  }

  const { helpers, findings: helperFindings } = scanHelperApps(appDir, report.fuses);
  if (helpers.length > 0) {
    report.machoHelpers = helpers;
    findings.push(...helperFindings);
  }

  const resDirs = [join(appDir, "Contents/Resources"), join(appDir, "resources")];
  const asarCandidates: string[] = [];
  for (const resDir of resDirs) {
    if (!safeIsDir(resDir)) continue;
    for (const rel of ["app.asar", "app/node_modules.asar"]) {
      const p = join(resDir, rel);
      if (!asarCandidates.includes(p)) asarCandidates.push(p);
    }
    try {
      for (const entry of readdirSync(resDir).toSorted()) {
        if (entry.endsWith(".asar")) {
          const full = join(resDir, entry);
          if (!asarCandidates.includes(full)) asarCandidates.push(full);
        }
      }
    } catch {
    }
  }

  for (const asarPath of asarCandidates) {
    if (safeIsFile(asarPath)) {
      try {
        const asarRes = inspectAsarFile(asarPath, asarPath);
        report.asar = asarRes;
        packages.push(...asarRes.packages);
        findings.push(...asarRes.findings);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        findings.push({
          ruleId: "ASAR-000",
          severity: "MEDIUM",
          message: `Unable to parse ASAR archive (${basename(asarPath)}): ${msg}`,
          location: asarPath,
        });
      }
      break;
    }
  }

  const hasMacho005 = findings.some((f) => f.ruleId === "MACHO-005");
  const hasFuse005 = findings.some((f) => f.ruleId === "FUSE-005");
  if (hasMacho005 || hasFuse005) {
    report.findings = findings.filter((f) => {
      if (hasMacho005 && (f.ruleId === "FUSE-001" || f.ruleId === "FUSE-002" || f.ruleId === "FUSE-003")) {
        return false;
      }
      if (hasFuse005 && f.ruleId === "ASAR-002") {
        return false;
      }
      return true;
    });
  }

  return report;
}

export function scanApplicationsDirectory(containerDir: string): BatchAuditReport {
  const apps: AuditReport[] = [];
  const skipped: SkippedTarget[] = [];
  const findings: Finding[] = [];
  const seenRealPaths = new Set<string>();

  function collectCandidates(dir: string, depth: number): string[] {
    const out: string[] = [];
    let entries: string[];
    try {
      entries = readdirSync(dir).toSorted();
    } catch (err) {
      skipped.push({
        path: dir,
        reason: err instanceof Error ? err.message : "unreadable directory",
      });
      return out;
    }

    for (const entry of entries) {
      const full = join(dir, entry);
      if (entry.toLowerCase().endsWith(".app")) {
        out.push(full);
        continue;
      }
      if (depth === 0) {
        try {
          const lst = lstatSync(full);
          if (lst.isDirectory() && !lst.isSymbolicLink()) {
            out.push(...collectCandidates(full, 1));
          }
        } catch {
        }
      }
    }
    return out;
  }

  const candidates = collectCandidates(containerDir, 0);
  for (const appPath of candidates) {
    let realAppPath: string;
    try {
      const st = statSync(appPath);
      if (!st.isDirectory()) {
        skipped.push({ path: appPath, reason: "not a directory" });
        continue;
      }
      realAppPath = realpathSync(appPath);
    } catch (err) {
      skipped.push({
        path: appPath,
        reason: err instanceof Error ? err.message : "unreadable bundle",
      });
      continue;
    }

    if (seenRealPaths.has(realAppPath)) {
      continue;
    }
    seenRealPaths.add(realAppPath);

    if (!isElectronAppDirectory(appPath)) {
      skipped.push({ path: appPath, reason: "non-Electron bundle" });
      continue;
    }

    try {
      const rep = scanAppBundleDirectory(appPath);
      apps.push(rep);
      findings.push(...rep.findings);
    } catch (err) {
      skipped.push({
        path: appPath,
        reason: err instanceof Error ? err.message : "scan failed",
      });
    }
  }

  apps.sort((a, b) => (a.app?.name ?? basename(a.target)).localeCompare(b.app?.name ?? basename(b.target)));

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

  return {
    target: containerDir,
    timestamp: new Date().toISOString(),
    apps,
    skipped,
    findings,
    summary: {
      scannedApps: apps.length,
      skippedEntries: skipped.length,
      critical,
      high,
      medium,
      low,
    },
  };
}

export function scanArtifactBuffer(
  buf: Uint8Array,
  targetName: string,
  options?: {
    sourceMapJson?: string;
    declaredDependencies?: Record<string, string>;
  },
): AuditReport {
  const packages: DiscoveredPackage[] = [];
  const findings: Finding[] = [];
  const endpoints: string[] = [];

  const report: AuditReport = {
    target: targetName,
    timestamp: new Date().toISOString(),
    packages,
    endpoints,
    findings,
  };

  if (targetName.endsWith(".asar")) {
    const asarRes = inspectAsarBuffer(buf, targetName);
    report.asar = asarRes;
    packages.push(...asarRes.packages);
    findings.push(...asarRes.findings);
    return report;
  }

  if (/\.(js|mjs|cjs)$/i.test(targetName) || options?.sourceMapJson) {
    const text = new TextDecoder().decode(buf);
    const bundleRes = inspectBundleAndSourceMap(
      text,
      options?.sourceMapJson,
      options?.declaredDependencies,
      targetName,
    );
    report.bundle = bundleRes;
    packages.push(...bundleRes.packages);
    endpoints.push(...bundleRes.endpoints);
    findings.push(...bundleRes.findings);
    return report;
  }

  const fuseRes = inspectElectronFuses(buf, targetName);
  report.fuses = fuseRes;
  findings.push(...fuseRes.findings);

  const machoRes = inspectMachoEntitlements(buf, targetName, fuseRes);
  if (machoRes.found) {
    report.macho = machoRes;
    findings.push(...machoRes.findings);
  }

  return report;
}

export function shouldFailForSeverity(findings: Finding[], threshold: string): boolean {
  const key = threshold.trim().toUpperCase();
  if (!key || key === "NONE") return false;
  const minRank = SEVERITY_RANK[key];
  if (minRank === undefined) {
    throw new Error(`Invalid --fail-on severity threshold: ${threshold}`);
  }
  return findings.some((f) => (SEVERITY_RANK[f.severity] ?? 0) >= minRank);
}

function validateSeverityThreshold(threshold: string): void {
  const key = threshold.trim().toUpperCase();
  if (key === "NONE") return;
  if (SEVERITY_RANK[key] === undefined) {
    throw new Error(
      `Invalid --fail-on value '${threshold}'. Expected: critical, high, medium, low, or none.`,
    );
  }
}

function printUsage(): void {
  console.log(`bundle-provenance v${VERSION} - Post-build client artifact and SBOM auditor

Usage:
  bundle-provenance scan <target> [--format text|markdown|json|cyclonedx|sarif] [--map <file.map>] [--manifest <package.json>] [--output <file>] [--fail-on critical|high|medium|low|none] [--fail-on-high]
  bundle-provenance --version
  bundle-provenance --help
`);
}

interface ParsedCliOptions {
  target: string;
  format: string;
  mapPath?: string;
  manifestPath?: string;
  outputPath?: string;
  failOn: string;
}

function parseScanArgs(args: string[]): ParsedCliOptions {
  let target: string | undefined;
  let format = "text";
  let mapPath: string | undefined;
  let manifestPath: string | undefined;
  let outputPath: string | undefined;
  let failOn = "none";

  function takeValue(flag: string, inlineVal: string | undefined, idx: number): { val: string; nextIdx: number } {
    if (inlineVal !== undefined) {
      if (!inlineVal) throw new Error(`Flag ${flag} requires a value.`);
      return { val: inlineVal, nextIdx: idx };
    }
    const next = args[idx + 1];
    if (!next || next.startsWith("-")) {
      throw new Error(`Flag ${flag} requires a value.`);
    }
    return { val: next, nextIdx: idx + 1 };
  }

  for (let i = 1; i < args.length; i++) {
    const token = args[i];
    if (!token.startsWith("-")) {
      if (target !== undefined) {
        throw new Error(`Unexpected extra positional argument: ${token}`);
      }
      target = token;
      continue;
    }

    const eqIdx = token.indexOf("=");
    const flag = eqIdx >= 0 ? token.slice(0, eqIdx) : token;
    const inlineVal = eqIdx >= 0 ? token.slice(eqIdx + 1) : undefined;

    if (flag === "--format") {
      const r = takeValue(flag, inlineVal, i);
      format = r.val.toLowerCase();
      i = r.nextIdx;
    } else if (flag === "--map") {
      const r = takeValue(flag, inlineVal, i);
      mapPath = r.val;
      i = r.nextIdx;
    } else if (flag === "--manifest") {
      const r = takeValue(flag, inlineVal, i);
      manifestPath = r.val;
      i = r.nextIdx;
    } else if (flag === "--output" || flag === "-o") {
      const r = takeValue(flag, inlineVal, i);
      outputPath = r.val;
      i = r.nextIdx;
    } else if (flag === "--fail-on") {
      const r = takeValue(flag, inlineVal, i);
      failOn = r.val;
      i = r.nextIdx;
    } else if (flag === "--fail-on-high") {
      if (inlineVal !== undefined) throw new Error(`Flag ${flag} does not accept a value.`);
      failOn = "high";
    } else {
      throw new Error(`Unknown flag: ${flag}`);
    }
  }

  if (!target) {
    throw new Error("Missing <target> argument.");
  }
  if (!VALID_FORMATS.has(format)) {
    throw new Error(
      `Invalid --format value '${format}'. Expected: text, markdown, json, cyclonedx, or sarif.`,
    );
  }
  validateSeverityThreshold(failOn);

  return { target, format, mapPath, manifestPath, outputPath, failOn };
}

export function runCli(args: string[]): number {
  if (args.length === 0 || args.includes("--help") || args.includes("-h")) {
    printUsage();
    return 0;
  }

  if (args[0] === "--version") {
    console.log(VERSION);
    return 0;
  }

  if (args[0] !== "scan") {
    console.error(`Error: unknown command '${args[0]}'. Expected 'scan'.`);
    printUsage();
    return 1;
  }

  let opts: ParsedCliOptions;
  try {
    opts = parseScanArgs(args);
  } catch (err) {
    console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
    return 1;
  }

  let st;
  try {
    st = statSync(opts.target);
  } catch (err) {
    console.error(`Error: cannot access '${opts.target}': ${err instanceof Error ? err.message : String(err)}`);
    return 1;
  }

  let report: AuditReport | BatchAuditReport;

  if (st.isDirectory()) {
    if (opts.mapPath || opts.manifestPath) {
      console.error("Error: --map and --manifest are only supported for single-file JS bundle scans.");
      return 1;
    }

    if (isSingleAppDirectory(opts.target)) {
      report = scanAppBundleDirectory(opts.target);
    } else {
      if (opts.format === "cyclonedx") {
        console.error(
          "Error: --format cyclonedx is per-application and not supported for multi-app directory scans. Scan an individual .app bundle instead.",
        );
        return 1;
      }
      const batch = scanApplicationsDirectory(opts.target);
      if (batch.apps.length === 0) {
        console.error(
          `No Electron applications found in '${opts.target}' (${batch.skipped.length} non-Electron or unreadable entries skipped).`,
        );
        return 1;
      }
      report = batch;
    }
  } else if (st.isFile()) {
    try {
      const sourceMapJson = opts.mapPath ? readFileSync(opts.mapPath, "utf8") : undefined;
      let declaredDeps: Record<string, string> | undefined;
      if (opts.manifestPath) {
        const pkgJson = JSON.parse(readFileSync(opts.manifestPath, "utf8")) as {
          dependencies?: Record<string, string>;
        };
        declaredDeps = pkgJson.dependencies ?? {};
      }

      if (opts.target.endsWith(".asar")) {
        const asarRes = inspectAsarFile(opts.target, opts.target);
        report = {
          target: opts.target,
          timestamp: new Date().toISOString(),
          asar: asarRes,
          packages: [...asarRes.packages],
          endpoints: [],
          findings: [...asarRes.findings],
        };
      } else {
        const rawBuf = readFileSync(opts.target);
        report = scanArtifactBuffer(rawBuf, opts.target, {
          sourceMapJson,
          declaredDependencies: declaredDeps,
        });
      }
    } catch (err) {
      console.error(`Error: failed to scan '${opts.target}': ${err instanceof Error ? err.message : String(err)}`);
      return 1;
    }
  } else {
    console.error(`Error: '${opts.target}' is neither a regular file nor a directory.`);
    return 1;
  }

  const colorTty =
    !opts.outputPath &&
    Boolean(process.stdout?.isTTY) &&
    (process.env.NO_COLOR ?? "") === "" &&
    process.env.TERM !== "dumb";

  let serialized: string;
  if (opts.format === "cyclonedx") {
    serialized = formatCycloneDx(report as AuditReport);
  } else if (opts.format === "sarif") {
    serialized = formatSarif(report);
  } else if (opts.format === "json") {
    serialized = JSON.stringify(report, null, 2);
  } else if (opts.format === "markdown") {
    serialized = formatMarkdown(report);
  } else if (isBatchReport(report)) {
    serialized = formatBatchTextSummary(report, { color: colorTty });
  } else {
    serialized = formatTextSummary(report);
  }

  if (opts.outputPath) {
    mkdirSync(dirname(opts.outputPath), { recursive: true });
    writeFileSync(opts.outputPath, `${serialized}\n`, "utf8");
  } else {
    console.log(serialized);
  }

  if (shouldFailForSeverity(report.findings, opts.failOn)) {
    return 2;
  }

  return 0;
}
