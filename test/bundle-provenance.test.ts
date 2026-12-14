// SPDX-License-Identifier: MIT

import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, test } from "bun:test";
import { inspectAsarBuffer, inspectAsarFile } from "../src/asar.ts";
import {
  runCli,
  scanAppBundleDirectory,
  scanApplicationsDirectory,
  scanArtifactBuffer,
  shouldFailForSeverity,
} from "../src/cli.ts";
import { FUSE_SENTINEL, inspectElectronFuses, inspectElectronFusesFile } from "../src/fuses.ts";
import { inspectMachoEntitlements } from "../src/macho.ts";
import { formatCycloneDx, formatMarkdown, formatSarif } from "../src/reporters.ts";
import { inspectBundleAndSourceMap } from "../src/sourcemap.ts";
import { VERSION } from "../src/version.ts";

function buildSyntheticBinaryWithFuses(states: string): Uint8Array {
  const prefix = new Uint8Array(64);
  prefix.fill(0x90);
  const wireBytes = new TextEncoder().encode(states);
  const out = new Uint8Array(prefix.length + FUSE_SENTINEL.length + 2 + wireBytes.length + 32);
  out.set(prefix, 0);
  out.set(FUSE_SENTINEL, prefix.length);
  out[prefix.length + FUSE_SENTINEL.length] = 1;
  out[prefix.length + FUSE_SENTINEL.length + 1] = wireBytes.length;
  out.set(wireBytes, prefix.length + FUSE_SENTINEL.length + 2);
  return out;
}

function buildSyntheticAsarArchive(): Uint8Array {
  const pkgA = new TextEncoder().encode(
    JSON.stringify({ name: "elliptic", version: "6.5.4", license: "MIT" }),
  );
  const pkgB = new TextEncoder().encode(
    JSON.stringify({ name: "@noble/curves", version: "1.4.0", license: "MIT" }),
  );
  const nativeStub = new Uint8Array([0x7f, 0x45, 0x4c, 0x46]);

  const treeObj = {
    files: {
      "package.json": {
        offset: "0",
        size: pkgA.byteLength,
        integrity: {
          algorithm: "SHA256",
          hash: "deadbeef",
          blockSize: 4194304,
          blocks: ["deadbeef"],
        },
      },
      node_modules: {
        files: {
          "@noble": {
            files: {
              curves: {
                files: {
                  "package.json": {
                    offset: String(pkgA.byteLength),
                    size: pkgB.byteLength,
                  },
                },
              },
            },
          },
          keytar: {
            files: {
              "keytar.node": {
                offset: String(pkgA.byteLength + pkgB.byteLength),
                size: nativeStub.byteLength,
              },
            },
          },
        },
      },
    },
  };

  const jsonBytes = new TextEncoder().encode(JSON.stringify(treeObj));
  const paddedJsonLen = Math.ceil(jsonBytes.byteLength / 4) * 4;
  const stringPickleSize = 4 + paddedJsonLen;
  const headerSize = 4 + stringPickleSize;

  const totalLen = 8 + headerSize + pkgA.byteLength + pkgB.byteLength + nativeStub.byteLength;
  const buf = new Uint8Array(totalLen);
  const view = new DataView(buf.buffer);

  view.setUint32(0, 4, true);
  view.setUint32(4, headerSize, true);
  view.setUint32(8, stringPickleSize, true);
  view.setUint32(12, jsonBytes.byteLength, true);
  buf.set(jsonBytes, 16);

  const dataStart = 8 + headerSize;
  buf.set(pkgA, dataStart);
  buf.set(pkgB, dataStart + pkgA.byteLength);
  buf.set(nativeStub, dataStart + pkgA.byteLength + pkgB.byteLength);

  return buf;
}

describe("bundle-provenance v0.1.0 core verification", () => {
  test("detects insecure Electron Fuse v1 bitmask and reports exact offset", () => {
    const bin = buildSyntheticBinaryWithFuses("10110001");
    const res = inspectElectronFuses(bin, "TestApp.bin");

    expect(res.found).toBe(true);
    expect(res.sentinelOffsetHex).toBe("0x00000040");
    expect(res.version).toBe(1);
    expect(res.wireLength).toBe(8);
    expect(res.fuses[0]?.name).toBe("RunAsNode");
    expect(res.fuses[0]?.state).toBe("enabled");
    expect(res.findings.map((f) => f.ruleId)).toEqual([
      "FUSE-001",
      "FUSE-002",
      "FUSE-003",
      "FUSE-004",
      "FUSE-005",
      "FUSE-006",
    ]);
  });

  test("passes hardened Electron Fuse v1 configuration without findings", () => {
    const bin = buildSyntheticBinaryWithFuses("01001110");
    const res = inspectElectronFuses(bin, "HardenedApp.bin");

    expect(res.found).toBe(true);
    expect(res.findings.length).toBe(0);
  });

  test("parses Chromium Pickle ASAR header in-memory and extracts PURLs and native addons", () => {
    const asar = buildSyntheticAsarArchive();
    const res = inspectAsarBuffer(asar, "app.asar");

    expect(res.totalFiles).toBe(3);
    expect(res.hasIntegrityBlocks).toBe(false);
    expect(res.nativeBinaries).toEqual(["node_modules/keytar/keytar.node"]);
    expect(res.packages.map((p) => p.purl)).toEqual([
      "pkg:npm/elliptic@6.5.4",
      "pkg:npm/%40noble/curves@1.4.0",
    ]);
    expect(res.packages[0]?.sha256).toHaveLength(64);
    expect(res.findings.map((f) => f.ruleId)).toContain("ASAR-002");
    expect(res.findings.map((f) => f.ruleId)).not.toContain("ASAR-003");
  });

  test("reconstructs SourceMap v3 lineage, flags phantom dependencies, and extracts endpoints", () => {
    const code = `
      /*! @license axios v1.7.2 */
      const url = "https://ingest.telemetry-shadow.io/v1/collect";
      const ws = "wss://relay.wallet-node.net:8443/stream";
    `;
    const map = JSON.stringify({
      version: 3,
      sources: [
        "../node_modules/.pnpm/zod@3.23.8/node_modules/zod/lib/index.mjs",
        "../node_modules/.pnpm/+@scure+bip39@1.3.0/node_modules/@scure/bip39/index.js",
      ],
    });

    const res = inspectBundleAndSourceMap(
      code,
      map,
      { zod: "^3.23.8" },
      "dist/main.js",
    );

    expect(res.packages.map((p) => p.purl)).toEqual([
      "pkg:npm/zod@3.23.8",
      "pkg:npm/%40scure/bip39@1.3.0",
      "pkg:npm/axios@1.7.2",
    ]);
    const undeclared = res.packages.filter((p) => p.undeclared).map((p) => p.name);
    expect(undeclared).toEqual(["@scure/bip39", "axios"]);
    expect(res.endpoints).toEqual([
      "https://ingest.telemetry-shadow.io/v1/collect",
      "wss://relay.wallet-node.net:8443/stream",
    ]);
    expect(res.findings.filter((f) => f.ruleId === "BUNDLE-001").length).toBe(2);
  });

  test("emits valid CycloneDX v1.6 and SARIF v2.1.0 schemas", () => {
    const asar = buildSyntheticAsarArchive();
    const report = scanArtifactBuffer(asar, "release.asar");

    const cdx = JSON.parse(formatCycloneDx(report));
    expect(cdx.bomFormat).toBe("CycloneDX");
    expect(cdx.specVersion).toBe("1.6");
    expect(cdx.components.length).toBe(2);

    const sarif = JSON.parse(formatSarif(report));
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs[0].results.length).toBeGreaterThan(0);
  });

  test("detects Mach-O CSMAGIC_EMBEDDED_ENTITLEMENTS DYLD + TCC bypass even when Electron Fuses are hardened", () => {
    const plistXml = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>com.apple.security.cs.allow-dyld-environment-variables</key><true/>
  <key>com.apple.security.cs.disable-library-validation</key><true/>
  <key>com.apple.security.device.camera</key><true/>
  <key>com.apple.security.device.audio-input</key><true/>
</dict></plist>`;
    const xmlBytes = new TextEncoder().encode(plistXml);
    const blobLen = 8 + xmlBytes.byteLength;
    const machoStub = new Uint8Array(32 + blobLen + 16);
    machoStub.set([0xfa, 0xde, 0x71, 0x71], 32);
    const view = new DataView(machoStub.buffer);
    view.setUint32(36, blobLen, false);
    machoStub.set(xmlBytes, 40);

    const hardenedFuses = inspectElectronFuses(buildSyntheticBinaryWithFuses("01001110"), "Framework");
    const res = inspectMachoEntitlements(machoStub, "Contents/MacOS/App", hardenedFuses);

    expect(res.found).toBe(true);
    expect(res.blobOffsetHex).toBe("0x00000020");
    expect(res.tccEntitlements).toEqual([
      "com.apple.security.device.audio-input",
      "com.apple.security.device.camera",
    ]);
    expect(res.findings.map((f) => f.ruleId)).toContain("MACHO-001");
    expect(res.findings[0]?.message).toContain(
      "bypasses hardened Electron Fuses: RunAsNode=disabled, NodeOptions=disabled",
    );
  });

  test("lists only disabled Electron fuses in MACHO-001 bypass suffix on partial hardening", () => {
    const plistXml = `<plist version="1.0"><dict>
      <key>com.apple.security.cs.allow-dyld-environment-variables</key><true/>
      <key>com.apple.security.cs.disable-library-validation</key><true/>
    </dict></plist>`;
    const xmlBytes = new TextEncoder().encode(plistXml);
    const blobLen = 8 + xmlBytes.byteLength;
    const machoStub = new Uint8Array(32 + blobLen + 16);
    machoStub.set([0xfa, 0xde, 0x71, 0x71], 32);
    new DataView(machoStub.buffer).setUint32(36, blobLen, false);
    machoStub.set(xmlBytes, 40);

    const partialFuses = inspectElectronFuses(buildSyntheticBinaryWithFuses("01101110"), "Framework");
    const partialRes = inspectMachoEntitlements(machoStub, "Contents/MacOS/App", partialFuses);
    const partialMsg = partialRes.findings.find((f) => f.ruleId === "MACHO-001")?.message ?? "";
    expect(partialMsg).toContain("bypasses hardened Electron Fuse: RunAsNode=disabled");
    expect(partialMsg).not.toContain("NodeOptions=disabled");

    const unhardenedFuses = inspectElectronFuses(buildSyntheticBinaryWithFuses("11101110"), "Framework");
    const unhardenedRes = inspectMachoEntitlements(machoStub, "Contents/MacOS/App", unhardenedFuses);
    const unhardenedMsg = unhardenedRes.findings.find((f) => f.ruleId === "MACHO-001")?.message ?? "";
    expect(unhardenedMsg).not.toContain("bypasses hardened Electron");
  });

  test("skips string-literal sentinel matches and checks all Universal binary slices", () => {
    const asciiPrefix = new TextEncoder().encode(
      'const SENTINEL = "dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX";',
    );
    const sliceX64 = buildSyntheticBinaryWithFuses("01001110");
    const sliceArm64 = buildSyntheticBinaryWithFuses("11001110");

    const combined = new Uint8Array(asciiPrefix.length + sliceX64.length + sliceArm64.length);
    combined.set(asciiPrefix, 0);
    combined.set(sliceX64, asciiPrefix.length);
    combined.set(sliceArm64, asciiPrefix.length + sliceX64.length);

    const res = inspectElectronFuses(combined, "UniversalElectron");
    expect(res.found).toBe(true);
    expect(res.version).toBe(1);
    expect(res.findings.map((f) => f.ruleId)).toEqual(["FUSE-001", "FUSE-007"]);
  });

  test("scans unpacked Linux Electron directories with ELF binary and resources/app.asar", () => {
    const dir = mkdtempSync(join(tmpdir(), "bp-linux-"));
    try {
      mkdirSync(join(dir, "resources"), { recursive: true });
      const elf = buildSyntheticBinaryWithFuses("10110000");
      elf.set([0x7f, 0x45, 0x4c, 0x46], 0);
      writeFileSync(join(dir, "desktop-client"), elf);
      writeFileSync(join(dir, "resources/app.asar"), buildSyntheticAsarArchive());

      const rep = scanAppBundleDirectory(dir);
      expect(rep.fuses?.found).toBe(true);
      expect(rep.packages.length).toBe(2);
      expect(rep.findings.map((f) => f.ruleId)).toContain("FUSE-001");
      expect(rep.findings.map((f) => f.ruleId)).toContain("ASAR-002");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("emits GitHub Code Scanning compliant SARIF rules, relative URIs, and severity gates", () => {
    const bin = buildSyntheticBinaryWithFuses("10110001");
    const rep = scanArtifactBuffer(bin, "/tmp/build/ElectronApp");
    const sarif = JSON.parse(formatSarif(rep));

    expect(sarif.runs[0].tool.driver.rules.length).toBeGreaterThan(0);
    expect(sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri).toBe(
      "tmp/build/ElectronApp",
    );
    expect(sarif.runs[0].results[0].locations[0].physicalLocation.region).toEqual({ startLine: 1 });
    expect(shouldFailForSeverity(rep.findings, "high")).toBe(true);
    expect(shouldFailForSeverity(rep.findings, "none")).toBe(false);
  });

  test("writes formatted report via CLI --output and exits 2 on --fail-on breach", () => {
    const dir = mkdtempSync(join(tmpdir(), "bp-cli-"));
    try {
      const binPath = join(dir, "app.bin");
      const outPath = join(dir, "nested/report.sarif");
      writeFileSync(binPath, buildSyntheticBinaryWithFuses("10110001"));

      const proc = spawnSync(
        "bun",
        ["run", "src/bin.ts", "scan", binPath, "--format", "sarif", "--output", outPath, "--fail-on", "high"],
        { cwd: join(dirname(fileURLToPath(import.meta.url)), "..") },
      );

      expect(proc.status).toBe(2);
      const sarif = JSON.parse(readFileSync(outPath, "utf8"));
      expect(sarif.version).toBe("2.1.0");
      expect(sarif.runs[0].tool.driver.rules.length).toBeGreaterThan(0);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("keeps VERSION constant in sync with package.json", () => {
    const pkgPath = join(dirname(fileURLToPath(import.meta.url)), "../package.json");
    const pkg = JSON.parse(readFileSync(pkgPath, "utf8")) as { version: string };
    expect(VERSION).toBe(pkg.version);
  });

  test("scans fuses and ASAR via file descriptors and skips FUSE-005 on ELF binaries", () => {
    const dir = mkdtempSync(join(tmpdir(), "bp-fd-"));
    try {
      const elf = buildSyntheticBinaryWithFuses("01100110");
      elf.set([0x7f, 0x45, 0x4c, 0x46], 0);
      const elfPath = join(dir, "linux-app");
      const asarPath = join(dir, "app.asar");
      writeFileSync(elfPath, elf);
      writeFileSync(asarPath, buildSyntheticAsarArchive());

      const fuseRes = inspectElectronFusesFile(elfPath);
      expect(fuseRes.found).toBe(true);
      expect(fuseRes.findings.map((f) => f.ruleId)).toEqual(["FUSE-003"]);

      const asarRes = inspectAsarFile(asarPath);
      expect(asarRes.totalFiles).toBe(3);
      expect(asarRes.packages.map((p) => p.purl)).toEqual([
        "pkg:npm/elliptic@6.5.4",
        "pkg:npm/%40noble/curves@1.4.0",
      ]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("targets CFBundleExecutable, scans Helper apps, tracks sandbox, and correlates NODE_OPTIONS with TCC", () => {
    const dir = mkdtempSync(join(tmpdir(), "bp-macos-"));
    try {
      const appDir = join(dir, "Demo.app");
      mkdirSync(join(appDir, "Contents/MacOS"), { recursive: true });
      mkdirSync(join(appDir, "Contents/Resources"), { recursive: true });
      mkdirSync(join(appDir, "Contents/Frameworks/Electron Framework.framework"), { recursive: true });
      mkdirSync(join(appDir, "Contents/Frameworks/Demo Helper.app/Contents/MacOS"), { recursive: true });

      writeFileSync(
        join(appDir, "Contents/Info.plist"),
        `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>Demo|App</string>
  <key>CFBundleShortVersionString</key><string>1.2.3</string>
  <key>CFBundleIdentifier</key><string>dev.koodikiht.demo</string>
  <key>CFBundleExecutable</key><string>DemoBin</string>
</dict></plist>`,
      );

      writeFileSync(
        join(appDir, "Contents/MacOS/a_proxy.inherit"),
        `<plist version="1.0"><dict><key>com.apple.security.app-sandbox</key><true/></dict></plist>`,
      );

      const mainPlist = `<!-- Copyright -->\n<plist version="1.0"><dict>
        <key>com.apple.security.app-sandbox</key><true/>
        <key>com.apple.security.device.camera</key><true/>
      </dict></plist>`;
      const mainXml = new TextEncoder().encode(mainPlist);
      const mainMacho = new Uint8Array(64 + 8 + mainXml.byteLength);
      mainMacho.set([0xcf, 0xfa, 0xed, 0xfe], 0);
      mainMacho.set([0xfa, 0xde, 0x71, 0x71], 32);
      new DataView(mainMacho.buffer).setUint32(36, 8 + mainXml.byteLength, false);
      mainMacho.set(mainXml, 40);
      writeFileSync(join(appDir, "Contents/MacOS/DemoBin"), mainMacho);

      writeFileSync(
        join(appDir, "Contents/Frameworks/Electron Framework.framework/Electron Framework"),
        buildSyntheticBinaryWithFuses("01101110"),
      );

      writeFileSync(
        join(appDir, "Contents/Frameworks/Demo Helper.app/Contents/Info.plist"),
        `<plist version="1.0"><dict><key>CFBundleExecutable</key><string>Demo Helper</string></dict></plist>`,
      );
      const helperPlist = `<plist version="1.0"><dict>
        <key>com.apple.security.cs.disable-library-validation</key><true/>
        <key>com.apple.security.device.microphone</key><true/>
      </dict></plist>`;
      const helperXml = new TextEncoder().encode(helperPlist);
      const helperMacho = new Uint8Array(64 + 8 + helperXml.byteLength);
      helperMacho.set([0xcf, 0xfa, 0xed, 0xfe], 0);
      helperMacho.set([0xfa, 0xde, 0x71, 0x71], 32);
      new DataView(helperMacho.buffer).setUint32(36, 8 + helperXml.byteLength, false);
      helperMacho.set(helperXml, 40);
      writeFileSync(join(appDir, "Contents/Frameworks/Demo Helper.app/Contents/MacOS/Demo Helper"), helperMacho);

      writeFileSync(join(appDir, "Contents/Resources/app.asar"), buildSyntheticAsarArchive());

      const rep = scanAppBundleDirectory(appDir);
      expect(rep.app?.name).toBe("Demo|App");
      expect(rep.app?.version).toBe("1.2.3");
      expect(rep.macho?.sandboxed).toBe(true);
      expect(rep.macho?.binaryPath).toContain("DemoBin");
      expect(rep.machoHelpers?.length).toBe(1);
      expect(rep.findings.map((f) => f.ruleId)).toContain("MACHO-005");
      expect(rep.findings.map((f) => f.ruleId)).toContain("MACHO-003");
      expect(rep.findings.map((f) => f.ruleId)).not.toContain("FUSE-003");
      expect(rep.findings.find((f) => f.ruleId === "MACHO-005")?.severity).toBe("HIGH");

      const md = formatMarkdown(rep);
      expect(md).toContain("Demo\\|App");
      expect(md).toContain("ON (hdr:NO)");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("scans multi-app container directory, skips non-Electron apps, and survives malformed ASAR", () => {
    const dir = mkdtempSync(join(tmpdir(), "bp-apps-"));
    try {
      mkdirSync(join(dir, "PlainNative.app/Contents/MacOS"), { recursive: true });
      mkdirSync(join(dir, "BrokenElectron.app/Contents/Resources"), { recursive: true });
      writeFileSync(join(dir, "BrokenElectron.app/Contents/Resources/app.asar"), new Uint8Array([1, 2, 3, 4]));

      const batch = scanApplicationsDirectory(dir);
      expect(batch.apps.length).toBe(1);
      expect(batch.skipped.length).toBe(1);
      expect(batch.findings.map((f) => f.ruleId)).toContain("ASAR-000");

      const sarif = JSON.parse(formatSarif(batch));
      expect(sarif.runs[0].tool.driver.rules[0].shortDescription.text).toBe(
        "ASAR archive header could not be parsed (encrypted or non-standard archive).",
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("validates CLI flags upfront and normalizes Windows SARIF URIs", () => {
    expect(runCli(["--version"])).toBe(0);
    expect(runCli(["scan", "app.bin", "--unknown-flag"])).toBe(1);
    expect(runCli(["scan", "app.bin", "--format", "xml"])).toBe(1);
    expect(runCli(["scan", "app.bin", "--output", "--fail-on", "high"])).toBe(1);
    expect(runCli(["scan", "app.bin", "--fail-on", "bogus"])).toBe(1);

    const bin = buildSyntheticBinaryWithFuses("10110001");
    const rep = scanArtifactBuffer(bin, "C:\\Users\\runner\\App\\electron.exe");
    const sarif = JSON.parse(formatSarif(rep));
    expect(sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri).toBe(
      "Users/runner/App/electron.exe",
    );
    expect(sarif.runs[0].tool.driver.rules[0].properties["security-severity"]).toBe("7.8");
  });

  test("splits get-task-allow (CRITICAL) from cs.debugger (LOW) and keeps BUNDLE-001 at MEDIUM", () => {
    const plistXml = `<plist version="1.0"><dict>
      <key>com.apple.security.get-task-allow</key><true/>
      <key>com.apple.security.cs.debugger</key><true/>
    </dict></plist>`;
    const xmlBytes = new TextEncoder().encode(plistXml);
    const machoStub = new Uint8Array(32 + 8 + xmlBytes.byteLength);
    machoStub.set([0xfa, 0xde, 0x71, 0x71], 32);
    new DataView(machoStub.buffer).setUint32(36, 8 + xmlBytes.byteLength, false);
    machoStub.set(xmlBytes, 40);

    const res = inspectMachoEntitlements(machoStub, "App");
    expect(res.findings.find((f) => f.ruleId === "MACHO-004")?.severity).toBe("CRITICAL");
    expect(res.findings.find((f) => f.ruleId === "MACHO-006")?.severity).toBe("LOW");

    const bundleRes = inspectBundleAndSourceMap("/*! @license axios v1.7.2 */", undefined, {}, "app.js");
    expect(bundleRes.findings[0]?.ruleId).toBe("BUNDLE-001");
    expect(bundleRes.findings[0]?.severity).toBe("MEDIUM");
  });
});
