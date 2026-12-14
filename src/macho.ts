// SPDX-License-Identifier: MIT

import type { Finding, FuseAuditResult, MachoEntitlementsAuditResult } from "./types.ts";

const CSMAGIC_EMBEDDED_ENTITLEMENTS = [0xfa, 0xde, 0x71, 0x71] as const;

const TRACKED_ENTITLEMENTS = [
  "com.apple.security.app-sandbox",
  "com.apple.security.cs.allow-dyld-environment-variables",
  "com.apple.security.cs.disable-library-validation",
  "com.apple.security.cs.allow-unsigned-executable-memory",
  "com.apple.security.cs.disable-executable-page-protection",
  "com.apple.security.cs.debugger",
  "com.apple.security.get-task-allow",
  "com.apple.security.device.audio-input",
  "com.apple.security.device.microphone",
  "com.apple.security.device.camera",
  "com.apple.security.device.bluetooth",
  "com.apple.security.automation.apple-events",
  "com.apple.security.personal-information.addressbook",
  "com.apple.security.personal-information.calendars",
  "com.apple.security.personal-information.photos-library",
  "com.apple.security.personal-information.location",
] as const;

const TCC_PRIVILEGED_ENTITLEMENTS = [
  "com.apple.security.device.audio-input",
  "com.apple.security.device.microphone",
  "com.apple.security.device.camera",
  "com.apple.security.automation.apple-events",
  "com.apple.security.personal-information.addressbook",
  "com.apple.security.personal-information.calendars",
  "com.apple.security.personal-information.photos-library",
  "com.apple.security.personal-information.location",
] as const;

function findEntitlementBlobs(buf: Uint8Array): Array<{ offset: number; xml: string }> {
  const blobs: Array<{ offset: number; xml: string }> = [];
  const limit = buf.length - 16;
  for (let i = 0; i <= limit; i++) {
    if (
      buf[i] === CSMAGIC_EMBEDDED_ENTITLEMENTS[0] &&
      buf[i + 1] === CSMAGIC_EMBEDDED_ENTITLEMENTS[1] &&
      buf[i + 2] === CSMAGIC_EMBEDDED_ENTITLEMENTS[2] &&
      buf[i + 3] === CSMAGIC_EMBEDDED_ENTITLEMENTS[3]
    ) {
      const length =
        ((buf[i + 4] << 24) | (buf[i + 5] << 16) | (buf[i + 6] << 8) | buf[i + 7]) >>> 0;
      if (length > 16 && length <= 65536 && i + length <= buf.length) {
        const xmlBytes = buf.subarray(i + 8, i + length);
        const xml = new TextDecoder().decode(xmlBytes);
        if (xml.includes("<plist") && xml.includes("<dict")) {
          blobs.push({ offset: i, xml });
          i += length - 1;
        }
      }
    }
  }
  return blobs;
}

export function parseEntitlementsPlistXml(xml: string): string[] {
  const stripped = xml.replace(/<!--[\s\S]*?-->/g, "");
  const enabled: string[] = [];
  for (const key of TRACKED_ENTITLEMENTS) {
    const escaped = key.replace(/\./g, "\\.");
    const re = new RegExp(`<key>\\s*${escaped}\\s*</key>\\s*<true\\s*/>`, "i");
    if (re.test(stripped)) {
      enabled.push(key);
    }
  }
  return enabled;
}

export interface MachoInspectOptions {
  allowRawPlistFallback?: boolean;
  emitFuseCorrelation?: boolean;
}

export function inspectMachoEntitlements(
  buf: Uint8Array,
  location = "Mach-O",
  fusesResult?: FuseAuditResult,
  options?: MachoInspectOptions,
): MachoEntitlementsAuditResult {
  const allowRawPlistFallback = options?.allowRawPlistFallback ?? true;
  const emitFuseCorrelation = options?.emitFuseCorrelation ?? true;
  const blobs = findEntitlementBlobs(buf);
  let offsetHex: string | null = null;
  const xmlTexts: string[] = [];

  if (blobs.length > 0) {
    offsetHex = `0x${blobs[0].offset.toString(16).padStart(8, "0")}`;
    for (const b of blobs) {
      xmlTexts.push(b.xml);
    }
  } else if (allowRawPlistFallback) {
    const head = new TextDecoder().decode(buf.subarray(0, Math.min(buf.length, 4096)));
    if (head.includes("<plist") && head.includes("com.apple.security")) {
      offsetHex = "0x00000000";
      xmlTexts.push(new TextDecoder().decode(buf));
    }
  }

  if (xmlTexts.length === 0) {
    return {
      found: false,
      blobOffsetHex: null,
      sandboxed: false,
      enabledEntitlements: [],
      tccEntitlements: [],
      findings: [],
      binaryPath: location,
    };
  }

  const enabledSet = new Set<string>();
  for (const xml of xmlTexts) {
    for (const key of parseEntitlementsPlistXml(xml)) {
      enabledSet.add(key);
    }
  }

  const enabledEntitlements = TRACKED_ENTITLEMENTS.filter((k) => enabledSet.has(k));
  const sandboxed = enabledSet.has("com.apple.security.app-sandbox");
  const tccEntitlements = TCC_PRIVILEGED_ENTITLEMENTS.filter((k) => enabledSet.has(k));
  const findings: Finding[] = [];

  const hasDyldEnv = enabledSet.has("com.apple.security.cs.allow-dyld-environment-variables");
  const hasDisableLibVal = enabledSet.has("com.apple.security.cs.disable-library-validation");
  const hasGetTaskAllow = enabledSet.has("com.apple.security.get-task-allow");
  const hasCsDebugger = enabledSet.has("com.apple.security.cs.debugger");

  const fuseMap = new Map(fusesResult?.fuses.map((f) => [f.name, f.state]) ?? []);
  const disabledFuses: string[] = [];
  if (fuseMap.get("RunAsNode") === "disabled") disabledFuses.push("RunAsNode=disabled");
  if (fuseMap.get("EnableNodeOptionsEnvironmentVariable") === "disabled") {
    disabledFuses.push("NodeOptions=disabled");
  }

  if (hasDyldEnv && hasDisableLibVal) {
    const fuseNote =
      disabledFuses.length > 0
        ? ` (bypasses hardened Electron ${disabledFuses.length === 1 ? "Fuse" : "Fuses"}: ${disabledFuses.join(", ")})`
        : "";
    const tccNote =
      tccEntitlements.length > 0
        ? `; enables unsigned DYLD_INSERT_LIBRARIES injection into a TCC-entitled binary (${tccEntitlements.join(", ")})`
        : "; enables arbitrary unsigned dylib injection via DYLD_INSERT_LIBRARIES";
    findings.push({
      ruleId: "MACHO-001",
      severity: "CRITICAL",
      message: `Mach-O Hardened Runtime allows both 'cs.allow-dyld-environment-variables' and 'cs.disable-library-validation'${fuseNote}${tccNote}`,
      location,
      offsetHex: offsetHex ?? undefined,
    });
  } else if (hasDyldEnv) {
    findings.push({
      ruleId: "MACHO-002",
      severity: "MEDIUM",
      message:
        "Mach-O entitlement 'com.apple.security.cs.allow-dyld-environment-variables' is enabled; accepts DYLD_* injection of same-Team-ID or Apple-signed libraries under Library Validation",
      location,
      offsetHex: offsetHex ?? undefined,
    });
  }

  if (hasDisableLibVal && tccEntitlements.length > 0 && !hasDyldEnv) {
    findings.push({
      ruleId: "MACHO-003",
      severity: "MEDIUM",
      message: `Mach-O entitlement 'cs.disable-library-validation' is enabled alongside TCC privileges (${tccEntitlements.join(", ")}); unsigned plugins/addons can be dlopen'd into the TCC-trusted process`,
      location,
      offsetHex: offsetHex ?? undefined,
    });
  }

  if (hasGetTaskAllow) {
    findings.push({
      ruleId: "MACHO-004",
      severity: "CRITICAL",
      message:
        "Mach-O entitlement 'com.apple.security.get-task-allow' is enabled in release artifact; permits arbitrary local task_for_pid debugger attachment",
      location,
      offsetHex: offsetHex ?? undefined,
    });
  }

  if (hasCsDebugger) {
    findings.push({
      ruleId: "MACHO-006",
      severity: "LOW",
      message:
        "Mach-O entitlement 'com.apple.security.cs.debugger' is enabled (outbound debugger capability, expected for IDEs)",
      location,
      offsetHex: offsetHex ?? undefined,
    });
  }

  if (emitFuseCorrelation && tccEntitlements.length > 0) {
    const activeVectors: string[] = [];
    if (fuseMap.get("RunAsNode") === "enabled") activeVectors.push("RunAsNode");
    if (fuseMap.get("EnableNodeOptionsEnvironmentVariable") === "enabled") activeVectors.push("NODE_OPTIONS");
    if (fuseMap.get("EnableNodeCliInspectArguments") === "enabled") activeVectors.push("--inspect");

    if (activeVectors.length > 0) {
      findings.push({
        ruleId: "MACHO-005",
        severity: "HIGH",
        message: `Electron fuse(s) (${activeVectors.join(", ")}) enabled while Mach-O binary holds macOS TCC entitlements (${tccEntitlements.join(", ")}); local execution can inherit TCC identity when launched as the responsible process via launchd`,
        location,
        offsetHex: offsetHex ?? undefined,
      });
    }
  }

  return {
    found: true,
    blobOffsetHex: offsetHex,
    sandboxed,
    enabledEntitlements,
    tccEntitlements,
    findings,
    binaryPath: location,
  };
}
