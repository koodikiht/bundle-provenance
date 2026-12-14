// SPDX-License-Identifier: MIT

import { closeSync, fstatSync, openSync, readSync } from "node:fs";
import type { Finding, FuseAuditResult, FuseState, FuseStatus } from "./types.ts";

export const FUSE_SENTINEL = new Uint8Array([
  0x64, 0x4c, 0x37, 0x70, 0x4b, 0x47, 0x64, 0x6e,
  0x4e, 0x7a, 0x37, 0x39, 0x36, 0x50, 0x62, 0x62,
  0x6a, 0x51, 0x57, 0x4e, 0x4b, 0x6d, 0x48, 0x58,
  0x42, 0x5a, 0x61, 0x42, 0x39, 0x74, 0x73, 0x58,
]);

const FUSE_V1_SCHEMA = [
  "RunAsNode",
  "EnableCookieEncryption",
  "EnableNodeOptionsEnvironmentVariable",
  "EnableNodeCliInspectArguments",
  "EnableEmbeddedAsarIntegrityValidation",
  "OnlyLoadAppFromAsar",
  "LoadBrowserProcessSpecificV8Snapshot",
  "GrantFileProtocolExtraPrivileges",
  "WasmTrapHandlers",
] as const;

const FUSE_CHUNK_BYTES = 8 * 1024 * 1024;
const FUSE_MAX_WIRE_RECORD = FUSE_SENTINEL.length + 2 + 32;

function decodeFuseByte(b: number): FuseState {
  if (b === 0x30) return "disabled";
  if (b === 0x31) return "enabled";
  if (b === 0x72) return "removed";
  return "unknown";
}

function isFuseStateByte(b: number): boolean {
  return b === 0x30 || b === 0x31 || b === 0x72;
}

function isElfMagic(buf: Uint8Array): boolean {
  return buf.length >= 4 && buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46;
}

interface WireMatch {
  offset: number;
  version: number;
  wireLength: number;
  valid: boolean;
  payload: Uint8Array;
}

function findFuseWireMatchesInSlice(
  buf: Uint8Array,
  bufLen: number,
  baseOffset: number,
  seenOffsets: Set<number>,
): WireMatch[] {
  const matches: WireMatch[] = [];
  const limit = bufLen - FUSE_SENTINEL.length - 2;
  outer: for (let i = 0; i <= limit; i++) {
    if (buf[i] !== 0x64 || buf[i + 1] !== 0x4c) continue;
    for (let j = 2; j < FUSE_SENTINEL.length; j++) {
      if (buf[i + j] !== FUSE_SENTINEL[j]) continue outer;
    }
    const absOffset = baseOffset + i;
    if (seenOffsets.has(absOffset)) continue;
    seenOffsets.add(absOffset);

    const wireStart = i + FUSE_SENTINEL.length;
    const version = buf[wireStart];
    const wireLength = buf[wireStart + 1];
    const payloadStart = wireStart + 2;
    if (version !== 1) continue;

    let valid = wireLength > 0 && wireLength <= 32 && payloadStart + wireLength <= bufLen;
    if (valid) {
      for (let k = 0; k < wireLength; k++) {
        if (!isFuseStateByte(buf[payloadStart + k])) {
          valid = false;
          break;
        }
      }
    }
    const payload = valid ? buf.slice(payloadStart, payloadStart + wireLength) : new Uint8Array(0);
    matches.push({ offset: absOffset, version, wireLength, valid, payload });
  }
  return matches;
}

function evaluateFuseSlice(
  fuses: FuseStatus[],
  location: string,
  offsetHex: string,
  isElf: boolean,
): Finding[] {
  const findings: Finding[] = [];
  const byName = new Map(fuses.map((f) => [f.name, f]));

  if (byName.get("RunAsNode")?.state === "enabled") {
    findings.push({
      ruleId: "FUSE-001",
      severity: "CRITICAL",
      message: "RunAsNode fuse is enabled; binary can be invoked as an arbitrary Node.js interpreter via ELECTRON_RUN_AS_NODE=1",
      location,
      offsetHex,
    });
  }

  if (byName.get("EnableNodeCliInspectArguments")?.state === "enabled") {
    findings.push({
      ruleId: "FUSE-002",
      severity: "HIGH",
      message: "EnableNodeCliInspectArguments is enabled; V8 debugger injection (--inspect) is permitted in production",
      location,
      offsetHex,
    });
  }

  if (byName.get("EnableNodeOptionsEnvironmentVariable")?.state === "enabled") {
    findings.push({
      ruleId: "FUSE-003",
      severity: "HIGH",
      message: "EnableNodeOptionsEnvironmentVariable is enabled; NODE_OPTIONS preload injection is permitted",
      location,
      offsetHex,
    });
  }

  if (byName.get("EnableCookieEncryption")?.state === "disabled") {
    findings.push({
      ruleId: "FUSE-004",
      severity: "MEDIUM",
      message: "EnableCookieEncryption is disabled; Chromium Cookie store is persisted without OS keychain encryption",
      location,
      offsetHex,
    });
  }

  if (!isElf && byName.get("EnableEmbeddedAsarIntegrityValidation")?.state === "disabled") {
    findings.push({
      ruleId: "FUSE-005",
      severity: "HIGH",
      message: "EnableEmbeddedAsarIntegrityValidation is disabled; app.asar payload tampering is not verified at boot",
      location,
      offsetHex,
    });
  }

  if (byName.get("OnlyLoadAppFromAsar")?.state === "disabled") {
    findings.push({
      ruleId: "FUSE-006",
      severity: "MEDIUM",
      message: "OnlyLoadAppFromAsar is disabled; unpacked resources/app directory can shadow app.asar",
      location,
      offsetHex,
    });
  }

  return findings;
}

function finalizeFuseAudit(
  matches: WireMatch[],
  location: string,
  isElf: boolean,
): FuseAuditResult {
  if (matches.length === 0) {
    return {
      found: false,
      sentinelOffsetHex: null,
      version: null,
      wireLength: null,
      fuses: [],
      findings: [],
    };
  }

  const validMatches = matches.filter((m) => m.valid);
  if (validMatches.length === 0) {
    const first = matches[0];
    const offsetHex = `0x${first.offset.toString(16).padStart(8, "0")}`;
    return {
      found: true,
      sentinelOffsetHex: offsetHex,
      version: first.version,
      wireLength: first.wireLength,
      fuses: [],
      findings: [
        {
          ruleId: "FUSE-000",
          severity: "MEDIUM",
          message: `Truncated or malformed Electron fuse wire block (version=${first.version}, len=${first.wireLength})`,
          location,
          offsetHex,
        },
      ],
    };
  }

  let primaryFuses: FuseStatus[] = [];
  let primaryOffsetHex = "";
  const seenRuleIds = new Set<string>();
  const findings: Finding[] = [];
  const sliceSignatures = new Set<string>();

  for (let s = 0; s < validMatches.length; s++) {
    const m = validMatches[s];
    const offsetHex = `0x${m.offset.toString(16).padStart(8, "0")}`;
    const fuses: FuseStatus[] = [];
    let sig = "";

    for (let idx = 0; idx < m.wireLength; idx++) {
      const rawByte = m.payload[idx];
      const name = FUSE_V1_SCHEMA[idx] ?? `Fuse_${idx}`;
      const state = decodeFuseByte(rawByte);
      fuses.push({ name, byteIndex: idx, rawByte, state });
      sig += String.fromCharCode(rawByte);
    }

    sliceSignatures.add(sig);
    if (s === 0) {
      primaryFuses = fuses;
      primaryOffsetHex = offsetHex;
    }

    for (const f of evaluateFuseSlice(fuses, location, offsetHex, isElf)) {
      if (!seenRuleIds.has(f.ruleId)) {
        seenRuleIds.add(f.ruleId);
        findings.push(f);
      }
    }
  }

  if (sliceSignatures.size > 1) {
    const secondHex = `0x${validMatches[1].offset.toString(16).padStart(8, "0")}`;
    findings.push({
      ruleId: "FUSE-007",
      severity: "HIGH",
      message: `Universal binary fuse vectors diverge across architecture slices (${primaryOffsetHex} vs ${secondHex})`,
      location,
      offsetHex: secondHex,
    });
  }

  return {
    found: true,
    sentinelOffsetHex: primaryOffsetHex,
    version: validMatches[0].version,
    wireLength: validMatches[0].wireLength,
    fuses: primaryFuses,
    findings,
  };
}

export function inspectElectronFuses(
  buf: Uint8Array,
  location = "binary",
  options?: { isElf?: boolean },
): FuseAuditResult {
  const seen = new Set<number>();
  const matches = findFuseWireMatchesInSlice(buf, buf.length, 0, seen);
  const isElf = options?.isElf ?? isElfMagic(buf);
  return finalizeFuseAudit(matches, location, isElf);
}

export function inspectElectronFusesFile(filePath: string, location = filePath): FuseAuditResult {
  let fd = -1;
  try {
    fd = openSync(filePath, "r");
    const size = fstatSync(fd).size;
    if (size < FUSE_SENTINEL.length + 3) {
      return finalizeFuseAudit([], location, false);
    }

    const head = new Uint8Array(4);
    const headRead = readSync(fd, head, 0, 4, 0);
    const isElf = headRead === 4 && isElfMagic(head);

    const chunkSize = Math.min(size, FUSE_CHUNK_BYTES);
    const buf = new Uint8Array(chunkSize + FUSE_MAX_WIRE_RECORD);
    const matches: WireMatch[] = [];
    const seen = new Set<number>();
    let offset = 0;

    while (offset < size) {
      const toRead = Math.min(buf.length, size - offset);
      const bytesRead = readSync(fd, buf, 0, toRead, offset);
      if (bytesRead <= 0) break;
      matches.push(...findFuseWireMatchesInSlice(buf, bytesRead, offset, seen));
      if (offset + bytesRead >= size) break;
      offset += Math.max(1, bytesRead - FUSE_MAX_WIRE_RECORD);
    }

    return finalizeFuseAudit(matches, location, isElf);
  } finally {
    if (fd >= 0) closeSync(fd);
  }
}
