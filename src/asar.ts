// SPDX-License-Identifier: MIT

import { createHash } from "node:crypto";
import { closeSync, fstatSync, openSync, readSync } from "node:fs";
import type { AsarAuditResult, DiscoveredPackage, Finding } from "./types.ts";

interface AsarNode {
  files?: Record<string, AsarNode>;
  offset?: string;
  size?: number;
  unpacked?: boolean;
  executable?: boolean;
  integrity?: {
    algorithm: string;
    hash: string;
    blockSize: number;
    blocks: string[];
  };
}

const MAX_ASAR_HEADER_BYTES = 64 * 1024 * 1024;
const MAX_MANIFEST_BYTES = 524288;

export function buildNpmPurl(name: string, version: string): string {
  const cleanVer = version.trim().replace(/^[~^]/, "");
  if (name.startsWith("@")) {
    const [scope, pkg] = name.split("/");
    return `pkg:npm/%40${scope.slice(1)}/${pkg}@${cleanVer}`;
  }
  return `pkg:npm/${name}@${cleanVer}`;
}

function sha256Hex(slice: Uint8Array): string {
  return createHash("sha256").update(slice).digest("hex");
}

function parseAsarTree(
  tree: AsarNode,
  headerSize: number,
  jsonByteLength: number,
  dataBaseOffset: number,
  totalSize: number,
  archivePath: string,
  readSlice: (start: number, length: number) => Uint8Array | null,
): AsarAuditResult {
  let totalFiles = 0;
  let filesWithIntegrity = 0;
  const nativeBinaries: string[] = [];
  const packagesByPurl = new Map<string, DiscoveredPackage>();
  const findings: Finding[] = [];

  function walk(node: AsarNode, relPath: string): void {
    if (relPath.split("/").includes("..")) {
      findings.push({
        ruleId: "ASAR-001",
        severity: "CRITICAL",
        message: `Path traversal segment detected inside ASAR header tree: ${relPath}`,
        location: `${archivePath}:${relPath}`,
      });
      return;
    }

    if (node.files) {
      for (const [childName, childNode] of Object.entries(node.files)) {
        const nextPath = relPath ? `${relPath}/${childName}` : childName;
        walk(childNode, nextPath);
      }
      return;
    }

    totalFiles++;
    if (node.integrity && Array.isArray(node.integrity.blocks) && node.integrity.blocks.length > 0) {
      filesWithIntegrity++;
    }

    if (/\.(node|dll|dylib|so)$/i.test(relPath)) {
      nativeBinaries.push(relPath);
    }

    const isPackageJson = relPath === "package.json" || relPath.endsWith("/package.json");

    if (isPackageJson && !node.unpacked && node.offset !== undefined && typeof node.size === "number") {
      const fileOffset = Number(node.offset);
      const start = dataBaseOffset + fileOffset;
      const end = start + node.size;
      if (
        Number.isSafeInteger(fileOffset) &&
        fileOffset >= 0 &&
        node.size > 0 &&
        node.size <= MAX_MANIFEST_BYTES &&
        end <= totalSize
      ) {
        try {
          const slice = readSlice(start, node.size);
          if (!slice) return;
          const raw = JSON.parse(new TextDecoder().decode(slice)) as {
            name?: unknown;
            version?: unknown;
            license?: unknown;
          };
          if (typeof raw.name === "string" && typeof raw.version === "string" && raw.name && raw.version) {
            const purl = buildNpmPurl(raw.name, raw.version);
            const license = typeof raw.license === "string" ? raw.license : undefined;
            packagesByPurl.set(purl, {
              name: raw.name,
              version: raw.version,
              purl,
              license,
              sha256: sha256Hex(slice),
              sourcePath: `${archivePath}:${relPath}`,
              origin: "asar-manifest",
            });
          }
        } catch {
        }
      }
    }
  }

  walk(tree, "");

  const hasIntegrityBlocks = totalFiles > 0 && filesWithIntegrity === totalFiles;
  if (!hasIntegrityBlocks) {
    findings.push({
      ruleId: "ASAR-002",
      severity: "MEDIUM",
      message: `ASAR archive lacks complete per-file SHA-256 block integrity metadata (${filesWithIntegrity}/${totalFiles} files covered)`,
      location: archivePath,
    });
  }

  if (nativeBinaries.length > 0) {
    findings.push({
      ruleId: "ASAR-003",
      severity: "LOW",
      message: `Embedded native binary addons detected (${nativeBinaries.length}): ${nativeBinaries.slice(0, 5).join(", ")}`,
      location: archivePath,
    });
  }

  return {
    headerSize,
    jsonByteLength,
    totalFiles,
    hasIntegrityBlocks,
    nativeBinaries,
    packages: Array.from(packagesByPurl.values()),
    findings,
  };
}

export function inspectAsarBuffer(buf: Uint8Array, archivePath = "app.asar"): AsarAuditResult {
  if (buf.length < 16) {
    throw new Error(`Invalid ASAR archive (${archivePath}): buffer shorter than 16-byte Chromium Pickle header`);
  }

  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const sizePicklePayload = view.getUint32(0, true);
  const headerSize = view.getUint32(4, true);
  const stringPickleSize = view.getUint32(8, true);
  const jsonByteLength = view.getUint32(12, true);

  if (
    sizePicklePayload !== 4 ||
    jsonByteLength === 0 ||
    jsonByteLength > MAX_ASAR_HEADER_BYTES ||
    16 + jsonByteLength > buf.length
  ) {
    throw new Error(
      `Malformed ASAR Chromium Pickle header (payload=${sizePicklePayload}, headerSize=${headerSize}, stringPickle=${stringPickleSize}, jsonLen=${jsonByteLength})`,
    );
  }

  const dataBaseOffset = 8 + headerSize;
  if (dataBaseOffset > buf.length) {
    throw new Error(`ASAR header size (${headerSize}) exceeds archive boundary (${buf.length})`);
  }

  const jsonBytes = buf.subarray(16, 16 + jsonByteLength);
  const tree = JSON.parse(new TextDecoder().decode(jsonBytes)) as AsarNode;

  return parseAsarTree(tree, headerSize, jsonByteLength, dataBaseOffset, buf.length, archivePath, (start, length) =>
    buf.subarray(start, start + length),
  );
}

function readExact(fd: number, target: Uint8Array, position: number): boolean {
  let filled = 0;
  while (filled < target.length) {
    const n = readSync(fd, target, filled, target.length - filled, position + filled);
    if (n <= 0) return false;
    filled += n;
  }
  return true;
}

export function inspectAsarFile(filePath: string, archivePath = filePath): AsarAuditResult {
  let fd = -1;
  try {
    fd = openSync(filePath, "r");
    const totalSize = fstatSync(fd).size;
    if (totalSize < 16) {
      throw new Error(`Invalid ASAR archive (${archivePath}): file shorter than 16-byte Chromium Pickle header`);
    }

    const headerBuf = new Uint8Array(16);
    if (!readExact(fd, headerBuf, 0)) {
      throw new Error(`Invalid ASAR archive (${archivePath}): unable to read Chromium Pickle header`);
    }

    const view = new DataView(headerBuf.buffer);
    const sizePicklePayload = view.getUint32(0, true);
    const headerSize = view.getUint32(4, true);
    const stringPickleSize = view.getUint32(8, true);
    const jsonByteLength = view.getUint32(12, true);

    if (
      sizePicklePayload !== 4 ||
      jsonByteLength === 0 ||
      jsonByteLength > MAX_ASAR_HEADER_BYTES ||
      16 + jsonByteLength > totalSize
    ) {
      throw new Error(
        `Malformed ASAR Chromium Pickle header (payload=${sizePicklePayload}, headerSize=${headerSize}, stringPickle=${stringPickleSize}, jsonLen=${jsonByteLength})`,
      );
    }

    const dataBaseOffset = 8 + headerSize;
    if (dataBaseOffset > totalSize) {
      throw new Error(`ASAR header size (${headerSize}) exceeds archive boundary (${totalSize})`);
    }

    const jsonBytes = new Uint8Array(jsonByteLength);
    if (!readExact(fd, jsonBytes, 16)) {
      throw new Error(`Invalid ASAR archive (${archivePath}): truncated JSON header`);
    }

    const tree = JSON.parse(new TextDecoder().decode(jsonBytes)) as AsarNode;
    const openFd = fd;

    return parseAsarTree(
      tree,
      headerSize,
      jsonByteLength,
      dataBaseOffset,
      totalSize,
      archivePath,
      (start, length) => {
        const slice = new Uint8Array(length);
        return readExact(openFd, slice, start) ? slice : null;
      },
    );
  } finally {
    if (fd >= 0) closeSync(fd);
  }
}
