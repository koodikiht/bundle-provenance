// SPDX-License-Identifier: MIT

import { existsSync, readFileSync } from "node:fs";
import { basename } from "node:path";
import type { AppMetadata } from "./types.ts";

function decodeXmlEntities(value: string): string {
  return value
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'");
}

function readPlistStringKey(xml: string, key: string): string | null {
  const escaped = key.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const re = new RegExp(`<key>\\s*${escaped}\\s*</key>\\s*<string>([\\s\\S]*?)</string>`, "i");
  const match = xml.match(re);
  if (!match) return null;
  const cleaned = decodeXmlEntities(match[1]).trim();
  return cleaned.length > 0 ? cleaned : null;
}

export function parseInfoPlistXml(xml: string, fallbackName: string): AppMetadata {
  const stripped = xml.replace(/<!--[\s\S]*?-->/g, "");
  const name =
    readPlistStringKey(stripped, "CFBundleDisplayName") ??
    readPlistStringKey(stripped, "CFBundleName") ??
    fallbackName;
  const version =
    readPlistStringKey(stripped, "CFBundleShortVersionString") ??
    readPlistStringKey(stripped, "CFBundleVersion");
  const bundleId = readPlistStringKey(stripped, "CFBundleIdentifier");
  const executable = readPlistStringKey(stripped, "CFBundleExecutable");

  return { name, version, bundleId, executable };
}

export function readAppInfoPlist(plistPath: string, bundleDirPath: string): AppMetadata {
  const fallbackName = basename(bundleDirPath).replace(/\.app$/i, "") || basename(bundleDirPath);
  if (!existsSync(plistPath)) {
    return { name: fallbackName, version: null, bundleId: null, executable: null };
  }

  try {
    const raw = readFileSync(plistPath);
    if (
      raw.length >= 8 &&
      raw[0] === 0x62 &&
      raw[1] === 0x70 &&
      raw[2] === 0x6c &&
      raw[3] === 0x69 &&
      raw[4] === 0x73 &&
      raw[5] === 0x74 &&
      raw[6] === 0x30 &&
      raw[7] === 0x30
    ) {
      return { name: fallbackName, version: null, bundleId: null, executable: null };
    }
    return parseInfoPlistXml(new TextDecoder().decode(raw), fallbackName);
  } catch {
    return { name: fallbackName, version: null, bundleId: null, executable: null };
  }
}
