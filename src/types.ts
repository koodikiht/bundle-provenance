// SPDX-License-Identifier: MIT

export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

export type FuseState = "enabled" | "disabled" | "removed" | "unknown";

export interface FuseStatus {
  name: string;
  byteIndex: number;
  rawByte: number;
  state: FuseState;
}

export interface Finding {
  ruleId: string;
  severity: Severity;
  message: string;
  location?: string;
  offsetHex?: string;
}

export interface FuseAuditResult {
  found: boolean;
  sentinelOffsetHex: string | null;
  version: number | null;
  wireLength: number | null;
  fuses: FuseStatus[];
  findings: Finding[];
}

export interface DiscoveredPackage {
  name: string;
  version: string;
  purl: string;
  license?: string;
  sha256?: string;
  sourcePath: string;
  origin: "asar-manifest" | "sourcemap" | "bundle-banner";
  undeclared?: boolean;
}

export interface AsarAuditResult {
  headerSize: number;
  jsonByteLength: number;
  totalFiles: number;
  hasIntegrityBlocks: boolean;
  nativeBinaries: string[];
  packages: DiscoveredPackage[];
  findings: Finding[];
}

export interface SourceMapAuditResult {
  packages: DiscoveredPackage[];
  endpoints: string[];
  findings: Finding[];
}

export interface MachoEntitlementsAuditResult {
  found: boolean;
  blobOffsetHex: string | null;
  sandboxed: boolean;
  enabledEntitlements: string[];
  tccEntitlements: string[];
  findings: Finding[];
  binaryPath?: string;
}

export interface AppMetadata {
  name: string;
  version: string | null;
  bundleId: string | null;
  executable: string | null;
}

export interface AuditReport {
  target: string;
  timestamp: string;
  app?: AppMetadata;
  fuses?: FuseAuditResult;
  macho?: MachoEntitlementsAuditResult;
  machoHelpers?: MachoEntitlementsAuditResult[];
  asar?: AsarAuditResult;
  bundle?: SourceMapAuditResult;
  packages: DiscoveredPackage[];
  endpoints: string[];
  findings: Finding[];
}

export interface SkippedTarget {
  path: string;
  reason: string;
}

export interface BatchAuditReport {
  target: string;
  timestamp: string;
  apps: AuditReport[];
  skipped: SkippedTarget[];
  findings: Finding[];
  summary: {
    scannedApps: number;
    skippedEntries: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
}
