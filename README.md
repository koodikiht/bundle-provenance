<!-- SPDX-FileCopyrightText: 2026 Mark (malfunctionAI) / KoodiKiht -->
<!-- SPDX-License-Identifier: MIT -->

# bundle-provenance

[![CI](https://github.com/koodikiht/bundle-provenance/actions/workflows/ci.yml/badge.svg)](https://github.com/koodikiht/bundle-provenance/actions/workflows/ci.yml) [![SLSA Build Level 3](https://img.shields.io/badge/SLSA-Build%20Level%203-brightgreen)](https://github.com/koodikiht/bundle-provenance/attestations) [![REUSE status](https://api.reuse.software/badge/github.com/koodikiht/bundle-provenance)](https://api.reuse.software/info/github.com/koodikiht/bundle-provenance) [![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Post-build hardening and supply-chain inspector for compiled client artifacts (`Electron`, `Mach-O`, `ASAR`, and `SourceMap v3` JS bundles).

Lockfile scanners only see what you declared before compilation. Packaging hooks (`electron-builder`, `afterPack`, bundler plugins) can leave binary fuses open or pull undeclared packages into the final build. `bundle-provenance` reads the compiled output via bounded file-descriptor slices without unpacking untrusted archives to disk, recovers `Package-URL` (`purl`) coordinates, and writes `text`, `markdown`, `json`, `CycloneDX v1.6`, or `SARIF v2.1.0` reports.

## Install and run

Requires Node >= 20 or Bun >= 1.1, with no runtime npm dependencies. Standalone binaries with SLSA Build Level 3 attestations are attached to each GitHub Release.

```bash
# Scan every installed Electron app in /Applications on macOS
npx bundle-provenance scan /Applications

# Export a Markdown summary table for an issue or audit note
npx bundle-provenance scan /Applications --format markdown

# Scan a single app bundle or unpacked Linux/Windows Electron directory
npx bundle-provenance scan /Applications/Signal.app --fail-on high

# Dump a CycloneDX 1.6 SBOM from app.asar without unpacking to disk
npx bundle-provenance scan /Applications/Signal.app/Contents/Resources/app.asar --format cyclonedx > sbom.cdx.json

# Diff a minified JS bundle against package.json
npx bundle-provenance scan dist/app.min.js --map dist/app.min.js.map --manifest package.json --format sarif
```

From a source checkout:

```bash
bun run src/bin.ts scan /Applications
bun run check
```

Sample output from a local macOS machine (`bundle-provenance scan /Applications --format markdown`):

| App | Version | RunAsNode | NODE_OPTIONS | ASAR Integrity | OnlyAsar | CookieEnc | Sandbox | TCC | Findings |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Bitwarden | 2026.11.0 | OFF | OFF | ON (hdr:YES) | ON | ON | YES | - | 0 |
| Signal | 8.38.0 | OFF | OFF | ON (hdr:YES) | ON | ON | NO | audio-input, camera, microphone, photos-library | 0 |
| VSCodium | 1.143.17232 | ON | ON | OFF (hdr:NO) | OFF | OFF | NO | apple-events, audio-input, camera | 4 (2H/2M) |

Threat model: same-user local attacker (`CVSS AV:L/PR:L`), not remote RCE. `CRITICAL` fires only on Hardened Runtime bypasses (`MACHO-001`), debug-signed releases (`get-task-allow`), or ASAR path traversal (`ASAR-001`). IDEs like VSCodium keep `RunAsNode` on for extension hosts, and system TCC grants without an entitlement (Full Disk Access, Screen Recording) stay invisible statically.

## Checks

- `FUSE-001..007` (`src/fuses.ts`): locates the 32-byte Electron Fuse v1 sentinel (`dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX`) across ELF, Mach-O, and PE binaries via chunked reads, decodes the fuse vector (`RunAsNode`, `EnableCookieEncryption`, `EnableNodeOptionsEnvironmentVariable`, `EnableNodeCliInspectArguments`, `EnableEmbeddedAsarIntegrityValidation`, `OnlyLoadAppFromAsar`), skips `FUSE-005` on Linux ELF where Electron does not enforce ASAR integrity, and flags architecture-slice drift in universal binaries (`FUSE-007`).
- `MACHO-001..006` (`src/macho.ts`): parses embedded `CSMAGIC_EMBEDDED_ENTITLEMENTS` (`0xfade7171`) XML plist blobs in `CFBundleExecutable` and `Contents/Frameworks/*Helper*.app` binaries. Tracks `app-sandbox`, `cs.allow-dyld-environment-variables`, `cs.disable-library-validation`, `get-task-allow` (`MACHO-004`), and `cs.debugger` (`MACHO-006`) alongside macOS TCC grants and Electron fuse states.
- `ASAR-000..002` (`src/asar.ts`): reads the 16-byte little-endian `UInt32` Chromium Pickle header and nested `package.json` slices directly from offsets. Flags unparseable headers (`ASAR-000`), `..` path traversal entries (`ASAR-001`), and missing block integrity hashes (`ASAR-002`), while recording native `.node` / `.dylib` / `.so` / `.dll` addons in `asar.nativeBinaries`.
- `BUNDLE-001` (`src/sourcemap.ts`): reconstructs package versions from `SourceMap v3` `sources` paths (including `.pnpm` stores) and `@license` banners. Flags undeclared packages missing from `--manifest` and extracts hardcoded `https://` and `wss://` endpoints.

## Output formats

- `--format text`: aligned terminal table for multi-app scans, or detailed report for single targets.
- `--format markdown`: GFM summary table plus findings list, safe to paste into GitHub issues.
- `--format json`: raw PURL inventory plus app metadata and findings.
- `--format cyclonedx`: `CycloneDX v1.6` JSON SBOM (single-application targets only).
- `--format sarif`: `SARIF v2.1.0` for GitHub Code Scanning (`--fail-on critical|high|medium|low|none`, `--output <file>`).

## GitHub Action

Run `bundle-provenance` in GitHub Actions with no external runtime packages.

```yaml
- name: Audit compiled client artifact
  uses: koodikiht/bundle-provenance@v0.2.0
  with:
    target: dist/app.min.js
    map: dist/app.min.js.map
    manifest: package.json
    format: sarif
    output: bundle-provenance.sarif
    fail-on: high
    upload-sarif: "true"
```

Add `security-events: write` to the job permissions when `upload-sarif` is enabled.

## 50-app macOS Electron study

On December 14, 2026, we scanned 50 official macOS Electron releases (arm64 and universal) with `bundle-provenance v0.2.1`. Full writeup and 20-app breakdown: [I scanned 50 macOS Electron apps: 20 ship ASAR integrity hashes without enabling the fuse](https://lab.koodikiht.dev/electron-fuses-2026) (7 apps remain withheld pending coordinated disclosure).

| Metric | Count (N = 50) | Share |
| :--- | ---: | ---: |
| Clean hardened baselines (0 Critical/High/Medium) | 11 / 50 | 22% |
| All 6 security fuses hardened | 12 / 50 | 24% |
| `app.asar` contains SHA-256 header integrity blocks | 39 / 50 | 78% |
| ASAR hashes present, validation fuse OFF (`FUSE-005`) | 20 / 50 | 40% |
| Node fuses ON alongside macOS TCC entitlements (`MACHO-005`) | 15 / 50 | 30% |
| `allow-dyld-environment-variables` + `disable-library-validation` (`MACHO-001`) | 6 / 50 | 12% |
| App Sandbox enabled (`com.apple.security.app-sandbox`) | 1 / 50 | 2% |

## Bugs found in the wild

| Target | Finding | Issue / PR |
| :--- | :--- | :--- |
| DeltaChat Desktop (`v2.65.0` arm64) | `FUSE-005` / `FUSE-006` (`ASAR-002`): `afterPackHook.mjs` disables `runAsNode` and `enableNodeCliInspectArguments`, but leaves `EnableEmbeddedAsarIntegrityValidation` (`0x30`) and `OnlyLoadAppFromAsar` (`0x30`) off at Mach-O offset `0x0934fd38`. | [`#6914`](https://github.com/deltachat/deltachat-desktop/issues/6914) / [`PR #6917`](https://github.com/deltachat/deltachat-desktop/pull/6917) (merged) |
| Ferdium Desktop (`v7.2.3` arm64) | `FUSE-001..003`: `electron-builder.yml` enables ASAR integrity validation while leaving `RunAsNode` (`0x31`) along with `EnableNodeOptionsEnvironmentVariable` and `EnableNodeCliInspectArguments` (`0x31`) enabled in `Ferdium.app`. | [`#2607`](https://github.com/ferdium/ferdium-app/issues/2607) / [`PR #2608`](https://github.com/ferdium/ferdium-app/pull/2608) |
| Tabby (`v1.0.238` macOS) | `FUSE-004..006`: ships SHA-256 ASAR integrity hashes, but leaves `EnableEmbeddedAsarIntegrityValidation`, `OnlyLoadAppFromAsar`, and `EnableCookieEncryption` off (3/6 fuses hardened). | [`PR #12044`](https://github.com/Eugeny/tabby/pull/12044) |
| Bruno (`v4.4.0` macOS) | `FUSE-001..006`: 0/6 fuses hardened; ships SHA-256 ASAR integrity hashes with validation off. | [`PR #10237`](https://github.com/usebruno/bruno/pull/10237) |
| Zulip Desktop (`v5.14.3` macOS) | `FUSE-001..006`: 0/6 fuses hardened; ships SHA-256 ASAR integrity hashes with validation off. | [`PR #1574`](https://github.com/zulip/zulip-desktop/pull/1574) |

## License

MIT © 2026 Mark ([@malfunctionAI](https://github.com/malfunctionAI)) / [KoodiKiht](https://koodikiht.dev). Compliant with [FSFE REUSE 3.3](https://reuse.software/).
