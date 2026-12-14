// SPDX-FileCopyrightText: 2026 Mark (malfunctionAI) / KoodiKiht
// SPDX-License-Identifier: MIT

declare interface ImportMeta {
  main?: boolean;
  url: string;
}

declare const process: {
  argv: string[];
  env: Record<string, string | undefined>;
  stdout?: { isTTY?: boolean };
  cwd(): string;
  exit(code?: number): never;
};

declare module "node:crypto" {
  export function createHash(algorithm: string): {
    update(data: Uint8Array | string): { digest(encoding: "hex"): string };
  };
  export function randomUUID(): string;
}

declare module "node:fs" {
  export function closeSync(fd: number): void;
  export function existsSync(path: string): boolean;
  export function fstatSync(fd: number): { size: number };
  export function lstatSync(path: string): { isDirectory(): boolean; isSymbolicLink(): boolean };
  export function mkdirSync(path: string, options?: { recursive?: boolean }): void;
  export function mkdtempSync(prefix: string): string;
  export function openSync(path: string, flags: string): number;
  export function readdirSync(path: string): string[];
  export function readFileSync(path: string): Uint8Array;
  export function readFileSync(path: string, encoding: "utf8"): string;
  export function readSync(
    fd: number,
    buffer: Uint8Array,
    offset: number,
    length: number,
    position: number | null,
  ): number;
  export function realpathSync(path: string): string;
  export function rmSync(path: string, options?: { recursive?: boolean; force?: boolean }): void;
  export function statSync(path: string): { isFile(): boolean; isDirectory(): boolean };
  export function writeFileSync(path: string, data: Uint8Array | string, encoding?: "utf8"): void;
}

declare module "node:child_process" {
  export function spawnSync(
    command: string,
    args: string[],
    options?: { cwd?: string },
  ): { status: number | null };
}

declare module "node:os" {
  export function tmpdir(): string;
}

declare module "node:path" {
  export function basename(path: string): string;
  export function dirname(path: string): string;
  export function join(...paths: string[]): string;
}

declare module "node:url" {
  export function fileURLToPath(url: string): string;
  export function pathToFileURL(path: string): URL;
}

declare module "bun:test" {
  export function describe(name: string, fn: () => void): void;
  export function test(name: string, fn: () => void | Promise<void>): void;
  export function expect(actual: unknown): {
    toBe(expected: unknown): void;
    toEqual(expected: unknown): void;
    toContain(expected: unknown): void;
    toHaveLength(expected: number): void;
    toBeGreaterThan(expected: number): void;
    not: {
      toContain(expected: unknown): void;
    };
  };
}
