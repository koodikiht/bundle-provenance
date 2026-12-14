#!/usr/bin/env node
// SPDX-License-Identifier: MIT

import { runCli } from "./cli.ts";

process.exit(runCli(process.argv.slice(2)));
