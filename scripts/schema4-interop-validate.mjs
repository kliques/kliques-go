#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const goRoot = fileURLToPath(new URL("..", import.meta.url));
const input = process.argv[2];
if (!input) process.exit(64);
const result = spawnSync("go", ["run", "./tests/interop", "validate", input], {
  cwd: goRoot, stdio: "inherit"
});
if (result.error) throw result.error;
process.exit(result.status ?? 1);
