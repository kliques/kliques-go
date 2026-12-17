#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const goRoot = fileURLToPath(new URL("..", import.meta.url));
const output = process.argv[2];
if (!output) process.exit(64);
const result = spawnSync("go", ["run", "./tests/interop", "generate", output], {
  cwd: goRoot, stdio: "inherit"
});
if (result.error) throw result.error;
process.exit(result.status ?? 1);
