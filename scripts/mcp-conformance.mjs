#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
const root = fileURLToPath(new URL("..", import.meta.url));
const input = readFileSync(0, "utf8");
const child = spawnSync("go", ["run", "./cmd/kliques-mcp", "fixture"], { cwd: root, input, encoding: "utf8", maxBuffer: 32 * 1024 * 1024 });
if (child.error) throw child.error;
process.stdout.write(child.stdout); process.stderr.write(child.stderr); process.exit(child.status ?? 1);
