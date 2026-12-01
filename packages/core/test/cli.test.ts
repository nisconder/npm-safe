import { afterEach, beforeEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { runOfflineCli } from "./helpers/run-cli.js";

describe("CLI", () => {
  let profileDir: string;
  beforeEach(() => { profileDir = mkdtempSync(path.join(os.tmpdir(), "npm-safe-cli-")); });
  afterEach(() => { rmSync(profileDir, { recursive: true, force: true }); });
  const runCli = (args: string[]) => runOfflineCli(args, profileDir);

  it("prints help and lists all commands", () => {
    const { stdout, status } = runCli(["--help"]);
    assert.strictEqual(status, 0);
    assert.ok(stdout.includes("Usage: npm-safe"));
    assert.ok(stdout.includes("check"));
    assert.ok(stdout.includes("search"));
    assert.ok(stdout.includes("watch"));
    assert.ok(stdout.includes("refresh"));
    assert.ok(stdout.includes("settings"));
    assert.ok(stdout.includes("lang"));
  });

  it("prints version", () => {
    const { stdout, status } = runCli(["--version"]);
    assert.strictEqual(status, 0);
    assert.match(stdout.trim(), /^\d+\.\d+\.\d+/);
  });

  it("shorthand: npm-safe <package> runs check", () => {
    const { stdout, status } = runCli(["lodash"]);
    assert.strictEqual(status, 0);
    assert.ok(stdout.includes("Package: lodash"));
  });

  it("npm-safe check <package> still works", () => {
    const { stdout, status } = runCli(["check", "lodash"]);
    assert.strictEqual(status, 0);
    assert.ok(stdout.includes("Package: lodash"));
  });

  it("watch list shows empty list", () => {
    const { stdout, status } = runCli(["watch", "list"]);
    assert.strictEqual(status, 0);
    assert.ok(stdout.includes("No packages on the watchlist"));
  });

  it("lang command switches to Chinese", () => {
    const { stdout } = runCli(["lang", "zh"]);
    assert.ok(stdout.includes("zh"));

    const { stdout: s2 } = runCli(["watch", "list"]);
    assert.ok(s2.includes("监控列表中没有包"));
  });

  it("lang command switches back to English", () => {
    assert.strictEqual(runCli(["lang", "zh"]).status, 0);
    assert.strictEqual(runCli(["lang", "en"]).status, 0);

    const { stdout } = runCli(["watch", "list"]);
    assert.ok(stdout.includes("No packages on the watchlist"));
  });

  it("check accepts multiple package names", () => {
    const { stdout, status } = runCli(["check", "lodash", "express"]);
    assert.strictEqual(status, 0);
    assert.ok(stdout.includes("lodash"));
    assert.ok(stdout.includes("express"));
  });

  it("check --json outputs a batch report for multiple packages", () => {
    const { stdout, status } = runCli(["check", "lodash", "express", "--json"]);
    assert.strictEqual(status, 0);
    const results = JSON.parse(stdout) as Array<{ name: string; ok: boolean }>;
    assert.strictEqual(results.length, 2);
    assert.ok(results.every((r) => r.ok));
  });

  it("check --file reads package names from a file", () => {
    const file = path.join(profileDir, "pkgs.txt");
    writeFileSync(file, "# comment line\nlodash\nexpress\n");
    const { stdout, status } = runCli(["check", "--file", file, "--json"]);
    assert.strictEqual(status, 0);
    const results = JSON.parse(stdout) as Array<{ name: string }>;
    assert.deepStrictEqual(results.map((r) => r.name), ["lodash", "express"]);
  });

  it("check detail <n> renders the n-th package of the last batch", () => {
    const batch = runCli(["check", "lodash", "express"]);
    assert.strictEqual(batch.status, 0);

    const first = runCli(["check", "detail", "1"]);
    assert.strictEqual(first.status, 0);
    assert.ok(first.stdout.includes("Package: lodash"));

    const second = runCli(["check", "detail", "2"]);
    assert.strictEqual(second.status, 0);
    assert.ok(second.stdout.includes("Package: express"));

    const json = runCli(["check", "detail", "1", "--json"]);
    const parsed = JSON.parse(json.stdout) as { packageName: string };
    assert.strictEqual(parsed.packageName, "lodash");
  });

  it("check detail validates the index", () => {
    const batch = runCli(["check", "lodash", "express"]);
    assert.strictEqual(batch.status, 0);

    const outOfRange = runCli(["check", "detail", "99"]);
    assert.strictEqual(outOfRange.status, 1);
    assert.ok(outOfRange.stderr.includes("index 99"));

    const invalid = runCli(["check", "detail", "abc"]);
    assert.strictEqual(invalid.status, 1);
    assert.ok(invalid.stderr.includes("abc"));
  });

  it("check detail reports when no batch has been run", () => {
    const { status, stderr } = runCli(["check", "detail", "1"]);
    assert.strictEqual(status, 1);
    assert.ok(stderr.length > 0);
  });
});
