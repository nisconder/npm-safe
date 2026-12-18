import assert from "node:assert/strict";
import { it } from "node:test";
import { planWindowsPath, updateWindowsPath, MAX_WINDOWS_PATH_CHARS } from "../src/cli/windows-path.js";

it("resolves variables once per plan and preserves raw variable spelling and non-shim duplicates", () => {
  let reads = 0;
  const environment = { get bin() { reads++; return "%Root%\\bin"; }, ROOT: "C:\\users\\test" };
  const other = Array(100).fill("%root%\\shared").join(";");
  const raw = `${other};;"%BIN%";C:\\Users\\test\\bin`;
  assert.equal(planWindowsPath(raw, "C:\\users\\test\\bin", false, environment), `"%BIN%";${other};`);
  assert.equal(reads, 1);
});

it("refuses unbounded expansion before a PATH update reaches storage", () => {
  const environment = { FILLED: "A".repeat(MAX_WINDOWS_PATH_CHARS) };
  const store = {
    read: () => ({ value: "%FILLED%\\x", kind: "ExpandString" as const }),
    write: () => assert.fail("an invalid PATH must not be stored"),
  };
  assert.throws(() => updateWindowsPath("C:\\tool", { environment, store, scope: "User" }), /Expanded PATH entry/);
});
