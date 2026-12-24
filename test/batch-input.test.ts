import assert from "node:assert/strict";
import { it } from "node:test";
import { batchInput } from "../src/cli/batch-history.js";

it("check and report accept only whole, positive decimal concurrency values", t => {
  const names = ["lodash", "express"];
  const previous = process.exitCode;
  t.after(() => { process.exitCode = previous; });
  const errors = t.mock.method(console, "error", () => {});
  for (const report of [false, true]) {
    assert.deepEqual(batchInput(names, {}, report), { names, concurrency: undefined });
    assert.deepEqual(batchInput(names, { concurrency: "02" }, report), { names, concurrency: 2 });
    for (const concurrency of ["2workers", "2.5", "1e3", "0", "-1", "", "9007199254740992"]) {
      const count = errors.mock.callCount();
      process.exitCode = 0;
      assert.equal(batchInput(names, { concurrency }, report), undefined, concurrency);
      assert.equal(process.exitCode, 1);
      assert.equal(errors.mock.callCount(), count + 1);
    }
  }
});
