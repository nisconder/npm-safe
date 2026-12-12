# A15 Benign JavaScript Static Analysis Counterexamples

- **Format**: UTF-8 JSONL (`cases.jsonl`, 28 cases, no BOM). Each line contains `{ id, source, reason }`.
- **Expected Outcome**: None of the 28 static CommonJS test strings represent remote or decrypted-data dynamic code execution.
- **Safety Guarantees**: Provided purely as static text data (never executed); uses only fictional variables, empty contents (`''`, `'{}'`), `.invalid`, or `localhost` endpoints; never flows network responses or decrypted plaintext into `eval`, `Function`, or `vm`.
- **Category Coverage**:
  - Request callbacks & `fetch` results used only for display/status (`display-*`, 4 cases)
  - Distinct or shadowed variable names (`scope-*`, 5 cases)
  - `JSON.parse` & local constants (`json-*`, 4 cases)
  - Crypto reads/writes & unrelated local templates (`crypto-*`, 5 cases)
  - Uncalled function constructions & dead branches (`uncalled-*`, 5 cases)
  - Simulated clients & documentation/policy strings (`sim-*`, `doc-*`, 5 cases)
