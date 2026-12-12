# A12 Benign CommonJS False-Positive Challenge Vectors

- **Format**: UTF-8 JSONL (`cases.jsonl`, 28 cases, no BOM). Each line contains `{ id, source, reason }`.
- **Expected Outcome**: None of the 28 static CommonJS modules should trigger a `"startup hostname disclosure"` alert.
- **Safety Guarantees**: Static strings only (never executed); uses only fictional constants, `.invalid`, or `localhost` endpoints; accesses no real host metadata, secrets, or external network.
- **Category Coverage**:
  - Documentation & comments (`doc-*`, 4 cases)
  - Simulators & mock fixtures (`sim-*`, 3 cases)
  - Lexical scoping & shadowing (`scope-*`, 4 cases)
  - Property overrides & reassignments (`override-*`, 3 cases)
  - Uncalled exported helpers & dead branches (`uncalled-*`, 3 cases)
  - Internal DNS / localhost checks (`dns-*`, 3 cases)
  - Unrelated local logging / temp files / EventEmitter + separate network (`unrelated-*`, 4 cases)
  - Non-hostname `os.*` fields, `req.hostname`, local `Map` key, literal `localhost` config (`os-*`, `http-*`, `config-*`, 4 cases)
