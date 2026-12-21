# Contributing to `@syzygy-pqc/exo-safety-audit`

Thank you for contributing to `@syzygy-pqc/exo-safety-audit`! This project is 100% free and open source under the **Apache License 2.0**, maintained by **Syzygy Holdings B.V. (Standalone EU Entity)** and **Syzygy Defense, Inc. (Standalone US Entity)**.

## Core Engineering & Cleanroom Invariants

All pull requests **must** preserve the following invariants:

1. **Zero External Runtime Dependencies**: `"dependencies": {}` in `package.json` must remain empty. Only standard Node.js (>= 20) built-in ESM modules (`node:crypto`, `node:fs`, `node:path`, `node:os`, `node:url`, `node:child_process`, `node:test`, `node:assert/strict`) are permitted.
2. **Strict Open Published Human-Safety Boundary**: Contributions must reference strictly open, publicly available human-safety, biomechanical, ballistic, thermal physiology, and NIST cryptographic standards. Pull requests containing ITAR-controlled specifications, classified weapons data, or internal commercial unit-cost/margin data will be rejected immediately.
3. **Standalone Legal Entity Attribution**: Always attribute `Syzygy Holdings B.V. (Standalone EU Entity)` and `Syzygy Defense, Inc. (Standalone US Entity)` accurately as separate standalone legal entities.
4. **Deterministic & Offline Execution**: All 36 human-safety evaluators (`EXO-001`..`EXO-036`), Dual-Hash canonical digests, and OASIS SARIF 2.1.0 outputs must remain 100% deterministic with zero network calls.
5. **36-Rule Parity & Test Coverage**: Every rule in `src/rules.mjs` (`EXO-001`..`EXO-036`) must retain positive, negative, and boundary test coverage in `test/exoSafetyAudit.test.mjs`, and all three example tiers (`TIER_1_SHADOW`, `TIER_2_ASSAULT`, `TIER_3_BREACH`) must continue to pass `36/36` rules cleanly.

## Development Workflow

```bash
# 1. Clone the repository
git clone https://github.com/arrowv14342492abdoul-ship-it/syzygy-exo-safety-audit.git
cd syzygy-exo-safety-audit

# 2. Run the full zero-dependency Node.js test suite (Node >= 20)
npm test
# or directly:
node --test test/exoSafetyAudit.test.mjs

# 3. Run the built-in CLI self-test
node ./bin/syzygy-exo-safety-audit.mjs selftest

# 4. Inspect CLI usage, rules, and tier examples
node ./bin/syzygy-exo-safety-audit.mjs --help
node ./bin/syzygy-exo-safety-audit.mjs rules
node ./bin/syzygy-exo-safety-audit.mjs example TIER_1_SHADOW
```

## License

By submitting a contribution, you agree that your work is licensed under the [Apache License 2.0](./LICENSE).
