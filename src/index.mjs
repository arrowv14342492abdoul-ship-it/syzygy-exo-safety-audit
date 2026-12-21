/**
 * @fileoverview Unified public ESM entry point for @syzygy-pqc/exo-safety-audit v1.0.0.
 * Zero external dependencies — pure Node.js (>= 20) built-ins only.
 * Strictly open published human-safety standards — zero ITAR/classified weapons data.
 *
 * Copyright 2026 Syzygy Holdings B.V. (Standalone EU Entity) & Syzygy Defense, Inc. (Standalone US Entity).
 * Licensed under the Apache License, Version 2.0.
 */

export {
  PACKAGE_NAME,
  PACKAGE_VERSION,
  PACKAGE_AUTHOR,
  REPO_URL,
  SCHEMA_VERSION,
  DUAL_HASH_DOMAIN_SEPARATOR,
  ML_DSA_87_SIGNATURE_BYTES,
  SLH_DSA_256S_SIGNATURE_BYTES,
  VALID_TIERS,
  VALID_CONTRACTING_ENTITIES,
  VALID_JURISDICTION_MODES,
  RULE_FAMILIES,
  RULE_FAMILY_METADATA,
  EXO_SAFETY_RULES,
  getRuleById,
  listRulesByFamily,
} from './rules.mjs';

export {
  canonicalizeJson,
  computeDualDigest,
  normalizeTierArg,
  verifyExoSafetyPassport,
  createExamplePassport,
  createUnsafeSamplePassport,
  formatSarif,
  formatTextReport,
} from './verifier.mjs';
