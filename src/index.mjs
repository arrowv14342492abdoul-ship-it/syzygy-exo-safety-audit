/**
 * @fileoverview Public ESM entry point for @syzygy-pqc/exo-safety-audit v1.1.0.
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
  ML_DSA_87_PUBLIC_KEY_BYTES,
  ML_DSA_87_SIGNATURE_BYTES,
  SLH_DSA_256S_PUBLIC_KEY_BYTES,
  SLH_DSA_256S_SIGNATURE_BYTES,
  USAARL_KNOX_BOX_RECOMMENDED_MOMENT_KG_CM,
  USAARL_KNOX_BOX_HARD_CEILING_KG_CM,
  ISO_13482_MAX_EMERGENCY_STOP_MS,
  ISO_TS_15066_MAX_PINCH_FORCE_N,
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
  signExoSafetyPassport,
  normalizeTierArg,
  verifyExoSafetyPassport,
  createExamplePassport,
  createUnsafeSamplePassport,
  formatSarif,
  formatCycloneDxCbom,
  formatTextReport,
} from './verifier.mjs';
