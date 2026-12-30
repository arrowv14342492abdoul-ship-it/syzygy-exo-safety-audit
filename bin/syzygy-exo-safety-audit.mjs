#!/usr/bin/env node
/* SYZYGY_W87_LICENSE_PLG_HOOK */
import {
  resolveSyzygyLicense as __syzResolveLic,
  verifySyzygyLicenseOffline as __syzVerifyLic,
  formatCiAttestationBadge as __syzFmtBadge,
  emitProUpgradeCta as __syzEmitCta,
} from './_syzygyLicenseClient.mjs';
try {
  const __syzArgv = process.argv.slice(2);
  const __syzJson = __syzArgv.includes('--json') || __syzArgv.includes('--sarif') || __syzArgv.some((a) => a.startsWith('--format=json') || a.startsWith('--format=sarif'));
  const __syzQuiet = __syzArgv.includes('--quiet') || process.env.SYZYGY_QUIET === '1';
  const __syzLic = __syzResolveLic(__syzArgv, process.env);
  if (__syzLic.present && __syzLic.certificate) {
    const __syzV = __syzVerifyLic(__syzLic.certificate, { crlObj: __syzLic.crl, env: process.env });
    const __syzBadge = __syzFmtBadge(__syzV);
    if (__syzBadge && !__syzJson && !__syzQuiet) process.stderr.write(`${__syzBadge}\n`);
  }
  process.on('exit', (code) => {
    try {
      __syzEmitCta({ pkgSlug: 'exo-safety-audit', starterSkuId: 'syz-pqc-radar-mtc-starter-mo', cliffSlug: 'cnsa2-cra-nis2-jan1', quiet: __syzQuiet, jsonMode: __syzJson, exitCode: typeof code === 'number' ? code : 0 });
    } catch {}
  });
} catch {}
/* END_SYZYGY_W87_LICENSE_PLG_HOOK */
/**
 * @fileoverview Executable CLI for @syzygy-pqc/exo-safety-audit v1.0.0.
 * Zero external runtime dependencies — pure Node.js (>= 20) ESM built-ins only.
 *
 * Strictly open published human-safety standards — zero ITAR/classified weapons data,
 * zero internal commercial pricing or unit-cost data.
 *
 * Commands:
 *   verify <file> [--strict] [--json] [--sarif] [-o|--out <file>]
 *   sarif <file> [-o|--out <out.sarif>] [--strict]
 *   selftest [--json] [-o|--out <file>]
 *   rules [--json] [--family <FAMILY>] [-o|--out <file>]
 *   example [tier] [--jurisdiction EU|US] [--unsafe] [-o|--out <file>]
 *   version
 *   --help
 *
 * Exit codes:
 *   0  CERTIFIED_SAFE (or ADVISORY_WARNINGS when --strict is not enabled)
 *   1  REJECTED_UNSAFE_OR_NONCOMPLIANT, --strict warning violation, or unreadable/invalid JSON
 *   2  Invalid CLI usage or unsupported arguments
 *
 * Copyright 2026 Syzygy Holdings B.V. (Standalone EU Entity) & Syzygy Defense, Inc. (Standalone US Entity).
 * Licensed under the Apache License, Version 2.0.
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  PACKAGE_NAME,
  PACKAGE_VERSION,
  PACKAGE_AUTHOR,
  SCHEMA_VERSION,
  VALID_TIERS,
  RULE_FAMILIES,
  EXO_SAFETY_RULES,
  listRulesByFamily,
  normalizeTierArg,
  verifyExoSafetyPassport,
  createExamplePassport,
  createUnsafeSamplePassport,
  formatSarif,
  formatTextReport,
} from '../src/index.mjs';

const HELP_TEXT = `${PACKAGE_NAME} v${PACKAGE_VERSION}
Zero-Dependency Open-Physics Tactical Exosuit & Smart Helmet Human-Safety Validator
${PACKAGE_AUTHOR} | Apache-2.0 License
Schema: ${SCHEMA_VERSION} | Strictly Open Published Human-Safety Standards Only

USAGE:
  syzygy-exo-safety-audit <command> [options]

COMMANDS:
  verify <file> [--strict] [--json] [--sarif] [-o|--out <file>]
      Validate a safety passport JSON file against all 36 deterministic rules (EXO-001..EXO-036).
  sarif <file> [-o|--out <out.sarif>] [--strict]
      Validate a safety passport JSON file and emit an OASIS SARIF 2.1.0 report.
  selftest [--json] [-o|--out <file>]
      Run built-in end-to-end self-verification across Tier 1/2/3 passports, unsafe fixture, and SARIF 2.1.0.
  rules [--json] [--family <FAMILY>] [-o|--out <file>]
      List all 36 open-physics human-safety rules (EXO-001..EXO-036).
  example [tier] [--jurisdiction EU|US] [--unsafe] [-o|--out <file>]
      Emit a canonical compliant example passport (tier: ${VALID_TIERS.join(' | ')}; default: TIER_2_ASSAULT).
  version
      Print CLI version.
  --help, -h
      Show this help message.

FAMILIES:
  ${RULE_FAMILIES.join(', ')}

EXIT CODES:
  0   CERTIFIED_SAFE (or ADVISORY_WARNINGS without --strict)
  1   REJECTED_UNSAFE_OR_NONCOMPLIANT, ADVISORY_WARNINGS under --strict, or invalid/unreadable JSON
  2   Invalid usage, missing required arguments, or unsupported flags/commands

EXAMPLES:
  syzygy-exo-safety-audit selftest
  syzygy-exo-safety-audit example TIER_1_SHADOW -o shadow-passport.json
  syzygy-exo-safety-audit verify shadow-passport.json --strict
  syzygy-exo-safety-audit verify shadow-passport.json --json
  syzygy-exo-safety-audit sarif shadow-passport.json -o report.sarif
  syzygy-exo-safety-audit rules --family USAARL_HELMET_CERVICAL --json
`;

const BOOLEAN_FLAGS = new Set(['json', 'sarif', 'strict', 'unsafe', 'help', 'version']);
const VALUE_FLAGS = new Set(['jurisdiction', 'out', 'family']);

/**
 * Parse CLI arguments strictly so unknown flags return exit code 2.
 * Supports `-o <file>`, `-o=<file>`, `--out <file>`, `--out=<file>`.
 *
 * @param {string[]} argv
 */
function parseArgs(argv) {
  const flags = {};
  const positionals = [];

  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '-h' || token === '--help') {
      flags.help = true;
    } else if (token === '-V' || token === '--version') {
      flags.version = true;
    } else if (token === '-o') {
      const next = argv[i + 1];
      if (next === undefined || next.startsWith('-')) {
        return { error: 'Flag -o requires an output file path.' };
      }
      flags.out = next;
      i += 1;
    } else if (token.startsWith('-o=')) {
      const val = token.slice(3);
      if (!val) return { error: 'Flag -o requires an output file path.' };
      flags.out = val;
    } else if (token.startsWith('--')) {
      const eq = token.indexOf('=');
      const key = eq !== -1 ? token.slice(2, eq) : token.slice(2);
      if (BOOLEAN_FLAGS.has(key)) {
        if (eq !== -1) {
          const v = token.slice(eq + 1).toLowerCase();
          flags[key] = v === 'true' || v === '1';
        } else {
          flags[key] = true;
        }
      } else if (VALUE_FLAGS.has(key)) {
        if (eq !== -1) {
          flags[key] = token.slice(eq + 1);
        } else {
          const next = argv[i + 1];
          if (next === undefined || next.startsWith('-')) {
            return { error: `Flag --${key} requires a value.` };
          }
          flags[key] = next;
          i += 1;
        }
      } else {
        return { error: `Unknown option: --${key}` };
      }
    } else if (token.startsWith('-') && token.length > 1) {
      return { error: `Unknown short option: ${token}` };
    } else {
      positionals.push(token);
    }
  }

  return { flags, positionals, error: null };
}

/**
 * Write string content to file (-o / --out) or stdout.
 * @param {string} content
 * @param {string | undefined} outPath
 */
function emitOutput(content, outPath) {
  const finalStr = content.endsWith('\n') ? content : `${content}\n`;
  if (outPath) {
    const resolved = path.resolve(outPath);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    fs.writeFileSync(resolved, finalStr, 'utf8');
    return resolved;
  }
  process.stdout.write(finalStr);
  return null;
}

function loadPassportFile(filePath) {
  let raw;
  try {
    raw = fs.readFileSync(path.resolve(filePath), 'utf8');
  } catch (err) {
    process.stderr.write(`Error reading safety passport "${filePath}": ${err.message}\n`);
    return { ok: false };
  }

  try {
    return { ok: true, passport: JSON.parse(raw) };
  } catch (err) {
    process.stderr.write(`Error parsing JSON safety passport "${filePath}": ${err.message}\n`);
    return { ok: false };
  }
}

function handleVerify(positionals, flags) {
  if (positionals.length !== 1) {
    process.stderr.write('Error: `verify` requires exactly one <file> argument.\n');
    return 2;
  }
  if (flags.json && flags.sarif) {
    process.stderr.write('Error: Cannot combine --json and --sarif simultaneously.\n');
    return 2;
  }

  const filePath = positionals[0];
  const loaded = loadPassportFile(filePath);
  if (!loaded.ok) return 1;

  const strict = Boolean(flags.strict);
  const report = verifyExoSafetyPassport(loaded.passport, { strict });

  let output;
  if (flags.sarif) {
    output = JSON.stringify(formatSarif(report, filePath), null, 2);
  } else if (flags.json) {
    output = JSON.stringify(report, null, 2);
  } else {
    output = formatTextReport(report);
  }

  const written = emitOutput(output, flags.out);
  if (written) {
    process.stderr.write(
      `Safety audit ${report.verdict} (${report.passedCount}/${report.totalRules} PASS, ${report.warningCount} WARN, ${report.failedCount} FAIL). Report written to ${written}\n`
    );
  }

  return report.ok ? 0 : 1;
}

function handleSarif(positionals, flags) {
  if (positionals.length !== 1) {
    process.stderr.write('Error: `sarif` requires exactly one <file> argument.\n');
    return 2;
  }

  const filePath = positionals[0];
  const loaded = loadPassportFile(filePath);
  if (!loaded.ok) return 1;

  const strict = Boolean(flags.strict);
  const report = verifyExoSafetyPassport(loaded.passport, { strict });
  const sarifJson = JSON.stringify(formatSarif(report, filePath), null, 2);

  const written = emitOutput(sarifJson, flags.out);
  if (written) {
    process.stderr.write(
      `OASIS SARIF 2.1.0 report (${report.verdict}: ${report.passedCount}/${report.totalRules} PASS, ${report.warningCount} WARN, ${report.failedCount} FAIL) written to ${written}\n`
    );
  }

  return report.ok ? 0 : 1;
}

function handleSelftest(flags) {
  const t1Eu = createExamplePassport('TIER_1_SHADOW', 'EU');
  const t2Us = createExamplePassport('TIER_2_ASSAULT', 'US');
  const t3Eu = createExamplePassport('TIER_3_BREACH', 'EU');
  const unsafe = createUnsafeSamplePassport();

  const r1 = verifyExoSafetyPassport(t1Eu, { strict: true });
  const r2 = verifyExoSafetyPassport(t2Us, { strict: true });
  const r3 = verifyExoSafetyPassport(t3Eu, { strict: true });
  const rUnsafe = verifyExoSafetyPassport(unsafe, { strict: false });
  const sarif = formatSarif(rUnsafe, 'sample-unsafe-passport.json');

  const unsafeFailedIds = new Set(
    rUnsafe.findings.filter((f) => f.status === 'FAIL').map((f) => f.ruleId)
  );
  const requiredCatches = ['EXO-002', 'EXO-010', 'EXO-016', 'EXO-019', 'EXO-025', 'EXO-031', 'EXO-036'];
  const allCaught = requiredCatches.every((id) => unsafeFailedIds.has(id));

  const checks = [
    {
      name: 'TIER_1_SHADOW (EU_ITAR_FREE / Syzygy Holdings B.V.) 36/36 PASS',
      passed: r1.ok === true && r1.verdict === 'CERTIFIED_SAFE' && r1.passedCount === 36 && r1.failedCount === 0,
      detail: `${r1.verdict} (${r1.passedCount}/${r1.totalRules})`,
    },
    {
      name: 'TIER_2_ASSAULT (US_FEDERAL_DOD_IC / Syzygy Defense, Inc.) 36/36 PASS',
      passed: r2.ok === true && r2.verdict === 'CERTIFIED_SAFE' && r2.passedCount === 36 && r2.failedCount === 0,
      detail: `${r2.verdict} (${r2.passedCount}/${r2.totalRules})`,
    },
    {
      name: 'TIER_3_BREACH (EU_ITAR_FREE / Syzygy Holdings B.V.) 36/36 PASS',
      passed: r3.ok === true && r3.verdict === 'CERTIFIED_SAFE' && r3.passedCount === 36 && r3.failedCount === 0,
      detail: `${r3.verdict} (${r3.passedCount}/${r3.totalRules})`,
    },
    {
      name: 'Unsafe fixture rejection across all 6 families (EXO-002..EXO-036)',
      passed:
        rUnsafe.ok === false &&
        rUnsafe.verdict === 'REJECTED_UNSAFE_OR_NONCOMPLIANT' &&
        allCaught,
      detail: `${rUnsafe.verdict} (failed=${rUnsafe.failedCount}, caught=[${requiredCatches.filter((id) => unsafeFailedIds.has(id)).join(', ')}])`,
    },
    {
      name: 'OASIS SARIF 2.1.0 schema & 36-rule driver output',
      passed:
        sarif.version === '2.1.0' &&
        Array.isArray(sarif.runs) &&
        sarif.runs[0]?.tool?.driver?.rules?.length === 36 &&
        sarif.runs[0]?.results?.length === rUnsafe.failedCount + rUnsafe.warningCount,
      detail: `version=${sarif.version}, rules=${sarif.runs[0]?.tool?.driver?.rules?.length}, results=${sarif.runs[0]?.results?.length}`,
    },
  ];

  const allPassed = checks.every((c) => c.passed);

  if (flags.json) {
    emitOutput(
      JSON.stringify(
        {
          ok: allPassed,
          package: PACKAGE_NAME,
          version: PACKAGE_VERSION,
          schemaVersion: SCHEMA_VERSION,
          totalRules: EXO_SAFETY_RULES.length,
          checks,
        },
        null,
        2
      ),
      flags.out
    );
  } else {
    const lines = [
      '================================================================================',
      `SYZYGY EXO-SAFETY-AUDIT SELF-TEST (${PACKAGE_NAME} v${PACKAGE_VERSION})`,
      '================================================================================',
      ...checks.map((c) => `  [${c.passed ? 'PASS' : 'FAIL'}] ${c.name} -> ${c.detail}`),
      '--------------------------------------------------------------------------------',
      `RESULT: ${allPassed ? 'ALL SELF-TESTS PASSED (5/5)' : 'SELF-TEST FAILED'}`,
      '================================================================================',
    ];
    emitOutput(lines.join('\n'), flags.out);
  }

  return allPassed ? 0 : 1;
}

function handleExample(positionals, flags) {
  if (positionals.length > 1) {
    process.stderr.write('Error: `example` accepts at most one optional [tier] positional argument.\n');
    return 2;
  }

  const jur = (flags.jurisdiction || 'EU').toUpperCase();
  if (jur !== 'EU' && jur !== 'US') {
    process.stderr.write(`Error: Invalid --jurisdiction "${flags.jurisdiction}". Expected EU or US.\n`);
    return 2;
  }

  if (flags.unsafe) {
    const unsafe = createUnsafeSamplePassport();
    const written = emitOutput(JSON.stringify(unsafe, null, 2), flags.out);
    if (written) {
      process.stderr.write(`Generated unsafe sample safety passport -> ${written}\n`);
    }
    return 0;
  }

  const canonicalTier = normalizeTierArg(positionals[0]);
  if (!canonicalTier) {
    process.stderr.write(
      `Error: Unknown tier "${positionals[0]}". Expected one of: ${VALID_TIERS.join(', ')} (or 1, 2, 3, shadow, assault, breach).\n`
    );
    return 2;
  }

  const passport = createExamplePassport(canonicalTier, jur);
  const written = emitOutput(JSON.stringify(passport, null, 2), flags.out);
  if (written) {
    process.stderr.write(`Generated valid ${canonicalTier} (${jur}) safety passport -> ${written}\n`);
  }
  return 0;
}

function handleRules(flags) {
  const family = flags.family ? String(flags.family).toUpperCase() : undefined;
  if (family && !RULE_FAMILIES.includes(family)) {
    process.stderr.write(
      `Error: Unknown --family "${flags.family}". Expected one of: ${RULE_FAMILIES.join(', ')}\n`
    );
    return 2;
  }
  const rules = listRulesByFamily(family);
  if (flags.json) {
    emitOutput(JSON.stringify({ totalRules: rules.length, rules }, null, 2), flags.out);
    return 0;
  }

  const lines = [
    `${PACKAGE_NAME} v${PACKAGE_VERSION} — Open-Physics Human-Safety Rules (${rules.length})`,
    '--------------------------------------------------------------------------------',
  ];
  for (const r of rules) {
    lines.push(`${r.id} [${r.severity.padEnd(8)}] (${r.family}) ${r.title}`);
    lines.push(`       Standard Basis: ${r.standardBasis}`);
  }
  emitOutput(lines.join('\n'), flags.out);
  return 0;
}

function main() {
  const rawArgs = process.argv.slice(2);

  if (
    rawArgs.length === 0 ||
    rawArgs[0] === '--help' ||
    rawArgs[0] === '-h' ||
    rawArgs[0] === 'help'
  ) {
    process.stdout.write(HELP_TEXT);
    return 0;
  }

  if (
    rawArgs.length === 1 &&
    (rawArgs[0] === 'version' || rawArgs[0] === '--version' || rawArgs[0] === '-V')
  ) {
    process.stdout.write(`${PACKAGE_NAME} v${PACKAGE_VERSION}\n`);
    return 0;
  }

  const command = rawArgs[0];
  const parsed = parseArgs(rawArgs.slice(1));
  if (parsed.error) {
    process.stderr.write(`Error: ${parsed.error}\nRun \`syzygy-exo-safety-audit --help\` for usage.\n`);
    return 2;
  }

  const { flags, positionals } = parsed;
  if (flags.help) {
    process.stdout.write(HELP_TEXT);
    return 0;
  }
  if (flags.version) {
    process.stdout.write(`${PACKAGE_NAME} v${PACKAGE_VERSION}\n`);
    return 0;
  }

  switch (command) {
    case 'verify':
      return handleVerify(positionals, flags);
    case 'sarif':
      return handleSarif(positionals, flags);
    case 'selftest':
      return handleSelftest(flags);
    case 'rules':
      return handleRules(flags);
    case 'example':
      return handleExample(positionals, flags);
    case 'version':
      process.stdout.write(`${PACKAGE_NAME} v${PACKAGE_VERSION}\n`);
      return 0;
    default:
      process.stderr.write(
        `Error: Unknown command "${command}". Run \`syzygy-exo-safety-audit --help\` for usage.\n`
      );
      return 2;
  }
}

process.exitCode = main();
