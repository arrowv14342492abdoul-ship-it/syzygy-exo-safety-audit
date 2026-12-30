/**
 * @fileoverview 36 deterministic open-physics human-safety validation rules (EXO-001 through EXO-036)
 * across 6 open published human-safety & cryptographic governance families for
 * @syzygy-pqc/exo-safety-audit v1.1.0.
 *
 * Strictly open published human-safety standards only — zero ITAR/classified weapons data,
 * zero internal commercial pricing or unit-cost data.
 * Runtime dependencies: ONLY `@noble/post-quantum` (^0.8.0) + Node.js (>= 22) built-ins.
 *
 * Copyright 2026 Syzygy Holdings B.V. (Standalone EU Entity) & Syzygy Defense, Inc. (Standalone US Entity).
 * Licensed under the Apache License, Version 2.0.
 */

export const PACKAGE_NAME = '@syzygy-pqc/exo-safety-audit';
export const PACKAGE_VERSION = '1.1.0';
export const PACKAGE_AUTHOR =
  'Syzygy Holdings B.V. (Standalone EU Entity) & Syzygy Defense, Inc. (Standalone US Entity)';
export const REPO_URL =
  'https://github.com/arrowv14342492abdoul-ship-it/syzygy-exo-safety-audit';

export const SCHEMA_VERSION = 'syzygy.praetorian.safety-passport.v1';
export const DUAL_HASH_DOMAIN_SEPARATOR = 'SYZYGY-EXO-SAFETY-AUDIT-V1:DUAL-DIGEST';

export const ML_DSA_87_PUBLIC_KEY_BYTES = 2592;
export const ML_DSA_87_SIGNATURE_BYTES = 4627;
export const SLH_DSA_256S_PUBLIC_KEY_BYTES = 64;
export const SLH_DSA_256S_SIGNATURE_BYTES = 29792;

export const USAARL_KNOX_BOX_RECOMMENDED_MOMENT_KG_CM = 29.8;
export const USAARL_KNOX_BOX_HARD_CEILING_KG_CM = 38.0;
export const ISO_13482_MAX_EMERGENCY_STOP_MS = 150.0;
export const ISO_TS_15066_MAX_PINCH_FORCE_N = 140.0;

export const VALID_TIERS = Object.freeze([
  'TIER_1_SHADOW',
  'TIER_2_ASSAULT',
  'TIER_3_BREACH',
]);

export const VALID_CONTRACTING_ENTITIES = Object.freeze([
  'Syzygy Holdings B.V.',
  'Syzygy Defense, Inc.',
]);

export const VALID_JURISDICTION_MODES = Object.freeze([
  'EU_ITAR_FREE',
  'US_FEDERAL_DOD_IC',
]);

/**
 * Six canonical open-physics human-safety audit families (6 deterministic rules per family = 36 total).
 */
export const RULE_FAMILIES = Object.freeze([
  'USAARL_HELMET_CERVICAL',
  'BALLISTICS_PRIMARY_BLAST_TBI',
  'BIOMECHANICS_QDD_ENERGY',
  'THERMAL_PHYSIOLOGY_IR_STEALTH',
  'PASSIVE_RF_WAVEGUIDE_NEUROHUD',
  'DUAL_PQC_ZEROIZE_GOVERNANCE',
]);

/**
 * Human-readable metadata for each open-physics audit family.
 */
export const RULE_FAMILY_METADATA = Object.freeze({
  USAARL_HELMET_CERVICAL: {
    id: 'USAARL_HELMET_CERVICAL',
    label: 'USAARL 95-19 / 96-04 Knox-Box Helmet Cervical Safety & Schema',
    ruleRange: 'EXO-001..EXO-006',
  },
  BALLISTICS_PRIMARY_BLAST_TBI: {
    id: 'BALLISTICS_PRIMARY_BLAST_TBI',
    label: 'Ballistics & Primary Blast TBI Attenuation',
    ruleRange: 'EXO-007..EXO-012',
  },
  BIOMECHANICS_QDD_ENERGY: {
    id: 'BIOMECHANICS_QDD_ENERGY',
    label: 'Biomechanics, ISO 10218-1/2:2025 / ISO 13482 Safety & QDD Energy',
    ruleRange: 'EXO-013..EXO-018',
  },
  THERMAL_PHYSIOLOGY_IR_STEALTH: {
    id: 'THERMAL_PHYSIOLOGY_IR_STEALTH',
    label: 'Natick Thermal Physiology & Acoustic/IR Stealth',
    ruleRange: 'EXO-019..EXO-024',
  },
  PASSIVE_RF_WAVEGUIDE_NEUROHUD: {
    id: 'PASSIVE_RF_WAVEGUIDE_NEUROHUD',
    label: 'Passive RF-Vision, SiC Waveguide & Neuro-HUD',
    ruleRange: 'EXO-025..EXO-030',
  },
  DUAL_PQC_ZEROIZE_GOVERNANCE: {
    id: 'DUAL_PQC_ZEROIZE_GOVERNANCE',
    label: 'Real Dual-PQC v2 Verification, Zeroization & Standalone Governance',
    ruleRange: 'EXO-031..EXO-036',
  },
});

/**
 * Complete catalog of 36 deterministic human-safety validation rules (EXO-001..EXO-036).
 */
export const EXO_SAFETY_RULES = Object.freeze([
  // =========================================================================
  // Family 1: USAARL_HELMET_CERVICAL (EXO-001..EXO-006)
  // =========================================================================
  Object.freeze({
    id: 'EXO-001',
    family: 'USAARL_HELMET_CERVICAL',
    title: 'Canonical Safety Passport Schema Version, ID & UTC Timestamp',
    severity: 'CRITICAL',
    standardBasis: 'syzygy.praetorian.safety-passport.v1 / ISO 8601 UTC',
    description:
      'Verifies schemaVersion equals "syzygy.praetorian.safety-passport.v1", passportId is non-empty, generatedAtUtc is a valid ISO-8601 timestamp, tier is one of TIER_1_SHADOW/TIER_2_ASSAULT/TIER_3_BREACH, and jurisdictionMode is EU_ITAR_FREE or US_FEDERAL_DOD_IC.',
    remediation:
      'Populate schemaVersion="syzygy.praetorian.safety-passport.v1", a unique non-empty passportId, valid ISO-8601 generatedAtUtc, valid tier, and valid jurisdictionMode.',
    tags: ['schema', 'iso-8601', 'safety-passport'],
  }),
  Object.freeze({
    id: 'EXO-002',
    family: 'USAARL_HELMET_CERVICAL',
    title: 'Head-Supported Mass Ceiling (<= 2.50 kg)',
    severity: 'CRITICAL',
    standardBasis: 'USAARL Report 95-19 / 96-04 Knox-Box HSM Ceiling (context: USAARL-TECH-FR-2025-30)',
    description:
      'Verifies helmet.headSupportedMassKg is strictly positive and <= 2.50 kg to prevent acute and cumulative cervical spine loading injury.',
    remediation:
      'Reduce helmet shell, visor, optic, and counter-weight head-supported mass to <= 2.50 kg or offload power/compute to a spine-mounted pack.',
    tags: ['usaarl-95-19', 'usaarl-96-04', 'cervical-spine', 'head-supported-mass'],
  }),
  Object.freeze({
    id: 'EXO-003',
    family: 'USAARL_HELMET_CERVICAL',
    title: 'Helmet Center-of-Gravity Tragion Envelope (-2.0 to +9.5 cm)',
    severity: 'HIGH',
    standardBasis: 'USAARL 95-19 / 96-04 Tragion Center-of-Gravity (CG) Knox-Box Envelope',
    description:
      'Verifies helmet.cgOffsetCm lies within [-2.0, 9.5] cm relative to the anatomical tragion reference frame to prevent hazardous pitch torque during rapid head movement.',
    remediation:
      'Re-balance optical waveguides, sensors, and rear retention counterweight so helmet.cgOffsetCm stays within -2.0 cm to +9.5 cm.',
    tags: ['usaarl-95-19', 'knox-box', 'cg-offset', 'ergonomics'],
  }),
  Object.freeze({
    id: 'EXO-004',
    family: 'USAARL_HELMET_CERVICAL',
    title: 'Static Neck Moment Physics Cross-Check & C7/T1 Ceiling (<= 29.8 kg·cm rec / <= 38.0 hard)',
    severity: 'CRITICAL',
    standardBasis: 'USAARL 95-19 / 96-04 Knox-Box C7/T1 Static Torque Limit (M_neck >= m_head * |d_cg|)',
    description:
      'Enforces physical static torque lower bound staticNeckMomentKgCm >= headSupportedMassKg * |cgOffsetCm| (rejecting physically impossible under-reported neck moments), warns above the 29.8 kg·cm USAARL C7/T1 recommended limit, and fails above 38.0 kg·cm.',
    remediation:
      'Compute staticNeckMomentKgCm consistently with headSupportedMassKg * |cgOffsetCm| plus anatomical head CG lever arm, and reduce mass or CG offset to <= 29.8 kg·cm (never exceeding 38.0 kg·cm).',
    tags: ['usaarl-95-19', 'usaarl-96-04', 'knox-box', 'neck-torque', 'physics-cross-check'],
  }),
  Object.freeze({
    id: 'EXO-005',
    family: 'USAARL_HELMET_CERVICAL',
    title: 'Blunt Impact Peak Acceleration (< 150 G)',
    severity: 'CRITICAL',
    standardBasis: 'US Army ACH CO/PD 05-04:2007 Blunt Impact Acceleration Limit (< 150 G at 10 ft/s)',
    description:
      'Verifies helmet.bluntImpactPeakG is strictly positive and strictly < 150 G across all required impact velocities and ambient temperatures.',
    remediation:
      'Upgrade energy-absorbing liner pads (e.g., multi-density viscoelastic/lattice foam) so peak headform acceleration stays strictly below 150 G.',
    tags: ['ach-co-pd-05-04', 'blunt-impact', 'concussion-prevention'],
  }),
  Object.freeze({
    id: 'EXO-006',
    family: 'USAARL_HELMET_CERVICAL',
    title: 'Structural Ballistic Helmet Shell Thickness (4.0–14.0 mm) & Helmet Standard Hygiene',
    severity: 'HIGH',
    standardBasis: 'NIJ 0106.01 / VPAM HVN 2009 / ACH CO/PD 05-04 Helmet Shell Standards',
    description:
      'Verifies helmet.shellThicknessMm lies within [4.0, 14.0] mm, checks presence of helmet.ballisticStandard, and flags misapplication of torso-only NIJ 0101.07 ratings to helmets.',
    remediation:
      'Ensure structural ballistic helmet shell thickness is within 4.0 to 14.0 mm and cite helmet-applicable standards (NIJ 0106.01, VPAM HVN 2009, ACH CO/PD 05-04) — never torso-only NIJ 0101.07.',
    tags: ['helmet-shell', 'nij-0106-01', 'vpam-hvn-2009', 'structural-integrity'],
  }),

  // =========================================================================
  // Family 2: BALLISTICS_PRIMARY_BLAST_TBI (EXO-007..EXO-012)
  // =========================================================================
  Object.freeze({
    id: 'EXO-007',
    family: 'BALLISTICS_PRIMARY_BLAST_TBI',
    title: 'Primary Blast Intracranial Overpressure Attenuation (>= 45.0%)',
    severity: 'CRITICAL',
    standardBasis: 'Open Shock-Tube Primary Blast TBI Overpressure Attenuation Benchmark',
    description:
      'Verifies helmet.blastIcpAttenuationPct is >= 45.0% (and <= 100%) to mitigate primary blast wave transmission into intracranial cerebrospinal fluid.',
    remediation:
      'Incorporate acoustic impedance-mismatched blast-mitigating suspension liners and closed-cell decoupling layers achieving >= 45.0% ICP attenuation.',
    tags: ['blast-tbi', 'icp-attenuation', 'neuroprotection'],
  }),
  Object.freeze({
    id: 'EXO-008',
    family: 'BALLISTICS_PRIMARY_BLAST_TBI',
    title: 'Zero Shock-Tube Under-Wash Amplification (Ratio <= 0.75)',
    severity: 'CRITICAL',
    standardBasis: 'Published Helmet Shell Geometry Under-Wash Wave Reflection Limit',
    description:
      'Verifies helmet.underWashAmplificationRatio is >= 0 and <= 0.75, preventing reflected shock-wave focusing between the helmet shell and skull.',
    remediation:
      'Tune pad stand-off clearance, edge geometry, and perimeter blast seals so shock-tube under-wash ratio remains <= 0.75.',
    tags: ['blast-tbi', 'under-wash', 'shock-tube'],
  }),
  Object.freeze({
    id: 'EXO-009',
    family: 'BALLISTICS_PRIMARY_BLAST_TBI',
    title: 'NIJ 0101.07 Torso Body Armor Backface Deformation (<= 44.0 mm)',
    severity: 'CRITICAL',
    standardBasis: 'NIJ Standard 0101.07 / 0123.00 Torso Body Armor (BFD <= 44 mm)',
    description:
      'Verifies torso armor.nijBfdMm is >= 0 and <= 44.0 mm in Roma Plastilina No. 1 backing clay per NIJ 0101.07, and checks presence of armor.ballisticRating.',
    remediation:
      'Increase trauma-mitigation backer stiffness/damping or strike-face ceramic/UHMWPE areal density so NIJ 0101.07 BFD is <= 44.0 mm and declare armor.ballisticRating.',
    tags: ['nij-0101-07', 'backface-deformation', 'blunt-trauma'],
  }),
  Object.freeze({
    id: 'EXO-010',
    family: 'BALLISTICS_PRIMARY_BLAST_TBI',
    title: 'European VPAM Strict Backface Deformation (<= 25.0 mm)',
    severity: 'CRITICAL',
    standardBasis: 'VPAM APR 2006 / BSW 2006 Strict <= 25 mm Backface Signature Ceiling',
    description:
      'Verifies armor.vpamBfdMm is >= 0 and <= 25.0 mm to satisfy strict European VPAM behind-armor blunt trauma protection ceilings.',
    remediation:
      'Integrate non-Newtonian trauma attenuation pads behind hard plates to hold VPAM backface signature <= 25.0 mm.',
    tags: ['vpam', 'backface-deformation', 'european-armor-safety'],
  }),
  Object.freeze({
    id: 'EXO-011',
    family: 'BALLISTICS_PRIMARY_BLAST_TBI',
    title: 'Multi-Hit Ceramic Strike-Face Containment (>= 3 Shots)',
    severity: 'HIGH',
    standardBasis: 'NIJ 0101.07 / VPAM Multi-Hit Structural Containment Standard',
    description:
      'Verifies armor.multiHitShots is an integer >= 3 confirming segmented or fiber-confined ceramic strike-face integrity across repeated impacts.',
    remediation:
      'Use hexagonal/segmented ceramic tile arrays with crack-arresting polymer confinement verified to >= 3 multi-hit stops.',
    tags: ['multi-hit', 'ceramic-armor', 'ballistics'],
  }),
  Object.freeze({
    id: 'EXO-012',
    family: 'BALLISTICS_PRIMARY_BLAST_TBI',
    title: 'STANAG 2920 17-gr FSP STF/Auxetic Joint V50 (>= 750 m/s)',
    severity: 'HIGH',
    standardBasis: 'NATO STANAG 2920 (AEP-2920) 1.1 g / 17-grain FSP Fragmentation V50',
    description:
      'Verifies armor.stfJointV50Ms is >= 750 m/s for articulated shear-thickening-fluid (STF) or auxetic soft joint protection zones.',
    remediation:
      'Reinforce articulated shoulder, elbow, hip, and knee soft-armor panels with STF-impregnated aramid/UHMWPE plies meeting V50 >= 750 m/s.',
    tags: ['stanag-2920', 'v50', 'stf-auxetic-joints'],
  }),

  // =========================================================================
  // Family 3: BIOMECHANICS_QDD_ENERGY (EXO-013..EXO-018)
  // =========================================================================
  Object.freeze({
    id: 'EXO-013',
    family: 'BIOMECHANICS_QDD_ENERGY',
    title: 'Passive Ti-PEEK Spinal Load Bypass (>= 40.0%)',
    severity: 'HIGH',
    standardBasis: 'Occupational Exoskeleton Ergonomics (ASTM F48 / Spinal Unloading)',
    description:
      'Verifies biomechanics.passiveLoadBypassPct is >= 40.0% (and <= 100%) so torso/pack load bypasses the lumbar spine to the pelvis and ground even without electrical power.',
    remediation:
      'Calibrate passive Ti-PEEK structural load paths and hip-belt load transfer geometry to bypass >= 40.0% of carried load off the lumbar spine.',
    tags: ['astm-f48', 'spinal-unloading', 'passive-bypass'],
  }),
  Object.freeze({
    id: 'EXO-014',
    family: 'BIOMECHANICS_QDD_ENERGY',
    title: 'QDD Backdrivable Limp-Home (<= 0.45 N·m), ISO 10218-1/2:2025 / ISO 13482 E-Stop & Pinch-Force Physics',
    severity: 'CRITICAL',
    standardBasis: 'ISO 13482 / ISO 10218-1/2:2025 / ISO/TS 15066 Wearable Robotics Stop-Time & Contact Safety',
    description:
      'Verifies qddUnpoweredBackdriveNm <= 0.45 N·m, emergencyStopTimeMs in (0, 150] ms, maxPinchForceN in (0, 140] N, and physical angular deceleration consistency t_stop >= (I * omega / tau_brake) * 1000 ms when inertial braking parameters are declared.',
    remediation:
      'Keep QDD unpowered drag <= 0.45 N·m, certify emergency stop <= 150 ms consistent with rotational inertia I*omega/tau_brake, and cap pinch/crush force <= 140 N per ISO 13482 & ISO/TS 15066.',
    tags: ['qdd', 'iso-13482', 'iso-10218', 'iso-ts-15066', 'emergency-stop', 'physics-cross-check'],
  }),
  Object.freeze({
    id: 'EXO-015',
    family: 'BIOMECHANICS_QDD_ENERGY',
    title: 'Verified Net Metabolic Cost Reduction (>= 20.0%)',
    severity: 'MEDIUM',
    standardBasis: 'Open Indirect Calorimetry Locomotion Metabolic Reduction Benchmark',
    description:
      'Verifies biomechanics.netMetabolicReductionPct is >= 20.0% (and <= 100%) confirming net oxygen-consumption savings inclusive of exosuit mass penalty.',
    remediation:
      'Optimize gait-phase assist torque timing and reduce distal limb inertia so measured net metabolic reduction reaches >= 20.0%.',
    tags: ['metabolic-cost', 'biomechanics', 'ergonomics'],
  }),
  Object.freeze({
    id: 'EXO-016',
    family: 'BIOMECHANICS_QDD_ENERGY',
    title: 'Zero Rare-Earth Element (REE) Actuator Magnet Mass (=== 0 g)',
    severity: 'HIGH',
    standardBasis: 'Sovereign Zero-REE Iron-Nitride / Ferrite Supply-Chain Resilience',
    description:
      'Verifies biomechanics.rareEarthMagnetGrams === 0 to ensure zero neodymium/dysprosium supply-chain dependency across all suit actuators.',
    remediation:
      'Replace rare-earth permanent magnet rotors with zero-REE alpha-double-prime iron-nitride (Fe16N2) or switched-reluctance actuator topologies.',
    tags: ['zero-ree', 'supply-sovereignty', 'actuators'],
  }),
  Object.freeze({
    id: 'EXO-017',
    family: 'BIOMECHANICS_QDD_ENERGY',
    title: 'Solid-State Energy Density (>= 350 Wh/kg) & Thermal Barrier Certified',
    severity: 'CRITICAL',
    standardBasis: 'UN 38.3 / IEC 62133 / MIL-PRF-32383 Wearable Battery Thermal Runaway Safety',
    description:
      'Verifies biomechanics.batteryWhPerKg >= 350 AND biomechanics.batteryThermalBarrierCertified === true to guarantee wearable pack energy density with certified propagation-resistant thermal runaway barriers.',
    remediation:
      'Deploy >= 350 Wh/kg solid-state or semi-solid-state cells enclosed in certified aerogel/ceramic flame-arresting thermal runaway barriers.',
    tags: ['battery-safety', 'thermal-barrier', 'energy-density'],
  }),
  Object.freeze({
    id: 'EXO-018',
    family: 'BIOMECHANICS_QDD_ENERGY',
    title: 'Tier-Scaled CQB Mission Endurance (>= 6.0 h Tier 1 / >= 8.0 h Tier 2–3)',
    severity: 'HIGH',
    standardBasis: 'Tiered Tactical Mobility Endurance Safety Envelope',
    description:
      'Verifies biomechanics.cqbEnduranceHours meets or exceeds 6.0 hours for TIER_1_SHADOW and 8.0 hours for TIER_2_ASSAULT and TIER_3_BREACH.',
    remediation:
      'Increase pack capacity or regenerative gait harvesting to sustain >= 6.0 h (TIER_1_SHADOW) or >= 8.0 h (TIER_2_ASSAULT / TIER_3_BREACH).',
    tags: ['endurance', 'tier-scaled', 'power-budget'],
  }),

  // =========================================================================
  // Family 4: THERMAL_PHYSIOLOGY_IR_STEALTH (EXO-019..EXO-024)
  // =========================================================================
  Object.freeze({
    id: 'EXO-019',
    family: 'THERMAL_PHYSIOLOGY_IR_STEALTH',
    title: 'Natick Peak Core Body Temperature Ceiling (< 38.6 °C)',
    severity: 'CRITICAL',
    standardBasis: 'USARIEM / Natick Uncompensable Heat-Strain Core Temp Limit (< 38.6 °C)',
    description:
      'Verifies thermalStealth.peakCoreTempC lies within [35.0, 38.6) °C (strictly < 38.6 °C) to prevent exertional heat illness and cognitive collapse.',
    remediation:
      'Increase liquid-cooling micro-channel heat extraction or phase-change thermal buffering so operator core temperature stays strictly < 38.6 °C.',
    tags: ['natick', 'usariem', 'heat-strain', 'core-temperature'],
  }),
  Object.freeze({
    id: 'EXO-020',
    family: 'THERMAL_PHYSIOLOGY_IR_STEALTH',
    title: 'Latent PCM Thermal-Blackout Buffer (>= 30 min)',
    severity: 'HIGH',
    standardBasis: 'Phase-Change Material (PCM) Zero-Exhaust Thermal Capacitance Standard',
    description:
      'Verifies thermalStealth.pcmBlackoutMinutes >= 30 minutes of silent, zero-plume latent heat absorption during close-quarters thermal blackout.',
    remediation:
      'Size bio-compatible paraffin/salt-hydrate PCM latent heat sink cartridges to sustain at least 30 minutes of closed-loop blackout absorption.',
    tags: ['pcm', 'thermal-blackout', 'heat-sink'],
  }),
  Object.freeze({
    id: 'EXO-021',
    family: 'THERMAL_PHYSIOLOGY_IR_STEALTH',
    title: 'Tier-Scaled Heat Extraction Capacity (>= 120 W Tier 1 / >= 240 W Tier 2–3)',
    severity: 'CRITICAL',
    standardBasis: 'USARIEM / Natick Personal Cooling System Heat-Removal Benchmark',
    description:
      'Verifies thermalStealth.heatExtractionWatts >= 120 W for TIER_1_SHADOW and >= 240 W for TIER_2_ASSAULT and TIER_3_BREACH.',
    remediation:
      'Upgrade closed-loop micro-capillary cooling vest flow rate and heat exchanger conductance to achieve >= 120 W (Tier 1) or >= 240 W (Tier 2–3).',
    tags: ['natick', 'heat-extraction', 'personal-cooling'],
  }),
  Object.freeze({
    id: 'EXO-022',
    family: 'THERMAL_PHYSIOLOGY_IR_STEALTH',
    title: 'VO2 LWIR (8–14 µm) Dynamic Emissivity Reduction (<= -0.45)',
    severity: 'HIGH',
    standardBasis: 'Vanadium Dioxide (VO2) Thermochromic LWIR Emissivity Modulation',
    description:
      'Verifies thermalStealth.vo2LwIRDeltaEmissivity is within [-1.0, -0.45], ensuring genuine LWIR surface emissivity reduction without physical impossibility.',
    remediation:
      'Tune VO2 metamaterial surface layer stack so 8–14 µm emissivity delta achieves <= -0.45 across operating ambient temperatures.',
    tags: ['vo2', 'lwir', 'emissivity', 'thermal-management'],
  }),
  Object.freeze({
    id: 'EXO-023',
    family: 'THERMAL_PHYSIOLOGY_IR_STEALTH',
    title: 'Actuator Acoustic Noise Floor (<= 28.0 dBA)',
    severity: 'MEDIUM',
    standardBasis: 'Occupational Hearing Conservation & CQB Low-Noise Acoustic Limit (<= 28 dBA)',
    description:
      'Verifies thermalStealth.actuatorAcousticDba is >= 0 and <= 28.0 dBA at 1 m to protect operator situational hearing and auditory stealth.',
    remediation:
      'Use helical/herringbone polymer-composite gears, sinusoidal field-oriented control (FOC), and elastomeric motor mounts to keep acoustic output <= 28.0 dBA.',
    tags: ['acoustics', 'hearing-safety', 'low-noise'],
  }),
  Object.freeze({
    id: 'EXO-024',
    family: 'THERMAL_PHYSIOLOGY_IR_STEALTH',
    title: 'Zero Active External Thermal Plume in CQB Blackout (=== 0 W)',
    severity: 'HIGH',
    standardBasis: 'Closed-Loop Zero-Exhaust Thermal Blackout Containment',
    description:
      'Verifies thermalStealth.blackoutExternalPlumeWatts === 0 so no hot exhaust air or convective plume vents externally during closed-loop thermal blackout mode.',
    remediation:
      'Route all thermal dissipation strictly into internal latent PCM reservoirs during blackout mode with active radiator vents sealed (0 W external plume).',
    tags: ['thermal-blackout', 'zero-plume', 'closed-loop'],
  }),

  // =========================================================================
  // Family 5: PASSIVE_RF_WAVEGUIDE_NEUROHUD (EXO-025..EXO-030)
  // =========================================================================
  Object.freeze({
    id: 'EXO-025',
    family: 'PASSIVE_RF_WAVEGUIDE_NEUROHUD',
    title: 'Zero Active RF-Vision Emission (=== 0.000 mW)',
    severity: 'CRITICAL',
    standardBasis: 'ICNIRP RF Exposure Avoidance & Strictly Passive Receive-Only Sensing',
    description:
      'Verifies sensorsAndCognition.passiveRfVisionEmissionMw === 0 confirming zero active RF transmission from passive ambient-RF situational-awareness receivers.',
    remediation:
      'Enforce hardware receive-only front-ends with zero active RF transmit stages (0.000 mW emission).',
    tags: ['passive-rf', 'zero-emission', 'rf-safety'],
  }),
  Object.freeze({
    id: 'EXO-026',
    family: 'PASSIVE_RF_WAVEGUIDE_NEUROHUD',
    title: 'SiC Optical Waveguide See-Through Transmittance (>= 80%)',
    severity: 'HIGH',
    standardBasis: 'ANSI Z87.1 / MIL-PRF-32432A Optical Clarity & Unobstructed Natural Vision',
    description:
      'Verifies sensorsAndCognition.sicWaveguideTransmittancePct is >= 80% (and <= 100%) so natural direct-view vision remains safe and clear even if HUD power fails.',
    remediation:
      'Use high-index Silicon Carbide (SiC) diffractive waveguides with broadband anti-reflective coatings achieving >= 80% photopic transmittance.',
    tags: ['sic-waveguide', 'optical-safety', 'see-through'],
  }),
  Object.freeze({
    id: 'EXO-027',
    family: 'PASSIVE_RF_WAVEGUIDE_NEUROHUD',
    title: 'Zero Exterior Eye-Glow Light Leakage (=== 0 nits)',
    severity: 'HIGH',
    standardBasis: 'Zero Forward Optical Leakage Waveguide Containment',
    description:
      'Verifies sensorsAndCognition.exteriorEyeGlowNits === 0 confirming full directional out-coupling toward the eye-box with zero forward external glow.',
    remediation:
      'Apply directional polarization shutters and external light-blocking optical coatings to maintain 0.0 nits forward eye-glow.',
    tags: ['waveguide', 'zero-eye-glow', 'optical-containment'],
  }),
  Object.freeze({
    id: 'EXO-028',
    family: 'PASSIVE_RF_WAVEGUIDE_NEUROHUD',
    title: '360° MEMS Acoustic Array Triangulation Latency (<= 15.0 ms)',
    severity: 'HIGH',
    standardBasis: 'Real-Time Spatial Acoustic Hazard Cueing Latency Bound (<= 15 ms)',
    description:
      'Verifies sensorsAndCognition.memsAcousticLatencyMs is >= 0 and <= 15.0 ms for rapid 360-degree hazardous acoustic source localization.',
    remediation:
      'Process helmet MEMS microphone beamforming on deterministic hardware DSP/FPGA pipelines to hold end-to-end latency <= 15.0 ms.',
    tags: ['mems-acoustic', 'low-latency', 'situational-awareness'],
  }),
  Object.freeze({
    id: 'EXO-029',
    family: 'PASSIVE_RF_WAVEGUIDE_NEUROHUD',
    title: 'Cognitive-Load Neuro-HUD Auto-Declutter Band (65–85%)',
    severity: 'MEDIUM',
    standardBasis: 'Human Factors Cognitive-Overload Mitigation (ISO 10075 / Zen-HUD Trigger)',
    description:
      'Verifies sensorsAndCognition.neuroHudAutoDeclutterThresholdPct lies within [65, 85]% so non-essential overlays automatically clear before tunnel-vision overload without premature blackout.',
    remediation:
      'Calibrate biometric/EEG cognitive-load Zen-HUD auto-declutter hysteresis trigger within the 65% to 85% human-factors band.',
    tags: ['human-factors', 'neuro-hud', 'cognitive-load'],
  }),
  Object.freeze({
    id: 'EXO-030',
    family: 'PASSIVE_RF_WAVEGUIDE_NEUROHUD',
    title: 'Auto-Tourniquet Alert (<= 3.0 s) & Indoor Quantum-SLAM CEP (<= 0.60 m)',
    severity: 'CRITICAL',
    standardBasis: 'TCCC Hemorrhage Telemetry Alert Latency & GPS-Denied Rescue Localization',
    description:
      'Verifies sensorsAndCognition.autoTourniquetAlertSec <= 3.0 s (and >= 0) AND sensorsAndCognition.quantumNavIndoorSlamCepM <= 0.60 m (and >= 0) for rapid casualty rescue and trauma response.',
    remediation:
      'Ensure arterial pressure/bleed sensors dispatch emergency alerts within <= 3.0 s and calibrate indoor inertial/quantum-SLAM localization to <= 0.60 m CEP.',
    tags: ['tccc', 'casualty-rescue', 'indoor-slam', 'human-safety'],
  }),

  // =========================================================================
  // Family 6: DUAL_PQC_ZEROIZE_GOVERNANCE (EXO-031..EXO-036)
  // =========================================================================
  Object.freeze({
    id: 'EXO-031',
    family: 'DUAL_PQC_ZEROIZE_GOVERNANCE',
    title: 'Hardware Cryo/Tamper Key Zeroization Latency (<= 18.4 µs)',
    severity: 'CRITICAL',
    standardBasis: 'FIPS 140-3 Level 4 Active Mesh & Crowbar Shunt Zeroization (<= 18.4 µs)',
    description:
      'Verifies securityAndPqc.tamperZeroizeMicroseconds is > 0 and <= 18.4 µs to guarantee instantaneous volatile key zeroization upon physical or cryogenic tamper.',
    remediation:
      'Use analog crowbar shunt discharge across volatile SRAM PUF key registers verified by oscilloscope capture at <= 18.4 µs.',
    tags: ['fips-140-3', 'zeroization', 'tamper-response'],
  }),
  Object.freeze({
    id: 'EXO-032',
    family: 'DUAL_PQC_ZEROIZE_GOVERNANCE',
    title: 'CHERI Hardware Memory-Safe Edge Compute Puck (=== true)',
    severity: 'CRITICAL',
    standardBasis: 'Capability Hardware Enhanced RISC Instructions (CHERI) Spatial Memory Safety',
    description:
      'Verifies securityAndPqc.cheriMemorySafeCompute === true confirming hardware capability bounds enforcement across safety-critical helmet/exosuit firmware.',
    remediation:
      'Execute safety-critical control loops and sensor fusion strictly on CHERI hardware capability-enforced compute silicon.',
    tags: ['cheri', 'memory-safety', 'safety-critical-compute'],
  }),
  Object.freeze({
    id: 'EXO-033',
    family: 'DUAL_PQC_ZEROIZE_GOVERNANCE',
    title: 'Dual-Hash v2 Cryptographic Digest Equality (SHA-512 & SHA3-512)',
    severity: 'CRITICAL',
    standardBasis: 'NIST FIPS 180-4 (SHA-512) & NIST FIPS 202 (SHA3-512) Dual-Family Integrity',
    description:
      'Recomputes canonical SHA-512 and SHA3-512 digests over the passport payload and enforces constant-time equality against securityAndPqc.dualHashSha512 and dualHashSha3_512 (rejecting forged or stale hex strings).',
    remediation:
      'Compute exact canonical SHA-512 and SHA3-512 digests over the passport via computeDualDigest() before Dual-PQC signing.',
    tags: ['sha-512', 'sha3-512', 'fips-180-4', 'fips-202', 'dual-hash'],
  }),
  Object.freeze({
    id: 'EXO-034',
    family: 'DUAL_PQC_ZEROIZE_GOVERNANCE',
    title: 'Real Dual-PQC Key & Signature Artifact Sizes (ML-DSA-87 4,627 B & SLH-DSA-SHAKE-256s 29,792 B)',
    severity: 'CRITICAL',
    standardBasis: 'NIST FIPS 204 (ML-DSA-87) & NIST FIPS 205 (SLH-DSA-SHAKE-256s) Category 5',
    description:
      'Verifies presence and exact NIST Category 5 decoded byte lengths of actual cryptographic public keys (2,592 B / 64 B) and signatures (4,627 B / 29,792 B) alongside declared byte counts.',
    remediation:
      'Co-sign safety passports with real FIPS 204 ML-DSA-87 (2,592 B pk / 4,627 B sig) and FIPS 205 SLH-DSA-SHAKE-256s (64 B pk / 29,792 B sig) artifacts via signExoSafetyPassport().',
    tags: ['fips-204', 'fips-205', 'ml-dsa-87', 'slh-dsa-256s', 'cnsa-2.0'],
  }),
  Object.freeze({
    id: 'EXO-035',
    family: 'DUAL_PQC_ZEROIZE_GOVERNANCE',
    title: 'Live Dual-PQC Cryptographic Signature Verification (ML-DSA-87 + SLH-DSA-SHAKE-256s) & Zero-ITAR Declaration',
    severity: 'CRITICAL',
    standardBasis: 'Live @noble/post-quantum FIPS 204 & FIPS 205 Cryptographic Verification',
    description:
      'Executes real cryptographic verification of BOTH ml_dsa87.verify() and slh_dsa_shake_256s.verify() over the canonical Dual-Hash combiner (with optional trusted public-key pinning) and verifies zeroItarLeakDeclared === true.',
    remediation:
      'Sign the canonical dual-hash combiner using real ML-DSA-87 and SLH-DSA-SHAKE-256s keys, verify with trusted public keys, and attest zeroItarLeakDeclared=true.',
    tags: ['pqc-verified', 'ml-dsa-87', 'slh-dsa-256s', 'open-physics', 'cleanroom'],
  }),
  Object.freeze({
    id: 'EXO-036',
    family: 'DUAL_PQC_ZEROIZE_GOVERNANCE',
    title: 'Standalone Legal Entity & Zero Legacy Hierarchy / Commercial-Cost Leaks',
    severity: 'CRITICAL',
    standardBasis: 'Standalone Corporate Governance (Syzygy Holdings B.V. / Syzygy Defense, Inc.) & Cleanroom Boundary',
    description:
      'Verifies contractingEntity is strictly "Syzygy Holdings B.V." or "Syzygy Defense, Inc.", with zero legacy hierarchy strings and zero internal unit-cost or commercial-margin field leaks anywhere in the serialized document.',
    remediation:
      'Set contractingEntity strictly to "Syzygy Holdings B.V." or "Syzygy Defense, Inc." and purge all legacy hierarchy wording and internal commercial pricing/margin fields from the passport.',
    tags: ['governance', 'standalone-entity', 'cleanroom', 'zero-leak'],
  }),
]);

/**
 * Look up a rule definition by its ID (e.g., "EXO-002").
 * @param {string} ruleId
 * @returns {object | undefined}
 */
export function getRuleById(ruleId) {
  return EXO_SAFETY_RULES.find((r) => r.id === ruleId);
}

/**
 * List all rules belonging to a specific audit family (or all 36 if omitted).
 * @param {string} [family]
 * @returns {readonly object[]}
 */
export function listRulesByFamily(family) {
  if (!family) return EXO_SAFETY_RULES;
  return EXO_SAFETY_RULES.filter((r) => r.family === family);
}
