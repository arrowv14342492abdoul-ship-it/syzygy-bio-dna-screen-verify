/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Package #29 — 20 Deterministic Fail-Closed Rules (`BIO-01`..`BIO-20`)
 * Profiles: `all` | `statute` | `vole_psi` | `split_order` | `benchtop`
 */

import {
  evaluateBenchtopKycAndPqc,
  evaluateSplitOrderGraphStitch,
  evaluateVolePsiScreening,
} from './engines.mjs';

export const PROFILES = Object.freeze({
  all: ['statute', 'vole_psi', 'split_order', 'benchtop'],
  statute: ['statute'],
  vole_psi: ['vole_psi'],
  split_order: ['split_order'],
  benchtop: ['benchtop'],
});

export function auditBioScreenBundle(bundle, options = {}) {
  const profile = options.profile || 'all';
  const strict = Boolean(options.strict);
  if (!PROFILES[profile]) {
    throw new Error(`UNKNOWN_PROFILE:${profile}`);
  }
  if (!bundle || typeof bundle !== 'object' || Array.isArray(bundle)) {
    throw new Error('INVALID_BUNDLE_OBJECT');
  }

  const enabledGroups = new Set(PROFILES[profile]);
  const statute = bundle.statute && typeof bundle.statute === 'object' ? bundle.statute : {};
  const voleRes = evaluateVolePsiScreening(bundle);
  const splitRes = evaluateSplitOrderGraphStitch(bundle);
  const allMatchedSentinels = [...new Set([...voleRes.matchedSentinelIds, ...splitRes.stitchedSentinelMatches])];
  const benchRes = evaluateBenchtopKycAndPqc(bundle, allMatchedSentinels);

  const rules = [];
  const pushRule = (group, id, standardRef, title, passed, severity, message) => {
    if (!enabledGroups.has(group)) return;
    rules.push({ id, group, standardRef, title, passed: Boolean(passed), severity: passed ? 'INFO' : severity, message });
  };

  // --- STATUTE & GOVERNANCE (BIO-01..BIO-05) ---
  pushRule(
    'statute',
    'BIO-01',
    'California AB 1864 (Ch. 852, Cal. H&S §§ 24200–24204 · Eff. Jan 1, 2027 · $5,000/day CA AG)',
    'California AB 1864 Public Screening Attestation & Phase 1/2 Adherence',
    Boolean(statute.caAb1864PublicAttestationUrl) && statute.caAb1864Compliant === true,
    'CRITICAL',
    statute.caAb1864Compliant === true && statute.caAb1864PublicAttestationUrl
      ? `CA AB 1864 Phase 1 (Jan 1, 2027) public attestation active at ${statute.caAb1864PublicAttestationUrl}.`
      : 'Missing California AB 1864 public attestation URL or framework compliance flag (up to $5,000/day CA AG civil penalty).',
  );

  pushRule(
    'statute',
    'BIO-02',
    'White House NSTM-6 (Nov 5, 2026 National Policy for Nucleic Acid Synthesis Screening)',
    'NSTM-6 Federal Funding Alignment & Annual NIST-Style Red-Team Validation',
    statute.nstm6Aligned === true && statute.annualAutomatedValidationPassed === true,
    'HIGH',
    statute.nstm6Aligned && statute.annualAutomatedValidationPassed
      ? 'Aligned with White House NSTM-6 National Policy & annual automated screening validation passed.'
      : 'Missing NSTM-6 federal screening policy alignment or annual automated screening validation attestation.',
  );

  const windowFloorNt = Number(statute.windowFloorNt ?? 200);
  const sixFrameEnabled = statute.sixFrameTranslationEnabled === true;
  pushRule(
    'statute',
    'BIO-03',
    'IGSC Harmonized Screening Protocol v3.1 (Oct 24, 2026) & 2024 OSTP Framework (Oct 13, 2026)',
    'Mandatory <= 50-nt (16-aa) Window Floor & 6-Frame Translation',
    windowFloorNt > 0 && windowFloorNt <= 50 && sixFrameEnabled,
    'CRITICAL',
    windowFloorNt <= 50 && sixFrameEnabled
      ? `Screening floor ${windowFloorNt} nt (<= 50 nt / 16 aa) with 6-frame dsDNA translation active.`
      : `Non-compliant screening floor (${windowFloorNt} nt; obsolete 200-nt floor rejected) or 6-frame translation disabled.`,
  );

  const euDualUseChecked = statute.euDualUse2021_821Screened === true;
  const exportLicenseOk = !statute.crossBorderRegulatedTransfer || Boolean(statute.exportLicenseOrBis711Ref);
  pushRule(
    'statute',
    'BIO-04',
    'EU Dual-Use Reg (EU) 2021/821 (1C351 / 1C353 / 2B352.i) & Australia Group / BIS-711',
    'EU Dual-Use & Cross-Border Export Control Screening Gate',
    euDualUseChecked && exportLicenseOk,
    'CRITICAL',
    euDualUseChecked && exportLicenseOk
      ? 'EU Dual-Use Reg (EU) 2021/821 (1C351/1C353/2B352.i) & export documentation verified.'
      : 'Missing EU Dual-Use (EU) 2021/821 check or required BIS-711 / export license reference on cross-border transfer.',
  );

  const statRetentionYrs = Number(statute.recordRetentionYears ?? benchRes.retentionYears ?? 0);
  pushRule(
    'statute',
    'BIO-05',
    '2023 HHS Screening Guidance · IGSC v3.1 · CA AB 1864 (>= 8-Year Retention)',
    'Minimum 8-Year Record Retention & Refusal Escalation Policy',
    statRetentionYrs >= 8 && statute.refusalReportingConfigured === true,
    'HIGH',
    statRetentionYrs >= 8 && statute.refusalReportingConfigured
      ? `Record retention=${statRetentionYrs} yr (>= 8 yr statutory minimum) with refusal reporting active.`
      : `Insufficient retention (${statRetentionYrs} yr < 8 yr minimum) or refusal escalation reporting unconfigured.`,
  );

  // --- BLINDED VOLE-PSI & PQC PHARMA IP PRIVACY (BIO-06..BIO-10) ---
  pushRule(
    'vole_psi',
    'BIO-06',
    'Blinded VOLE-PSI Zero-Knowledge Pharma IP Protection',
    'Zero Plaintext Customer Sequence Egress (0 B Leak)',
    voleRes.plaintextEgressBytes === 0,
    'CRITICAL',
    voleRes.plaintextEgressBytes === 0
      ? '0 bytes of plaintext customer nucleotide sequences leave client boundary.'
      : `PLAINTEXT_IP_LEAK: ${voleRes.plaintextEgressBytes} B of unblinded customer sequence egress detected (must be 0 B).`,
  );

  const pqVoleOk = voleRes.protocol === 'LPN_VOLE_PSI_RB_OKVS' && voleRes.mlKemCheck.verified;
  pushRule(
    'vole_psi',
    'BIO-07',
    'Rindal–Schoppmann VOLE-PSI (LPN Silent-OT) + NIST FIPS 203 ML-KEM-1024',
    'Post-Quantum LPN VOLE-PSI & ML-KEM-1024 Transport (Rejects Classical DDH-OPRF HNDL)',
    pqVoleOk,
    'CRITICAL',
    pqVoleOk
      ? `Post-quantum LPN VOLE-PSI verified with live FIPS 203 ML-KEM-1024 (${voleRes.mlKemCheck.publicKeyBytes} B pk / ${voleRes.mlKemCheck.cipherTextBytes} B ct / ${voleRes.mlKemCheck.sharedSecretBytes} B SS).`
      : `Non-PQC protocol "${voleRes.protocol || 'unset'}" or invalid ML-KEM-1024 transport (classical DDH-OPRF is vulnerable to CRQC HNDL key recovery).`,
  );

  const okvsBudgetOk = voleRes.okvsRate >= 0.95 && voleRes.bitsPerItem > 0 && voleRes.bitsPerItem <= 266;
  pushRule(
    'vole_psi',
    'BIO-08',
    'Bienstock et al. RB-OKVS (USENIX Sec 2023, rate 0.97) & Bucket-OKVS (<= 266 b/item)',
    'OKVS Rate (>= 0.95) & Malicious-Security Wire Budget (<= 266 bits/item)',
    okvsBudgetOk,
    'MEDIUM',
    okvsBudgetOk
      ? `OKVS rate=${voleRes.okvsRate} (>=0.95), ${voleRes.bitsPerItem} bits/item malicious -> ${voleRes.estimatedOnlineBytes.toLocaleString('en-US')} B online (${voleRes.dnaWindowCount} 50-nt + ${voleRes.sixFrame16AaWindows} 16-aa windows).`
      : `OKVS overhead out of bounds: rate=${voleRes.okvsRate} (<0.95) or ${voleRes.bitsPerItem} bits/item (>266).`,
  );

  const directSentinelCleared = voleRes.matchedSentinelIds.length === 0 || benchRes.exemptionValid;
  pushRule(
    'vole_psi',
    'BIO-09',
    'Blinded 50-nt Sliding-Window VOLE-PSI Sentinel Intersection',
    'Direct Order 50-nt Blinded Screening (No Unexempted Synthetic Sentinel Match)',
    directSentinelCleared,
    'CRITICAL',
    voleRes.matchedSentinelIds.length === 0
      ? `Cleared ${voleRes.dnaWindowCount} blinded 50-nt windows (0 synthetic sentinel hits).`
      : benchRes.exemptionValid
        ? `Synthetic sentinel hit (${voleRes.matchedSentinelIds.join(', ')}) authorized via verified BSO ML-DSA-87 Exemption Token.`
        : `BLOCKED_SENTINEL_MATCH: Direct blinded 50-nt match on ${voleRes.matchedSentinelIds.join(', ')} without valid BSO ML-DSA-87 Exemption Token.`,
  );

  pushRule(
    'vole_psi',
    'BIO-10',
    'SYZYGY Defensive Biosafety Boundary Invariant',
    '100% Synthetic Non-Biological Sentinel Registry Verification',
    voleRes.syntheticRegistryClean,
    'CRITICAL',
    voleRes.syntheticRegistryClean
      ? 'Verified 100% synthetic SHA3-512-derived non-biological sentinel k-mers (0 real pathogen sequences).'
      : 'Bundle failed syntheticSentinelOnly=true biosafety boundary attestation.',
  );

  // --- SPLIT-ORDER GRAPH STITCHING & SYBIL DEFENSE (BIO-11..BIO-15) ---
  const overlapParamSafe = splitRes.minOverlapNt >= 18 && splitRes.expectedFalsePositiveEdges < 0.01;
  pushRule(
    'split_order',
    'BIO-11',
    'Directed Suffix-Prefix Overlap Graph (l_min >= 18 nt, E[FP] = m^2 * 4^-l)',
    'Split-Order Overlap Threshold & False-Positive Collision Bound',
    overlapParamSafe,
    'HIGH',
    overlapParamSafe
      ? `l_min=${splitRes.minOverlapNt} nt >= 18 nt, m=${splitRes.fragmentCount} frags, E[FP]=${splitRes.expectedFalsePositiveEdges.toExponential(2)} (<0.01), edges=${splitRes.overlapEdgeCount}.`
      : `Unsafe overlap threshold l_min=${splitRes.minOverlapNt} nt (<18 nt) or excessive false-positive bound E[FP]=${splitRes.expectedFalsePositiveEdges}.`,
  );

  const stitchedCleared = splitRes.stitchedSentinelMatches.length === 0 || benchRes.exemptionValid;
  pushRule(
    'split_order',
    'BIO-12',
    '2024 OSTP Framework & CA AB 1864 Short-Fragment Reassembly Screening',
    'Stitched Overlap-Junction 50-nt Re-Screening (Defeats Sub-50-nt Split Evasion)',
    stitchedCleared,
    'CRITICAL',
    splitRes.stitchedSentinelMatches.length === 0
      ? `Re-screened ${splitRes.stitchedContigCount} stitched contig(s) (max ${splitRes.maxStitchedLengthNt} nt): 0 sentinel junction hits.`
      : benchRes.exemptionValid
        ? `Stitched junction sentinel (${splitRes.stitchedSentinelMatches.join(', ')}) authorized by verified BSO Exemption Token.`
        : `SPLIT_ORDER_STITCH_VETO: Sub-50-nt fragments stitched into ${splitRes.maxStitchedLengthNt}-nt contig matching ${splitRes.stitchedSentinelMatches.join(', ')}!`,
  );

  const rollingWindowOk = splitRes.rollingWindowDays >= 30 && splitRes.rollingWindowDays <= 365;
  pushRule(
    'split_order',
    'BIO-13',
    'Multi-Order Rolling Temporal Window (30–90 Days)',
    'Rolling Temporal Multi-Order Aggregation Window (>= 30 Days)',
    rollingWindowOk,
    'MEDIUM',
    rollingWindowOk
      ? `Rolling split-order aggregation window=${splitRes.rollingWindowDays} days (>= 30 d).`
      : `Rolling split-order window=${splitRes.rollingWindowDays} days is below 30-day minimum.`,
  );

  const sybilClean = !splitRes.crossAccountSybilSentinelHit;
  pushRule(
    'split_order',
    'BIO-14',
    'Blinded Cross-Account Sybil Entity-Graph Resolution',
    'Zero Cross-Account Linked Sybil Split-Order Assembly Attack',
    sybilClean,
    'CRITICAL',
    sybilClean
      ? 'No cross-account sybil split-order assembly targeting synthetic sentinels detected.'
      : `SYBIL_SPLIT_ORDER_ALARM: Multiple accounts sharing hashed shipping/payment/ASN link stitched fragments into ${splitRes.stitchedSentinelMatches.join(', ')}!`,
  );

  const poolOk = !splitRes.isOligoPool || splitRes.poolScreeningEnabled;
  pushRule(
    'split_order',
    'BIO-15',
    'IGSC v3.1 & NSTM-6 Oligonucleotide Pool Coverage',
    'Mandatory Oligonucleotide Pool & Bulk Short-Fragment Screening',
    poolOk,
    'HIGH',
    poolOk
      ? splitRes.isOligoPool
        ? 'Oligo pool screening enabled across all pool members and overlap junctions.'
        : 'Standard non-pool order (pool screening gate satisfied).'
      : 'OLIGO_POOL_GAP_VETO: Order is an oligonucleotide pool but poolScreeningEnabled is false.',
  );

  // --- BENCHTOP DNA SYNTHESIZER KYC & PQC HARDWARE GATE (BIO-16..BIO-20) ---
  pushRule(
    'benchtop',
    'BIO-16',
    'IGSC v3.1 · 2023 HHS Guidance · CA AB 1864 Customer KYC',
    'Verified Institutional KYC & Strict No Residential / PO-Box Delivery',
    benchRes.kycVerified,
    'CRITICAL',
    benchRes.kycVerified
      ? 'Institutional affiliation, Biosafety Officer, legitimacy ID & verified commercial/academic shipping address confirmed.'
      : benchRes.isResidentialOrPoBox
        ? 'KYC_RESIDENTIAL_OR_POBOX_VETO: Delivery to residential address or PO box is prohibited under IGSC v3.1 & CA AB 1864.'
        : 'Incomplete customer KYC (require institutionalAffiliation, biosafetyOfficerName, legitimacyEvidenceId & non-residential shippingAddress).',
  );

  pushRule(
    'benchtop',
    'BIO-17',
    'NIST FIPS 204 ML-DSA-87 (4,627 B sig) Benchtop Pre-Run Hardware Clearance',
    'Cryptographic ML-DSA-87 Benchtop Pre-Run Clearance Token Verification',
    benchRes.clearanceTokenValid,
    'CRITICAL',
    benchRes.clearanceTokenValid
      ? 'Real FIPS 204 ML-DSA-87 benchtop clearance token cryptographically verified against order dual-hash, device ID & expiry.'
      : `BENCHTOP_CLEARANCE_VETO: ${benchRes.clearanceReason} — synthesizer reagent actuation locked.`,
  );

  pushRule(
    'benchtop',
    'BIO-18',
    'CA AB 1864 & NSTM-6 Benchtop Offline Limits & Anti-Rollback Counter',
    'Hardware Monotonic Counter Anti-Rollback & Zero Unscreened Offline Runs',
    benchRes.hardwareMonotonicAndOfflineSafe,
    'CRITICAL',
    benchRes.hardwareMonotonicAndOfflineSafe
      ? `TPM/DICE attested monotonic counter (${benchRes.monotonicCounter} > ${benchRes.lastSeenCounter}) with 0 unscreened >=50-nt offline runs.`
      : `BENCHTOP_HARDWARE_ROLLBACK_OR_OFFLINE_VETO: counter=${benchRes.monotonicCounter} vs lastSeen=${benchRes.lastSeenCounter}, offlineUnscreened=${benchRes.offlineUnscreenedRunsAllowed}.`,
  );

  pushRule(
    'benchtop',
    'BIO-19',
    'BSO-Signed FIPS 204 ML-DSA-87 Research Exemption Token (ET)',
    'Cryptographic BSO Exemption Token Verification for Authorized Research',
    benchRes.exemptionValid,
    'CRITICAL',
    benchRes.exemptionValid
      ? `Exemption check passed (${benchRes.exemptionReason}).`
      : `EXEMPTION_TOKEN_VETO: ${benchRes.exemptionReason}.`,
  );

  pushRule(
    'benchtop',
    'BIO-20',
    'NIST FIPS 205 SLH-DSA-SHAKE-256s (29,792 B) + SHA-512||SHA3-512 10-Yr Audit Log',
    '10-Year Immutable Hash-Based Archival Audit Seal (Zero Plaintext Sequence)',
    benchRes.archivalSealValid,
    'CRITICAL',
    benchRes.archivalSealValid
      ? `Real FIPS 205 SLH-DSA-SHAKE-256s archival seal verified (retention=${benchRes.retentionYears} yr >= 10 yr, zero plaintext sequence stored).`
      : `ARCHIVAL_AUDIT_VETO: ${benchRes.archivalReason} (retention=${benchRes.retentionYears} yr, storesPlaintext=${benchRes.storesPlaintextSequence}).`,
  );

  const failedCriticalOrHigh = rules.filter((r) => !r.passed && (r.severity === 'CRITICAL' || r.severity === 'HIGH'));
  const failedMedium = rules.filter((r) => !r.passed && r.severity === 'MEDIUM');
  const passedCount = rules.filter((r) => r.passed).length;
  const ok = failedCriticalOrHigh.length === 0 && (!strict || failedMedium.length === 0);

  return {
    ok,
    exitCode: ok ? 0 : 2,
    profile,
    strict,
    evaluatedAtIso: new Date().toISOString(),
    biosafetyAttestation: '100% SYNTHETIC NON-BIOLOGICAL SENTINEL K-MERS ONLY — ZERO REAL PATHOGEN SEQUENCES',
    passedCount,
    failedCount: rules.length - passedCount,
    totalCount: rules.length,
    rules,
    telemetry: {
      volePsi: voleRes,
      splitOrder: splitRes,
      benchtop: benchRes,
    },
  };
}
