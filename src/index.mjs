/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/bio-dna-screen-verify v1.0.0 — Main ESM Entrypoint
 * Apache-2.0 €0 Forever Bio-Shield Verifier (20 Rules BIO-01..BIO-20 · deps=1 @noble/post-quantum)
 */

import {
  dualHashV2,
  generateMlDsa87Keypair,
  generateSlhDsa256sKeypair,
  generateSyntheticSentinel50Nt,
  signMlDsa87Hex,
  signSlhDsa256sHex,
  stableCanonicalize,
  verifyMlDsa87Hex,
  verifyMlKem1024Handshake,
  verifySlhDsa256sHex,
} from './pqc.mjs';
import {
  SYNTHETIC_SENTINEL_REGISTRY,
  blindedVoleTag,
  evaluateBenchtopKycAndPqc,
  evaluateSplitOrderGraphStitch,
  evaluateVolePsiScreening,
  extract50NtWindows,
} from './engines.mjs';
import { PROFILES, auditBioScreenBundle } from './rules.mjs';
import { buildSarifReport } from './sarif.mjs';
import { buildCycloneDxCbom } from './cbom.mjs';

export const PACKAGE_NAME = '@syzygy-pqc/bio-dna-screen-verify';
export const PACKAGE_VERSION = '1.0.0';

/**
 * Generates a deterministic benign 120-nt synthetic test sequence guaranteed NOT to match
 * any synthetic sentinel k-mer (for clean golden self-test verification).
 */
export function createBenignSyntheticOrderSequence() {
  return 'ACGTACGTACGTACGTACGTACGTACGTACGTACGTACGTACGTACGTACGTACGTACGTACGTACGTACGTACGTACGTACGTACGTACGTACGTACGTACGTACGTACGTACGTACGT';
}

/**
 * Build a complete, cryptographically signed 20/20 PASS golden compliance bundle using real
 * FIPS 203 ML-KEM-1024, FIPS 204 ML-DSA-87, and FIPS 205 SLH-DSA-SHAKE-256s signatures
 * over 100% synthetic non-biological sequences.
 */
export function createGoldenBioScreenBundle(overrides = {}) {
  const evaluatedAtIso = overrides.evaluatedAtIso || new Date().toISOString();
  const expiresAtIso = new Date(Date.parse(evaluatedAtIso) + 24 * 3600 * 1000).toISOString();
  const orderId = overrides.orderId || 'ORD-BIO-2027-GOLDEN-001';
  const deviceId = overrides.deviceId || 'SYZ-BENCHTOP-EU-001';
  const sequences = overrides.sequences || [createBenignSyntheticOrderSequence()];
  const orderDualHashHex = dualHashV2(stableCanonicalize({ orderId, sequences }), 'BIO-ORDER').combinedHex;

  const clearanceKeys = generateMlDsa87Keypair(`golden-clearance:${orderId}`);
  const clearanceClaims = {
    orderId,
    orderDualHashHex,
    deviceId,
    kycEntityHashHex: dualHashV2('Leiden BioFoundry B.V. · NL', 'BIO-KYC').sha3_512Hex.slice(0, 64),
    monotonicCounter: 42,
    expiresAtIso,
  };
  const clearanceSigHex = signMlDsa87Hex(`SYZ-BIO-CLEAR-V1:${stableCanonicalize(clearanceClaims)}`, clearanceKeys.secretKey);

  const archivalKeys = generateSlhDsa256sKeypair(`golden-archival:${orderId}`);
  const auditRecord = {
    orderId,
    orderDualHashHex,
    deviceId,
    screenedAtIso: evaluatedAtIso,
    verdict: 'CLEARED_ZERO_SENTINEL_HITS',
    syntheticSentinelOnly: true,
    retentionYears: 10,
  };
  const auditDualHash = dualHashV2(stableCanonicalize(auditRecord), 'SYZ-BIO-10YR-AUDIT');
  const archivalSigHex = signSlhDsa256sHex(auditDualHash.combinedHex, archivalKeys.secretKey);

  return {
    schema: 'syzygy.bioshield.compliance_bundle.v1',
    evaluatedAtIso,
    syntheticSentinelOnly: true,
    statute: {
      caAb1864Compliant: true,
      caAb1864PublicAttestationUrl: 'https://syzygy-pqc.eu/compliance/ca-ab1864-attestation',
      nstm6Aligned: true,
      annualAutomatedValidationPassed: true,
      windowFloorNt: 50,
      sixFrameTranslationEnabled: true,
      euDualUse2021_821Screened: true,
      crossBorderRegulatedTransfer: false,
      exportLicenseOrBis711Ref: null,
      recordRetentionYears: 10,
      refusalReportingConfigured: true,
    },
    order: {
      orderId,
      orderDualHashHex,
      isOligoPool: false,
      sequences,
    },
    volePsi: {
      protocol: 'LPN_VOLE_PSI_RB_OKVS',
      transportKem: 'ML-KEM-1024',
      okvsRate: 0.97,
      bitsPerItemMalicious: 259,
      plaintextSequenceEgressBytes: 0,
      sessionSaltHex: '0123456789abcdef0123456789abcdef',
    },
    splitOrder: {
      minOverlapNt: 20,
      rollingWindowDays: 90,
      poolScreeningEnabled: true,
      fragments: [
        { fragmentId: 'f1', accountId: 'acct-leiden', entityLinkHash: 'hash-leiden-01', sequence: 'ACGTACGTACGTACGTACGTACGTACGTACGTACGTACGT' },
        { fragmentId: 'f2', accountId: 'acct-leiden', entityLinkHash: 'hash-leiden-01', sequence: 'ACGTACGTACGTACGTACGTTTTTGGGGCCCCAAAATTTT' },
      ],
    },
    kyc: {
      institutionalAffiliation: 'Leiden BioFoundry B.V. (Netherlands · ISO 9001 Biotech)',
      biosafetyOfficerName: 'Dr. M. van Dijk, BSO',
      legitimacyEvidenceId: 'ORCID-0000-0002-1825-0097 / NL-KVK-90123456',
      shippingAddress: 'Einsteinweg 55, 2333 CC Leiden, Netherlands',
      isResidentialAddress: false,
    },
    benchtop: {
      deviceId,
      tpmDiceAttested: true,
      monotonicCounter: 42,
      lastSeenCounter: 41,
      offlineUnscreenedRunsAllowed: 0,
      clearanceToken: {
        claims: clearanceClaims,
        signatureHex: clearanceSigHex,
        publicKeyHex: clearanceKeys.publicKeyHex,
      },
      exemptionToken: null,
    },
    auditLog: {
      retentionYears: 10,
      storesPlaintextSequence: false,
      auditRecord,
      dualHashCombinedHex: auditDualHash.combinedHex,
      slhDsa256sSignatureHex: archivalSigHex,
      slhDsa256sPublicKeyHex: archivalKeys.publicKeyHex,
    },
  };
}

export {
  PROFILES,
  SYNTHETIC_SENTINEL_REGISTRY,
  auditBioScreenBundle,
  blindedVoleTag,
  buildCycloneDxCbom,
  buildSarifReport,
  dualHashV2,
  evaluateBenchtopKycAndPqc,
  evaluateSplitOrderGraphStitch,
  evaluateVolePsiScreening,
  extract50NtWindows,
  generateMlDsa87Keypair,
  generateSlhDsa256sKeypair,
  generateSyntheticSentinel50Nt,
  signMlDsa87Hex,
  signSlhDsa256sHex,
  stableCanonicalize,
  verifyMlDsa87Hex,
  verifyMlKem1024Handshake,
  verifySlhDsa256sHex,
};
