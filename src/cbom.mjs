/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Package #29 — OWASP CycloneDX 1.6 Cryptography Bill of Materials (CBOM) Exporter
 */

import crypto from 'node:crypto';

export function buildCycloneDxCbom(report = {}, version = '1.0.0') {
  const vole = report?.telemetry?.volePsi || {};
  const bench = report?.telemetry?.benchtop || {};
  const components = [
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:lpn-vole-psi-rb-okvs',
      name: vole.protocol || 'LPN_VOLE_PSI_RB_OKVS',
      cryptoProperties: {
        assetType: 'protocol',
        protocolProperties: {
          type: 'other',
          version: 'RB-OKVS-0.97',
        },
      },
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:ml-kem-1024',
      name: vole.transportKem || 'ML-KEM-1024',
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: {
          primitive: 'kem',
          parameterSetIdentifier: 'FIPS-203-ML-KEM-1024',
          nistQuantumSecurityLevel: 5,
        },
      },
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:ml-dsa-87',
      name: 'ML-DSA-87',
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: {
          primitive: 'signature',
          parameterSetIdentifier: 'FIPS-204-ML-DSA-87',
          nistQuantumSecurityLevel: 5,
        },
      },
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:slh-dsa-shake-256s',
      name: 'SLH-DSA-SHAKE-256s',
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: {
          primitive: 'signature',
          parameterSetIdentifier: 'FIPS-205-SLH-DSA-SHAKE-256s',
          nistQuantumSecurityLevel: 5,
        },
      },
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:sha512-sha3-512',
      name: 'SHA-512||SHA3-512',
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: {
          primitive: 'hash',
          parameterSetIdentifier: 'FIPS-180-4+FIPS-202',
          nistQuantumSecurityLevel: 5,
        },
      },
    },
  ];

  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: report.evaluatedAtIso || new Date().toISOString(),
      tools: {
        components: [
          {
            type: 'application',
            name: '@syzygy-pqc/bio-dna-screen-verify',
            version,
            licenses: [{ license: { id: 'Apache-2.0' } }],
          },
        ],
      },
      properties: [
        { name: 'syzygy:biosafety-boundary', value: '100%-synthetic-non-biological-sentinel-kmers-only' },
        { name: 'syzygy:runtime-dependencies', value: '1 (@noble/post-quantum)' },
        { name: 'syzygy:archival-retention-years', value: String(bench.retentionYears ?? 10) },
      ],
    },
    components,
  };
}
