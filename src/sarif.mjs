/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Package #29 — OASIS SARIF 2.1.0 Exporter for @syzygy-pqc/bio-dna-screen-verify
 */

export function buildSarifReport(report, artifactUri = 'bio-screen-bundle.json', version = '1.0.0') {
  const rules = Array.isArray(report?.rules) ? report.rules : [];
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: '@syzygy-pqc/bio-dna-screen-verify',
            version,
            informationUri: 'https://github.com/arrowv14342492abdoul-ship-it/syzygy-bio-dna-screen-verify',
            rules: rules.map((r) => ({
              id: r.id,
              name: r.title,
              shortDescription: { text: r.title },
              fullDescription: { text: `${r.standardRef} — ${r.title}` },
              defaultConfiguration: { level: r.severity === 'MEDIUM' ? 'warning' : 'error' },
            })),
          },
        },
        results: rules
          .filter((r) => !r.passed)
          .map((r) => ({
            ruleId: r.id,
            level: r.severity === 'MEDIUM' ? 'warning' : 'error',
            message: { text: r.message },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: artifactUri },
                },
              },
            ],
          })),
        properties: {
          verdict: report?.ok ? 'PASS' : 'FAIL',
          profile: report?.profile || 'all',
          passedCount: report?.passedCount ?? 0,
          totalCount: report?.totalCount ?? rules.length,
          biosafetyAttestation: report?.biosafetyAttestation || 'SYNTHETIC_SENTINELS_ONLY',
        },
      },
    ],
  };
}
