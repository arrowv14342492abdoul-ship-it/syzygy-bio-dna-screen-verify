# `@syzygy-pqc/bio-dna-screen-verify`

<!-- SYZYGY_W87_BADGES_START -->
[![npm version](https://img.shields.io/npm/v/%40syzygy-pqc%2Fbio-dna-screen-verify?color=10b981&label=npm)](https://www.npmjs.com/package/@syzygy-pqc/bio-dna-screen-verify)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](./LICENSE)
[![Node.js >=22](https://img.shields.io/badge/node-%3E%3D22-3b82f6.svg)](https://nodejs.org)
[![Runtime Deps: 1 (@noble/post-quantum)](https://img.shields.io/badge/deps-1%20%28%40noble%2Fpost--quantum%29-0ea5e9.svg)](./package.json)
[![Live Workbench](https://img.shields.io/badge/Live%20Workbench-syzygy--pqc.eu%2F%3Fbioshield%3Ddemo-8b5cf6.svg)](https://syzygy-pqc.eu/?bioshield=demo)
<!-- SYZYGY_W87_BADGES_END -->

**Apache-2.0 €0 Forever Offline CLI, Node 24 GitHub Action & ESM Verifier (`20` Deterministic Fail-Closed Rules `BIO-01`..`BIO-20`)** for **California `AB 1864` (effective January 1, 2027)**, **White House `NSTM-6` (November 5, 2026)**, **`IGSC v3.1` (`50-nt` / `16-aa` floor)**, **`IBBIS`**, **EU Dual-Use Reg `(EU) 2021/821`**, **Post-Quantum LPN `VOLE-PSI` / `RB-OKVS` blinded screening**, **directed overlap-graph split-order stitching**, and **benchtop DNA synthesizer `ML-DSA-87` clearance + 10-year `SLH-DSA-256s` audit logs**.

Maintained by **Syzygy Holdings B.V.** (Standalone EU Entity · Netherlands) & **Syzygy Defense, Inc.** (Independent Standalone US Entity).

> **Ironclad Defensive Biosafety Boundary:** This verifier contains **100% synthetic, deterministic, non-biological sentinel k-mers (`SYZ-SENTINEL-50NT-*`)** derived solely from `SHA3-512` over `{A, C, G, T}`. Zero real pathogen or toxin sequences are ever stored, bundled, or referenced.

---

## Single Audited PQC Runtime Dependency (`deps=1`)

Uses strictly `@noble/post-quantum` (`^0.8.0`) plus Node.js `>=22` built-ins for real NIST **FIPS 203 `ML-KEM-1024`** (`pk=1,568 B`, `ct=1,568 B`), **FIPS 204 `ML-DSA-87`** (`pk=2,592 B`, `sig=4,627 B`), and **FIPS 205 `SLH-DSA-SHAKE-256s`** (`pk=64 B`, `sig=29,792 B`) verification.

## 20 Deterministic Fail-Closed Rules (`BIO-01`..`BIO-20`)

| Profile | Rules | Authoritative Controls Verified |
| :--- | :--- | :--- |
| **`statute`** | `BIO-01`..`BIO-05` | CA `AB 1864` (Ch. 852, `Cal. H&S §§ 24200–24204`, Jan 1, 2027 Phase 1 / Oct 13, 2027 Phase 2, `\$5,000/day` CA AG), White House `NSTM-6`, `IGSC v3.1` `50-nt`/`16-aa` 6-frame floor, EU Dual-Use `(EU) 2021/821` (`1C351`/`1C353`/`2B352.i`), `>= 8-yr` (`10-yr` SYZYGY) retention |
| **`vole_psi`** | `BIO-06`..`BIO-10` | `0 B` plaintext customer IP egress, post-quantum LPN `VOLE-PSI` + `ML-KEM-1024` (flagging classical `DDH-OPRF` HNDL risk), `RB-OKVS` (`>=0.95` rate / `<=266 b/item`), blinded `50-nt` sliding-window sentinel intersection, synthetic-sentinel-only integrity |
| **`split_order`** | `BIO-11`..`BIO-15` | Directed suffix-prefix overlap graph ($\ell_{\min} \ge 18\text{ nt}$, $E[\text{FP}] = m^2 \cdot 4^{-\ell}$), stitched junction `50-nt` re-screening, `>=30d` rolling aggregation, cross-account sybil entity resolution, mandatory oligo-pool screening |
| **`benchtop`** | `BIO-16`..`BIO-20` | Institutional KYC (rejects residential/PO-box deliveries), real `FIPS 204 ML-DSA-87` pre-run hardware clearance token, monotonic counter anti-rollback & `0` unscreened offline runs, BSO-signed `ML-DSA-87` Exemption Token verification, real `FIPS 205 SLH-DSA-SHAKE-256s` 10-year archival audit seal |

---

## Quick Start (`yarn` or `npm exec`)

```bash
# Install
yarn add @syzygy-pqc/bio-dna-screen-verify

# Run 20-rule offline golden self-test
yarn syzygy-bio-verify --self-test

# Audit a JSON screening compliance bundle & emit OASIS SARIF 2.1.0 + CycloneDX 1.6 CBOM
yarn syzygy-bio-verify --bundle ./order-bundle.json --profile all --sarif ./bio.sarif --cbom ./bio.cdx.json

# Or via npm exec
npm exec -- syzygy-bio-verify --self-test
```

## GitHub Actions (Pre-Bundled Offline Node 24 Action)

```yaml
- uses: arrowv14342492abdoul-ship-it/syzygy-bio-dna-screen-verify@v1
  with:
    bundle: ./screening-bundle.json
    profile: all
    sarif-out: bio-shield.sarif
    cbom-out: bio-shield.cdx.json
```

---

## Commercial Pro, Foundry Fleet & Autonomous `x402` API

| Tier | Deployment & Capabilities | Pricing | Action |
| :--- | :--- | :--- | :--- |
| **Apache-2.0 Open-Core** | Local CLI, pre-bundled Node 24 Action, SARIF 2.1.0 & CycloneDX 1.6 CBOM | **€0 Forever** | `yarn add @syzygy-pqc/bio-dna-screen-verify` |
| **Bio-Shield Pro Starter** | 14-day business-email trial or `.syzygy-lic.json` `ML-DSA-87` license (`--license`) | **Self-Serve Card / SEPA** | [Live Bio-Shield Sandbox](https://syzygy-pqc.eu/?bioshield=demo) |
| **Enterprise Bio-Foundry Suite** | Multi-site `VOLE-PSI` screening clusters, benchtop HSM clearance signing, `CA AB 1864` / `NSTM-6` compliance dossiers | **Fixed-Firm Commercial** | [Commercial Deal-Room](https://syzygy-pqc.eu/?dealroom=commercial&pkg=bio-dna-screen-verify) |

- **Live Zero-Login Sandbox:** [https://syzygy-pqc.eu/?bioshield=demo](https://syzygy-pqc.eu/?bioshield=demo) · `security@syzygy-pqc.eu`
