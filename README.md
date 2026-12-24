# QuantumCore CNSA 2.0 & KyberSlash Binary Compliance Gate

[![QuantumCore CNSA 2.0](https://cnsa.quantumcoretechnologies.xyz/api/v1/badge/QCT-xyz/cnsa2-audit-action.svg)](https://cnsa.quantumcoretechnologies.xyz)
[![Self-Audit CI](https://github.com/QCT-xyz/cnsa2-audit-action/actions/workflows/cnsa2-self-verify.yml/badge.svg)](https://github.com/QCT-xyz/cnsa2-audit-action/actions/workflows/cnsa2-self-verify.yml)

Automated **GitHub Action** & CI/CD compliance gate by **QuantumCore, Inc.** that disassembles compiled native binaries (`ARM64`, `x86_64`, `RISC-V`, Apple Mach-O Universal2, Linux `ELF64`, and Windows `PE32+`) to catch **`KyberSlash` hardware integer division timing leaks** (`udiv`/`sdiv`/`div`/`idiv`), enforce **January 1, 2027 CNSSP 15 / NSA CNSA 2.0 Category-5** rules (`ML-KEM-1024`, `ML-DSA-87`), flag sunsetted `FIPS 140-2` hooks, and issue **2-Page NIST FIPS 204 `ML-DSA-87`-signed PDF Compliance Certificates**.

---

## Why Source-Only Scanners Miss `KyberSlash` & Category-3 Drift

1. **Compiler-Induced `KyberSlash` Side Channels (CHES 2025):** Even when C, C++, Rust, or Go source code appears constant-time, optimizing compilers routinely emit variable-latency hardware division instructions (`udiv`/`sdiv` on ARM64; `div`/`idiv` on x86_64) inside post-quantum lattice compression and decomposition routines—leaking secret keys via timing differences.
2. **January 1, 2027 NSA CNSA 2.0 Category-5 Procurement Gate:** Civilian defaults (`ML-KEM-768` / `ML-DSA-65`, NIST Category 3) do **not** satisfy CNSSP 15 National Security Systems requirements, which mandate **Category 5 (`ML-KEM-1024` / `ML-DSA-87`)**, alongside the September 21, 2026 retirement of `FIPS 140-2` to the Historical list.

---

## Quickstart (`.github/workflows/cnsa2-gate.yml`)

```yaml
name: Post-Quantum CNSA 2.0 & KyberSlash Gate

on:
  push:
    branches: [main]
  pull_request:

jobs:
  cnsa2-binary-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      # Optional: compile your C/C++/Rust/Go artifacts first
      # - run: make release

      - name: QuantumCore CNSA 2.0 & KyberSlash Compliance Audit
        uses: QCT-xyz/cnsa2-audit-action@v1
        with:
          # Optional for public open-source source scans; required for private repos & binary disassembly
          api-key: ${{ secrets.QC_CNSA_GATE_KEY }}
          binary-paths: "build/libcrypto_app.so"
          source-dir: "."
          fail-on-noncompliant: "true"
          certificate-output: "QuantumCore_CNSA2_Compliance_Certificate.pdf"

      - name: Upload ML-DSA-87 Signed PDF Compliance Certificate (Defense / Single-Cert Tiers)
        if: always() && hashFiles('QuantumCore_CNSA2_Compliance_Certificate.pdf') != ''
        uses: actions/upload-artifact@v4
        with:
          name: cnsa2-compliance-certificate
          path: QuantumCore_CNSA2_Compliance_Certificate.pdf
```

---

## Add Live Compliance Badge to Your `README.md`

```markdown
[![QuantumCore CNSA 2.0](https://cnsa.quantumcoretechnologies.xyz/api/v1/badge/OWNER/REPO.svg)](https://cnsa.quantumcoretechnologies.xyz)
```

---

## Plans & Self-Serve API Keys

Get an instant self-serve API key at **https://cnsa.quantumcoretechnologies.xyz**:

| Tier | Price | Capabilities |
| :--- | :--- | :--- |
| **Open-Source Public** | **$0 / forever** | Source & manifest scan (`FIPS 140-2` sunset, `RSA`/`ECDSA`, Category-3 `ML-KEM-768`/`ML-DSA-65` drift) + dynamic README SVG badge |
| **Pro CI/CD Gate** | **$49 / month** | Unlimited private repository PR gates + multi-ISA (`ARM64`, `x86_64`, `RISC-V`) `KyberSlash` 0-division binary disassembly & shared-library crypto SBOM audit |
| **Defense & Federal** | **$199 / month** *(or **$29** single release cert)* | Everything in Pro + **2-Page NIST FIPS 204 `ML-DSA-87` Signed Executive PDF Compliance Certificate** for Prime Contractor, SBIR/STTR, and CISO diligence packages |

> **Scope Demarcation:** Automated static machine-code disassembly, shared-library SBOM inspection, and CNSSP 15 cryptographic symbol verification; complements accredited NVLAP laboratory FIPS 140-3 CMVP module validation.

---

## License & Attribution

Client wrapper licensed under MIT. Powered by **QuantumCore, Inc.** (https://qcoretech.com).
