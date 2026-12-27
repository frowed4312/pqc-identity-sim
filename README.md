# `pqc-identity-sim` — Post-Quantum Digital Identity Migration & Crypto-Agility Simulator

[![CI](https://github.com/frowed4312/pqc-identity-sim/actions/workflows/ci.yml/badge.svg)](https://github.com/frowed4312/pqc-identity-sim/actions/workflows/ci.yml)
![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)

A clean-room, open-source quantitative modeling and policy simulation suite analyzing the transition of Digital Identity / Verifiable Presentation (VP) systems from **Ed25519** to **NIST FIPS 204 ML-DSA-65** and **Hybrid (Ed25519 + ML-DSA-65)**.

## Key Engineering Analyses Modeled
1. **Multi-Signature VP Transaction Overhead:** Models real-world 4-layer VP signatures (Issuer VC + Holder KB-JWT + Wallet Attestation + Device Binding) + X.509 certificate chains, quantifying byte expansion from ~1 KB (Ed25519) to ~32 KB (ML-DSA-65 / Hybrid).
2. **Mathematical QR Version 40 Limit:** Proves that a single ML-DSA-65 signature (3,309 B raw / 4,412 B Base64url) exceeds ISO/IEC 18004 QR Version 40 binary capacity (2,953 B), motivating OID4VP by-reference URI retrieval.
3. **2-Tier Resource-Aware Crypto-Agility Policy Engine:** Routes flagship devices (Android 17 KeyMint 5 / iOS 26 Secure Enclave) to Tier 1 hardware-backed signing and legacy mobile devices to Tier 2 hardened native software PQC with hardware-wrapped keys and strict anti-downgrade enforcement.

## Quickstart
```bash
python3 -m pytest -v
python3 -m pqc_identity.cli
```
