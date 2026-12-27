"""Quantitative PQC Digital Identity migration models (Ed25519 vs ML-DSA-65 vs Hybrid)."""

from __future__ import annotations

import math
from dataclasses import dataclass


# ISO/IEC 18004 QR Code Version 40 (Error Correction Level L) maximum binary byte capacity.
QR_V40_MAX_BINARY_BYTES = 2953


@dataclass(frozen=True)
class SignatureScheme:
    name: str
    nist_standard: str
    public_key_bytes: int
    signature_bytes: int
    security_level: str

    def base64url_signature_bytes(self) -> int:
        """Exact unpadded Base64url encoded length: ceil(n * 4 / 3)."""
        return math.ceil(self.signature_bytes * 4 / 3)

    def fits_single_qr_v40(self, base64url: bool = False) -> bool:
        size = self.base64url_signature_bytes() if base64url else self.signature_bytes
        return size <= QR_V40_MAX_BINARY_BYTES


ED25519 = SignatureScheme(
    name="Ed25519",
    nist_standard="RFC 8032 / FIPS 186-5",
    public_key_bytes=32,
    signature_bytes=64,
    security_level="Classical 128-bit (Shor-vulnerable)",
)

ML_DSA_44 = SignatureScheme(
    name="ML-DSA-44",
    nist_standard="NIST FIPS 204",
    public_key_bytes=1312,
    signature_bytes=2420,
    security_level="NIST Category 2 (Post-Quantum)",
)

ML_DSA_65 = SignatureScheme(
    name="ML-DSA-65",
    nist_standard="NIST FIPS 204",
    public_key_bytes=1952,
    signature_bytes=3309,
    security_level="NIST Category 3 (Post-Quantum)",
)

HYBRID_ED25519_MLDSA65 = SignatureScheme(
    name="Hybrid (Ed25519 + ML-DSA-65)",
    nist_standard="RFC 8032 + NIST FIPS 204",
    public_key_bytes=ED25519.public_key_bytes + ML_DSA_65.public_key_bytes,
    signature_bytes=ED25519.signature_bytes + ML_DSA_65.signature_bytes,
    security_level="Classical 128-bit + NIST Category 3",
)


@dataclass(frozen=True)
class VpOverheadReport:
    scheme: str
    signature_layers: int
    cert_chain_depth: int
    raw_crypto_bytes: int
    base64url_crypto_bytes: int
    total_vp_bytes: int
    fits_qr_v40: bool
    expansion_vs_ed25519: float


def model_vp_transaction_overhead(
    scheme: SignatureScheme,
    signature_layers: int = 4,
    cert_chain_depth: int = 2,
    claims_json_bytes: int = 450,
) -> VpOverheadReport:
    """
    Model a real-world Verifiable Presentation (VP) transaction containing:
    - `signature_layers` signatures (e.g., Issuer VC + Holder KB-JWT + Wallet Attestation + Device Binding)
    - `cert_chain_depth` X.509 certificates carrying public keys + issuer signatures
    """
    raw_sigs = signature_layers * scheme.signature_bytes
    raw_chain = cert_chain_depth * (scheme.public_key_bytes + scheme.signature_bytes)
    raw_crypto = raw_sigs + raw_chain
    b64_crypto = math.ceil(raw_crypto * 4 / 3)
    total = claims_json_bytes + b64_crypto

    # Baseline Ed25519 total for expansion ratio
    base_raw = signature_layers * ED25519.signature_bytes + cert_chain_depth * (
        ED25519.public_key_bytes + ED25519.signature_bytes
    )
    base_total = claims_json_bytes + math.ceil(base_raw * 4 / 3)

    return VpOverheadReport(
        scheme=scheme.name,
        signature_layers=signature_layers,
        cert_chain_depth=cert_chain_depth,
        raw_crypto_bytes=raw_crypto,
        base64url_crypto_bytes=b64_crypto,
        total_vp_bytes=total,
        fits_qr_v40=total <= QR_V40_MAX_BINARY_BYTES,
        expansion_vs_ed25519=round(total / base_total, 2),
    )


@dataclass(frozen=True)
class DeviceCapability:
    os_family: str  # "android" | "ios"
    os_version: int
    has_pqc_hardware_keystore: bool  # Android KeyMint 5+ or iOS 26 Secure Enclave
    ram_mb: int


@dataclass(frozen=True)
class AgilityDecision:
    tier: str
    signing_backend: str
    transport_mode: str
    anti_fallback_enforced: bool
    rationale: str


def evaluate_crypto_agility_policy(
    device: DeviceCapability,
    scheme: SignatureScheme,
    require_pqc: bool = True,
) -> AgilityDecision:
    """
    2-Tier Resource-Aware Crypto-Agility Policy Engine:
    - Tier 1: Hardware-backed PQC Keystore (Android 17+ KeyMint 5 / iOS 26+ Secure Enclave)
    - Tier 2: Hardened Native Software PQC + HW-Assisted AES Key Wrapping + Memory Zeroization
    - Enforces strict anti-downgrade (never silently falls back to classical-only when require_pqc=True)
    - Automatically routes oversized PQC payloads (> QR v40) to Network Retrieval / OID4VP by-reference.
    """
    transport = (
        "Direct QR Payload"
        if scheme.fits_single_qr_v40(base64url=True)
        else "QR URI Reference + HTTPS/OID4VP Retrieval (exceeds QR v40 2,953 B limit)"
    )

    if device.has_pqc_hardware_keystore:
        return AgilityDecision(
            tier="Tier 1 (Hardware-Backed PQC)",
            signing_backend=f"Hardware Keystore ({device.os_family.upper()} {device.os_version})",
            transport_mode=transport,
            anti_fallback_enforced=require_pqc,
            rationale="Native hardware-isolated ML-DSA key generation and signing available.",
        )

    return AgilityDecision(
        tier="Tier 2 (Hardened Native Software PQC)",
        signing_backend="Native Constant-Time PQC + HW-Backed AES-256-GCM Key Wrapping + Zeroization",
        transport_mode=transport,
        anti_fallback_enforced=require_pqc,
        rationale=(
            f"Legacy {device.os_family.upper()} {device.os_version} lacks PQC hardware keystore; "
            "enforces PQC security parity without silent classical downgrade."
        ),
    )
