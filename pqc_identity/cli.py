"""CLI runner printing PQC Digital Identity migration comparison tables."""

from __future__ import annotations

from .models import (
    DeviceCapability,
    ED25519,
    HYBRID_ED25519_MLDSA65,
    ML_DSA_44,
    ML_DSA_65,
    QR_V40_MAX_BINARY_BYTES,
    evaluate_crypto_agility_policy,
    model_vp_transaction_overhead,
)


def main() -> None:
    print("=== PQC Digital Identity Migration Overhead Simulator (Ed25519 -> ML-DSA) ===\n")
    print(f"QR Version 40 Max Binary Capacity: {QR_V40_MAX_BINARY_BYTES:,} bytes\n")
    print(
        f"{'Scheme':<30} | {'Raw Sig':>8} | {'B64 Sig':>8} | {'4-Layer VP':>11} | {'Ratio':>6} | {'Fits QR?'}"
    )
    print("-" * 86)
    for scheme in [ED25519, ML_DSA_44, ML_DSA_65, HYBRID_ED25519_MLDSA65]:
        rep = model_vp_transaction_overhead(scheme, signature_layers=4, cert_chain_depth=2)
        print(
            f"{scheme.name:<30} | {scheme.signature_bytes:>6} B | "
            f"{scheme.base64url_signature_bytes():>6} B | {rep.total_vp_bytes:>9,} B | "
            f"{rep.expansion_vs_ed25519:>5.1f}x | {rep.fits_qr_v40}"
        )

    print("\n=== 2-Tier Resource-Aware Crypto-Agility Policy Simulation ===")
    devices = [
        DeviceCapability("android", 17, True, 8192),
        DeviceCapability("ios", 26, True, 6144),
        DeviceCapability("android", 13, False, 4096),
    ]
    for dev in devices:
        dec = evaluate_crypto_agility_policy(dev, ML_DSA_65, require_pqc=True)
        print(f"- {dev.os_family.upper()} {dev.os_version} (HW PQC={dev.has_pqc_hardware_keystore}):")
        print(f"  Tier: {dec.tier} | Transport: {dec.transport_mode}")


if __name__ == "__main__":
    main()
