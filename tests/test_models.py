"""Unit tests verifying QR v40 capacity bounds, VP expansion math, and 2-tier Crypto-Agility."""

from pqc_identity.models import (
    DeviceCapability,
    ED25519,
    HYBRID_ED25519_MLDSA65,
    ML_DSA_65,
    QR_V40_MAX_BINARY_BYTES,
    evaluate_crypto_agility_policy,
    model_vp_transaction_overhead,
)


def test_ml_dsa_65_mathematically_exceeds_qr_v40() -> None:
    assert ML_DSA_65.signature_bytes == 3309
    assert ML_DSA_65.base64url_signature_bytes() == 4412
    assert ML_DSA_65.signature_bytes > QR_V40_MAX_BINARY_BYTES
    assert not ML_DSA_65.fits_single_qr_v40(base64url=False)
    assert not ML_DSA_65.fits_single_qr_v40(base64url=True)
    assert ED25519.fits_single_qr_v40(base64url=True)


def test_multi_signature_vp_overhead_expansion() -> None:
    ed_rep = model_vp_transaction_overhead(ED25519, signature_layers=4, cert_chain_depth=2)
    pq_rep = model_vp_transaction_overhead(ML_DSA_65, signature_layers=4, cert_chain_depth=2)
    hyb_rep = model_vp_transaction_overhead(HYBRID_ED25519_MLDSA65, signature_layers=4, cert_chain_depth=2)

    assert ed_rep.fits_qr_v40 is True
    assert pq_rep.fits_qr_v40 is False
    assert pq_rep.total_vp_bytes > 25_000
    assert hyb_rep.total_vp_bytes > pq_rep.total_vp_bytes


def test_2tier_crypto_agility_policy_enforces_no_downgrade() -> None:
    flagship = DeviceCapability("android", 17, True, 8192)
    budget = DeviceCapability("android", 13, False, 4096)

    d1 = evaluate_crypto_agility_policy(flagship, ML_DSA_65, require_pqc=True)
    d2 = evaluate_crypto_agility_policy(budget, ML_DSA_65, require_pqc=True)

    assert "Tier 1" in d1.tier
    assert "Tier 2" in d2.tier
    assert d1.anti_fallback_enforced is True
    assert d2.anti_fallback_enforced is True
    assert "OID4VP" in d2.transport_mode
