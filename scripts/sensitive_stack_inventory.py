# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Required field, KEM and public-operation inspection entrypoints."""

FIELD_ENCODERS = frozenset(
    f"p{bits}{order}"
    for bits in (192, 224, 256, 320, 384, 521)
    for order in ("be", "le")
)
CLEARING_BYTES = frozenset((65_536, 196_608))

OPERATION_ROOTS = frozenset((
    "probe_import_p256", "probe_import_p384", "probe_import_p521",
    "probe_generate_p256", "probe_generate_p384", "probe_generate_p521",
    "probe_agree_p256", "probe_agree_p384", "probe_agree_p521",
    "probe_sign_p256", "probe_sign_message_p256", "probe_sign_p384", "probe_sign_p521",
    "probe_group_validate", "probe_group_multiply", "probe_group_public", "probe_group_combine",
    "probe_explicit_import", "probe_explicit_generate", "probe_explicit_sign", "probe_explicit_agree",
    "probe_base_import", "probe_base_generate", "probe_base_seal", "probe_base_open",
    "probe_hkdf_sha512",
))
OPERATION_ROOTS |= frozenset(
    f"probe_hpke_{kem}_{operation}"
    for kem in ("p256", "p384", "p521", "mlp256", "mlp384")
    for operation in ("derive", "exact", "generate", "seal", "open", "sender", "receiver",
                      "setup_sender", "setup_receiver", "psk_seal", "psk_open")
)
NATIVE_OPERATION_ROOTS = frozenset(("probe_pkcs8_p256", "probe_sec1_p256", "probe_public_p256"))
