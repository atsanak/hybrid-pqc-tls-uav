from typing import Dict, List


# Friendly name → list of OQS-name aliases / legacy spellings.
#
# We intentionally list every plausible spelling we accept on the CLI / env
# side. The registry will normalise the name and try every candidate against
# the actual liboqs enabled-mechanisms list, so as long as the underlying
# OQS spelling appears here (or a "+"-stripped variant), the scheme will
# resolve correctly across liboqs versions.
FRIENDLY_NAME_ALIASES: Dict[str, List[str]] = {
    # ----- KEMs (FIPS 203 + alternates) -----
    "ML-KEM-512": ["ml-kem-512", "ml_kem_512", "kyber512", "Kyber512"],
    "ML-KEM-768": ["ml-kem-768", "ml_kem_768", "kyber768", "Kyber768"],
    "ML-KEM-1024": ["ml-kem-1024", "ml_kem_1024", "kyber1024", "Kyber1024"],
    "HQC-128": ["hqc-128", "hqc128"],
    "HQC-192": ["hqc-192", "hqc192"],
    "HQC-256": ["hqc-256", "hqc256"],
    "FrodoKEM-640-AES": ["frodokem-640-aes", "frodo-640-aes"],
    "FrodoKEM-640-SHAKE": ["frodokem-640-shake", "frodo-640-shake"],
    "FrodoKEM-976-AES": ["frodokem-976-aes", "frodo-976-aes"],
    "FrodoKEM-976-SHAKE": ["frodokem-976-shake", "frodo-976-shake"],
    "FrodoKEM-1344-AES": ["frodokem-1344-aes", "frodo-1344-aes"],
    "FrodoKEM-1344-SHAKE": ["frodokem-1344-shake", "frodo-1344-shake"],
    "BIKE-L1": ["bike-l1", "bike1"],
    "BIKE-L3": ["bike-l3", "bike3"],
    "BIKE-L5": ["bike-l5", "bike5"],
    "Classic-McEliece-348864": ["classic-mceliece-348864", "mceliece348864"],
    "Classic-McEliece-348864f": ["classic-mceliece-348864f", "mceliece348864f"],
    "Classic-McEliece-460896": ["classic-mceliece-460896", "mceliece460896"],
    "Classic-McEliece-460896f": ["classic-mceliece-460896f", "mceliece460896f"],
    "Classic-McEliece-6688128": ["classic-mceliece-6688128", "mceliece6688128"],
    "Classic-McEliece-6688128f": ["classic-mceliece-6688128f", "mceliece6688128f"],
    "Classic-McEliece-6960119": ["classic-mceliece-6960119", "mceliece6960119"],
    "Classic-McEliece-6960119f": ["classic-mceliece-6960119f", "mceliece6960119f"],
    "Classic-McEliece-8192128": ["classic-mceliece-8192128", "mceliece8192128"],
    "Classic-McEliece-8192128f": ["classic-mceliece-8192128f", "mceliece8192128f"],

    # ----- Signatures (FIPS 204 = ML-DSA / FIPS 205 = SLH-DSA) -----
    "ML-DSA-44": ["ml-dsa-44", "ml_dsa_44", "dilithium2"],
    "ML-DSA-65": ["ml-dsa-65", "ml_dsa_65", "dilithium3"],
    "ML-DSA-87": ["ml-dsa-87", "ml_dsa_87", "dilithium5"],

    # Falcon (FN-DSA in FIPS draft naming).
    "Falcon-512": ["falcon-512", "falcon_512", "fn-dsa-512", "fndsa512"],
    "Falcon-1024": ["falcon-1024", "falcon_1024", "fn-dsa-1024", "fndsa1024"],
    "Falcon-padded-512": ["falcon-padded-512"],
    "Falcon-padded-1024": ["falcon-padded-1024"],

    # SPHINCS+ / SLH-DSA — all 12 simple variants exposed by current liboqs.
    "SPHINCS+-SHA2-128f-simple": [
        "sphincs+-sha2-128f-simple",
        "sphincs_sha2_128f_simple",
        "slh-dsa-sha2-128f",
        "slh_dsa_sha2_128f_simple",
        "slh-dsa-128f",
    ],
    "SPHINCS+-SHA2-128s-simple": [
        "sphincs+-sha2-128s-simple",
        "sphincs_sha2_128s_simple",
        "slh-dsa-sha2-128s",
        "slh_dsa_sha2_128s_simple",
    ],
    "SPHINCS+-SHA2-192f-simple": [
        "sphincs+-sha2-192f-simple",
        "sphincs_sha2_192f_simple",
        "slh-dsa-sha2-192f",
    ],
    "SPHINCS+-SHA2-192s-simple": [
        "sphincs+-sha2-192s-simple",
        "sphincs_sha2_192s_simple",
        "slh-dsa-sha2-192s",
    ],
    "SPHINCS+-SHA2-256f-simple": [
        "sphincs+-sha2-256f-simple",
        "sphincs_sha2_256f_simple",
        "slh-dsa-sha2-256f",
    ],
    "SPHINCS+-SHA2-256s-simple": [
        "sphincs+-sha2-256s-simple",
        "sphincs_sha2_256s_simple",
        "slh-dsa-sha2-256s",
    ],
    "SPHINCS+-SHAKE-128f-simple": [
        "sphincs+-shake-128f-simple",
        "sphincs_shake_128f_simple",
        "slh-dsa-shake-128f",
    ],
    "SPHINCS+-SHAKE-128s-simple": [
        "sphincs+-shake-128s-simple",
        "sphincs_shake_128s_simple",
        "slh-dsa-shake-128s",
    ],
    "SPHINCS+-SHAKE-192f-simple": [
        "sphincs+-shake-192f-simple",
        "sphincs_shake_192f_simple",
        "slh-dsa-shake-192f",
    ],
    "SPHINCS+-SHAKE-192s-simple": [
        "sphincs+-shake-192s-simple",
        "sphincs_shake_192s_simple",
        "slh-dsa-shake-192s",
    ],
    "SPHINCS+-SHAKE-256f-simple": [
        "sphincs+-shake-256f-simple",
        "sphincs_shake_256f_simple",
        "slh-dsa-shake-256f",
    ],
    "SPHINCS+-SHAKE-256s-simple": [
        "sphincs+-shake-256s-simple",
        "sphincs_shake_256s_simple",
        "slh-dsa-shake-256s",
    ],

    # Backwards-compat short alias used in older configs ("…-128f" without
    # "-simple"). Maps to the same canonical spelling as 128f-simple.
    "SPHINCS+-SHA2-128f": [
        "sphincs+-sha2-128f",
        "SPHINCS+-SHA2-128f-simple",
        "sphincs_sha2_128f",
        "sphincs_sha2_128f_simple",
    ],
}


# Auto-registered families: these are all the additional schemes liboqs 0.15
# enables that the original allowlist omitted. Each maps to itself so that
# the user-facing CLI can pass the canonical OQS spelling directly. Adding
# more entries here unlocks more sweep cells without changing call sites.
_AUTO_KEM_FAMILIES = [
    # NTRU Prime
    "sntrup761",
    # NTRU-HPS / HRSS
    "NTRU-HPS-2048-509", "NTRU-HPS-2048-677", "NTRU-HPS-4096-821", "NTRU-HPS-4096-1229",
    "NTRU-HRSS-701", "NTRU-HRSS-1373",
    # eFrodoKEM
    "eFrodoKEM-640-AES", "eFrodoKEM-640-SHAKE",
    "eFrodoKEM-976-AES", "eFrodoKEM-976-SHAKE",
    "eFrodoKEM-1344-AES", "eFrodoKEM-1344-SHAKE",
]

_AUTO_SIG_FAMILIES = [
    # MAYO (multivariate)
    "MAYO-1", "MAYO-2", "MAYO-3", "MAYO-5",
    # UOV (OV)
    "OV-Is", "OV-Ip", "OV-III", "OV-V",
    "OV-Is-pkc", "OV-Ip-pkc", "OV-III-pkc", "OV-V-pkc",
    "OV-Is-pkc-skc", "OV-Ip-pkc-skc", "OV-III-pkc-skc", "OV-V-pkc-skc",
    # CROSS (code-based)
    "cross-rsdp-128-balanced", "cross-rsdp-128-fast", "cross-rsdp-128-small",
    "cross-rsdp-192-balanced", "cross-rsdp-192-fast", "cross-rsdp-192-small",
    "cross-rsdp-256-balanced", "cross-rsdp-256-fast", "cross-rsdp-256-small",
    "cross-rsdpg-128-balanced", "cross-rsdpg-128-fast", "cross-rsdpg-128-small",
    "cross-rsdpg-192-balanced", "cross-rsdpg-192-fast", "cross-rsdpg-192-small",
    "cross-rsdpg-256-balanced", "cross-rsdpg-256-fast", "cross-rsdpg-256-small",
    # SNOVA (multivariate)
    "SNOVA_24_5_4", "SNOVA_24_5_4_SHAKE", "SNOVA_24_5_4_esk", "SNOVA_24_5_4_SHAKE_esk",
    "SNOVA_37_17_2", "SNOVA_25_8_3", "SNOVA_56_25_2", "SNOVA_49_11_3",
    "SNOVA_37_8_4", "SNOVA_24_5_5", "SNOVA_60_10_4", "SNOVA_29_6_5",
]

# Auto-populate the alias table for these (identity mapping)
for _f in _AUTO_KEM_FAMILIES + _AUTO_SIG_FAMILIES:
    if _f not in FRIENDLY_NAME_ALIASES:
        FRIENDLY_NAME_ALIASES[_f] = [_f, _f.lower()]

# SLH-DSA: dynamically register every variant from a small set of templates.
# These are all in the form SLH_DSA_<base>[_PREHASH_<hash>]_<level><speed>.
# We register every name liboqs actually exposes, identity-mapped.
_SLH_DSA_VARIANTS = []
_levels = ["128S", "128F", "192S", "192F", "256S", "256F"]
_bases = ["PURE_SHA2", "PURE_SHAKE"]
_prehash_bases = [
    "SHA2_224", "SHA2_256", "SHA2_384", "SHA2_512", "SHA2_512_224", "SHA2_512_256",
    "SHA3_224", "SHA3_256", "SHA3_384", "SHA3_512", "SHAKE_128", "SHAKE_256",
]
_prehash_inner = ["SHA2", "SHAKE"]
for _b in _bases:
    for _lvl in _levels:
        _SLH_DSA_VARIANTS.append(f"SLH_DSA_{_b}_{_lvl}")
for _pb in _prehash_bases:
    for _pi in _prehash_inner:
        for _lvl in _levels:
            _SLH_DSA_VARIANTS.append(f"SLH_DSA_{_pb}_PREHASH_{_pi}_{_lvl}")
for _f in _SLH_DSA_VARIANTS:
    if _f not in FRIENDLY_NAME_ALIASES:
        FRIENDLY_NAME_ALIASES[_f] = [_f, _f.lower()]


# Canonical type tag used by tooling that needs to know whether a friendly
# name refers to a KEM or a signature without probing the backend.
SCHEME_TYPE: Dict[str, str] = {}
for _name in FRIENDLY_NAME_ALIASES:
    if _name.startswith((
        "ML-KEM-", "HQC-", "FrodoKEM-", "eFrodoKEM-", "BIKE-",
        "Classic-McEliece-", "Kyber", "NTRU-", "sntrup",
    )):
        SCHEME_TYPE[_name] = "kem"
    else:
        SCHEME_TYPE[_name] = "signature"


DEFAULT_KEM_FRIENDLY_NAME = "ML-KEM-768"
DEFAULT_SIGNATURE_FRIENDLY_NAME = "ML-DSA-44"
