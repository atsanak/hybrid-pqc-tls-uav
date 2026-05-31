import os
from typing import Dict, Iterable, List, Optional, Tuple

from .errors import InvalidSchemePairError, UnsupportedSchemeError
from .scheme_metadata import FRIENDLY_NAME_ALIASES


def _normalize(name: str) -> str:
    return name.strip().replace("_", "-").lower()


def _alias_index() -> Dict[str, str]:
    index: Dict[str, str] = {}
    for friendly, aliases in FRIENDLY_NAME_ALIASES.items():
        index[_normalize(friendly)] = friendly
        for alias in aliases:
            index[_normalize(alias)] = friendly
    return index


def _candidate_oqs_names(friendly_name: str) -> List[str]:
    aliases = FRIENDLY_NAME_ALIASES.get(friendly_name, [])
    candidates = [friendly_name] + aliases
    # Some oqs builds expose SPHINCS+ without the '+' in name.
    candidates.extend([c.replace("+", "") for c in candidates if "+" in c])
    return list(dict.fromkeys(candidates))


def resolve_friendly_name(user_name: str) -> str:
    """Resolve user-provided name/alias to canonical friendly scheme name."""
    index = _alias_index()
    normalized = _normalize(user_name)
    if normalized in index:
        return index[normalized]
    known = ", ".join(sorted(FRIENDLY_NAME_ALIASES.keys()))
    raise UnsupportedSchemeError(
        f"Unknown PQC scheme '{user_name}'. Supported friendly names: {known}"
    )


def resolve_oqs_name(
    user_name: str, available: Iterable[str], *, scheme_kind: str
) -> Tuple[str, str]:
    """
    Resolve a user/friendly name to an available oqs mechanism name.
    Returns (friendly_name, oqs_name).
    """
    friendly_name = resolve_friendly_name(user_name)
    available_by_norm = {_normalize(name): name for name in available}
    for candidate in _candidate_oqs_names(friendly_name):
        norm = _normalize(candidate)
        if norm in available_by_norm:
            return friendly_name, available_by_norm[norm]

    raise UnsupportedSchemeError(
        f"{scheme_kind} scheme '{friendly_name}' is not available in current oqs build."
    )


def _first_available_from_friendly(
    preferred_friendly: str, available: Iterable[str], scheme_kind: str
) -> Optional[Tuple[str, str]]:
    try:
        return resolve_oqs_name(preferred_friendly, available, scheme_kind=scheme_kind)
    except UnsupportedSchemeError:
        return None


def resolve_from_env_and_config(
    available_kems: Iterable[str],
    available_signatures: Iterable[str],
    *,
    env_kem_key: str = "PQC_KEM_SCHEME",
    env_sig_key: str = "PQC_SIGNATURE_SCHEME",
    config_kem: Optional[str] = None,
    config_signature: Optional[str] = None,
    default_kem: str = "ML-KEM-768",
    default_signature: str = "ML-DSA-44",
) -> Dict[str, str]:
    """Resolve selected schemes in priority: env -> config -> defaults."""
    kem_user_name = os.getenv(env_kem_key) or config_kem or default_kem
    sig_user_name = os.getenv(env_sig_key) or config_signature or default_signature

    kem_friendly, kem_oqs = resolve_oqs_name(
        kem_user_name, available_kems, scheme_kind="KEM"
    )
    sig_friendly, sig_oqs = resolve_oqs_name(
        sig_user_name, available_signatures, scheme_kind="signature"
    )

    return {
        "kem_friendly": kem_friendly,
        "kem_oqs": kem_oqs,
        "signature_friendly": sig_friendly,
        "signature_oqs": sig_oqs,
    }


def validate_kem_signature_pair(kem_name: str, signature_name: str) -> None:
    if not kem_name or not signature_name:
        raise InvalidSchemePairError(
            "Both KEM and signature scheme names must be provided."
        )
