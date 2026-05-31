from typing import Dict, List, Optional, Tuple

from .errors import BackendUnavailableError

try:
    import oqs
except ImportError as exc:
    oqs = None
    _oqs_import_error = exc
else:
    _oqs_import_error = None


class OQSBackend:
    name = "oqs-python"

    def __init__(self) -> None:
        if oqs is None:
            raise BackendUnavailableError(
                "oqs-python is required but not installed. Install dependency 'oqs-python'."
            ) from _oqs_import_error

    @staticmethod
    def _call_first(obj, method_names, *args):
        for method_name in method_names:
            method = getattr(obj, method_name, None)
            if callable(method):
                return method(*args)
        raise AttributeError(
            f"None of methods {method_names} exist on {type(obj).__name__}."
        )

    def get_version(self) -> str:
        version = getattr(oqs, "__version__", None)
        if version:
            return str(version)
        return "unknown"

    def get_enabled_kems(self) -> List[str]:
        return list(oqs.get_enabled_kem_mechanisms())

    def get_enabled_signatures(self) -> List[str]:
        return list(oqs.get_enabled_sig_mechanisms())

    def generate_kem_keypair(self, kem_name: str) -> Tuple[bytes, bytes]:
        with oqs.KeyEncapsulation(kem_name) as kem:
            public_key = self._call_first(kem, ("generate_keypair",))
            secret_key = self._call_first(kem, ("export_secret_key", "export_secret_keys"))
        return public_key, secret_key

    def encapsulate(self, kem_name: str, public_key: bytes) -> Tuple[bytes, bytes]:
        with oqs.KeyEncapsulation(kem_name) as kem:
            return self._call_first(kem, ("encap_secret", "encapsulate"), public_key)

    def decapsulate(self, kem_name: str, private_key: bytes, ciphertext: bytes) -> bytes:
        with oqs.KeyEncapsulation(kem_name, secret_key=private_key) as kem:
            return self._call_first(kem, ("decap_secret", "decapsulate"), ciphertext)

    def generate_signature_keypair(self, signature_name: str) -> Tuple[bytes, bytes]:
        with oqs.Signature(signature_name) as signer:
            public_key = self._call_first(signer, ("generate_keypair",))
            private_key = self._call_first(
                signer, ("export_secret_key", "export_secret_keys")
            )
        return public_key, private_key

    def sign(self, signature_name: str, private_key: bytes, message: bytes) -> bytes:
        with oqs.Signature(signature_name, secret_key=private_key) as signer:
            return self._call_first(signer, ("sign",), message)

    def verify(
        self, signature_name: str, public_key: bytes, message: bytes, signature: bytes
    ) -> bool:
        with oqs.Signature(signature_name) as verifier:
            return bool(self._call_first(verifier, ("verify",), message, signature, public_key))

    def describe(self) -> Dict[str, str]:
        return {"backend": self.name, "version": self.get_version()}
