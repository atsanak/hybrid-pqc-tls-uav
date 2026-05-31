class CryptoBackendError(Exception):
    """Base error for crypto backend failures."""


class BackendUnavailableError(CryptoBackendError):
    """Raised when oqs-python backend is not installed or loadable."""


class UnsupportedSchemeError(CryptoBackendError):
    """Raised when a requested scheme is not available in the backend."""


class InvalidSchemePairError(CryptoBackendError):
    """Raised when the selected KEM/signature pair is invalid."""
