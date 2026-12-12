"""Shared, protocol-independent scanner exception hierarchy."""


class ScannerError(Exception):
    """Base class for expected scanner failures.

    Callers may add safe diagnostic context to the exception message or subclass
    attributes. Scanner exceptions do not automatically capture credentials,
    tokens, request bodies, or sensitive response content. Use normal exception
    chaining (``raise ... from exc``) when preserving an underlying cause.
    """


class ScannerConfigurationError(ScannerError):
    """Scanner settings or connection configuration are invalid."""


class ScopeViolationError(ScannerError):
    """A proposed scanner request falls outside the approved assessment scope."""


class ScannerTransportError(ScannerError):
    """A network operation failed and cannot be retried safely or successfully."""


class RequestBudgetExceeded(ScannerError):
    """The assessment has no remaining request attempts available."""


class FindingValidationError(ScannerError):
    """A scanner result could not be represented as a valid shared Finding."""


class ScannerExecutionError(ScannerError):
    """A scanner operation failed for another scanner-specific reason."""
