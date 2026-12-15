"""Shared public exception hierarchy for ctfshitcli.

This module is stdlib-only and has zero internal package imports so domain
models, outcome classifiers, services, and infrastructure modules can share
exception contracts without circular dependencies or HTTP/UI coupling.
"""

from __future__ import annotations

from typing import Optional

__all__ = [
    "APIError",
    "AmbiguousRequestError",
    "AuthenticationError",
    "CacheCorruptError",
    "CacheIdentityMismatchError",
    "CacheLockedError",
    "CacheResourceLimitError",
    "CacheValidationError",
    "DownloadResourceLimitError",
    "DownloadSecurityError",
    "NotFoundError",
    "OfflineCacheError",
    "RateLimitError",
    "ResponseSizeError",
    "ResponseValidationError",
    "ServerError",
    "WorkspaceConfigError",
]


class APIError(Exception):
    """Base exception for API errors."""

    def __init__(self, message: str = "", *, status_code: Optional[int] = None):
        super().__init__(message)
        self.status_code = status_code


class AuthenticationError(APIError):
    """Raised when authentication fails (HTTP 401)."""

    def __init__(self, message: str = "", *, status_code: Optional[int] = 401):
        super().__init__(message, status_code=status_code)


class NotFoundError(APIError):
    """Raised when resource not found (HTTP 404)."""

    def __init__(self, message: str = "", *, status_code: Optional[int] = 404):
        super().__init__(message, status_code=status_code)


class RateLimitError(APIError):
    """Raised when rate limited (HTTP 429)."""

    def __init__(
        self,
        message: str,
        *,
        retry_after: Optional[float] = None,
        status_code: Optional[int] = 429,
    ):
        super().__init__(message, status_code=status_code)
        self.retry_after = retry_after


class ServerError(APIError):
    """Raised when server error occurs (HTTP 5xx)."""

    def __init__(self, message: str, *, status_code: Optional[int] = None):
        super().__init__(message)
        self.status_code = status_code


class ResponseValidationError(APIError):
    """Raised when an API response is empty, malformed, oversized, or has an invalid schema."""


class ResponseSizeError(ResponseValidationError):
    """Raised when an API response exceeds its configured byte budget."""


class AmbiguousRequestError(APIError):
    """Raised when a transport, timeout, or deadline failure leaves remote state uncertain."""


class DownloadSecurityError(APIError):
    """Raised when an attachment URL, redirect, or destination violates security policy."""


class DownloadResourceLimitError(DownloadSecurityError):
    """Raised when an attachment download exceeds configured byte, file, or timeout limits."""


class WorkspaceConfigError(ValueError):
    """Raised when a workspace .ctf_config.json setting is invalid and must not silently fall back."""


class OfflineCacheError(Exception):
    """Base exception for offline cache errors."""

    def __init__(self, message: str = "", *, reason: Optional[str] = None):
        super().__init__(message)
        self.reason = reason


class CacheValidationError(OfflineCacheError, ValueError):
    """Raised when incoming or stored cache data violates schema or type contracts."""


class CacheIdentityMismatchError(OfflineCacheError, ValueError):
    """Raised when the cache event identity conflicts with the active workspace/event."""


class CacheResourceLimitError(OfflineCacheError, ValueError):
    """Raised when cache input, output, or storage exceeds configured resource limits."""


class CacheLockedError(OfflineCacheError, OSError):
    """Raised when SQLite database access fails due to locking or busy timeout."""


class CacheCorruptError(OfflineCacheError, ValueError):
    """Raised when the SQLite database file or schema is corrupt or incompatible."""
