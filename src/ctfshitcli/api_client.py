"""
API Client Module
Async HTTP client for CTFd API with rate-limit handling, retries, and error management.

Changes in v2.0:
  - Fixed flag submission endpoint: POST /api/v1/challenges/attempt
    (replaces the incorrect /challenges/{id}/solve used in v1)
  - Added download_file() for streaming file downloads
  - Added get_challenge_files() convenience method

Changes in v3.0:
  - Added get_hints()    → GET  /api/v1/hints?challenge_id={id}
  - Added get_hint()     → GET  /api/v1/hints/{id}  (returns content if unlocked)
  - Added unlock_hint()  → POST /api/v1/unlocks      body: {target, type: "hints"}
  - Added get_team_solves() → GET /api/v1/teams/me   (None on 404 = user-mode CTFd)
"""

from __future__ import annotations

import asyncio
import json
import logging
import math
import random
import re
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Dict, List, Optional, Tuple, Type, Union

import aiohttp

from ctfshitcli.security import redact_text, sanitize_url

logger = logging.getLogger(__name__)
_IDEMPOTENT_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

DEFAULT_MAX_RESPONSE_BYTES = 2 * 1024 * 1024  # 2 MiB
DEFAULT_MAX_COLLECTION_RESPONSE_BYTES = 10 * 1024 * 1024  # 10 MiB
DEFAULT_MAX_ERROR_RESPONSE_BYTES = 64 * 1024  # 64 KiB
DEFAULT_MAX_JSON_DEPTH = 64
DEFAULT_MAX_OPERATION_TIMEOUT = 120.0

_RESPONSE_CHUNK_SIZE = 16384
_MAX_RETRY_AFTER_HEADER_LEN = 128
_MAX_CONTENT_LENGTH_DIGITS = 18
_JSON_DEPTH_TOKEN_RE = re.compile(r'\\.|["{}\[\]]')
_RETRY_AFTER_NUMERIC_RE = re.compile(r"^(\d+)(?:\.(\d{1,6}))?$")


# ─── Exceptions ──────────────────────────────────────────────────────────────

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


# ─── Helpers ─────────────────────────────────────────────────────────────────

def _validate_positive_int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{name} must be a positive integer, got {value!r}")
    return value


def _validate_non_negative_int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} must be a non-negative integer, got {value!r}")
    return value


def _validate_positive_number(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a positive number, got {value!r}")
    num = float(value)
    if not math.isfinite(num) or num <= 0.0:
        raise ValueError(f"{name} must be a finite positive number, got {value!r}")
    return num


def _is_acceptable_json_content_type(content_type: Optional[str]) -> bool:
    if not content_type:
        return True
    mime = content_type.split(";", 1)[0].strip().lower()
    if not mime:
        return True
    if mime in ("application/json", "text/json", "text/plain"):
        return True
    return mime.startswith("application/") and mime.endswith("+json")


def _declared_content_length_exceeds(raw_value: Optional[str], max_bytes: int) -> bool:
    if not raw_value:
        return False
    cleaned = raw_value.strip()
    if not (cleaned.isascii() and cleaned.isdigit()):
        return False
    if len(cleaned) > _MAX_CONTENT_LENGTH_DIGITS:
        return True
    return int(cleaned) > max_bytes


def _check_json_depth(text: str, max_depth: int) -> None:
    """Verify JSON nesting depth does not exceed `max_depth` using a linear token scan."""
    depth = 0
    in_string = False
    for match in _JSON_DEPTH_TOKEN_RE.finditer(text):
        tok = match.group(0)
        if tok == '"':
            in_string = not in_string
        elif not in_string:
            if tok in ("{", "["):
                depth += 1
                if depth > max_depth:
                    raise ResponseValidationError(
                        f"CTFd API JSON response exceeds maximum nesting depth ({max_depth})."
                    )
            elif tok in ("}", "]"):
                if depth > 0:
                    depth -= 1


# ─── Client ──────────────────────────────────────────────────────────────────

class CTFdAPIClient:
    """
    Async HTTP client for CTFd API.
    Handles authentication, rate-limiting, retries, and error responses.
    """

    # Backoff base and max for exponential backoff with jitter
    BACKOFF_BASE = 1.0   # Start with 1 second
    BACKOFF_MAX = 60.0   # Cap at 60 seconds

    def __init__(
        self,
        base_url: str,
        api_token: str,
        timeout: float = 15,
        max_retries: int = 3,
        *,
        connect_timeout: Optional[float] = None,
        operation_timeout: Optional[float] = None,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        max_error_response_bytes: int = DEFAULT_MAX_ERROR_RESPONSE_BYTES,
        max_collection_response_bytes: int = DEFAULT_MAX_COLLECTION_RESPONSE_BYTES,
        max_json_depth: int = DEFAULT_MAX_JSON_DEPTH,
    ):
        """
        Initialize CTFd API client.

        Args:
            base_url:                      CTFd platform URL (e.g., https://ctf.example.com)
            api_token:                     API token for authentication
            timeout:                       Per-attempt request timeout in seconds
            max_retries:                   Maximum additional automatic retry attempts after the initial request
            connect_timeout:               Connection timeout in seconds
            operation_timeout:             Total deadline across initial request, retries, and backoff
            max_response_bytes:            Default maximum decoded response body size in bytes
            max_error_response_bytes:      Maximum decoded error response body size in bytes
            max_collection_response_bytes: Maximum decoded response size for collection endpoints
            max_json_depth:                Maximum allowed JSON nesting depth
        """
        validated_timeout = _validate_positive_number(timeout, "timeout")
        validated_retries = _validate_non_negative_int(max_retries, "max_retries")
        validated_connect = (
            min(10.0, validated_timeout)
            if connect_timeout is None
            else _validate_positive_number(connect_timeout, "connect_timeout")
        )
        if operation_timeout is None:
            if validated_retries == 0:
                validated_op_timeout = validated_timeout
            else:
                validated_op_timeout = min(
                    validated_timeout * (1 + validated_retries) + min(validated_timeout, 30.0),
                    DEFAULT_MAX_OPERATION_TIMEOUT,
                )
        else:
            validated_op_timeout = _validate_positive_number(operation_timeout, "operation_timeout")

        self.base_url = base_url.rstrip("/")
        self.api_token = api_token
        self.timeout = validated_timeout
        self.connect_timeout = validated_connect
        self.operation_timeout = validated_op_timeout
        self.max_retries = validated_retries
        self.max_response_bytes = _validate_positive_int(max_response_bytes, "max_response_bytes")
        self.max_error_response_bytes = _validate_positive_int(
            max_error_response_bytes, "max_error_response_bytes"
        )
        self.max_collection_response_bytes = _validate_positive_int(
            max_collection_response_bytes, "max_collection_response_bytes"
        )
        self.max_json_depth = _validate_positive_int(max_json_depth, "max_json_depth")
        self.session: Optional[aiohttp.ClientSession] = None

    # ── Context Manager ──────────────────────────────────────────────────────

    async def __aenter__(self):
        """Context manager entry — opens aiohttp session."""
        await self.connect()
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit — closes aiohttp session."""
        await self.disconnect()

    async def connect(self) -> None:
        """Initialize aiohttp session with connector pooling."""
        if self.session is None:
            timeout = aiohttp.ClientTimeout(total=self.timeout, connect=self.connect_timeout)
            connector = aiohttp.TCPConnector(limit=20, ttl_dns_cache=300)
            self.session = aiohttp.ClientSession(
                timeout=timeout,
                connector=connector,
            )
            if hasattr(self.session, "_retry_connection"):
                self.session._retry_connection = False  # type: ignore[attr-defined]
            logger.debug("API client connected")

    async def disconnect(self) -> None:
        """Close aiohttp session."""
        if self.session is not None:
            await self.session.close()
            self.session = None
            logger.debug("API client disconnected")

    # ── Headers ──────────────────────────────────────────────────────────────

    def _get_headers(self) -> Dict[str, str]:
        """
        Get request headers with authentication.

        Returns:
            Dictionary of HTTP headers.
        """
        return {
            "Authorization": f"Token {self.api_token}",
            "Content-Type": "application/json",
        }

    # ── Retry / Backoff ──────────────────────────────────────────────────────

    def _parse_retry_after(self, header_value: Optional[str]) -> Optional[float]:
        """
        Parse Retry-After header (delay-seconds or HTTP-date) without shrinking huge delays.

        Returns:
            Delay in seconds (>= 0.0, or math.inf for valid huge numeric delays),
            or None if absent/malformed.
        """
        if header_value is None:
            return None
        raw = str(header_value).strip()
        if not raw or len(raw) > _MAX_RETRY_AFTER_HEADER_LEN:
            return None

        lowered = raw.lower()
        if lowered in ("nan", "inf", "+inf", "-inf", "infinity", "+infinity", "-infinity"):
            return None

        num_match = _RETRY_AFTER_NUMERIC_RE.match(raw)
        if num_match:
            int_part = num_match.group(1).lstrip("0") or "0"
            if len(int_part) > 12:
                return math.inf
            seconds = float(raw)
            return seconds if math.isfinite(seconds) and seconds >= 0.0 else None

        if raw[0] in ("+", "-"):
            return None

        try:
            target_dt = parsedate_to_datetime(raw)
        except (TypeError, ValueError, OverflowError, IndexError):
            return None

        if target_dt is None:
            return None
        if target_dt.tzinfo is None:
            target_dt = target_dt.replace(tzinfo=timezone.utc)
        seconds = (target_dt - datetime.now(timezone.utc)).total_seconds()
        if not math.isfinite(seconds):
            return None
        return max(0.0, seconds)

    def _compute_rate_limit_delay(
        self,
        attempt: int,
        retry_after: Optional[str] = None,
        *,
        remaining_budget: Optional[float] = None,
        max_attempts: Optional[int] = None,
    ) -> float:
        """Compute bounded 429 retry delay or raise RateLimitError if budget/cap exceeded."""
        total_attempts = max_attempts if max_attempts is not None else (1 + self.max_retries)
        parsed_delay = self._parse_retry_after(retry_after)
        if parsed_delay is not None:
            if parsed_delay > self.BACKOFF_MAX:
                raise RateLimitError(
                    f"Rate limited: Retry-After ({parsed_delay:.1f}s) exceeds maximum retry delay ({self.BACKOFF_MAX:.0f}s).",
                    retry_after=parsed_delay,
                )
            if remaining_budget is not None and parsed_delay >= remaining_budget:
                raise RateLimitError(
                    f"Rate limited: Retry-After ({parsed_delay:.1f}s) exceeds remaining operation budget.",
                    retry_after=parsed_delay,
                )
            delay = parsed_delay
        else:
            backoff = min(self.BACKOFF_BASE * (2 ** attempt), self.BACKOFF_MAX)
            delay = min(backoff * random.uniform(0.8, 1.2), self.BACKOFF_MAX)
            if remaining_budget is not None and delay >= remaining_budget:
                raise RateLimitError(
                    f"Rate limited after {attempt + 1} attempt(s): retry backoff exceeds remaining operation budget."
                )

        logger.warning(
            "Rate limited. Backing off for %.2fs (attempt %d/%d)",
            delay,
            attempt + 1,
            total_attempts,
        )
        return delay

    async def _handle_rate_limit(
        self,
        attempt: int,
        retry_after: Optional[str] = None,
        *,
        remaining_budget: Optional[float] = None,
        max_attempts: Optional[int] = None,
    ) -> None:
        """
        Handle HTTP 429 (Too Many Requests) using Retry-After or exponential backoff + jitter.

        Raises RateLimitError without sleeping if Retry-After or backoff exceeds
        `BACKOFF_MAX` or the remaining operation deadline.
        """
        delay = self._compute_rate_limit_delay(
            attempt,
            retry_after=retry_after,
            remaining_budget=remaining_budget,
            max_attempts=max_attempts,
        )
        if delay > 0.0:
            await asyncio.sleep(delay)

    # ── Bounded Body Reading ─────────────────────────────────────────────────

    async def _read_bounded_body(
        self,
        response: aiohttp.ClientResponse,
        max_bytes: int,
        deadline: float,
    ) -> bytes:
        content_encoding = (response.headers.get("Content-Encoding") or "").strip().lower()
        if not content_encoding or content_encoding == "identity":
            if _declared_content_length_exceeds(response.headers.get("Content-Length"), max_bytes):
                response.close()
                raise ResponseSizeError(
                    f"CTFd API response declared Content-Length exceeds limit ({max_bytes} bytes)."
                )

        chunks: List[bytes] = []
        total = 0
        async for chunk in response.content.iter_chunked(_RESPONSE_CHUNK_SIZE):
            if time.monotonic() > deadline:
                response.close()
                raise asyncio.TimeoutError("Operation deadline exceeded while reading API response.")
            total += len(chunk)
            if total > max_bytes:
                response.close()
                raise ResponseSizeError(
                    f"CTFd API response body exceeded limit ({max_bytes} bytes)."
                )
            chunks.append(chunk)
        return b"".join(chunks)

    async def _extract_error_message(
        self,
        response: aiohttp.ClientResponse,
        deadline: float,
    ) -> Optional[str]:
        try:
            raw_bytes = await self._read_bounded_body(
                response, self.max_error_response_bytes, deadline
            )
            if not raw_bytes.strip():
                return None
            text = raw_bytes.decode("utf-8")
            _check_json_depth(text, min(self.max_json_depth, 16))
            parsed = json.loads(text)
        except (
            asyncio.TimeoutError,
            aiohttp.ClientError,
            ResponseValidationError,
            UnicodeDecodeError,
            json.JSONDecodeError,
            RecursionError,
            ValueError,
        ):
            return None

        if not isinstance(parsed, dict):
            return None
        msg = parsed.get("message")
        if isinstance(msg, str) and msg.strip():
            return redact_text(msg.strip())[:300]
        errors = parsed.get("errors")
        if isinstance(errors, str) and errors.strip():
            return redact_text(errors.strip())[:300]
        return None

    # ── Core Request ─────────────────────────────────────────────────────────

    async def _request(
        self,
        method: str,
        endpoint: str,
        data: Optional[Dict[str, Any]] = None,
        params: Optional[Dict[str, Any]] = None,
        *,
        max_bytes: Optional[int] = None,
        operation_timeout: Optional[float] = None,
    ) -> Dict[str, Any]:
        """
        Execute HTTP request with retry logic, bounded response reading, and error handling.

        Args:
            method:    HTTP method (GET, POST, etc.)
            endpoint:  API endpoint path (e.g., /api/v1/challenges)
            data:      JSON payload for POST/PUT requests
            params:    Query parameters
            max_bytes: Optional response byte budget override

        Returns:
            Parsed JSON dict response.

        Raises:
            AuthenticationError:     If token is invalid (401).
            NotFoundError:           If resource not found (404).
            RateLimitError:          If rate limited (429) after retries or Retry-After exceeds budget.
            ServerError:             If server error (5xx) after retries.
            ResponseSizeError:       If response exceeds byte budget.
            ResponseValidationError: If 2xx body is empty, non-UTF-8, malformed, or non-dict.
            AmbiguousRequestError:   If network, timeout, or deadline failure occurs.
            APIError:                For other API errors.
        """
        session = self.session
        if session is None:
            await self.connect()
            session = self.session
        if session is None:
            raise APIError("API client session failed to initialize.")

        method_upper = method.upper()
        url = f"{self.base_url}{endpoint}"
        headers = self._get_headers()
        can_retry = method_upper in _IDEMPOTENT_METHODS
        max_attempts = (1 + self.max_retries) if can_retry else 1
        effective_op_timeout = self.operation_timeout
        if operation_timeout is not None:
            effective_op_timeout = min(
                effective_op_timeout,
                _validate_positive_number(operation_timeout, "operation_timeout"),
            )
        deadline = time.monotonic() + effective_op_timeout
        effective_max_bytes = max_bytes if max_bytes is not None else self.max_response_bytes

        for attempt in range(max_attempts):
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                raise AmbiguousRequestError(
                    f"Connection failed after {attempt} attempt(s): operation deadline exceeded."
                )

            attempt_total = min(self.timeout, remaining)
            attempt_connect = min(self.connect_timeout, attempt_total)
            req_timeout = aiohttp.ClientTimeout(total=attempt_total, connect=attempt_connect)
            req_headers = dict(headers)
            if not can_retry or attempt >= max_attempts - 1:
                # Prevent aiohttp from reusing a stale keepalive socket and issuing a hidden retry
                req_headers["Connection"] = "close"

            retry_delay: Optional[float] = None
            parsed_result: Optional[Dict[str, Any]] = None
            known_http_rejection: Optional[APIError] = None

            async def _execute_attempt() -> Tuple[Optional[Dict[str, Any]], Optional[float]]:
                nonlocal known_http_rejection
                local_retry_delay: Optional[float] = None
                local_parsed: Optional[Dict[str, Any]] = None
                async with session.request(
                    method_upper,
                    url,
                    json=data,
                    params=params,
                    headers=req_headers,
                    allow_redirects=False,
                    timeout=req_timeout,
                ) as response:
                    if 300 <= response.status < 400:
                        location = sanitize_url(response.headers.get("Location", ""))
                        logger.warning(
                            "Rejected HTTP redirect (%d) on %s %s -> %s",
                            response.status,
                            method_upper,
                            endpoint,
                            location or "<no location>",
                        )
                        raise APIError(
                            f"Unexpected HTTP redirect ({response.status}) for {method_upper} {endpoint}; "
                            "redirects are disabled for API requests.",
                            status_code=response.status,
                        )

                    if response.status == 429:
                        retry_after_hdr = response.headers.get("Retry-After")
                        if can_retry and attempt < max_attempts - 1:
                            local_retry_delay = self._compute_rate_limit_delay(
                                attempt,
                                retry_after=retry_after_hdr,
                                remaining_budget=deadline - time.monotonic(),
                                max_attempts=max_attempts,
                            )
                        else:
                            parsed_delay = self._parse_retry_after(retry_after_hdr)
                            raise RateLimitError(
                                f"Rate limited after {attempt + 1} attempt(s)",
                                retry_after=parsed_delay,
                            )

                    elif response.status == 401:
                        known_http_rejection = AuthenticationError(
                            "Authentication failed. Invalid or expired token. "
                            "Response: No details"
                        )
                        error_msg = await self._extract_error_message(response, deadline)
                        raise AuthenticationError(
                            "Authentication failed. Invalid or expired token. "
                            f"Response: {error_msg or 'No details'}"
                        )

                    elif response.status == 404:
                        raise NotFoundError(f"Resource not found: {endpoint}")

                    elif response.status >= 500:
                        if can_retry and attempt < max_attempts - 1:
                            backoff = min(self.BACKOFF_BASE * (2 ** attempt), self.BACKOFF_MAX)
                            jitter = min(backoff * random.uniform(0.8, 1.2), self.BACKOFF_MAX)
                            rem_after_resp = deadline - time.monotonic()
                            if jitter < rem_after_resp:
                                logger.warning(
                                    "Server error %d. Retrying in %.2fs (attempt %d/%d)",
                                    response.status,
                                    jitter,
                                    attempt + 1,
                                    max_attempts,
                                )
                                local_retry_delay = jitter
                        if local_retry_delay is None:
                            raise ServerError(
                                f"Server error ({response.status}). "
                                "CTFd platform may be temporarily unavailable.",
                                status_code=response.status,
                            )

                    elif response.status >= 400:
                        known_http_rejection = APIError(
                            f"API error: HTTP {response.status}",
                            status_code=response.status,
                        )
                        error_msg = await self._extract_error_message(response, deadline)
                        raise APIError(
                            f"API error: {error_msg or f'HTTP {response.status}'}",
                            status_code=response.status,
                        )

                    elif response.status < 200:
                        raise APIError(
                            f"Unexpected HTTP status {response.status} for {endpoint}",
                            status_code=response.status,
                        )

                    else:
                        content_type = response.headers.get("Content-Type")
                        if not _is_acceptable_json_content_type(content_type):
                            response.close()
                            raise ResponseValidationError(
                                f"Unexpected Content-Type {content_type!r} for CTFd API response."
                            )

                        raw_bytes = await self._read_bounded_body(
                            response, effective_max_bytes, deadline
                        )
                        if response.status == 204 or not raw_bytes.strip():
                            raise ResponseValidationError(
                                "CTFd API returned an empty response body."
                            )

                        try:
                            text = raw_bytes.decode("utf-8")
                        except UnicodeDecodeError as exc:
                            raise ResponseValidationError(
                                "CTFd API returned invalid UTF-8 response body."
                            ) from exc

                        _check_json_depth(text, self.max_json_depth)

                        try:
                            parsed = json.loads(text)
                        except (json.JSONDecodeError, ValueError, RecursionError) as exc:
                            raise ResponseValidationError(
                                "CTFd API returned malformed JSON response."
                            ) from exc

                        if not isinstance(parsed, dict):
                            raise ResponseValidationError(
                                f"Expected JSON object from CTFd API, got {type(parsed).__name__}."
                            )

                        local_parsed = parsed
                return local_parsed, local_retry_delay

            try:
                parsed_result, retry_delay = await asyncio.wait_for(
                    _execute_attempt(),
                    timeout=attempt_total,
                )

                if parsed_result is not None:
                    if time.monotonic() > deadline:
                        raise AmbiguousRequestError(
                            f"Connection failed after {attempt + 1} attempt(s): operation deadline exceeded."
                        )
                    return parsed_result

                if retry_delay is not None:
                    if retry_delay > 0.0:
                        await asyncio.sleep(retry_delay)
                    continue

            except (asyncio.TimeoutError, aiohttp.ClientError) as exc:
                if known_http_rejection is not None:
                    raise known_http_rejection from exc
                if can_retry and attempt < max_attempts - 1:
                    backoff = min(self.BACKOFF_BASE * (2 ** attempt), self.BACKOFF_MAX)
                    jitter = min(backoff * random.uniform(0.8, 1.2), self.BACKOFF_MAX)
                    rem_after_err = deadline - time.monotonic()
                    if jitter < rem_after_err:
                        logger.warning(
                            "Network error: %s: %s. Retrying in %.2fs (attempt %d/%d)",
                            type(exc).__name__,
                            redact_text(str(exc)),
                            jitter,
                            attempt + 1,
                            max_attempts,
                        )
                        await asyncio.sleep(jitter)
                        continue
                raise AmbiguousRequestError(
                    f"Connection failed after {attempt + 1} attempt(s): {redact_text(str(exc))}"
                ) from exc

            except APIError:
                raise

        raise APIError("Request failed: retry budget exhausted")

    # ── Envelope Validation ──────────────────────────────────────────────────

    def _extract_envelope_data(
        self,
        response: Dict[str, Any],
        *,
        expected_type: Union[Type[dict], Type[list]],
        endpoint: str,
        allow_none: bool = False,
    ) -> Any:
        success = response.get("success")
        if success is False:
            msg = response.get("message")
            detail = redact_text(str(msg)) if msg else "unknown error"
            raise APIError(f"CTFd API reported failure for {endpoint}: {detail}")
        if success is not None and not isinstance(success, bool):
            raise ResponseValidationError(
                f"Invalid 'success' field type in response from {endpoint}."
            )

        if "data" not in response:
            raise ResponseValidationError(
                f"Missing 'data' field in response from {endpoint}."
            )
        payload = response["data"]
        if payload is None and allow_none:
            return None
        if not isinstance(payload, expected_type):
            raise ResponseValidationError(
                f"Unexpected 'data' type in response from {endpoint}: "
                f"expected {expected_type.__name__}, got {type(payload).__name__}."
            )
        return payload

    def _validate_dict_list(self, items: List[Any], endpoint: str) -> List[Dict[str, Any]]:
        for item in items:
            if not isinstance(item, dict):
                raise ResponseValidationError(
                    f"Unexpected item type in '{endpoint}' list: expected dict, got {type(item).__name__}."
                )
        return items

    # ── Challenge Endpoints ───────────────────────────────────────────────────

    async def get_challenges(self) -> List[Dict[str, Any]]:
        """
        Fetch all available challenges.

        Returns:
            List of challenge objects with ID, name, category, points, files, etc.
        """
        logger.debug("Fetching challenges from CTFd")
        response = await self._request(
            "GET",
            "/api/v1/challenges",
            max_bytes=self.max_collection_response_bytes,
        )
        data = self._extract_envelope_data(
            response, expected_type=list, endpoint="/api/v1/challenges"
        )
        return self._validate_dict_list(data, "/api/v1/challenges")

    async def get_challenge(
        self,
        challenge_id: int,
        *,
        operation_timeout: Optional[float] = None,
    ) -> Dict[str, Any]:
        """
        Fetch a specific challenge by ID (full details including files).

        Args:
            challenge_id: Challenge ID.
            operation_timeout: Optional per-call deadline cap in seconds.

        Returns:
            Challenge object with full details (description, files, hints, etc.)
        """
        logger.debug("Fetching challenge %s", challenge_id)
        endpoint = f"/api/v1/challenges/{challenge_id}"
        response = await self._request("GET", endpoint, operation_timeout=operation_timeout)
        return self._extract_envelope_data(
            response, expected_type=dict, endpoint=endpoint
        )

    async def get_challenge_files(self, challenge_id: int) -> List[str]:
        """
        Convenience method — fetch file URLs for a specific challenge.

        Args:
            challenge_id: Challenge ID.

        Returns:
            List of file URL strings (relative paths from CTFd).
        """
        challenge = await self.get_challenge(challenge_id)
        files = challenge.get("files")
        if files is None:
            return []
        if not isinstance(files, list) or any(not isinstance(f, str) for f in files):
            raise ResponseValidationError(
                f"Invalid 'files' field in challenge #{challenge_id} response."
            )
        return files

    # ── Flag Submission ───────────────────────────────────────────────────────

    async def submit_flag(
        self,
        challenge_id: int,
        flag: str,
        *,
        operation_timeout: Optional[float] = None,
    ) -> Dict[str, Any]:
        """
        Submit a flag for a specific challenge.

        Uses the correct CTFd v1 endpoint: POST /api/v1/challenges/attempt
        Body: {"challenge_id": <id>, "submission": "<flag>"}

        Args:
            challenge_id: Challenge ID.
            flag:         Flag string to submit.
            operation_timeout: Optional per-call deadline cap in seconds.

        Returns:
            Response dict. Key fields:
                success (bool) — True if request succeeded
                data.status    — "correct" | "incorrect" | "already_solved" | "paused"
                data.message   — Human-readable result message

        Raises:
            NotFoundError: If challenge doesn't exist.
            APIError:      If request fails.
        """
        logger.info("Submitting flag for challenge %s", challenge_id)
        response = await self._request(
            "POST",
            "/api/v1/challenges/attempt",
            data={
                "challenge_id": challenge_id,
                "submission": flag,
            },
            operation_timeout=operation_timeout,
        )
        return response

    # ── Scoreboard ───────────────────────────────────────────────────────────

    async def get_scoreboard(self) -> List[Dict[str, Any]]:
        """
        Fetch the CTFd scoreboard.

        Returns:
            List of team scores sorted by ranking.
        """
        logger.debug("Fetching scoreboard")
        response = await self._request(
            "GET",
            "/api/v1/scoreboard",
            max_bytes=self.max_collection_response_bytes,
        )
        data = self._extract_envelope_data(
            response, expected_type=list, endpoint="/api/v1/scoreboard"
        )
        return self._validate_dict_list(data, "/api/v1/scoreboard")

    # ── User ─────────────────────────────────────────────────────────────────

    async def get_user_info(self) -> Dict[str, Any]:
        """
        Fetch current user information.

        Returns:
            User object with ID, name, team info, score, etc.
        """
        logger.debug("Fetching user info")
        response = await self._request("GET", "/api/v1/users/me")
        return self._extract_envelope_data(
            response, expected_type=dict, endpoint="/api/v1/users/me"
        )

    async def check_token_validity(self) -> bool:
        """
        Check if the stored API token is valid.

        Returns:
            True if token is valid, False otherwise.
        """
        try:
            await self.get_user_info()
            logger.info("API token is valid")
            return True
        except AuthenticationError:
            logger.error("API token is invalid or expired")
            return False
        except APIError as e:
            logger.warning("Could not validate token: %s", redact_text(str(e)))
            return False

    # ── Hints ─────────────────────────────────────────────────────────────────

    async def get_hints(self, challenge_id: int) -> List[Dict[str, Any]]:
        """
        Fetch all hints for a specific challenge.

        Returns a list of hint objects. For locked hints, 'content' will be
        None. For unlocked hints, 'content' contains the hint text.

        CTFd endpoint: GET /api/v1/hints?challenge_id={id}

        Args:
            challenge_id: Challenge ID to fetch hints for.

        Returns:
            List of hint dicts with fields: id, challenge_id, cost, content.
        """
        logger.debug("Fetching hints for challenge %s", challenge_id)
        response = await self._request(
            "GET", "/api/v1/hints", params={"challenge_id": challenge_id}
        )
        data = self._extract_envelope_data(
            response, expected_type=list, endpoint="/api/v1/hints"
        )
        return self._validate_dict_list(data, "/api/v1/hints")

    async def get_hint(self, hint_id: int) -> Dict[str, Any]:
        """
        Fetch a single hint by ID.

        If the hint has already been unlocked (or is free), 'content' will
        contain the hint text. Otherwise 'content' will be None.

        CTFd endpoint: GET /api/v1/hints/{id}

        Args:
            hint_id: Hint ID.

        Returns:
            Hint dict with fields: id, challenge_id, cost, content.
        """
        logger.debug("Fetching hint %s", hint_id)
        endpoint = f"/api/v1/hints/{hint_id}"
        response = await self._request("GET", endpoint)
        return self._extract_envelope_data(
            response, expected_type=dict, endpoint=endpoint
        )

    async def unlock_hint(self, hint_id: int) -> Dict[str, Any]:
        """
        Unlock (purchase) a hint, deducting its cost from the team/user score.

        CTFd endpoint: POST /api/v1/unlocks
        Body: {"target": <hint_id>, "type": "hints"}

        After a successful unlock, call get_hint(hint_id) to retrieve the
        content — the unlock response itself does not return the hint text.

        Args:
            hint_id: ID of the hint to unlock.

        Returns:
            Unlock response dict (success bool + data).

        Raises:
            APIError: If unlock fails (e.g. insufficient points).
        """
        logger.info("Unlocking hint %s", hint_id)
        response = await self._request(
            "POST",
            "/api/v1/unlocks",
            data={"target": hint_id, "type": "hints"},
        )
        return response

    # ── Team ─────────────────────────────────────────────────────────────────

    async def get_team_solves(self) -> Optional[Dict[str, Any]]:
        """
        Fetch the current team's information and solve list.

        Only works on team-mode CTFd instances. Returns None on 404
        (user-mode CTFd) so the caller can fall back to solved_by_me logic.

        CTFd endpoint: GET /api/v1/teams/me

        Returns:
            Team dict (includes 'solves' list) or None if user-mode CTFd.
        """
        logger.debug("Fetching team info (team mode)")
        try:
            response = await self._request("GET", "/api/v1/teams/me")
            return self._extract_envelope_data(
                response,
                expected_type=dict,
                endpoint="/api/v1/teams/me",
                allow_none=True,
            )
        except NotFoundError:
            logger.info(
                "GET /api/v1/teams/me returned 404 — this is a user-mode CTFd instance."
            )
            return None
