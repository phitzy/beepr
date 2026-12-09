"""Shared HTTP helper with consistent error handling for all providers.

Maps transport and HTTP failures onto a small set of exceptions so the
enrichment pipeline can report *why* a provider failed (rate limit, auth,
timeout, ...) instead of a raw traceback.
"""

from __future__ import annotations

import time
from typing import Any

import requests

from beepr.config import settings


class ProviderError(Exception):
    """Base class for provider failures."""


class MissingAPIKey(ProviderError):
    """The provider's API key is not configured."""


class RateLimited(ProviderError):
    """The provider returned HTTP 429."""


class AuthError(ProviderError):
    """The provider rejected the API key (401/403)."""


class NotFound(ProviderError):
    """The provider has no record of the indicator (404).

    This is *not* evidence of anything; callers should treat it as
    "no data" rather than as a failure that affects risk.
    """


def get_json(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    params: dict[str, Any] | None = None,
    provider: str = "provider",
    timeout: float | None = None,
    retries: int | None = None,
) -> dict[str, Any]:
    """GET ``url`` and return the decoded JSON body.

    Retries transient failures (timeouts, connection errors, 5xx) with a short
    backoff. Rate limits are not retried: free-tier quotas are per-minute or
    per-day, so waiting a few seconds rarely helps.
    """
    timeout = settings.HTTP_TIMEOUT if timeout is None else timeout
    retries = settings.HTTP_RETRIES if retries is None else retries

    last_exc: Exception | None = None
    for attempt in range(retries + 1):
        try:
            resp = requests.get(url, headers=headers, params=params, timeout=timeout)
        except requests.Timeout as exc:
            last_exc = ProviderError(f"{provider}: request timed out after {timeout:g}s")
            last_exc.__cause__ = exc
        except requests.ConnectionError as exc:
            last_exc = ProviderError(f"{provider}: connection failed ({exc.__class__.__name__})")
            last_exc.__cause__ = exc
        else:
            status = resp.status_code
            if status == 404:
                raise NotFound(f"{provider}: no record for this indicator")
            if status == 429:
                raise RateLimited(f"{provider}: rate limit exceeded (HTTP 429)")
            if status in (401, 403):
                raise AuthError(f"{provider}: API key rejected (HTTP {status})")
            if status >= 500:
                last_exc = ProviderError(f"{provider}: server error (HTTP {status})")
            elif status >= 400:
                raise ProviderError(f"{provider}: request failed (HTTP {status}) {_short_body(resp)}")
            else:
                try:
                    return resp.json()
                except ValueError as exc:
                    raise ProviderError(f"{provider}: response was not valid JSON") from exc

        if attempt < retries:
            time.sleep(min(2 ** attempt, 4))

    assert last_exc is not None
    raise last_exc


def _short_body(resp: requests.Response, limit: int = 200) -> str:
    text = (resp.text or "").strip().replace("\n", " ")
    return text[:limit]
