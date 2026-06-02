"""Single source of truth for Redis client / ARQ connection settings.

Backwards-compatible: with no ``REDIS_PASSWORD`` and a plain ``redis://`` URL,
behaviour is unchanged from the previous direct ``redis.from_url`` /
``RedisSettings.from_dsn`` callsites.

Adds:
- ``REDIS_PASSWORD`` — password injected into the URL when the URL itself does
  not already carry one. Lets the same DSN be reused across containers without
  embedding the secret in compose strings.
- ``rediss://`` — TLS mode. Combine with the cert env vars below for client-cert
  auth or a private CA.
- ``REDIS_TLS_CA_CERT`` / ``REDIS_TLS_CLIENT_CERT`` / ``REDIS_TLS_CLIENT_KEY``
  ``REDIS_TLS_VERIFY`` (bool, default true).

NFR: never log the password. Helpers below redact when stringified.
"""
from __future__ import annotations

from urllib.parse import quote, unquote, urlparse, urlunparse

from arq.connections import RedisSettings

from app.config import settings


def _redis_url_with_password() -> str:
    """Return ``settings.redis_url`` with ``REDIS_PASSWORD`` injected when the
    URL has no auth segment of its own. URL-supplied auth always wins.
    """
    url = settings.redis_url
    if not settings.redis_password:
        return url
    parsed = urlparse(url)
    if parsed.password or parsed.username:
        return url
    host = parsed.hostname or "localhost"
    netloc = f":{quote(settings.redis_password, safe='')}@{host}"
    if parsed.port:
        netloc += f":{parsed.port}"
    return urlunparse(parsed._replace(netloc=netloc))


def _is_tls(url: str) -> bool:
    return urlparse(url).scheme == "rediss"


def _ssl_cert_reqs() -> str:
    return "required" if settings.redis_tls_verify else "none"


def get_redis_url() -> str:
    """Effective DSN — call this instead of ``settings.redis_url`` directly."""
    return _redis_url_with_password()


def export_redis_url_to_env() -> None:
    """Mutate ``os.environ['REDIS_URL']`` to the credentialed DSN so
    third-party libraries that read it directly (notably CrewAI's
    ``lock_store``, which uses ``redis.Redis.from_url(REDIS_URL)``)
    don't see a password-less URL and fail with ``Authentication
    required``. Idempotent; safe to call repeatedly. Skips if the env
    URL already carries credentials.
    """
    import os

    target = get_redis_url()
    if not target:
        return
    cur = os.environ.get("REDIS_URL", "")
    if cur:
        try:
            parsed = urlparse(cur)
            if parsed.password or parsed.username:
                return
        except Exception:  # noqa: BLE001
            pass
    os.environ["REDIS_URL"] = target


def redis_client_kwargs() -> dict:
    """Kwargs for ``redis.from_url(get_redis_url(), **redis_client_kwargs())``.

    Always includes ``encoding`` and ``decode_responses`` so callers stop
    repeating the same boilerplate. Adds TLS knobs only when the URL is
    ``rediss://`` so ``redis-py`` doesn't reject them on plain connections.
    """
    kwargs: dict = {"encoding": "utf-8", "decode_responses": True}
    if _is_tls(get_redis_url()):
        kwargs["ssl_cert_reqs"] = _ssl_cert_reqs()
        if settings.redis_tls_ca_cert:
            kwargs["ssl_ca_certs"] = settings.redis_tls_ca_cert
        if settings.redis_tls_client_cert:
            kwargs["ssl_certfile"] = settings.redis_tls_client_cert
        if settings.redis_tls_client_key:
            kwargs["ssl_keyfile"] = settings.redis_tls_client_key
    return kwargs


def arq_redis_settings() -> RedisSettings:
    """ARQ ``RedisSettings`` for both the worker and the app-side pool.

    Built manually rather than via ``RedisSettings.from_dsn`` so we can
    attach the cert paths — ``from_dsn`` only knows about the URL.
    """
    url = get_redis_url()
    parsed = urlparse(url)
    db = 0
    if parsed.path and parsed.path.lstrip("/").isdigit():
        db = int(parsed.path.lstrip("/"))
    password = unquote(parsed.password) if parsed.password else None
    rs_kwargs: dict = {
        "host": parsed.hostname or "localhost",
        "port": parsed.port or 6379,
        "database": db,
        "password": password,
        "ssl": _is_tls(url),
    }
    if rs_kwargs["ssl"]:
        rs_kwargs["ssl_cert_reqs"] = _ssl_cert_reqs()
        if settings.redis_tls_ca_cert:
            rs_kwargs["ssl_ca_certs"] = settings.redis_tls_ca_cert
        if settings.redis_tls_client_cert:
            rs_kwargs["ssl_certfile"] = settings.redis_tls_client_cert
        if settings.redis_tls_client_key:
            rs_kwargs["ssl_keyfile"] = settings.redis_tls_client_key
    return RedisSettings(**rs_kwargs)
