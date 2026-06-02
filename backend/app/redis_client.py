import redis.asyncio as redis

from app.redis_config import get_redis_url, redis_client_kwargs

_client: redis.Redis | None = None


async def get_redis() -> redis.Redis:
    global _client
    if _client is None:
        _client = redis.from_url(get_redis_url(), **redis_client_kwargs())
    return _client


async def close_redis() -> None:
    global _client
    if _client is not None:
        await _client.aclose()
        _client = None
