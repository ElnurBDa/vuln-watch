from arq import create_pool
from arq.connections import ArqRedis

from app.redis_config import arq_redis_settings

_pool: ArqRedis | None = None


async def get_arq_pool() -> ArqRedis:
    global _pool
    if _pool is None:
        _pool = await create_pool(arq_redis_settings())
    return _pool


async def close_arq_pool() -> None:
    global _pool
    if _pool is not None:
        try:
            await _pool.close(close_connection_pool=True)
        except TypeError:
            await _pool.close()
        _pool = None
