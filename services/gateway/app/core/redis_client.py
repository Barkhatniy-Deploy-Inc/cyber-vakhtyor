"""Redis async client singleton owned by the FastAPI lifespan."""

from __future__ import annotations

from redis.asyncio import Redis


class RedisPool:
    """Lazily created singleton Redis client.

    ``Redis.from_url`` does not open a socket until the first command, so
    constructing the pool never blocks application startup. Readiness probes
    are responsible for reporting an unavailable Redis.
    """

    def __init__(
        self,
        url: str,
        *,
        connect_timeout: float = 2.0,
        socket_timeout: float = 2.0,
    ) -> None:
        self.url = url
        self.connect_timeout = connect_timeout
        self.socket_timeout = socket_timeout
        self._client: Redis | None = None

    @property
    def client(self) -> Redis:
        if self._client is None:
            self._client = Redis.from_url(
                self.url,
                socket_connect_timeout=self.connect_timeout,
                socket_timeout=self.socket_timeout,
            )
        return self._client

    async def connect(self) -> Redis:
        return self.client

    async def ping(self) -> bool:
        try:
            return bool(await self.client.ping())
        except Exception:  # noqa: BLE001 - readiness must fail closed
            return False

    async def close(self) -> None:
        client = self._client
        self._client = None
        if client is not None:
            await client.aclose()


def create_redis_pool(
    url: str, *, connect_timeout: float = 2.0, socket_timeout: float = 2.0
) -> RedisPool:
    return RedisPool(
        url, connect_timeout=connect_timeout, socket_timeout=socket_timeout
    )
