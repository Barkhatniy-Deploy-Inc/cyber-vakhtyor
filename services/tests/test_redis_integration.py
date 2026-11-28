import asyncio
import importlib.util
import os
import shutil
import socket
import subprocess
import tempfile
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path

import pytest
from redis.asyncio import Redis


def load_gateway():
    s = importlib.util.spec_from_file_location(
        "gateway", Path(__file__).parents[1] / "gateway" / "app.py"
    )
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


def _wait_tcp(host: str, port: int, proc=None) -> bool:
    dl = time.monotonic() + 10.0
    while time.monotonic() < dl:
        if proc is not None and proc.poll() is not None:
            return False
        try:
            with socket.create_connection((host, port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.05)
    return False


@pytest.fixture(scope="session")
def redis_service_url():
    if os.getenv("TEST_REDIS_URL"):
        yield os.getenv("TEST_REDIS_URL")
        return
    tok, cid, lproc, tdir = uuid.uuid4().hex, None, None, None
    try:
        try:
            p = subprocess.run(
                [
                    "docker",
                    "run",
                    "-d",
                    "--rm",
                    "-p",
                    "127.0.0.1::6379",
                    "redis:7.4-alpine",
                    "redis-server",
                    "--requirepass",
                    tok,
                    "--maxmemory",
                    "32mb",
                    "--maxmemory-policy",
                    "noeviction",
                ],
                capture_output=True,
                text=True,
                check=True,
                timeout=120,
            )
            cid = p.stdout.strip()
            pp = subprocess.run(
                ["docker", "port", cid, "6379/tcp"],
                capture_output=True,
                text=True,
                check=True,
                timeout=10,
            )
            hp = int(pp.stdout.strip().splitlines()[0].rsplit(":", 1)[1])
            if not _wait_tcp("127.0.0.1", hp):
                pytest.fail("container unreachable")
            yield f"redis://:{tok}@127.0.0.1:{hp}/15"
            return
        except (OSError, subprocess.SubprocessError, ValueError, IndexError):
            if cid:
                subprocess.run(
                    ["docker", "rm", "-f", cid],
                    capture_output=True,
                    check=False,
                    timeout=10,
                )
                cid = None
        for _ in range(5):
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("127.0.0.1", 0))
                fp = int(s.getsockname()[1])
            tdir = tempfile.mkdtemp(prefix="cv_redis_")
            lproc = subprocess.Popen(
                [
                    "redis-server",
                    "--bind",
                    "127.0.0.1",
                    "--port",
                    str(fp),
                    "--requirepass",
                    tok,
                    "--dir",
                    tdir,
                    "--save",
                    "",
                    "--appendonly",
                    "no",
                    "--maxmemory",
                    "32mb",
                    "--maxmemory-policy",
                    "noeviction",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            if _wait_tcp("127.0.0.1", fp, proc=lproc):
                break
            if lproc.poll() is None:
                lproc.terminate()
            shutil.rmtree(tdir, ignore_errors=True)
            lproc = None
        if lproc is None or lproc.poll() is not None:
            pytest.fail("redis-server failed")
        yield f"redis://:{tok}@127.0.0.1:{fp}/15"
    finally:
        if cid:
            subprocess.run(
                ["docker", "rm", "-f", cid],
                capture_output=True,
                check=False,
                timeout=10,
            )
        if lproc is not None:
            lproc.terminate()
            try:
                lproc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                lproc.kill()
        if tdir:
            shutil.rmtree(tdir, ignore_errors=True)


@pytest.fixture
def gateway():
    return load_gateway()


@asynccontextmanager
async def isolated_redis(url: str):
    env = f"test_{uuid.uuid4().hex[:12]}"
    c = Redis.from_url(url, socket_connect_timeout=1.5, socket_timeout=1.5)
    try:
        await c.ping()
        yield c, env
    finally:
        for pat in (f"cv:{env}:*", f"cv:{env}_b:*"):
            cur = 0
            while True:
                cur, keys = await c.scan(cursor=cur, match=pat, count=100)
                if keys:
                    await c.delete(*keys)
                if cur == 0:
                    break
        await c.aclose()


@pytest.mark.asyncio
async def test_rate_limiter_and_cache_contracts(gateway, redis_service_url):
    async with isolated_redis(redis_service_url) as (r, env):
        inst = [
            gateway.RedisRateLimiter(r, limit=10, window_seconds=10.0, env=env)
            for _ in range(4)
        ]
        decs = await asyncio.gather(*[inst[i % 4].check("chat") for i in range(45)])
        assert (
            sum(1 for d in decs if d.status == "allowed" and d.retry_after_seconds == 0)
            == 10
        )
        assert (
            sum(1 for d in decs if d.status == "denied" and d.retry_after_seconds >= 1)
            == 35
        )
        rl = gateway.RedisRateLimiter(
            r, limit=1, window_seconds=0.3, env=env, default_subject="a"
        )
        rl_b = gateway.RedisRateLimiter(
            r, limit=1, window_seconds=0.3, env=f"{env}_b", default_subject="a"
        )
        assert (await rl.check("k")).allowed and (
            await rl.check("k")
        ).status == "denied"
        assert (await rl.check("k", subject="b")).allowed and (
            await rl_b.check("k")
        ).allowed
        await asyncio.sleep(0.35)
        assert (await rl.check("k")).allowed

        cw = gateway.RedisCache(
            r, env=env, max_ttl_seconds=30, max_value_bytes=32, max_entries=3
        )
        cs = gateway.RedisCache(
            r, env=env, max_ttl_seconds=30, max_value_bytes=32, max_entries=2
        )
        await cw.set("t", b"v", ttl_seconds=1)
        with pytest.raises(ValueError):
            await cw.set("big", b"x" * 33, ttl_seconds=10)
        await asyncio.sleep(1.15)
        assert await cw.get("t") is None
        await cw.set("a", b"va", ttl_seconds=20)
        await cw.set("b", b"vb", ttl_seconds=20)
        await r.delete(cw._lru_key, cw._seq_key)
        assert await cw.get("a") == b"va"
        await cs.set("c", b"vc", ttl_seconds=20)
        assert (
            await cs.get("b") is None
            and await cs.get("a") == b"va"
            and await cs.get("c") == b"vc"
        )

        c_oom = gateway.RedisCache(r, env=env, max_value_bytes=65536, max_entries=4)
        used = int((await r.info("memory")).get("used_memory", 1048576))
        try:
            await r.config_set("maxmemory-policy", "noeviction")
            await r.config_set("maxmemory", str(used + 1024))
            with pytest.raises(gateway.CacheBackendError):
                await c_oom.set("oom", b"z" * 60000, ttl_seconds=20)
            assert await r.zscore(c_oom._lru_key, c_oom.format_key("oom")) is None
            await r.config_set("maxmemory", "1")
            assert (await rl.check("oom-rl")).status == "backend_error"
        finally:
            await r.config_set("maxmemory", "32mb")


def test_embedding_guard_float32(gateway):
    for bad in ([0.1, float("nan")], [0.1, float("inf")], [1e39, 0.1], [0.0, 0.0]):
        with pytest.raises(ValueError):
            gateway.validate_embedding_for_indexing(
                embedding=bad, mock=False, model_name="m", expected_dim=2
            )
    for bt in ([0.1, "x"], [0.1, True]):
        with pytest.raises(TypeError):
            gateway.validate_embedding_for_indexing(
                embedding=bt, mock=False, model_name="m", expected_dim=2
            )  # type: ignore[arg-type]
    gateway.validate_embedding_for_indexing(
        embedding=[0.1, 0.2], mock=False, model_name="m", expected_dim=2
    )
