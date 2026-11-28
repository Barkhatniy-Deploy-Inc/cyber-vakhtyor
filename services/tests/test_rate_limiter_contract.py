import importlib.util
from pathlib import Path

import pytest
from redis.exceptions import RedisError


def gw():
    s = importlib.util.spec_from_file_location(
        "gateway", Path(__file__).parents[1] / "gateway" / "app.py"
    )
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


class Stub:
    def __init__(self, r=1, e=None):
        self.r, self.e = r, e

    async def eval(self, *_a):
        if self.e:
            raise self.e
        return self.r


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "bad", [None, [], [1], ["x", 1, 9], [1, 1, 0], [1, 1, -1], [2, 1, 9], [True, 1, 9]]
)
async def test_bad_eval_and_oom(bad):
    g = gw()
    d = await g.RedisRateLimiter(Stub(r=bad), fail_closed=True).check("k")
    assert not d.allowed and d.status == "backend_error"
    oom = RedisError("OOM")
    assert not (
        await g.RedisRateLimiter(Stub(e=oom), fail_closed=True).check("k")
    ).allowed
    assert (await g.RedisRateLimiter(Stub(e=oom), fail_closed=False).check("k")).allowed
