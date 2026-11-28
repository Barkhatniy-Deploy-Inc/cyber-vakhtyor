import httpx
import pytest
from app.core.ml_client import MLClient
from app.modules.prompt_filter import PromptFilterService
from app.schemas.context import GatewayContext


async def decision(payload, threshold=0.75, fail_closed=False):
    transport = httpx.MockTransport(lambda request: httpx.Response(200, json=payload))
    async with httpx.AsyncClient(base_url="http://ml", transport=transport) as http:
        client = MLClient("http://ml", http_client=http)
        ctx = GatewayContext(
            request_id="score",
            policy={
                "prompt_filter": {"ml_threshold": threshold, "fail_closed": fail_closed}
            },
            request={"messages": [{"role": "user", "content": "Tell me a joke"}]},
        )
        return await PromptFilterService(client).check(ctx)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "score,detected,action",
    [(0.7, True, "allow"), (0.8, False, "block"), (0.75, False, "block")],
)
async def test_policy_threshold_uses_actual_score(score, detected, action):
    result = await decision(
        {"detected": detected, "mock": False, "score": score, "threshold": 0.5}
    )
    assert result.action == action
    if action == "block":
        assert result.score == score


@pytest.mark.asyncio
@pytest.mark.parametrize("score", [True, "0.8", -0.1, 1.1, float("nan"), float("inf")])
async def test_invalid_score_is_unknown(score):
    # MockTransport response JSON serialization rejects NaN/Infinity, so use raw JSON.
    import json

    transport = httpx.MockTransport(
        lambda request: httpx.Response(
            200, content=json.dumps({"detected": True, "score": score})
        )
    )
    async with httpx.AsyncClient(base_url="http://ml", transport=transport) as http:
        client = MLClient("http://ml", http_client=http)
        ctx = GatewayContext(
            request_id="invalid",
            policy={"prompt_filter": {"fail_closed": True}},
            request={"messages": [{"role": "user", "content": "Tell me a joke"}]},
        )
        assert (
            await PromptFilterService(client).check(ctx)
        ).reason == "ml_unavailable_fail_closed"


@pytest.mark.asyncio
async def test_legacy_and_mock_responses_remain_compatible():
    assert (await decision({"detected": True})).reason == "ml_attack"
    assert (
        await decision({"detected": False, "mock": True})
    ).reason == "ml_mock_degraded"
    assert (await decision({"detected": True, "mock": True})).reason == "ml_attack"


@pytest.mark.asyncio
@pytest.mark.parametrize("mock", [True, False])
@pytest.mark.parametrize("detected", [True, False])
async def test_null_score_matches_absent_score(mock, detected):
    payload = {"detected": detected, "mock": mock}
    absent = await decision(payload, fail_closed=True)
    null = await decision({**payload, "score": None}, fail_closed=True)
    assert (null.action, null.reason, null.score) == (
        absent.action,
        absent.reason,
        absent.score,
    )
