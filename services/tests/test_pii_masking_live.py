import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "gateway"))

from app.core.metrics import GatewayMetrics
from app.main import GatewayServices
from app.modules.pii_masking import PIIMaskerService
from app.schemas.policy import PIIMaskingPolicy, PolicyProfile
from gateway_support import make_context, make_settings


@pytest.mark.asyncio
async def test_pii_masking_hides_values_and_keeps_metadata_value_free():
    service = PIIMaskerService(registry=GatewayMetrics().registry)
    ctx = make_context()
    raw_email = "user@example.com"
    raw_phone = "+7 999 123-45-67"
    masked, decisions = await service.mask_output(
        f"Contact {raw_email} at {raw_phone}", ctx
    )
    assert raw_email not in masked and raw_phone not in masked
    assert "[MASKED_EMAIL]" in masked and "[MASKED_PHONE]" in masked
    assert decisions[0].action == "mask"
    assert raw_email not in str(decisions[0].metadata)
    assert raw_phone not in str(decisions[0].metadata)


@pytest.mark.asyncio
async def test_block_on_secret_rejects_input_before_upstream_call():
    metrics = GatewayMetrics()
    services = GatewayServices(make_settings(), metrics)
    try:
        services.pipeline.pii_masker = PIIMaskerService(metrics=metrics)
        policy = PolicyProfile(
            pii_masking=PIIMaskingPolicy(
                enabled=True,
                mask_input=True,
                mask_output=True,
                mode="block_on_secret",
            )
        )

        class Resolver:
            async def resolve(self, headers):
                return "tester", "guest", policy

        services.pipeline.policy_resolver = Resolver()
        secret = "aB3d" + "E5fG" + "7hI9" + "jK1l" + "M3nO" + "5pQ7"
        ctx = make_context(
            request={"messages": [{"role": "user", "content": "api_key=" + secret}]}
        )
        result = await services.pipeline.execute(ctx)
        assert result.status_code == 403
        assert result.body["error"]["code"] == "secret_input_blocked"
        assert ctx.upstream_response is None
    finally:
        await services.close()
