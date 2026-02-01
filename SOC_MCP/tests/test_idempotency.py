import json
import pytest

from src.utils.helpers import ApprovalTokenManager
from src.models import (
    CreateIncidentTicketInput,
    ExecuteContainmentActionInput,
    SeverityLevel,
    ContainmentAction,
    ResponseFormat,
)
from src.server import create_incident_ticket, execute_containment_action


@pytest.mark.asyncio
async def test_ticket_idempotency():
    params = CreateIncidentTicketInput(
        title="Idempotency Test",
        description="Create same ticket twice",
        severity=SeverityLevel.HIGH,
        event_ids=["evt-1", "evt-2"],
        assigned_to="soc_analyst",
        tags=["test"],
        tenant_id="default",
        response_format=ResponseFormat.JSON,
    )

    first = json.loads(await create_incident_ticket(params))
    second = json.loads(await create_incident_ticket(params))

    assert first["ticket_id"] == second["ticket_id"]


@pytest.mark.asyncio
async def test_containment_idempotency():
    token = ApprovalTokenManager.generate_approval_token(
        action=ContainmentAction.BLOCK_IP.value,
        target="203.0.113.42",
        requester="soc_analyst",
        valid_for_minutes=15
    )

    params = ExecuteContainmentActionInput(
        action=ContainmentAction.BLOCK_IP,
        target="203.0.113.42",
        reason="Idempotency test",
        approval_token=token,
        duration_minutes=15,
        tenant_id="default",
        response_format=ResponseFormat.JSON,
    )

    first = json.loads(await execute_containment_action(params))
    second = json.loads(await execute_containment_action(params))

    assert first["action_id"] == second["action_id"]
