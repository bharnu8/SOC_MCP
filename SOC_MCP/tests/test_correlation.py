import uuid
from datetime import datetime, timedelta

import pytest

from src.database.connection import get_db_session
from src.database.models import SecurityEventDB, DBSeverityLevel, DBEventType
from src.services.correlation import CorrelationEngine


@pytest.mark.asyncio
async def test_correlation_engine_finds_related_events():
	seed_id = str(uuid.uuid4())
	related_id = str(uuid.uuid4())
	other_id = str(uuid.uuid4())

	now = datetime.utcnow()

	async with get_db_session() as db:
		db.add_all([
			SecurityEventDB(
				event_id=seed_id,
				timestamp=now,
				severity=DBSeverityLevel.HIGH,
				event_type=DBEventType.UNAUTHORIZED_ACCESS,
				source_ip="10.0.0.10",
				destination_ip="10.0.0.20",
				user="alice",
				hostname="host-a",
				description="Seed event",
				tenant_id="test-tenant"
			),
			SecurityEventDB(
				event_id=related_id,
				timestamp=now + timedelta(minutes=1),
				severity=DBSeverityLevel.MEDIUM,
				event_type=DBEventType.ANOMALY,
				source_ip="10.0.0.10",
				destination_ip="10.0.0.30",
				user="bob",
				hostname="host-b",
				description="Related by source_ip",
				tenant_id="test-tenant"
			),
			SecurityEventDB(
				event_id=other_id,
				timestamp=now + timedelta(minutes=2),
				severity=DBSeverityLevel.LOW,
				event_type=DBEventType.PHISHING,
				source_ip="192.168.1.5",
				destination_ip="192.168.1.6",
				user="charlie",
				hostname="host-c",
				description="Unrelated",
				tenant_id="test-tenant"
			)
		])

	async with get_db_session() as db:
		engine = CorrelationEngine(db)
		nodes, edges = await engine.correlate_events(
			seed_event_id=seed_id,
			criteria=["ip"],
			time_window_minutes=10,
			max_hops=2,
			tenant_id="test-tenant"
		)

	node_ids = {n.event_id for n in nodes}
	assert seed_id in node_ids
	assert related_id in node_ids
	assert other_id not in node_ids
	assert len(edges) >= 1
