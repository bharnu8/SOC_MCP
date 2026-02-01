"""
Run all MCP tools with dummy data and store results as JSON.
"""
import asyncio
import json
from pathlib import Path
from datetime import datetime

from src.database.connection import init_db, get_db_session, close_db
from src.config import settings
from src.services.mock_data import generate_mock_data
from src.database.models import SecurityEventDB, AssetDB, EmailThreatDB
from src.utils.helpers import ApprovalTokenManager
from src.models import (
    QuerySIEMLogsInput,
    ThreatIntelligenceInput,
    AssetContextInput,
    SearchEmailThreatsInput,
    CorrelateEventsInput,
    AnalyzeAttackPatternInput,
    CreateIncidentTicketInput,
    ExecuteContainmentActionInput,
    ResponseFormat,
    SeverityLevel,
    ContainmentAction,
)
from src.server import (
    query_siem_logs,
    lookup_threat_intel,
    get_asset_context,
    search_email_threats,
    correlate_events,
    analyze_attack_pattern,
    create_incident_ticket,
    execute_containment_action,
)

OUTPUT_PATH = r"c:\SOC_PROJ\SOC_MCP\mcp_validation_output.json"


async def main() -> None:
    settings.persist_correlations = False
    db_path = Path(__file__).resolve().parent / "mcp_validation.sqlite"
    settings.database_url = f"sqlite+aiosqlite:///{db_path}"
    if db_path.exists():
        db_path.unlink()
    await init_db()

    events, assets, emails = await generate_mock_data(event_count=200, num_attack_scenarios=1)

    async with get_db_session() as db:
        for event in events:
            db.add(SecurityEventDB(
                event_id=event.event_id,
                timestamp=event.timestamp,
                severity=event.severity.value,
                event_type=event.event_type.value,
                source_ip=event.source_ip,
                destination_ip=event.destination_ip,
                user=event.user,
                hostname=event.hostname,
                description=event.description,
                raw_log=event.raw_log,
                metadata_json=event.metadata,
                tenant_id=event.tenant_id,
                correlation_id=event.correlation_id
            ))

        for asset in assets[:50]:
            db.add(AssetDB(
                asset_id=asset.asset_id,
                ip_address=asset.ip_address,
                hostname=asset.hostname,
                owner=asset.owner,
                department=asset.department,
                criticality=asset.criticality.value,
                network_zone=asset.network_zone.value,
                operating_system=asset.operating_system,
                installed_software=asset.installed_software,
                last_scanned=asset.last_scanned,
                vulnerabilities=asset.vulnerabilities,
                tenant_id="default"
            ))

        for email in emails[:100]:
            db.add(EmailThreatDB(
                email_id=email.email_id,
                timestamp=email.timestamp,
                sender=email.sender,
                recipient=email.recipient,
                subject=email.subject,
                threat_score=email.threat_score,
                threats_detected=email.threats_detected,
                attachments=email.attachments,
                urls=email.urls,
                tenant_id="default"
            ))

    seed_event_id = events[0].event_id
    asset_identifier = assets[0].ip_address or assets[0].hostname
    email_sender = emails[0].sender

    results = {
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "seed_event_id": seed_event_id,
        "asset_identifier": asset_identifier,
        "email_sender": email_sender,
        "tools": {}
    }

    # Tool: query_siem_logs
    res = await query_siem_logs(QuerySIEMLogsInput(
        start_time=None,
        end_time=None,
        severity=[SeverityLevel.HIGH, SeverityLevel.CRITICAL],
        ip_address=None,
        event_type=None,
        user=None,
        hostname=None,
        limit=10,
        offset=0,
        tenant_id="default",
        response_format=ResponseFormat.JSON
    ))
    results["tools"]["query_siem_logs"] = json.loads(res)

    # Tool: lookup_threat_intel
    res = await lookup_threat_intel(ThreatIntelligenceInput(
        indicator="8.8.8.8",
        indicator_type="ip",
        response_format=ResponseFormat.JSON
    ))
    try:
        results["tools"]["lookup_threat_intel"] = json.loads(res)
    except json.JSONDecodeError:
        results["tools"]["lookup_threat_intel"] = {"raw": res}

    # Tool: get_asset_context
    res = await get_asset_context(AssetContextInput(
        identifier=asset_identifier,
        tenant_id="default",
        response_format=ResponseFormat.JSON
    ))
    results["tools"]["get_asset_context"] = json.loads(res)

    # Tool: search_email_threats
    res = await search_email_threats(SearchEmailThreatsInput(
        sender=email_sender,
        recipient=None,
        subject=None,
        has_attachment=None,
        start_time=None,
        end_time=None,
        limit=10,
        offset=0,
        tenant_id="default",
        response_format=ResponseFormat.JSON
    ))
    results["tools"]["search_email_threats"] = json.loads(res)

    # Tool: correlate_events
    res = await correlate_events(CorrelateEventsInput(
        seed_event_id=seed_event_id,
        correlation_criteria=["ip", "temporal"],
        time_window_minutes=60,
        max_hops=2,
        tenant_id="default",
        response_format=ResponseFormat.JSON
    ))
    try:
        results["tools"]["correlate_events"] = json.loads(res)
    except json.JSONDecodeError:
        results["tools"]["correlate_events"] = {"raw": res}

    # Tool: analyze_attack_pattern
    res = await analyze_attack_pattern(AnalyzeAttackPatternInput(
        event_ids=[e.event_id for e in events[:5]],
        tenant_id="default",
        response_format=ResponseFormat.JSON
    ))
    results["tools"]["analyze_attack_pattern"] = json.loads(res)

    # Tool: create_incident_ticket
    res = await create_incident_ticket(CreateIncidentTicketInput(
        title="Test Incident",
        description="Test incident created during validation run",
        severity=SeverityLevel.HIGH,
        event_ids=[e.event_id for e in events[:3]],
        assigned_to="soc_analyst",
        tags=["validation", "test"],
        tenant_id="default",
        response_format=ResponseFormat.JSON
    ))
    results["tools"]["create_incident_ticket"] = json.loads(res)

    # Tool: execute_containment_action
    token = ApprovalTokenManager.generate_approval_token(
        action=ContainmentAction.BLOCK_IP.value,
        target="203.0.113.42",
        requester="soc_analyst",
        valid_for_minutes=15
    )
    res = await execute_containment_action(ExecuteContainmentActionInput(
        action=ContainmentAction.BLOCK_IP,
        target="203.0.113.42",
        reason="Validation run containment action",
        approval_token=token,
        duration_minutes=15,
        tenant_id="default",
        response_format=ResponseFormat.JSON
    ))
    try:
        results["tools"]["execute_containment_action"] = json.loads(res)
    except json.JSONDecodeError:
        results["tools"]["execute_containment_action"] = {"raw": res}

    with open(OUTPUT_PATH, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)

    await close_db()


if __name__ == "__main__":
    asyncio.run(main())
