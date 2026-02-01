"""
Security SOC MCP Server
AI-powered Security Operations Center backend with 8+ MCP tools.
"""
import asyncio
import json
import uuid
from datetime import datetime, timedelta
from typing import Optional, List

from mcp.server.fastmcp import FastMCP
from pydantic import BaseModel, Field
from contextlib import asynccontextmanager

from sqlalchemy import select, and_, or_, func
from sqlalchemy.ext.asyncio import AsyncSession

# Models
from src.models import (
    QuerySIEMLogsInput, ThreatIntelligenceInput, AssetContextInput,
    SearchEmailThreatsInput, CorrelateEventsInput, AnalyzeAttackPatternInput,
    CreateIncidentTicketInput, ExecuteContainmentActionInput, ExecuteContainmentRollbackInput,
    ResponseFormat, SecurityEvent, IncidentTicket, ContainmentActionResult,
    SeverityLevel, TicketStatus
)

# Database
from src.database.connection import init_db, close_db, get_db_session
from src.database.models import (
    SecurityEventDB, AssetDB, EmailThreatDB, IncidentTicketDB,
    ContainmentActionDB, DBTicketStatus
)

# Services
from src.services.correlation import CorrelationEngine
from src.services.threat_intel import ThreatIntelligenceService
from src.services.mock_data import generate_mock_data

# Utils
from src.utils.logging import get_logger
from src.utils.redis_client import get_redis, close_redis, CacheManager, SessionManager, RateLimiter
from src.utils.helpers import (
    ResponseFormatter, ApprovalTokenManager, generate_idempotency_hash
)
from src.config import settings

logger = get_logger(__name__)

# Global services
_cache_manager: Optional[CacheManager] = None
_session_manager: Optional[SessionManager] = None
_rate_limiter: Optional[RateLimiter] = None


def _log_tool_start(tool_name: str, params: BaseModel) -> None:
    logger.info(
        "tool_start",
        tool=tool_name,
        tenant_id=getattr(params, "tenant_id", None),
        session_id=getattr(params, "session_id", None),
    )


def _log_tool_end(tool_name: str, result: str) -> None:
    logger.info(
        "tool_end",
        tool=tool_name,
        result_length=len(result) if isinstance(result, str) else None,
    )


def _enum_value(value):
    return value.value if hasattr(value, "value") else value


def _normalize_tenant_id(tenant_id: Optional[str]) -> Optional[str]:
    if tenant_id is None:
        return None
    return tenant_id.strip() or None


async def _validate_session(tenant_id: Optional[str], session_id: Optional[str]) -> Optional[str]:
    if not settings.enable_multi_tenant:
        return None
    tenant_id = _normalize_tenant_id(tenant_id)
    if not tenant_id:
        return "tenant_id is required when multi-tenancy is enabled"
    if session_id:
        if _session_manager is None:
            if settings.allow_redis_unavailable:
                logger.warning("session_validation_skipped", reason="session manager unavailable")
                return None
            return "session manager not initialized"
        session = await _session_manager.get_session(session_id)
        if not session:
            return "invalid session"
        if session.get("tenant_id") != tenant_id:
            return "session tenant mismatch"
    return None


async def _enforce_rate_limit(tenant_id: Optional[str]) -> Optional[str]:
    if _rate_limiter is None:
        return None
    tenant_id = _normalize_tenant_id(tenant_id) or "default"
    ok_min, _ = await _rate_limiter.check_rate_limit(
        f"tenant:{tenant_id}:min",
        settings.rate_limit_per_minute,
        60
    )
    if not ok_min:
        return "rate limit exceeded (per minute)"
    ok_hr, _ = await _rate_limiter.check_rate_limit(
        f"tenant:{tenant_id}:hour",
        settings.rate_limit_per_hour,
        3600
    )
    if not ok_hr:
        return "rate limit exceeded (per hour)"
    return None


@asynccontextmanager
async def app_lifespan(app):
    """Application lifespan manager."""
    global _cache_manager, _session_manager, _rate_limiter
    
    logger.info("Starting Security SOC MCP Server...")
    
    # Initialize database
    await init_db()
    
    # Initialize Redis (optional)
    try:
        redis_client = await get_redis()
        _cache_manager = CacheManager(redis_client)
        _session_manager = SessionManager(redis_client)
        _rate_limiter = RateLimiter(redis_client)
    except Exception as e:
        if settings.allow_redis_unavailable:
            logger.warning("redis_unavailable", error=str(e))
            _cache_manager = None
            _session_manager = None
            _rate_limiter = None
        else:
            raise

    async def _load_mock_data() -> None:
        logger.info("Generating mock data...")
        events, assets, emails = await generate_mock_data(
            event_count=settings.mock_events_count,
            num_attack_scenarios=settings.mock_attack_scenarios
        )

        async with get_db_session() as db:
            for event in events:
                db_event = SecurityEventDB(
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
                )
                db.add(db_event)

            for asset in assets:
                db_asset = AssetDB(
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
                    vulnerabilities=asset.vulnerabilities
                )
                db.add(db_asset)

            for email in emails:
                db_email = EmailThreatDB(
                    email_id=email.email_id,
                    timestamp=email.timestamp,
                    sender=email.sender,
                    recipient=email.recipient,
                    subject=email.subject,
                    threat_score=email.threat_score,
                    threats_detected=email.threats_detected,
                    attachments=email.attachments,
                    urls=email.urls
                )
                db.add(db_email)

            await db.commit()

        logger.info("Mock data loaded successfully")
    
    # Generate mock data if enabled
    if settings.generate_mock_data:
        if settings.generate_mock_data_async:
            logger.info("Scheduling mock data generation in background")
            asyncio.create_task(_load_mock_data())
        else:
            await _load_mock_data()
    
    logger.info("Server initialized successfully")
    
    yield {
        "cache_manager": _cache_manager,
        "session_manager": _session_manager,
        "rate_limiter": _rate_limiter
    }
    
    # Cleanup
    await close_redis()
    await close_db()
    logger.info("Server shut down gracefully")


mcp = FastMCP("security_soc_mcp", lifespan=app_lifespan)


# ============================================================================
# Tool 1: Query SIEM Logs
# ============================================================================

@mcp.tool(
    name="query_siem_logs",
    annotations={
        "title": "Query SIEM Security Event Logs",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False
    }
)
async def query_siem_logs(params: QuerySIEMLogsInput) -> str:
    """
    Search security events using filters.
    
    Supports filtering by time range, severity, IP address, event type, user, and hostname.
    Includes pagination support for large result sets.
    
    Args:
        params (QuerySIEMLogsInput): Query parameters including:
            - start_time (Optional[datetime]): Start time for query
            - end_time (Optional[datetime]): End time for query
            - severity (Optional[List[SeverityLevel]]): Filter by severity
            - ip_address (Optional[str]): Filter by IP address
            - event_type (Optional[List[EventType]]): Filter by event types
            - user (Optional[str]): Filter by username
            - hostname (Optional[str]): Filter by hostname
            - limit (int): Maximum results (default 100)
            - offset (int): Pagination offset (default 0)
            - response_format (ResponseFormat): Output format
    
    Returns:
        str: Formatted security events (JSON or Markdown)
    """
    _log_tool_start("query_siem_logs", params)
    try:
        session_error = await _validate_session(params.tenant_id, params.session_id)
        if session_error:
            logger.warning("tool_rejected", tool="query_siem_logs", reason=session_error)
            return f"Session validation failed: {session_error}"
        rate_error = await _enforce_rate_limit(params.tenant_id)
        if rate_error:
            logger.warning("tool_rejected", tool="query_siem_logs", reason=rate_error)
            return f"Rate limit error: {rate_error}"
        async with get_db_session() as db:
            # Build query
            query = select(SecurityEventDB)
            
            # Apply filters
            conditions = []
            
            if params.start_time:
                conditions.append(SecurityEventDB.timestamp >= params.start_time)
            if params.end_time:
                conditions.append(SecurityEventDB.timestamp <= params.end_time)
            if params.severity:
                severity_values = [s.value for s in params.severity]
                conditions.append(SecurityEventDB.severity.in_(severity_values))
            if params.ip_address:
                conditions.append(
                    or_(
                        SecurityEventDB.source_ip == params.ip_address,
                        SecurityEventDB.destination_ip == params.ip_address
                    )
                )
            if params.event_type:
                event_type_values = [e.value for e in params.event_type]
                conditions.append(SecurityEventDB.event_type.in_(event_type_values))
            if params.user:
                conditions.append(SecurityEventDB.user == params.user)
            if params.hostname:
                conditions.append(SecurityEventDB.hostname == params.hostname)
            if getattr(params, "tenant_id", None):
                conditions.append(SecurityEventDB.tenant_id == params.tenant_id)
            
            if conditions:
                query = query.where(and_(*conditions))
            
            # Get total count
            count_query = select(func.count()).select_from(query.subquery())
            total_result = await db.execute(count_query)
            total = total_result.scalar()
            
            # Apply pagination
            query = query.order_by(SecurityEventDB.timestamp.desc())
            query = query.limit(params.limit).offset(params.offset)
            
            # Execute query
            result = await db.execute(query)
            events = result.scalars().all()
            
            # Convert to dict
            events_data = [
                {
                    "event_id": e.event_id,
                    "timestamp": e.timestamp.isoformat(),
                    "severity": _enum_value(e.severity),
                    "event_type": _enum_value(e.event_type),
                    "source_ip": e.source_ip,
                    "destination_ip": e.destination_ip,
                    "user": e.user,
                    "hostname": e.hostname,
                    "description": e.description,
                    "correlation_id": e.correlation_id
                }
                for e in events
            ]
            
            # Add pagination metadata
            response_data = {
                "total": total,
                "count": len(events_data),
                "offset": params.offset,
                "limit": params.limit,
                "has_more": total > params.offset + len(events_data),
                "events": events_data
            }
            
            if params.response_format == ResponseFormat.JSON:
                result = json.dumps(response_data, indent=2)
            else:
                result = ResponseFormatter.format_security_events(
                    events_data,
                    params.response_format
                ) + f"\n\n**Total**: {total} | **Showing**: {len(events_data)} | **Has More**: {response_data['has_more']}"
            _log_tool_end("query_siem_logs", result)
            return result
    
    except Exception as e:
        logger.exception("tool_error", tool="query_siem_logs", error=str(e))
        return f"Error querying SIEM logs: {str(e)}"


# ============================================================================
# Tool 2: Lookup Threat Intelligence
# ============================================================================

@mcp.tool(
    name="lookup_threat_intel",
    annotations={
        "title": "Lookup Threat Intelligence",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": True
    }
)
async def lookup_threat_intel(params: ThreatIntelligenceInput) -> str:
    """
    Enrich IPs/domains/file hashes using threat intelligence.
    
    Aggregates results from multiple threat intelligence sources.
    Handles partial failures gracefully using circuit breakers.
    
    Args:
        params (ThreatIntelligenceInput): Lookup parameters including:
            - indicator (str): IP address, domain, or file hash
            - indicator_type (Literal["ip", "domain", "hash"]): Type of indicator
            - response_format (ResponseFormat): Output format
    
    Returns:
        str: Aggregated threat intelligence results (JSON or Markdown)
    """
    _log_tool_start("lookup_threat_intel", params)
    try:
        rate_error = await _enforce_rate_limit(None)
        if rate_error:
            logger.warning("tool_rejected", tool="lookup_threat_intel", reason=rate_error)
            return f"Rate limit error: {rate_error}"
        async with get_db_session() as db:
            # Initialize threat intel service
            threat_intel = ThreatIntelligenceService(db, _cache_manager)
            
            # Lookup indicator
            results = await threat_intel.lookup_indicator(
                params.indicator,
                params.indicator_type
            )
            
            await threat_intel.close()
            
            if not results:
                result = f"No threat intelligence found for {params.indicator}"
                _log_tool_end("lookup_threat_intel", result)
                return result
            
            # Convert to dict
            results_data = [
                {
                    "source": r.source,
                    "is_malicious": r.is_malicious,
                    "confidence": r.confidence,
                    "categories": r.categories,
                    "last_seen": r.last_seen.isoformat() if r.last_seen else None
                }
                for r in results
            ]
            
            if params.response_format == ResponseFormat.JSON:
                result = json.dumps({
                    "indicator": params.indicator,
                    "indicator_type": params.indicator_type,
                    "sources_queried": len(results),
                    "results": results_data
                }, indent=2)
            else:
                result = ResponseFormatter.format_threat_intel(
                    results_data,
                    params.response_format
                )
            _log_tool_end("lookup_threat_intel", result)
            return result
    
    except Exception as e:
        logger.exception("tool_error", tool="lookup_threat_intel", error=str(e))
        return f"Error looking up threat intelligence: {str(e)}"


# ============================================================================
# Tool 3: Get Asset Context
# ============================================================================

@mcp.tool(
    name="get_asset_context",
    annotations={
        "title": "Get Asset Context from CMDB",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False
    }
)
async def get_asset_context(params: AssetContextInput) -> str:
    """
    Retrieve asset details from CMDB.
    
    Returns asset information including owner, criticality, network zone,
    installed software, and known vulnerabilities.
    
    Args:
        params (AssetContextInput): Lookup parameters including:
            - identifier (str): IP address or hostname
            - response_format (ResponseFormat): Output format
    
    Returns:
        str: Asset information (JSON or Markdown)
    """
    _log_tool_start("get_asset_context", params)
    try:
        session_error = await _validate_session(params.tenant_id, params.session_id)
        if session_error:
            logger.warning("tool_rejected", tool="get_asset_context", reason=session_error)
            return f"Session validation failed: {session_error}"
        rate_error = await _enforce_rate_limit(params.tenant_id)
        if rate_error:
            logger.warning("tool_rejected", tool="get_asset_context", reason=rate_error)
            return f"Rate limit error: {rate_error}"
        async with get_db_session() as db:
            # Query by IP or hostname
            query = select(AssetDB).where(
                or_(
                    AssetDB.ip_address == params.identifier,
                    AssetDB.hostname == params.identifier
                )
            )
            if getattr(params, "tenant_id", None):
                query = query.where(AssetDB.tenant_id == params.tenant_id)
            
            result = await db.execute(query)
            asset = result.scalar_one_or_none()
            
            if not asset:
                result = f"Asset not found: {params.identifier}"
                _log_tool_end("get_asset_context", result)
                return result
            
            # Convert to dict
            asset_data = {
                "asset_id": asset.asset_id,
                "ip_address": asset.ip_address,
                "hostname": asset.hostname,
                "owner": asset.owner,
                "department": asset.department,
                "criticality": asset.criticality,
                "network_zone": asset.network_zone,
                "operating_system": asset.operating_system,
                "installed_software": asset.installed_software,
                "last_scanned": asset.last_scanned.isoformat() if asset.last_scanned else None,
                "vulnerabilities": asset.vulnerabilities
            }
            
            if params.response_format == ResponseFormat.JSON:
                result = json.dumps(asset_data, indent=2)
            else:
                result = ResponseFormatter.format_asset_info(
                    asset_data,
                    params.response_format
                )
            _log_tool_end("get_asset_context", result)
            return result
    
    except Exception as e:
        logger.exception("tool_error", tool="get_asset_context", error=str(e))
        return f"Error retrieving asset context: {str(e)}"


# ============================================================================
# Tool 4: Search Email Threats
# ============================================================================

@mcp.tool(
    name="search_email_threats",
    annotations={
        "title": "Search Email Gateway for Threats",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False
    }
)
async def search_email_threats(params: SearchEmailThreatsInput) -> str:
    """
    Query email gateway data for suspicious emails.
    
    Supports filtering by sender, recipient, subject, and attachments.
    
    Args:
        params (SearchEmailThreatsInput): Search parameters including:
            - sender (Optional[str]): Sender email address
            - recipient (Optional[str]): Recipient email address
            - subject (Optional[str]): Email subject (partial match)
            - has_attachment (Optional[bool]): Filter emails with attachments
            - start_time (Optional[datetime]): Start time for search
            - end_time (Optional[datetime]): End time for search
            - limit (int): Maximum results
            - offset (int): Pagination offset
            - response_format (ResponseFormat): Output format
    
    Returns:
        str: Email threat information (JSON or Markdown)
    """
    _log_tool_start("search_email_threats", params)
    try:
        session_error = await _validate_session(params.tenant_id, params.session_id)
        if session_error:
            logger.warning("tool_rejected", tool="search_email_threats", reason=session_error)
            return f"Session validation failed: {session_error}"
        rate_error = await _enforce_rate_limit(params.tenant_id)
        if rate_error:
            logger.warning("tool_rejected", tool="search_email_threats", reason=rate_error)
            return f"Rate limit error: {rate_error}"
        async with get_db_session() as db:
            # Build query
            query = select(EmailThreatDB)
            
            conditions = []
            if params.sender:
                conditions.append(EmailThreatDB.sender.like(f"%{params.sender}%"))
            if params.recipient:
                conditions.append(EmailThreatDB.recipient.like(f"%{params.recipient}%"))
            if params.subject:
                conditions.append(EmailThreatDB.subject.like(f"%{params.subject}%"))
            if params.start_time:
                conditions.append(EmailThreatDB.timestamp >= params.start_time)
            if params.end_time:
                conditions.append(EmailThreatDB.timestamp <= params.end_time)
            if getattr(params, "tenant_id", None):
                conditions.append(EmailThreatDB.tenant_id == params.tenant_id)
            
            if conditions:
                query = query.where(and_(*conditions))
            
            # Get total count
            count_query = select(func.count()).select_from(query.subquery())
            total_result = await db.execute(count_query)
            total = total_result.scalar()
            
            # Apply pagination
            query = query.order_by(EmailThreatDB.timestamp.desc())
            query = query.limit(params.limit).offset(params.offset)
            
            # Execute
            result = await db.execute(query)
            emails = result.scalars().all()
            
            # Filter by attachment if requested
            if params.has_attachment is not None:
                if params.has_attachment:
                    emails = [e for e in emails if e.attachments]
                else:
                    emails = [e for e in emails if not e.attachments]
            
            # Convert to dict
            emails_data = [
                {
                    "email_id": e.email_id,
                    "timestamp": e.timestamp.isoformat(),
                    "sender": e.sender,
                    "recipient": e.recipient,
                    "subject": e.subject,
                    "threat_score": e.threat_score,
                    "threats_detected": e.threats_detected,
                    "attachments": e.attachments,
                    "urls": e.urls
                }
                for e in emails
            ]
            
            response_data = {
                "total": total,
                "count": len(emails_data),
                "offset": params.offset,
                "emails": emails_data
            }
            
            if params.response_format == ResponseFormat.JSON:
                result = json.dumps(response_data, indent=2)
            else:
                output = [f"# Email Threats ({len(emails_data)} results)\n"]
                for email in emails_data:
                    output.append(f"## {email['subject']}")
                    output.append(f"- **From**: {email['sender']}")
                    output.append(f"- **To**: {email['recipient']}")
                    output.append(f"- **Threat Score**: {email['threat_score']:.0%}")
                    if email['threats_detected']:
                        output.append(f"- **Threats**: {', '.join(email['threats_detected'])}")
                    output.append("")
                result = "\n".join(output)
            _log_tool_end("search_email_threats", result)
            return result
    
    except Exception as e:
        logger.exception("tool_error", tool="search_email_threats", error=str(e))
        return f"Error searching email threats: {str(e)}"


# ============================================================================
# Tool 5: Correlate Events
# ============================================================================

@mcp.tool(
    name="correlate_events",
    annotations={
        "title": "Correlate Security Events",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False
    }
)
async def correlate_events(params: CorrelateEventsInput) -> str:
    """
    Find related events based on correlation criteria.
    
    Given a seed event, finds related events based on same IP, same user,
    same hostname, or temporal proximity. Builds a correlation graph with
    multi-hop traversal.
    
    Args:
        params (CorrelateEventsInput): Correlation parameters including:
            - seed_event_id (str): Event ID to start correlation from
            - correlation_criteria (List[str]): Criteria (ip, user, hostname, temporal)
            - time_window_minutes (int): Time window for temporal correlation
            - max_hops (int): Maximum correlation depth
            - response_format (ResponseFormat): Output format
    
    Returns:
        str: Correlation graph (JSON or Markdown)
    """
    _log_tool_start("correlate_events", params)
    try:
        session_error = await _validate_session(params.tenant_id, params.session_id)
        if session_error:
            logger.warning("tool_rejected", tool="correlate_events", reason=session_error)
            return f"Session validation failed: {session_error}"
        rate_error = await _enforce_rate_limit(params.tenant_id)
        if rate_error:
            logger.warning("tool_rejected", tool="correlate_events", reason=rate_error)
            return f"Rate limit error: {rate_error}"
        async with get_db_session() as db:
            # Initialize correlation engine
            engine = CorrelationEngine(db)
            
            # Perform correlation
            nodes, edges = await engine.correlate_events(
                seed_event_id=params.seed_event_id,
                criteria=params.correlation_criteria,
                time_window_minutes=params.time_window_minutes,
                max_hops=params.max_hops,
                tenant_id=getattr(params, "tenant_id", None)
            )
            
            # Convert to dict
            nodes_data = [
                {
                    "event_id": n.event_id,
                    "event_type": n.event_type.value if hasattr(n.event_type, "value") else n.event_type,
                    "timestamp": n.timestamp.isoformat(),
                    "severity": n.severity.value if hasattr(n.severity, "value") else n.severity,
                    "hop_distance": n.hop_distance
                }
                for n in nodes
            ]
            
            edges_data = [
                {
                    "from_event": e.from_event,
                    "to_event": e.to_event,
                    "correlation_type": e.correlation_type,
                    "confidence": e.confidence
                }
                for e in edges
            ]
            
            if params.response_format == ResponseFormat.JSON:
                result = json.dumps({
                    "seed_event": params.seed_event_id,
                    "total_events": len(nodes),
                    "correlations": len(edges),
                    "max_hop": max([n["hop_distance"] for n in nodes_data]) if nodes_data else 0,
                    "nodes": nodes_data,
                    "edges": edges_data
                }, indent=2)
            else:
                result = ResponseFormatter.format_correlation_graph(
                    nodes_data,
                    edges_data,
                    params.response_format
                )
            _log_tool_end("correlate_events", result)
            return result
    
    except Exception as e:
        logger.exception("tool_error", tool="correlate_events", error=str(e))
        return f"Error correlating events: {str(e)}"


# ============================================================================
# Tool 6: Analyze Attack Pattern
# ============================================================================

@mcp.tool(
    name="analyze_attack_pattern",
    annotations={
        "title": "Map Events to MITRE ATT&CK",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False
    }
)
async def analyze_attack_pattern(params: AnalyzeAttackPatternInput) -> str:
    """
    Map events to MITRE ATT&CK techniques.
    
    Analyzes security events and maps them to MITRE ATT&CK framework
    techniques with confidence scores.
    
    Args:
        params (AnalyzeAttackPatternInput): Analysis parameters including:
            - event_ids (List[str]): List of event IDs to analyze
            - response_format (ResponseFormat): Output format
    
    Returns:
        str: MITRE ATT&CK technique mappings with confidence scores
    """
    _log_tool_start("analyze_attack_pattern", params)
    try:
        session_error = await _validate_session(params.tenant_id, params.session_id)
        if session_error:
            logger.warning("tool_rejected", tool="analyze_attack_pattern", reason=session_error)
            return f"Session validation failed: {session_error}"
        rate_error = await _enforce_rate_limit(params.tenant_id)
        if rate_error:
            logger.warning("tool_rejected", tool="analyze_attack_pattern", reason=rate_error)
            return f"Rate limit error: {rate_error}"
        async with get_db_session() as db:
            # Get events
            query = select(SecurityEventDB).where(
                SecurityEventDB.event_id.in_(params.event_ids)
            )
            if getattr(params, "tenant_id", None):
                query = query.where(SecurityEventDB.tenant_id == params.tenant_id)
            result = await db.execute(query)
            events = result.scalars().all()
            
            if not events:
                result = "No events found for analysis"
                _log_tool_end("analyze_attack_pattern", result)
                return result
            
            # Map to MITRE ATT&CK (simplified mock implementation)
            techniques = []
            
            # Group by event type
            event_types = [e.event_type.value for e in events]
            
            # Mapping logic (simplified)
            if "phishing" in event_types:
                techniques.append({
                    "technique_id": "T1566",
                    "technique_name": "Phishing",
                    "tactic": "Initial Access",
                    "confidence": 0.9,
                    "evidence": [e.event_id for e in events if e.event_type.value == "phishing"]
                })
            
            if "unauthorized_access" in event_types:
                techniques.append({
                    "technique_id": "T1078",
                    "technique_name": "Valid Accounts",
                    "tactic": "Defense Evasion",
                    "confidence": 0.85,
                    "evidence": [e.event_id for e in events if e.event_type.value == "unauthorized_access"]
                })
            
            if "data_exfiltration" in event_types:
                techniques.append({
                    "technique_id": "T1041",
                    "technique_name": "Exfiltration Over C2 Channel",
                    "tactic": "Exfiltration",
                    "confidence": 0.95,
                    "evidence": [e.event_id for e in events if e.event_type.value == "data_exfiltration"]
                })
            
            if "malware_detection" in event_types:
                techniques.append({
                    "technique_id": "T1486",
                    "technique_name": "Data Encrypted for Impact",
                    "tactic": "Impact",
                    "confidence": 0.8,
                    "evidence": [e.event_id for e in events if e.event_type.value == "malware_detection"]
                })
            
            if params.response_format == ResponseFormat.JSON:
                result = json.dumps({
                    "events_analyzed": len(events),
                    "techniques_identified": len(techniques),
                    "techniques": techniques
                }, indent=2)
            else:
                output = [f"# MITRE ATT&CK Analysis\n"]
                output.append(f"**Events Analyzed**: {len(events)}")
                output.append(f"**Techniques Identified**: {len(techniques)}\n")
                
                for t in techniques:
                    output.append(f"## {t['technique_id']}: {t['technique_name']}")
                    output.append(f"- **Tactic**: {t['tactic']}")
                    output.append(f"- **Confidence**: {t['confidence']:.0%}")
                    output.append(f"- **Evidence**: {len(t['evidence'])} events")
                    output.append("")
                
                result = "\n".join(output)
            _log_tool_end("analyze_attack_pattern", result)
            return result
    
    except Exception as e:
        logger.exception("tool_error", tool="analyze_attack_pattern", error=str(e))
        return f"Error analyzing attack pattern: {str(e)}"


# ============================================================================
# Tool 7: Create Incident Ticket
# ============================================================================

@mcp.tool(
    name="create_incident_ticket",
    annotations={
        "title": "Create SOAR Incident Ticket",
        "readOnlyHint": False,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False
    }
)
async def create_incident_ticket(params: CreateIncidentTicketInput) -> str:
    """
    Create a ticket in SOAR platform.
    
    Creates an incident ticket with idempotency support - same input
    produces same ticket (no duplicates).
    
    Args:
        params (CreateIncidentTicketInput): Ticket parameters including:
            - title (str): Incident title
            - description (str): Detailed description
            - severity (SeverityLevel): Incident severity
            - event_ids (List[str]): Related event IDs
            - assigned_to (Optional[str]): Assignee username
            - tags (List[str]): Tags
            - response_format (ResponseFormat): Output format
    
    Returns:
        str: Created ticket information (JSON or Markdown)
    """
    _log_tool_start("create_incident_ticket", params)
    try:
        session_error = await _validate_session(params.tenant_id, params.session_id)
        if session_error:
            logger.warning("tool_rejected", tool="create_incident_ticket", reason=session_error)
            return f"Session validation failed: {session_error}"
        rate_error = await _enforce_rate_limit(params.tenant_id)
        if rate_error:
            logger.warning("tool_rejected", tool="create_incident_ticket", reason=rate_error)
            return f"Rate limit error: {rate_error}"
        async with get_db_session() as db:
            # Generate idempotency hash
            idempotency_hash = generate_idempotency_hash(
                getattr(params, "tenant_id", None),
                params.title,
                params.description,
                params.severity.value,
                *params.event_ids
            )
            
            # Check if ticket already exists (idempotency)
            existing_query = select(IncidentTicketDB).where(
                IncidentTicketDB.idempotency_hash == idempotency_hash
            )
            if getattr(params, "tenant_id", None):
                existing_query = existing_query.where(IncidentTicketDB.tenant_id == params.tenant_id)
            existing_result = await db.execute(existing_query)
            existing_ticket = existing_result.scalar_one_or_none()
            
            if existing_ticket:
                logger.info("Returning existing ticket (idempotent)", ticket_id=existing_ticket.ticket_id)
                ticket_data = {
                    "ticket_id": existing_ticket.ticket_id,
                    "title": existing_ticket.title,
                    "severity": _enum_value(existing_ticket.severity),
                    "status": _enum_value(existing_ticket.status),
                    "created_at": existing_ticket.created_at.isoformat(),
                    "created_by": existing_ticket.created_by,
                    "assigned_to": existing_ticket.assigned_to,
                    "event_ids": existing_ticket.event_ids,
                    "tags": existing_ticket.tags,
                    "note": "Existing ticket returned (idempotent operation)"
                }
            else:
                # Create new ticket
                ticket_id = str(uuid.uuid4())
                new_ticket = IncidentTicketDB(
                    ticket_id=ticket_id,
                    title=params.title,
                    description=params.description,
                    severity=params.severity.value,
                    status=DBTicketStatus.OPEN,
                    created_by="soc_analyst",
                    assigned_to=params.assigned_to,
                    event_ids=params.event_ids,
                    tags=params.tags,
                    idempotency_hash=idempotency_hash,
                    tenant_id=getattr(params, "tenant_id", None)
                )
                
                db.add(new_ticket)
                await db.flush()
                
                logger.info("Created incident ticket", ticket_id=ticket_id)
                
                ticket_data = {
                    "ticket_id": ticket_id,
                    "title": params.title,
                    "severity": params.severity.value,
                    "status": "open",
                    "created_at": datetime.utcnow().isoformat(),
                    "created_by": "soc_analyst",
                    "assigned_to": params.assigned_to,
                    "event_ids": params.event_ids,
                    "tags": params.tags,
                    "note": "New ticket created"
                }
            
            if params.response_format == ResponseFormat.JSON:
                result = json.dumps(ticket_data, indent=2)
            else:
                output = [f"# Incident Ticket Created\n"]
                output.append(f"**Ticket ID**: {ticket_data['ticket_id']}")
                output.append(f"**Title**: {ticket_data['title']}")
                output.append(f"**Severity**: {ticket_data['severity'].upper()}")
                output.append(f"**Status**: {ticket_data['status'].upper()}")
                output.append(f"**Created**: {ticket_data['created_at']}")
                if ticket_data.get('assigned_to'):
                    output.append(f"**Assigned To**: {ticket_data['assigned_to']}")
                output.append(f"**Related Events**: {len(ticket_data['event_ids'])}")
                if ticket_data.get('note'):
                    output.append(f"\n*{ticket_data['note']}*")
                result = "\n".join(output)
            _log_tool_end("create_incident_ticket", result)
            return result
    
    except Exception as e:
        logger.exception("tool_error", tool="create_incident_ticket", error=str(e))
        return f"Error creating incident ticket: {str(e)}"


# ============================================================================
# Tool 8: Execute Containment Action
# ============================================================================

@mcp.tool(
    name="execute_containment_action",
    annotations={
        "title": "Execute Security Containment Action",
        "readOnlyHint": False,
        "destructiveHint": True,
        "idempotentHint": True,
        "openWorldHint": False
    }
)
async def execute_containment_action(params: ExecuteContainmentActionInput) -> str:
    """
    Execute containment actions (isolate host, block IP, disable user, etc.).
    
    REQUIRES approval token for destructive actions.
    All actions are reversible with rollback support.
    
    Args:
        params (ExecuteContainmentActionInput): Action parameters including:
            - action (ContainmentAction): Type of action
            - target (str): Target (IP, hostname, or username)
            - reason (str): Justification for action
            - approval_token (str): Approval token (required)
            - duration_minutes (Optional[int]): Duration for temporary actions
            - response_format (ResponseFormat): Output format
    
    Returns:
        str: Action result with rollback information (JSON or Markdown)
    """
    _log_tool_start("execute_containment_action", params)
    try:
        session_error = await _validate_session(params.tenant_id, params.session_id)
        if session_error:
            logger.warning("tool_rejected", tool="execute_containment_action", reason=session_error)
            return f"Session validation failed: {session_error}"
        rate_error = await _enforce_rate_limit(params.tenant_id)
        if rate_error:
            logger.warning("tool_rejected", tool="execute_containment_action", reason=rate_error)
            return f"Rate limit error: {rate_error}"
        # Verify approval token
        is_valid, error_msg = ApprovalTokenManager.verify_approval_token(
            params.approval_token,
            params.action.value,
            params.target
        )
        
        if not is_valid:
            logger.warning("tool_rejected", tool="execute_containment_action", reason=error_msg)
            return f"Approval token validation failed: {error_msg}"
        
        async with get_db_session() as db:
            idempotency_hash = generate_idempotency_hash(
                _normalize_tenant_id(params.tenant_id),
                params.action.value,
                params.target,
                params.reason,
                params.duration_minutes
            )
            existing_query = select(ContainmentActionDB).where(
                ContainmentActionDB.idempotency_hash == idempotency_hash
            )
            if _normalize_tenant_id(params.tenant_id):
                existing_query = existing_query.where(ContainmentActionDB.tenant_id == params.tenant_id)
            existing_result = await db.execute(existing_query)
            existing_action = existing_result.scalar_one_or_none()
            if existing_action:
                result_data = {
                    "action_id": existing_action.action_id,
                    "action": existing_action.action.value if hasattr(existing_action.action, "value") else existing_action.action,
                    "target": existing_action.target,
                    "status": existing_action.status,
                    "executed_at": existing_action.executed_at.isoformat(),
                    "executed_by": existing_action.executed_by,
                    "rollback_id": existing_action.rollback_id,
                    "message": "Existing action returned (idempotent operation)"
                }
                if params.response_format == ResponseFormat.JSON:
                    result = json.dumps(result_data, indent=2)
                else:
                    output = ["# Containment Action (Idempotent)"]
                    output.append(f"**Action ID**: {result_data['action_id']}")
                    output.append(f"**Action**: {result_data['action'].replace('_', ' ').title()}")
                    output.append(f"**Target**: {result_data['target']}")
                    output.append(f"**Status**: {result_data['status'].upper()}")
                    output.append(f"**Executed At**: {result_data['executed_at']}")
                    output.append(f"**Rollback ID**: {result_data['rollback_id']}")
                    output.append(f"\n*{result_data['message']}*")
                    result = "\n".join(output)
                _log_tool_end("execute_containment_action", result)
                return result

            # Execute action (mock implementation)
            action_id = str(uuid.uuid4())
            rollback_id = str(uuid.uuid4())
            
            # Record action
            action_record = ContainmentActionDB(
                action_id=action_id,
                action=params.action.value,
                target=params.target,
                reason=params.reason,
                status="success",
                executed_by="soc_analyst",
                rollback_id=rollback_id,
                duration_minutes=params.duration_minutes,
                tenant_id=getattr(params, "tenant_id", None),
                idempotency_hash=idempotency_hash
            )
            
            db.add(action_record)
            await db.flush()
            
            logger.info(
                "Containment action executed",
                action_id=action_id,
                action=params.action.value,
                target=params.target
            )
            
            result_data = {
                "action_id": action_id,
                "action": params.action.value,
                "target": params.target,
                "status": "success",
                "executed_at": datetime.utcnow().isoformat(),
                "executed_by": "soc_analyst",
                "rollback_id": rollback_id,
                "message": f"Successfully executed {params.action.value} on {params.target}"
            }
            
            if params.response_format == ResponseFormat.JSON:
                result = json.dumps(result_data, indent=2)
            else:
                output = [f"# Containment Action Executed\n"]
                output.append(f"✅ **Status**: SUCCESS")
                output.append(f"**Action ID**: {action_id}")
                output.append(f"**Action**: {params.action.value.replace('_', ' ').title()}")
                output.append(f"**Target**: {params.target}")
                output.append(f"**Rollback ID**: {rollback_id}")
                output.append(f"\n*{result_data['message']}*")
                output.append(f"\n⚠️ **Rollback**: Use rollback_id to reverse this action if needed")
                result = "\n".join(output)
            _log_tool_end("execute_containment_action", result)
            return result
    
    except Exception as e:
        logger.exception("tool_error", tool="execute_containment_action", error=str(e))
        return f"Error executing containment action: {str(e)}"


# ============================================================================
# Tool 9: Execute Containment Rollback
# ============================================================================

@mcp.tool(
    name="execute_containment_rollback",
    annotations={
        "title": "Execute Containment Rollback",
        "readOnlyHint": False,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False
    }
)
async def execute_containment_rollback(params: ExecuteContainmentRollbackInput) -> str:
    """
    Execute rollback for a containment action.

    Args:
        params (ExecuteContainmentRollbackInput): Rollback parameters including:
            - rollback_id (str): Rollback identifier
            - approval_token (str): Approval token
            - reason (str): Justification for rollback
            - response_format (ResponseFormat): Output format

    Returns:
        str: Rollback result (JSON or Markdown)
    """
    _log_tool_start("execute_containment_rollback", params)
    try:
        session_error = await _validate_session(params.tenant_id, params.session_id)
        if session_error:
            logger.warning("tool_rejected", tool="execute_containment_rollback", reason=session_error)
            return f"Session validation failed: {session_error}"
        rate_error = await _enforce_rate_limit(params.tenant_id)
        if rate_error:
            logger.warning("tool_rejected", tool="execute_containment_rollback", reason=rate_error)
            return f"Rate limit error: {rate_error}"

        is_valid, error_msg = ApprovalTokenManager.verify_approval_token(
            params.approval_token,
            "rollback",
            params.rollback_id,
        )
        if not is_valid:
            logger.warning("tool_rejected", tool="execute_containment_rollback", reason=error_msg)
            return f"Approval token validation failed: {error_msg}"

        async with get_db_session() as db:
            query = select(ContainmentActionDB).where(
                ContainmentActionDB.rollback_id == params.rollback_id
            )
            if _normalize_tenant_id(params.tenant_id):
                query = query.where(ContainmentActionDB.tenant_id == params.tenant_id)
            result = await db.execute(query)
            action = result.scalar_one_or_none()

            if not action:
                result_text = f"Rollback ID not found: {params.rollback_id}"
                _log_tool_end("execute_containment_rollback", result_text)
                return result_text

            if action.rollback_executed:
                result_data = {
                    "rollback_id": action.rollback_id,
                    "action_id": action.action_id,
                    "status": "already_rolled_back",
                    "message": "Rollback already executed"
                }
            else:
                action.rollback_executed = True
                action.status = "rolled_back"
                await db.flush()
                result_data = {
                    "rollback_id": action.rollback_id,
                    "action_id": action.action_id,
                    "status": "rolled_back",
                    "message": f"Rollback executed for action {action.action_id}"
                }

            await db.commit()

            if params.response_format == ResponseFormat.JSON:
                result_text = json.dumps(result_data, indent=2)
            else:
                output = ["# Containment Rollback"]
                output.append(f"**Rollback ID**: {result_data['rollback_id']}")
                output.append(f"**Action ID**: {result_data['action_id']}")
                output.append(f"**Status**: {result_data['status'].upper()}")
                output.append(f"**Message**: {result_data['message']}")
                result_text = "\n".join(output)

            _log_tool_end("execute_containment_rollback", result_text)
            return result_text
    except Exception as e:
        logger.exception("tool_error", tool="execute_containment_rollback", error=str(e))
        return f"Error executing containment rollback: {str(e)}"


# ============================================================================
# Main Entry Point
# ============================================================================

if __name__ == "__main__":
    import sys
    
    # Check for help flag
    if "--help" in sys.argv or "-h" in sys.argv:
        print("""
Security SOC MCP Server
=======================

AI-powered Security Operations Center backend with 8+ MCP tools.

Usage:
    python server.py                    # Run with stdio transport (default)
    python server.py --http             # Run with HTTP transport
    python server.py --help             # Show this help message

Tools Available:
    1. query_siem_logs          - Search security events with filters
    2. lookup_threat_intel      - Enrich indicators with threat intelligence
    3. get_asset_context        - Get asset details from CMDB
    4. search_email_threats     - Query email gateway for threats
    5. correlate_events         - Find related events (correlation graph)
    6. analyze_attack_pattern   - Map events to MITRE ATT&CK
    7. create_incident_ticket   - Create SOAR incident ticket
    8. execute_containment_action - Execute containment actions

Environment:
    Configure via .env file (see .env.example)

For more information, see README.md
        """)
        sys.exit(0)
    
    # Determine transport
    if "--http" in sys.argv:
        print("Starting server with HTTP transport")
        mcp.run(transport="streamable-http")
    else:
        print("Starting server with stdio transport")
        mcp.run()