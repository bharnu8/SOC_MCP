"""
Data models for Security SOC MCP Server.
Defines all Pydantic models for input validation and data structures.
"""
from datetime import datetime
from typing import Optional, List, Dict, Any, Literal
from enum import Enum
from pydantic import BaseModel, Field, field_validator, ConfigDict
import uuid


# ============================================================================
# Enums
# ============================================================================

class ResponseFormat(str, Enum):
    """Output format for tool responses."""
    MARKDOWN = "markdown"
    JSON = "json"


class SeverityLevel(str, Enum):
    """Security event severity levels."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class EventType(str, Enum):
    """Types of security events."""
    INTRUSION_ATTEMPT = "intrusion_attempt"
    MALWARE_DETECTION = "malware_detection"
    DATA_EXFILTRATION = "data_exfiltration"
    UNAUTHORIZED_ACCESS = "unauthorized_access"
    PHISHING = "phishing"
    DDoS = "ddos"
    POLICY_VIOLATION = "policy_violation"
    ANOMALY = "anomaly"
    SUSPICIOUS_ACTIVITY = "suspicious_activity"


class AssetCriticality(str, Enum):
    """Asset criticality levels."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class NetworkZone(str, Enum):
    """Network security zones."""
    DMZ = "dmz"
    INTERNAL = "internal"
    EXTERNAL = "external"
    MANAGEMENT = "management"
    GUEST = "guest"


class ContainmentAction(str, Enum):
    """Types of containment actions."""
    ISOLATE_HOST = "isolate_host"
    BLOCK_IP = "block_ip"
    DISABLE_USER = "disable_user"
    QUARANTINE_FILE = "quarantine_file"
    DISCONNECT_SESSION = "disconnect_session"


class TicketStatus(str, Enum):
    """SOAR ticket statuses."""
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    RESOLVED = "resolved"
    CLOSED = "closed"


# ============================================================================
# Security Event Models
# ============================================================================

class SecurityEvent(BaseModel):
    """Model for a security event."""
    model_config = ConfigDict(str_strip_whitespace=True, validate_assignment=True)
    
    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()), description="Unique event identifier")
    timestamp: datetime = Field(default_factory=datetime.utcnow, description="Event timestamp")
    severity: SeverityLevel = Field(..., description="Event severity level")
    event_type: EventType = Field(..., description="Type of security event")
    source_ip: str = Field(..., description="Source IP address", pattern=r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$")
    destination_ip: Optional[str] = Field(None, description="Destination IP address", pattern=r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$")
    user: Optional[str] = Field(None, description="Username associated with event")
    hostname: Optional[str] = Field(None, description="Hostname of affected system")
    description: str = Field(..., description="Event description")
    raw_log: Optional[str] = Field(None, description="Raw log data")
    metadata: Dict[str, Any] = Field(default_factory=dict, description="Additional metadata")
    tenant_id: Optional[str] = Field(None, description="Tenant identifier for multi-tenancy")
    correlation_id: Optional[str] = Field(None, description="Correlation group ID")


class QuerySIEMLogsInput(BaseModel):
    """Input model for querying SIEM logs."""
    model_config = ConfigDict(str_strip_whitespace=True, validate_assignment=True, extra='forbid')
    
    start_time: Optional[datetime] = Field(None, description="Start time for query (ISO 8601 format)")
    end_time: Optional[datetime] = Field(None, description="End time for query (ISO 8601 format)")
    severity: Optional[List[SeverityLevel]] = Field(None, description="Filter by severity levels")
    ip_address: Optional[str] = Field(None, description="Filter by IP address", pattern=r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$")
    event_type: Optional[List[EventType]] = Field(None, description="Filter by event types")
    user: Optional[str] = Field(None, description="Filter by username")
    hostname: Optional[str] = Field(None, description="Filter by hostname")
    tenant_id: Optional[str] = Field(None, description="Tenant identifier")
    session_id: Optional[str] = Field(None, description="Session identifier")
    limit: int = Field(default=100, description="Maximum number of results", ge=1, le=10000)
    offset: int = Field(default=0, description="Pagination offset", ge=0)
    response_format: ResponseFormat = Field(default=ResponseFormat.MARKDOWN, description="Output format")


# ============================================================================
# Threat Intelligence Models
# ============================================================================

class ThreatIntelligenceInput(BaseModel):
    """Input model for threat intelligence lookup."""
    model_config = ConfigDict(str_strip_whitespace=True, validate_assignment=True, extra='forbid')
    
    indicator: str = Field(..., description="IP address, domain, or file hash to lookup", min_length=1)
    indicator_type: Literal["ip", "domain", "hash"] = Field(..., description="Type of indicator")
    response_format: ResponseFormat = Field(default=ResponseFormat.MARKDOWN, description="Output format")


class ThreatIntelResult(BaseModel):
    """Threat intelligence result."""
    source: str = Field(..., description="Intelligence source name")
    is_malicious: bool = Field(..., description="Whether indicator is malicious")
    confidence: float = Field(..., description="Confidence score (0-1)", ge=0.0, le=1.0)
    categories: List[str] = Field(default_factory=list, description="Threat categories")
    last_seen: Optional[datetime] = Field(None, description="Last time indicator was seen")
    additional_info: Dict[str, Any] = Field(default_factory=dict, description="Additional information")


# ============================================================================
# Asset Context Models
# ============================================================================

class AssetContextInput(BaseModel):
    """Input model for asset context lookup."""
    model_config = ConfigDict(str_strip_whitespace=True, validate_assignment=True, extra='forbid')
    
    identifier: str = Field(..., description="IP address or hostname", min_length=1)
    tenant_id: Optional[str] = Field(None, description="Tenant identifier")
    session_id: Optional[str] = Field(None, description="Session identifier")
    response_format: ResponseFormat = Field(default=ResponseFormat.MARKDOWN, description="Output format")


class AssetInfo(BaseModel):
    """Asset information from CMDB."""
    asset_id: str = Field(..., description="Unique asset identifier")
    ip_address: Optional[str] = Field(None, description="IP address")
    hostname: str = Field(..., description="Hostname")
    owner: str = Field(..., description="Asset owner")
    department: str = Field(..., description="Department")
    criticality: AssetCriticality = Field(..., description="Asset criticality level")
    network_zone: NetworkZone = Field(..., description="Network zone")
    operating_system: Optional[str] = Field(None, description="Operating system")
    installed_software: List[str] = Field(default_factory=list, description="Installed software")
    last_scanned: Optional[datetime] = Field(None, description="Last security scan time")
    vulnerabilities: List[str] = Field(default_factory=list, description="Known vulnerabilities")


# ============================================================================
# Email Threat Models
# ============================================================================

class SearchEmailThreatsInput(BaseModel):
    """Input model for searching email threats."""
    model_config = ConfigDict(str_strip_whitespace=True, validate_assignment=True, extra='forbid')
    
    sender: Optional[str] = Field(None, description="Sender email address")
    recipient: Optional[str] = Field(None, description="Recipient email address")
    subject: Optional[str] = Field(None, description="Email subject (partial match)")
    has_attachment: Optional[bool] = Field(None, description="Filter emails with attachments")
    start_time: Optional[datetime] = Field(None, description="Start time for search")
    end_time: Optional[datetime] = Field(None, description="End time for search")
    tenant_id: Optional[str] = Field(None, description="Tenant identifier")
    session_id: Optional[str] = Field(None, description="Session identifier")
    limit: int = Field(default=100, description="Maximum results", ge=1, le=1000)
    offset: int = Field(default=0, description="Pagination offset", ge=0)
    response_format: ResponseFormat = Field(default=ResponseFormat.MARKDOWN, description="Output format")


class EmailThreat(BaseModel):
    """Email threat information."""
    email_id: str = Field(..., description="Unique email identifier")
    timestamp: datetime = Field(..., description="Email timestamp")
    sender: str = Field(..., description="Sender email address")
    recipient: str = Field(..., description="Recipient email address")
    subject: str = Field(..., description="Email subject")
    threat_score: float = Field(..., description="Threat score (0-1)", ge=0.0, le=1.0)
    threats_detected: List[str] = Field(default_factory=list, description="Detected threats")
    attachments: List[str] = Field(default_factory=list, description="Attachment names")
    urls: List[str] = Field(default_factory=list, description="URLs in email")


# ============================================================================
# Correlation Models
# ============================================================================

class CorrelateEventsInput(BaseModel):
    """Input model for event correlation."""
    model_config = ConfigDict(str_strip_whitespace=True, validate_assignment=True, extra='forbid')
    
    seed_event_id: str = Field(..., description="Event ID to start correlation from")
    correlation_criteria: List[Literal["ip", "user", "hostname", "temporal"]] = Field(
        default=["ip", "user", "temporal"],
        description="Criteria for correlation"
    )
    time_window_minutes: int = Field(default=60, description="Time window for temporal correlation", ge=1, le=1440)
    max_hops: int = Field(default=3, description="Maximum correlation depth", ge=1, le=10)
    tenant_id: Optional[str] = Field(None, description="Tenant identifier")
    session_id: Optional[str] = Field(None, description="Session identifier")
    response_format: ResponseFormat = Field(default=ResponseFormat.MARKDOWN, description="Output format")


class CorrelationNode(BaseModel):
    """Node in correlation graph."""
    event_id: str
    event_type: EventType
    timestamp: datetime
    severity: SeverityLevel
    hop_distance: int  # Distance from seed event


class CorrelationEdge(BaseModel):
    """Edge in correlation graph."""
    from_event: str
    to_event: str
    correlation_type: str  # "same_ip", "same_user", "temporal", etc.
    confidence: float = Field(ge=0.0, le=1.0)


# ============================================================================
# MITRE ATT&CK Models
# ============================================================================

class AnalyzeAttackPatternInput(BaseModel):
    """Input model for attack pattern analysis."""
    model_config = ConfigDict(str_strip_whitespace=True, validate_assignment=True, extra='forbid')
    
    event_ids: List[str] = Field(..., description="List of event IDs to analyze", min_items=1, max_items=100)
    tenant_id: Optional[str] = Field(None, description="Tenant identifier")
    session_id: Optional[str] = Field(None, description="Session identifier")
    response_format: ResponseFormat = Field(default=ResponseFormat.MARKDOWN, description="Output format")


class MITRETechnique(BaseModel):
    """MITRE ATT&CK technique mapping."""
    technique_id: str = Field(..., description="MITRE ATT&CK technique ID (e.g., T1566)")
    technique_name: str = Field(..., description="Technique name")
    tactic: str = Field(..., description="MITRE ATT&CK tactic")
    confidence: float = Field(..., description="Confidence score (0-1)", ge=0.0, le=1.0)
    evidence: List[str] = Field(default_factory=list, description="Supporting evidence")


# ============================================================================
# Incident Ticket Models
# ============================================================================

class CreateIncidentTicketInput(BaseModel):
    """Input model for creating incident tickets."""
    model_config = ConfigDict(str_strip_whitespace=True, validate_assignment=True, extra='forbid')
    
    title: str = Field(..., description="Incident title", min_length=1, max_length=200)
    description: str = Field(..., description="Detailed description", min_length=1)
    severity: SeverityLevel = Field(..., description="Incident severity")
    event_ids: List[str] = Field(..., description="Related event IDs", min_items=1)
    assigned_to: Optional[str] = Field(None, description="Assignee username")
    tags: List[str] = Field(default_factory=list, description="Tags", max_items=20)
    tenant_id: Optional[str] = Field(None, description="Tenant identifier")
    session_id: Optional[str] = Field(None, description="Session identifier")
    response_format: ResponseFormat = Field(default=ResponseFormat.MARKDOWN, description="Output format")


class IncidentTicket(BaseModel):
    """Incident ticket information."""
    ticket_id: str = Field(..., description="Unique ticket identifier")
    title: str = Field(..., description="Ticket title")
    description: str = Field(..., description="Description")
    severity: SeverityLevel = Field(..., description="Severity")
    status: TicketStatus = Field(default=TicketStatus.OPEN, description="Ticket status")
    created_at: datetime = Field(default_factory=datetime.utcnow, description="Creation time")
    updated_at: datetime = Field(default_factory=datetime.utcnow, description="Last update time")
    created_by: str = Field(..., description="Creator username")
    assigned_to: Optional[str] = Field(None, description="Assignee")
    event_ids: List[str] = Field(..., description="Related events")
    tags: List[str] = Field(default_factory=list, description="Tags")


# ============================================================================
# Containment Action Models
# ============================================================================

class ExecuteContainmentActionInput(BaseModel):
    """Input model for executing containment actions."""
    model_config = ConfigDict(str_strip_whitespace=True, validate_assignment=True, extra='forbid')
    
    action: ContainmentAction = Field(..., description="Type of containment action")
    target: str = Field(..., description="Target for action (IP, hostname, or username)", min_length=1)
    reason: str = Field(..., description="Justification for action", min_length=10)
    approval_token: str = Field(..., description="Approval token for destructive actions", min_length=1)
    duration_minutes: Optional[int] = Field(None, description="Duration for temporary actions", ge=1, le=10080)
    tenant_id: Optional[str] = Field(None, description="Tenant identifier")
    session_id: Optional[str] = Field(None, description="Session identifier")
    response_format: ResponseFormat = Field(default=ResponseFormat.MARKDOWN, description="Output format")


class ExecuteContainmentRollbackInput(BaseModel):
    """Input model for executing containment rollbacks."""
    model_config = ConfigDict(str_strip_whitespace=True, validate_assignment=True, extra='forbid')

    rollback_id: str = Field(..., description="Rollback identifier", min_length=1)
    approval_token: str = Field(..., description="Approval token for rollback", min_length=1)
    reason: str = Field(..., description="Justification for rollback", min_length=5)
    tenant_id: Optional[str] = Field(None, description="Tenant identifier")
    session_id: Optional[str] = Field(None, description="Session identifier")
    response_format: ResponseFormat = Field(default=ResponseFormat.MARKDOWN, description="Output format")


class ContainmentActionResult(BaseModel):
    """Result of containment action."""
    action_id: str = Field(..., description="Unique action identifier")
    action: ContainmentAction = Field(..., description="Action type")
    target: str = Field(..., description="Target")
    status: Literal["success", "failed", "pending"] = Field(..., description="Action status")
    executed_at: datetime = Field(default_factory=datetime.utcnow, description="Execution time")
    executed_by: str = Field(..., description="Executor")
    rollback_id: Optional[str] = Field(None, description="ID for rollback operation")
    message: str = Field(..., description="Status message")