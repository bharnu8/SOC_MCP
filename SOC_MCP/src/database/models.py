"""
SQLAlchemy database models for persistent storage.
"""
from datetime import datetime
from sqlalchemy import (
    Column, String, DateTime, Integer, Float, Boolean,
    Text, JSON, Index, ForeignKey, Enum as SQLEnum
)
from sqlalchemy.orm import relationship
import enum

from src.database.connection import Base


# ============================================================================
# Database Enums
# ============================================================================

class DBSeverityLevel(str, enum.Enum):
    """Database enum for severity levels."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class DBEventType(str, enum.Enum):
    """Database enum for event types."""
    INTRUSION_ATTEMPT = "intrusion_attempt"
    MALWARE_DETECTION = "malware_detection"
    DATA_EXFILTRATION = "data_exfiltration"
    UNAUTHORIZED_ACCESS = "unauthorized_access"
    PHISHING = "phishing"
    DDoS = "ddos"
    POLICY_VIOLATION = "policy_violation"
    ANOMALY = "anomaly"
    SUSPICIOUS_ACTIVITY = "suspicious_activity"


class DBTicketStatus(str, enum.Enum):
    """Database enum for ticket statuses."""
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    RESOLVED = "resolved"
    CLOSED = "closed"


class DBContainmentAction(str, enum.Enum):
    """Database enum for containment actions."""
    ISOLATE_HOST = "isolate_host"
    BLOCK_IP = "block_ip"
    DISABLE_USER = "disable_user"
    QUARANTINE_FILE = "quarantine_file"
    DISCONNECT_SESSION = "disconnect_session"


# ============================================================================
# Database Models
# ============================================================================

class SecurityEventDB(Base):
    """Security event database model."""
    __tablename__ = "security_events"

    id = Column(Integer, primary_key=True, autoincrement=True)
    event_id = Column(String(36), unique=True, nullable=False, index=True)
    timestamp = Column(DateTime, nullable=False, index=True)
    severity = Column(SQLEnum(DBSeverityLevel), nullable=False, index=True)
    event_type = Column(SQLEnum(DBEventType), nullable=False, index=True)
    source_ip = Column(String(45), nullable=False, index=True)  # IPv6 compatible
    destination_ip = Column(String(45), nullable=True, index=True)
    user = Column(String(255), nullable=True, index=True)
    hostname = Column(String(255), nullable=True, index=True)
    description = Column(Text, nullable=False)
    raw_log = Column(Text, nullable=True)
    metadata_json = Column("metadata", JSON, nullable=True)
    tenant_id = Column(String(36), nullable=True, index=True)
    correlation_id = Column(String(36), nullable=True, index=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    # Relationships
    correlations_from = relationship(
        "EventCorrelationDB",
        foreign_keys="EventCorrelationDB.from_event_id",
        back_populates="from_event",
        cascade="all, delete-orphan"
    )
    correlations_to = relationship(
        "EventCorrelationDB",
        foreign_keys="EventCorrelationDB.to_event_id",
        back_populates="to_event",
        cascade="all, delete-orphan"
    )

    # Indexes for common queries
    __table_args__ = (
        Index("idx_event_time_severity", "timestamp", "severity"),
        Index("idx_event_tenant_time", "tenant_id", "timestamp"),
        Index("idx_event_correlation", "correlation_id"),
    )


class EventCorrelationDB(Base):
    """Event correlation database model."""
    __tablename__ = "event_correlations"

    id = Column(Integer, primary_key=True, autoincrement=True)
    from_event_id = Column(String(36), ForeignKey("security_events.event_id"), nullable=False, index=True)
    to_event_id = Column(String(36), ForeignKey("security_events.event_id"), nullable=False, index=True)
    correlation_type = Column(String(50), nullable=False)  # "same_ip", "same_user", "temporal"
    confidence = Column(Float, nullable=False)
    hop_distance = Column(Integer, nullable=False, default=1)
    created_at = Column(DateTime, default=datetime.utcnow)

    # Relationships
    from_event = relationship("SecurityEventDB", foreign_keys=[from_event_id], back_populates="correlations_from")
    to_event = relationship("SecurityEventDB", foreign_keys=[to_event_id], back_populates="correlations_to")

    __table_args__ = (
        Index("idx_correlation_from_to", "from_event_id", "to_event_id"),
        Index("idx_correlation_type", "correlation_type"),
    )


class AssetDB(Base):
    """Asset information database model."""
    __tablename__ = "assets"

    id = Column(Integer, primary_key=True, autoincrement=True)
    asset_id = Column(String(36), unique=True, nullable=False, index=True)
    ip_address = Column(String(45), nullable=True, index=True)
    hostname = Column(String(255), nullable=False, index=True)
    owner = Column(String(255), nullable=False)
    department = Column(String(255), nullable=False)
    criticality = Column(String(20), nullable=False, index=True)
    network_zone = Column(String(50), nullable=False)
    operating_system = Column(String(255), nullable=True)
    installed_software = Column(JSON, nullable=True)
    last_scanned = Column(DateTime, nullable=True)
    vulnerabilities = Column(JSON, nullable=True)
    tenant_id = Column(String(36), nullable=True, index=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    __table_args__ = (
        Index("idx_asset_tenant", "tenant_id"),
        Index("idx_asset_criticality", "criticality"),
    )


class EmailThreatDB(Base):
    """Email threat database model."""
    __tablename__ = "email_threats"

    id = Column(Integer, primary_key=True, autoincrement=True)
    email_id = Column(String(36), unique=True, nullable=False, index=True)
    timestamp = Column(DateTime, nullable=False, index=True)
    sender = Column(String(255), nullable=False, index=True)
    recipient = Column(String(255), nullable=False, index=True)
    subject = Column(Text, nullable=False)
    threat_score = Column(Float, nullable=False)
    threats_detected = Column(JSON, nullable=True)
    attachments = Column(JSON, nullable=True)
    urls = Column(JSON, nullable=True)
    tenant_id = Column(String(36), nullable=True, index=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    __table_args__ = (
        Index("idx_email_time_score", "timestamp", "threat_score"),
        Index("idx_email_tenant", "tenant_id"),
    )


class IncidentTicketDB(Base):
    """Incident ticket database model."""
    __tablename__ = "incident_tickets"

    id = Column(Integer, primary_key=True, autoincrement=True)
    ticket_id = Column(String(36), unique=True, nullable=False, index=True)
    title = Column(String(200), nullable=False)
    description = Column(Text, nullable=False)
    severity = Column(SQLEnum(DBSeverityLevel), nullable=False, index=True)
    status = Column(SQLEnum(DBTicketStatus), nullable=False, default=DBTicketStatus.OPEN, index=True)
    created_at = Column(DateTime, default=datetime.utcnow, index=True)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    created_by = Column(String(255), nullable=False)
    assigned_to = Column(String(255), nullable=True, index=True)
    event_ids = Column(JSON, nullable=False)
    tags = Column(JSON, nullable=True)
    tenant_id = Column(String(36), nullable=True, index=True)

    # Generate unique constraint hash for idempotency
    idempotency_hash = Column(String(64), nullable=True, index=True)

    __table_args__ = (
        Index("idx_ticket_status_time", "status", "created_at"),
        Index("idx_ticket_tenant", "tenant_id"),
    )


class ContainmentActionDB(Base):
    """Containment action database model."""
    __tablename__ = "containment_actions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    action_id = Column(String(36), unique=True, nullable=False, index=True)
    action = Column(SQLEnum(DBContainmentAction), nullable=False, index=True)
    target = Column(String(255), nullable=False, index=True)
    reason = Column(Text, nullable=False)
    status = Column(String(20), nullable=False)  # "success", "failed", "pending"
    executed_at = Column(DateTime, default=datetime.utcnow, index=True)
    executed_by = Column(String(255), nullable=False)
    rollback_id = Column(String(36), nullable=True, index=True)
    rollback_executed = Column(Boolean, default=False)
    duration_minutes = Column(Integer, nullable=True)
    tenant_id = Column(String(36), nullable=True, index=True)
    idempotency_hash = Column(String(64), nullable=True, index=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    __table_args__ = (
        Index("idx_action_tenant_time", "tenant_id", "executed_at"),
        Index("idx_action_rollback", "rollback_id"),
    )


class ThreatIntelCacheDB(Base):
    """Threat intelligence cache database model."""
    __tablename__ = "threat_intel_cache"

    id = Column(Integer, primary_key=True, autoincrement=True)
    indicator = Column(String(255), nullable=False, index=True)
    indicator_type = Column(String(20), nullable=False)  # "ip", "domain", "hash"
    is_malicious = Column(Boolean, nullable=False)
    confidence = Column(Float, nullable=False)
    sources = Column(JSON, nullable=True)
    categories = Column(JSON, nullable=True)
    last_updated = Column(DateTime, default=datetime.utcnow, index=True)
    expires_at = Column(DateTime, nullable=False, index=True)

    __table_args__ = (
        Index("idx_intel_indicator_type", "indicator", "indicator_type"),
        Index("idx_intel_expires", "expires_at"),
    )


class SessionDB(Base):
    """Session tracking for multi-tenancy and rate limiting."""
    __tablename__ = "sessions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    session_id = Column(String(36), unique=True, nullable=False, index=True)
    tenant_id = Column(String(36), nullable=False, index=True)
    user_id = Column(String(255), nullable=False)
    role = Column(String(50), nullable=False)  # "read_only", "analyst", "admin"
    created_at = Column(DateTime, default=datetime.utcnow, index=True)
    last_activity = Column(DateTime, default=datetime.utcnow, index=True)
    expires_at = Column(DateTime, nullable=False, index=True)
    is_active = Column(Boolean, default=True, index=True)

    __table_args__ = (
        Index("idx_session_tenant_active", "tenant_id", "is_active"),
        Index("idx_session_expires", "expires_at"),
    )
