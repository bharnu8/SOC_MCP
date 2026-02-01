"""
Mock data generator for security events with embedded attack scenarios.
Generates realistic security events including hidden attack patterns.
"""
import random
import uuid
from datetime import datetime, timedelta
from typing import List, Dict, Any, Tuple
from faker import Faker

from src.models import (
    SecurityEvent, SeverityLevel, EventType, AssetCriticality,
    NetworkZone, EmailThreat, AssetInfo
)
from src.utils.logging import get_logger

logger = get_logger(__name__)
fake = Faker()


# ============================================================================
# Attack Scenario Definitions
# ============================================================================

class AttackScenario:
    """Definition of an attack scenario."""

    def __init__(
        self,
        name: str,
        description: str,
        duration_minutes: int,
        event_count: int
    ):
        self.name = name
        self.description = description
        self.duration_minutes = duration_minutes
        self.event_count = event_count
        self.attacker_ip = fake.ipv4()
        self.target_host = fake.hostname()
        self.target_user = fake.user_name()
        self.target_ip = fake.ipv4_private()


# Pre-defined attack scenarios
ATTACK_SCENARIOS = [
    AttackScenario(
        name="Lateral Movement",
        description="Attacker moves laterally through network after initial compromise",
        duration_minutes=180,
        event_count=25
    ),
    AttackScenario(
        name="Data Exfiltration",
        description="Sensitive data being exfiltrated to external server",
        duration_minutes=120,
        event_count=30
    ),
    AttackScenario(
        name="Ransomware Attack",
        description="Ransomware deployment with file encryption",
        duration_minutes=90,
        event_count=40
    ),
]


# ============================================================================
# Event Generators
# ============================================================================

class SecurityEventGenerator:
    """Generates realistic security events."""

    def __init__(self, tenant_id: str = "default"):
        self.tenant_id = tenant_id
        self.correlation_groups: List[str] = []

    def generate_random_event(
        self,
        timestamp: datetime | None = None
    ) -> SecurityEvent:
        """Generate a random benign security event."""
        if timestamp is None:
            timestamp = datetime.utcnow() - timedelta(
                minutes=random.randint(0, 10080)  # Last week
            )

        event_type = random.choice(list(EventType))
        severity = random.choices(
            list(SeverityLevel),
            weights=[5, 15, 35, 30, 15]  # Critical to Info
        )[0]

        event = SecurityEvent(
            timestamp=timestamp,
            severity=severity,
            event_type=event_type,
            source_ip=fake.ipv4(),
            destination_ip=fake.ipv4() if random.random() > 0.3 else None,
            user=fake.user_name() if random.random() > 0.4 else None,
            hostname=fake.hostname() if random.random() > 0.5 else None,
            description=self._generate_description(event_type),
            raw_log=self._generate_raw_log(event_type),
            metadata=self._generate_metadata(event_type),
            tenant_id=self.tenant_id
        )

        return event

    def generate_lateral_movement_attack(
        self,
        scenario: AttackScenario,
        start_time: datetime
    ) -> List[SecurityEvent]:
        """Generate events for lateral movement attack."""
        events = []
        correlation_id = str(uuid.uuid4())

        time_delta = timedelta(minutes=scenario.duration_minutes / scenario.event_count)
        current_time = start_time

        # Phase 1: Initial compromise
        events.append(SecurityEvent(
            timestamp=current_time,
            severity=SeverityLevel.HIGH,
            event_type=EventType.PHISHING,
            source_ip=scenario.attacker_ip,
            destination_ip=scenario.target_ip,
            user=scenario.target_user,
            hostname=scenario.target_host,
            description=f"Suspicious email clicked by {scenario.target_user}",
            correlation_id=correlation_id,
            tenant_id=self.tenant_id
        ))
        current_time += time_delta

        # Phase 2: Credential harvesting
        for _ in range(3):
            events.append(SecurityEvent(
                timestamp=current_time,
                severity=SeverityLevel.CRITICAL,
                event_type=EventType.UNAUTHORIZED_ACCESS,
                source_ip=scenario.target_ip,
                user=scenario.target_user,
                hostname=scenario.target_host,
                description=f"Multiple failed login attempts from {scenario.target_user}",
                correlation_id=correlation_id,
                tenant_id=self.tenant_id
            ))
            current_time += time_delta

        # Phase 3: Privilege escalation
        events.append(SecurityEvent(
            timestamp=current_time,
            severity=SeverityLevel.CRITICAL,
            event_type=EventType.POLICY_VIOLATION,
            source_ip=scenario.target_ip,
            user=scenario.target_user,
            hostname=scenario.target_host,
            description=f"Privilege escalation attempt by {scenario.target_user}",
            correlation_id=correlation_id,
            tenant_id=self.tenant_id
        ))
        current_time += time_delta * 2

        # Phase 4: Lateral movement
        internal_hosts = [fake.hostname() for _ in range(5)]
        for host in internal_hosts:
            for _ in range(2):
                events.append(SecurityEvent(
                    timestamp=current_time,
                    severity=SeverityLevel.HIGH,
                    event_type=EventType.SUSPICIOUS_ACTIVITY,
                    source_ip=scenario.target_ip,
                    destination_ip=fake.ipv4_private(),
                    user=scenario.target_user,
                    hostname=host,
                    description=f"Unusual network connection from {scenario.target_user} to {host}",
                    correlation_id=correlation_id,
                    tenant_id=self.tenant_id
                ))
                current_time += time_delta

        return events

    def generate_data_exfiltration_attack(
        self,
        scenario: AttackScenario,
        start_time: datetime
    ) -> List[SecurityEvent]:
        """Generate events for data exfiltration attack."""
        events = []
        correlation_id = str(uuid.uuid4())

        time_delta = timedelta(minutes=scenario.duration_minutes / scenario.event_count)
        current_time = start_time

        # Phase 1: Reconnaissance
        for _ in range(5):
            events.append(SecurityEvent(
                timestamp=current_time,
                severity=SeverityLevel.MEDIUM,
                event_type=EventType.ANOMALY,
                source_ip=scenario.target_ip,
                user=scenario.target_user,
                hostname=scenario.target_host,
                description=f"Unusual database query pattern from {scenario.target_user}",
                correlation_id=correlation_id,
                tenant_id=self.tenant_id
            ))
            current_time += time_delta

        # Phase 2: Data staging
        events.append(SecurityEvent(
            timestamp=current_time,
            severity=SeverityLevel.HIGH,
            event_type=EventType.POLICY_VIOLATION,
            source_ip=scenario.target_ip,
            user=scenario.target_user,
            hostname=scenario.target_host,
            description=f"Large file created in temp directory by {scenario.target_user}",
            correlation_id=correlation_id,
            tenant_id=self.tenant_id
        ))
        current_time += time_delta * 3

        # Phase 3: Exfiltration
        external_ip = scenario.attacker_ip
        for _ in range(20):
            events.append(SecurityEvent(
                timestamp=current_time,
                severity=SeverityLevel.CRITICAL,
                event_type=EventType.DATA_EXFILTRATION,
                source_ip=scenario.target_ip,
                destination_ip=external_ip,
                user=scenario.target_user,
                hostname=scenario.target_host,
                description=f"Large data transfer to external IP {external_ip}",
                correlation_id=correlation_id,
                tenant_id=self.tenant_id
            ))
            current_time += time_delta

        return events

    def generate_ransomware_attack(
        self,
        scenario: AttackScenario,
        start_time: datetime
    ) -> List[SecurityEvent]:
        """Generate events for ransomware attack."""
        events = []
        correlation_id = str(uuid.uuid4())

        time_delta = timedelta(minutes=scenario.duration_minutes / scenario.event_count)
        current_time = start_time

        # Phase 1: Initial infection
        events.append(SecurityEvent(
            timestamp=current_time,
            severity=SeverityLevel.CRITICAL,
            event_type=EventType.MALWARE_DETECTION,
            source_ip=scenario.attacker_ip,
            destination_ip=scenario.target_ip,
            user=scenario.target_user,
            hostname=scenario.target_host,
            description=f"Malicious payload detected on {scenario.target_host}",
            correlation_id=correlation_id,
            tenant_id=self.tenant_id
        ))
        current_time += time_delta

        # Phase 2: Encryption preparation
        for _ in range(5):
            events.append(SecurityEvent(
                timestamp=current_time,
                severity=SeverityLevel.HIGH,
                event_type=EventType.SUSPICIOUS_ACTIVITY,
                source_ip=scenario.target_ip,
                user=scenario.target_user,
                hostname=scenario.target_host,
                description=f"Suspicious process execution on {scenario.target_host}",
                correlation_id=correlation_id,
                tenant_id=self.tenant_id
            ))
            current_time += time_delta

        # Phase 3: Mass file encryption
        for _ in range(30):
            events.append(SecurityEvent(
                timestamp=current_time,
                severity=SeverityLevel.CRITICAL,
                event_type=EventType.MALWARE_DETECTION,
                source_ip=scenario.target_ip,
                user=scenario.target_user,
                hostname=scenario.target_host,
                description=f"Mass file modification detected on {scenario.target_host}",
                correlation_id=correlation_id,
                tenant_id=self.tenant_id
            ))
            current_time += time_delta / 2

        # Phase 4: Ransom note
        events.append(SecurityEvent(
            timestamp=current_time,
            severity=SeverityLevel.CRITICAL,
            event_type=EventType.MALWARE_DETECTION,
            source_ip=scenario.target_ip,
            hostname=scenario.target_host,
            description=f"Ransomware note detected on {scenario.target_host}",
            correlation_id=correlation_id,
            tenant_id=self.tenant_id
        ))

        return events

    @staticmethod
    def _generate_description(event_type: EventType) -> str:
        """Generate realistic event description."""
        descriptions = {
            EventType.INTRUSION_ATTEMPT: [
                "Port scan detected from external source",
                "SQL injection attempt blocked",
                "Directory traversal attempt detected",
            ],
            EventType.MALWARE_DETECTION: [
                "Malicious file detected in download",
                "Known malware signature found",
                "Suspicious executable blocked",
            ],
            EventType.UNAUTHORIZED_ACCESS: [
                "Failed login attempts exceeded threshold",
                "Access attempt to restricted resource",
                "Unauthorized privilege escalation attempt",
            ],
            EventType.PHISHING: [
                "Phishing email detected and quarantined",
                "Suspicious link clicked by user",
                "Credential harvesting attempt",
            ],
        }

        options = descriptions.get(event_type, ["Security event detected"])
        return random.choice(options)

    @staticmethod
    def _generate_raw_log(event_type: EventType) -> str:
        """Generate fake raw log entry."""
        return f"[{datetime.utcnow().isoformat()}] {event_type.value.upper()}: {fake.sentence()}"

    @staticmethod
    def _generate_metadata(event_type: EventType) -> Dict[str, Any]:
        """Generate event metadata."""
        return {
            "source": random.choice(["firewall", "ids", "edr", "siem"]),
            "rule_id": f"RULE-{random.randint(1000, 9999)}",
            "confidence": round(random.uniform(0.6, 1.0), 2)
        }


# ============================================================================
# Asset Generator
# ============================================================================

class AssetGenerator:
    """Generates realistic asset information."""

    @staticmethod
    def generate_asset(tenant_id: str = "default") -> AssetInfo:
        """Generate a random asset."""
        criticality = random.choices(
            list(AssetCriticality),
            weights=[10, 20, 40, 30]  # Critical to Low
        )[0]

        return AssetInfo(
            asset_id=str(uuid.uuid4()),
            ip_address=fake.ipv4_private(),
            hostname=fake.hostname(),
            owner=fake.name(),
            department=random.choice([
                "Engineering", "Finance", "HR", "Sales", "Marketing", "IT"
            ]),
            criticality=criticality,
            network_zone=random.choice(list(NetworkZone)),
            operating_system=random.choice([
                "Windows 10", "Windows 11", "Ubuntu 22.04", "macOS 13",
                "RHEL 8", "CentOS 7"
            ]),
            installed_software=[
                fake.word() for _ in range(random.randint(5, 15))
            ],
            last_scanned=datetime.utcnow() - timedelta(days=random.randint(1, 30)),
            vulnerabilities=[
                f"CVE-{random.randint(2020, 2024)}-{random.randint(1000, 9999)}"
                for _ in range(random.randint(0, 10))
            ]
        )


# ============================================================================
# Email Threat Generator
# ============================================================================

class EmailThreatGenerator:
    """Generates realistic email threat data."""

    @staticmethod
    def generate_email_threat(tenant_id: str = "default") -> EmailThreat:
        """Generate a random email threat."""
        threat_score = random.uniform(0.1, 1.0)

        threats = []
        if threat_score > 0.7:
            threats.extend(random.sample([
                "Phishing", "Malware", "Suspicious Link",
                "Spoofed Sender", "Credential Harvesting"
            ], k=random.randint(1, 3)))

        return EmailThreat(
            email_id=str(uuid.uuid4()),
            timestamp=datetime.utcnow() - timedelta(minutes=random.randint(0, 10080)),
            sender=fake.email(),
            recipient=fake.email(),
            subject=fake.sentence(),
            threat_score=threat_score,
            threats_detected=threats,
            attachments=[
                f"{fake.word()}.{ext}"
                for ext in random.sample(["pdf", "docx", "xlsx", "zip"], k=random.randint(0, 2))
            ],
            urls=[
                fake.url() for _ in range(random.randint(0, 5))
            ]
        )


# ============================================================================
# Main Generator Function
# ============================================================================

async def generate_mock_data(
    event_count: int = 50000,
    num_attack_scenarios: int = 3,
    tenant_id: str = "default"
) -> Tuple[List[SecurityEvent], List[AssetInfo], List[EmailThreat]]:
    """
    Generate complete mock dataset.

    Args:
        event_count: Total number of security events to generate
        num_attack_scenarios: Number of attack scenarios to embed
        tenant_id: Tenant identifier

    Returns:
        Tuple of (events, assets, email_threats)
    """
    logger.info(
        "Generating mock data",
        event_count=event_count,
        attack_scenarios=num_attack_scenarios
    )

    event_gen = SecurityEventGenerator(tenant_id)
    asset_gen = AssetGenerator()
    email_gen = EmailThreatGenerator()

    all_events = []

    # Generate attack scenario events
    attack_event_count = 0
    selected_scenarios = random.sample(ATTACK_SCENARIOS, min(num_attack_scenarios, len(ATTACK_SCENARIOS)))

    for scenario in selected_scenarios:
        start_time = datetime.utcnow() - timedelta(hours=random.randint(1, 168))

        if scenario.name == "Lateral Movement":
            attack_events = event_gen.generate_lateral_movement_attack(scenario, start_time)
        elif scenario.name == "Data Exfiltration":
            attack_events = event_gen.generate_data_exfiltration_attack(scenario, start_time)
        else:  # Ransomware
            attack_events = event_gen.generate_ransomware_attack(scenario, start_time)

        all_events.extend(attack_events)
        attack_event_count += len(attack_events)

        logger.info(
            f"Generated attack scenario: {scenario.name}",
            event_count=len(attack_events)
        )

    # Generate benign events
    benign_count = event_count - attack_event_count
    for _ in range(benign_count):
        all_events.append(event_gen.generate_random_event())

    # Shuffle events to mix attack and benign
    random.shuffle(all_events)

    # Generate assets (500)
    assets = [asset_gen.generate_asset(tenant_id) for _ in range(500)]

    # Generate email threats (1000)
    emails = [email_gen.generate_email_threat(tenant_id) for _ in range(1000)]

    logger.info(
        "Mock data generation complete",
        total_events=len(all_events),
        attack_events=attack_event_count,
        assets=len(assets),
        emails=len(emails)
    )

    return all_events, assets, emails
"""
Mock data generator for security events with embedded attack scenarios.
Generates realistic security events including hidden attack patterns.
"""
import random
import uuid
from datetime import datetime, timedelta
from typing import List, Dict, Any, Tuple
from faker import Faker

from src.models import (
    SecurityEvent, SeverityLevel, EventType, AssetCriticality,
    NetworkZone, EmailThreat, AssetInfo
)
from src.utils.logging import get_logger

logger = get_logger(__name__)
fake = Faker()


# ============================================================================
# Attack Scenario Definitions
# ============================================================================

class AttackScenario:
    """Definition of an attack scenario."""
    
    def __init__(
        self,
        name: str,
        description: str,
        duration_minutes: int,
        event_count: int
    ):
        self.name = name
        self.description = description
        self.duration_minutes = duration_minutes
        self.event_count = event_count
        self.attacker_ip = fake.ipv4()
        self.target_host = fake.hostname()
        self.target_user = fake.user_name()
        self.target_ip = fake.ipv4_private()


# Pre-defined attack scenarios
ATTACK_SCENARIOS = [
    AttackScenario(
        name="Lateral Movement",
        description="Attacker moves laterally through network after initial compromise",
        duration_minutes=180,
        event_count=25
    ),
    AttackScenario(
        name="Data Exfiltration",
        description="Sensitive data being exfiltrated to external server",
        duration_minutes=120,
        event_count=30
    ),
    AttackScenario(
        name="Ransomware Attack",
        description="Ransomware deployment with file encryption",
        duration_minutes=90,
        event_count=40
    ),
]


# ============================================================================
# Event Generators
# ============================================================================

class SecurityEventGenerator:
    """Generates realistic security events."""
    
    def __init__(self, tenant_id: str = "default"):
        self.tenant_id = tenant_id
        self.correlation_groups: List[str] = []
    
    def generate_random_event(
        self,
        timestamp: datetime | None = None
    ) -> SecurityEvent:
        """Generate a random benign security event."""
        if timestamp is None:
            timestamp = datetime.utcnow() - timedelta(
                minutes=random.randint(0, 10080)  # Last week
            )
        
        event_type = random.choice(list(EventType))
        severity = random.choices(
            list(SeverityLevel),
            weights=[5, 15, 35, 30, 15]  # Critical to Info
        )[0]
        
        event = SecurityEvent(
            timestamp=timestamp,
            severity=severity,
            event_type=event_type,
            source_ip=fake.ipv4(),
            destination_ip=fake.ipv4() if random.random() > 0.3 else None,
            user=fake.user_name() if random.random() > 0.4 else None,
            hostname=fake.hostname() if random.random() > 0.5 else None,
            description=self._generate_description(event_type),
            raw_log=self._generate_raw_log(event_type),
            metadata=self._generate_metadata(event_type),
            tenant_id=self.tenant_id
        )
        
        return event
    
    def generate_lateral_movement_attack(
        self,
        scenario: AttackScenario,
        start_time: datetime
    ) -> List[SecurityEvent]:
        """Generate events for lateral movement attack."""
        events = []
        correlation_id = str(uuid.uuid4())
        
        time_delta = timedelta(minutes=scenario.duration_minutes / scenario.event_count)
        current_time = start_time
        
        # Phase 1: Initial compromise
        events.append(SecurityEvent(
            timestamp=current_time,
            severity=SeverityLevel.HIGH,
            event_type=EventType.PHISHING,
            source_ip=scenario.attacker_ip,
            destination_ip=scenario.target_ip,
            user=scenario.target_user,
            hostname=scenario.target_host,
            description=f"Suspicious email clicked by {scenario.target_user}",
            correlation_id=correlation_id,
            tenant_id=self.tenant_id
        ))
        current_time += time_delta
        
        # Phase 2: Credential harvesting
        for _ in range(3):
            events.append(SecurityEvent(
                timestamp=current_time,
                severity=SeverityLevel.CRITICAL,
                event_type=EventType.UNAUTHORIZED_ACCESS,
                source_ip=scenario.target_ip,
                user=scenario.target_user,
                hostname=scenario.target_host,
                description=f"Multiple failed login attempts from {scenario.target_user}",
                correlation_id=correlation_id,
                tenant_id=self.tenant_id
            ))
            current_time += time_delta
        
        # Phase 3: Privilege escalation
        events.append(SecurityEvent(
            timestamp=current_time,
            severity=SeverityLevel.CRITICAL,
            event_type=EventType.POLICY_VIOLATION,
            source_ip=scenario.target_ip,
            user=scenario.target_user,
            hostname=scenario.target_host,
            description=f"Privilege escalation attempt by {scenario.target_user}",
            correlation_id=correlation_id,
            tenant_id=self.tenant_id
        ))
        current_time += time_delta * 2
        
        # Phase 4: Lateral movement
        internal_hosts = [fake.hostname() for _ in range(5)]
        for host in internal_hosts:
            for _ in range(2):
                events.append(SecurityEvent(
                    timestamp=current_time,
                    severity=SeverityLevel.HIGH,
                    event_type=EventType.SUSPICIOUS_ACTIVITY,
                    source_ip=scenario.target_ip,
                    destination_ip=fake.ipv4_private(),
                    user=scenario.target_user,
                    hostname=host,
                    description=f"Unusual network connection from {scenario.target_user} to {host}",
                    correlation_id=correlation_id,
                    tenant_id=self.tenant_id
                ))
                current_time += time_delta
        
        return events
    
    def generate_data_exfiltration_attack(
        self,
        scenario: AttackScenario,
        start_time: datetime
    ) -> List[SecurityEvent]:
        """Generate events for data exfiltration attack."""
        events = []
        correlation_id = str(uuid.uuid4())
        
        time_delta = timedelta(minutes=scenario.duration_minutes / scenario.event_count)
        current_time = start_time
        
        # Phase 1: Reconnaissance
        for _ in range(5):
            events.append(SecurityEvent(
                timestamp=current_time,
                severity=SeverityLevel.MEDIUM,
                event_type=EventType.ANOMALY,
                source_ip=scenario.target_ip,
                user=scenario.target_user,
                hostname=scenario.target_host,
                description=f"Unusual database query pattern from {scenario.target_user}",
                correlation_id=correlation_id,
                tenant_id=self.tenant_id
            ))
            current_time += time_delta
        
        # Phase 2: Data staging
        events.append(SecurityEvent(
            timestamp=current_time,
            severity=SeverityLevel.HIGH,
            event_type=EventType.POLICY_VIOLATION,
            source_ip=scenario.target_ip,
            user=scenario.target_user,
            hostname=scenario.target_host,
            description=f"Large file created in temp directory by {scenario.target_user}",
            correlation_id=correlation_id,
            tenant_id=self.tenant_id
        ))
        current_time += time_delta * 3
        
        # Phase 3: Exfiltration
        external_ip = scenario.attacker_ip
        for _ in range(20):
            events.append(SecurityEvent(
                timestamp=current_time,
                severity=SeverityLevel.CRITICAL,
                event_type=EventType.DATA_EXFILTRATION,
                source_ip=scenario.target_ip,
                destination_ip=external_ip,
                user=scenario.target_user,
                hostname=scenario.target_host,
                description=f"Large data transfer to external IP {external_ip}",
                correlation_id=correlation_id,
                tenant_id=self.tenant_id
            ))
            current_time += time_delta
        
        return events
    
    def generate_ransomware_attack(
        self,
        scenario: AttackScenario,
        start_time: datetime
    ) -> List[SecurityEvent]:
        """Generate events for ransomware attack."""
        events = []
        correlation_id = str(uuid.uuid4())
        
        time_delta = timedelta(minutes=scenario.duration_minutes / scenario.event_count)
        current_time = start_time
        
        # Phase 1: Initial infection
        events.append(SecurityEvent(
            timestamp=current_time,
            severity=SeverityLevel.CRITICAL,
            event_type=EventType.MALWARE_DETECTION,
            source_ip=scenario.attacker_ip,
            destination_ip=scenario.target_ip,
            user=scenario.target_user,
            hostname=scenario.target_host,
            description=f"Malicious payload detected on {scenario.target_host}",
            correlation_id=correlation_id,
            tenant_id=self.tenant_id
        ))
        current_time += time_delta
        
        # Phase 2: Encryption preparation
        for _ in range(5):
            events.append(SecurityEvent(
                timestamp=current_time,
                severity=SeverityLevel.HIGH,
                event_type=EventType.SUSPICIOUS_ACTIVITY,
                source_ip=scenario.target_ip,
                user=scenario.target_user,
                hostname=scenario.target_host,
                description=f"Suspicious process execution on {scenario.target_host}",
                correlation_id=correlation_id,
                tenant_id=self.tenant_id
            ))
            current_time += time_delta
        
        # Phase 3: Mass file encryption
        for _ in range(30):
            events.append(SecurityEvent(
                timestamp=current_time,
                severity=SeverityLevel.CRITICAL,
                event_type=EventType.MALWARE_DETECTION,
                source_ip=scenario.target_ip,
                user=scenario.target_user,
                hostname=scenario.target_host,
                description=f"Mass file modification detected on {scenario.target_host}",
                correlation_id=correlation_id,
                tenant_id=self.tenant_id
            ))
            current_time += time_delta / 2
        
        # Phase 4: Ransom note
        events.append(SecurityEvent(
            timestamp=current_time,
            severity=SeverityLevel.CRITICAL,
            event_type=EventType.MALWARE_DETECTION,
            source_ip=scenario.target_ip,
            hostname=scenario.target_host,
            description=f"Ransomware note detected on {scenario.target_host}",
            correlation_id=correlation_id,
            tenant_id=self.tenant_id
        ))
        
        return events
    
    @staticmethod
    def _generate_description(event_type: EventType) -> str:
        """Generate realistic event description."""
        descriptions = {
            EventType.INTRUSION_ATTEMPT: [
                "Port scan detected from external source",
                "SQL injection attempt blocked",
                "Directory traversal attempt detected",
            ],
            EventType.MALWARE_DETECTION: [
                "Malicious file detected in download",
                "Known malware signature found",
                "Suspicious executable blocked",
            ],
            EventType.UNAUTHORIZED_ACCESS: [
                "Failed login attempts exceeded threshold",
                "Access attempt to restricted resource",
                "Unauthorized privilege escalation attempt",
            ],
            EventType.PHISHING: [
                "Phishing email detected and quarantined",
                "Suspicious link clicked by user",
                "Credential harvesting attempt",
            ],
        }
        
        options = descriptions.get(event_type, ["Security event detected"])
        return random.choice(options)
    
    @staticmethod
    def _generate_raw_log(event_type: EventType) -> str:
        """Generate fake raw log entry."""
        return f"[{datetime.utcnow().isoformat()}] {event_type.value.upper()}: {fake.sentence()}"
    
    @staticmethod
    def _generate_metadata(event_type: EventType) -> Dict[str, Any]:
        """Generate event metadata."""
        return {
            "source": random.choice(["firewall", "ids", "edr", "siem"]),
            "rule_id": f"RULE-{random.randint(1000, 9999)}",
            "confidence": round(random.uniform(0.6, 1.0), 2)
        }


# ============================================================================
# Asset Generator
# ============================================================================

class AssetGenerator:
    """Generates realistic asset information."""
    
    @staticmethod
    def generate_asset(tenant_id: str = "default") -> AssetInfo:
        """Generate a random asset."""
        criticality = random.choices(
            list(AssetCriticality),
            weights=[10, 20, 40, 30]  # Critical to Low
        )[0]
        
        return AssetInfo(
            asset_id=str(uuid.uuid4()),
            ip_address=fake.ipv4_private(),
            hostname=fake.hostname(),
            owner=fake.name(),
            department=random.choice([
                "Engineering", "Finance", "HR", "Sales", "Marketing", "IT"
            ]),
            criticality=criticality,
            network_zone=random.choice(list(NetworkZone)),
            operating_system=random.choice([
                "Windows 10", "Windows 11", "Ubuntu 22.04", "macOS 13",
                "RHEL 8", "CentOS 7"
            ]),
            installed_software=[
                fake.word() for _ in range(random.randint(5, 15))
            ],
            last_scanned=datetime.utcnow() - timedelta(days=random.randint(1, 30)),
            vulnerabilities=[
                f"CVE-{random.randint(2020, 2024)}-{random.randint(1000, 9999)}"
                for _ in range(random.randint(0, 10))
            ]
        )


# ============================================================================
# Email Threat Generator
# ============================================================================

class EmailThreatGenerator:
    """Generates realistic email threat data."""
    
    @staticmethod
    def generate_email_threat(tenant_id: str = "default") -> EmailThreat:
        """Generate a random email threat."""
        threat_score = random.uniform(0.1, 1.0)
        
        threats = []
        if threat_score > 0.7:
            threats.extend(random.sample([
                "Phishing", "Malware", "Suspicious Link",
                "Spoofed Sender", "Credential Harvesting"
            ], k=random.randint(1, 3)))
        
        return EmailThreat(
            email_id=str(uuid.uuid4()),
            timestamp=datetime.utcnow() - timedelta(minutes=random.randint(0, 10080)),
            sender=fake.email(),
            recipient=fake.email(),
            subject=fake.sentence(),
            threat_score=threat_score,
            threats_detected=threats,
            attachments=[
                f"{fake.word()}.{ext}"
                for ext in random.sample(["pdf", "docx", "xlsx", "zip"], k=random.randint(0, 2))
            ],
            urls=[
                fake.url() for _ in range(random.randint(0, 5))
            ]
        )


# ============================================================================
# Main Generator Function
# ============================================================================

async def generate_mock_data(
    event_count: int = 50000,
    num_attack_scenarios: int = 3,
    tenant_id: str = "default"
) -> Tuple[List[SecurityEvent], List[AssetInfo], List[EmailThreat]]:
    """
    Generate complete mock dataset.
    
    Args:
        event_count: Total number of security events to generate
        num_attack_scenarios: Number of attack scenarios to embed
        tenant_id: Tenant identifier
    
    Returns:
        Tuple of (events, assets, email_threats)
    """
    logger.info(
        "Generating mock data",
        event_count=event_count,
        attack_scenarios=num_attack_scenarios
    )
    
    event_gen = SecurityEventGenerator(tenant_id)
    asset_gen = AssetGenerator()
    email_gen = EmailThreatGenerator()
    
    all_events = []
    
    # Generate attack scenario events
    attack_event_count = 0
    selected_scenarios = random.sample(ATTACK_SCENARIOS, min(num_attack_scenarios, len(ATTACK_SCENARIOS)))
    
    for scenario in selected_scenarios:
        start_time = datetime.utcnow() - timedelta(hours=random.randint(1, 168))
        
        if scenario.name == "Lateral Movement":
            attack_events = event_gen.generate_lateral_movement_attack(scenario, start_time)
        elif scenario.name == "Data Exfiltration":
            attack_events = event_gen.generate_data_exfiltration_attack(scenario, start_time)
        else:  # Ransomware
            attack_events = event_gen.generate_ransomware_attack(scenario, start_time)
        
        all_events.extend(attack_events)
        attack_event_count += len(attack_events)
        
        logger.info(
            f"Generated attack scenario: {scenario.name}",
            event_count=len(attack_events)
        )
    
    # Generate benign events
    benign_count = event_count - attack_event_count
    for _ in range(benign_count):
        all_events.append(event_gen.generate_random_event())
    
    # Shuffle events to mix attack and benign
    random.shuffle(all_events)
    
    # Generate assets (500)
    assets = [asset_gen.generate_asset(tenant_id) for _ in range(500)]
    
    # Generate email threats (1000)
    emails = [email_gen.generate_email_threat(tenant_id) for _ in range(1000)]
    
    logger.info(
        "Mock data generation complete",
        total_events=len(all_events),
        attack_events=attack_event_count,
        assets=len(assets),
        emails=len(emails)
    )
    
    return all_events, assets, emails