"""
Helper utilities for the Security SOC MCP server.
Includes circuit breakers, formatters, validators, and approval token management.
"""
import hashlib
import hmac
import secrets
import json
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Callable
from functools import wraps
import httpx
from tenacity import (
    retry,
    stop_after_attempt,
    wait_exponential,
    retry_if_exception_type,
    before_sleep_log
)

from src.config import settings
from src.utils.logging import get_logger
from src.models import ResponseFormat

logger = get_logger(__name__)


# ============================================================================
# Circuit Breaker
# ============================================================================

class CircuitBreaker:
    """
    Circuit breaker pattern implementation.
    Prevents cascading failures by stopping requests to failing services.
    """

    def __init__(
        self,
        failure_threshold: int = 5,
        recovery_timeout: int = 60,
        expected_exception: type = Exception
    ):
        self.failure_threshold = failure_threshold
        self.recovery_timeout = recovery_timeout
        self.expected_exception = expected_exception
        self.failure_count = 0
        self.last_failure_time: Optional[datetime] = None
        self.state = "closed"  # closed, open, half_open

    def call(self, func: Callable, *args, **kwargs):
        """Execute function with circuit breaker protection."""

        # Check if circuit is open
        if self.state == "open":
            if self._should_attempt_reset():
                self.state = "half_open"
                logger.info("Circuit breaker entering half-open state")
            else:
                raise Exception("Circuit breaker is OPEN - service unavailable")

        try:
            result = func(*args, **kwargs)
            self._on_success()
            return result
        except self.expected_exception as e:
            self._on_failure()
            raise e

    def _should_attempt_reset(self) -> bool:
        """Check if enough time has passed to attempt reset."""
        if self.last_failure_time is None:
            return True

        elapsed = (datetime.utcnow() - self.last_failure_time).total_seconds()
        return elapsed >= self.recovery_timeout

    def _on_success(self):
        """Handle successful call."""
        if self.state == "half_open":
            self.state = "closed"
            self.failure_count = 0
            logger.info("Circuit breaker CLOSED - service recovered")

    def _on_failure(self):
        """Handle failed call."""
        self.failure_count += 1
        self.last_failure_time = datetime.utcnow()

        if self.failure_count >= self.failure_threshold:
            self.state = "open"
            logger.error(
                "Circuit breaker OPEN - too many failures",
                failure_count=self.failure_count
            )


# ============================================================================
# Retry Decorator
# ============================================================================

def retry_with_backoff(
    max_attempts: int = 3,
    min_wait: int = 1,
    max_wait: int = 10
):
    """
    Retry decorator with exponential backoff.

    Args:
        max_attempts: Maximum number of retry attempts
        min_wait: Minimum wait time between retries (seconds)
        max_wait: Maximum wait time between retries (seconds)
    """
    return retry(
        stop=stop_after_attempt(max_attempts),
        wait=wait_exponential(multiplier=1, min=min_wait, max=max_wait),
        retry=retry_if_exception_type((httpx.HTTPError, httpx.TimeoutException)),
        before_sleep=before_sleep_log(logger, "WARNING"),
        reraise=True
    )


# ============================================================================
# Approval Token Management
# ============================================================================

class ApprovalTokenManager:
    """Manages approval tokens for destructive actions."""

    @staticmethod
    def generate_approval_token(
        action: str,
        target: str,
        requester: str,
        valid_for_minutes: int = 15
    ) -> str:
        """
        Generate an approval token for a destructive action.

        Args:
            action: Action type (e.g., "isolate_host")
            target: Target of action (e.g., IP address)
            requester: User requesting the action
            valid_for_minutes: Token validity period

        Returns:
            Approval token string
        """
        expires_at = datetime.utcnow() + timedelta(minutes=valid_for_minutes)

        payload = {
            "action": action,
            "target": target,
            "requester": requester,
            "expires_at": expires_at.isoformat(),
            "nonce": secrets.token_hex(16)
        }

        payload_str = json.dumps(payload, sort_keys=True)
        signature = hmac.new(
            settings.approval_token_secret.encode(),
            payload_str.encode(),
            hashlib.sha256
        ).hexdigest()

        token_data = {
            "payload": payload,
            "signature": signature
        }

        return json.dumps(token_data)

    @staticmethod
    def verify_approval_token(
        token: str,
        action: str,
        target: str
    ) -> tuple[bool, str]:
        """
        Verify an approval token.

        Args:
            token: Approval token to verify
            action: Expected action type
            target: Expected target

        Returns:
            Tuple of (is_valid, error_message)
        """
        try:
            token_data = json.loads(token)
            payload = token_data.get("payload", {})
            signature = token_data.get("signature", "")

            # Verify signature
            payload_str = json.dumps(payload, sort_keys=True)
            expected_signature = hmac.new(
                settings.approval_token_secret.encode(),
                payload_str.encode(),
                hashlib.sha256
            ).hexdigest()

            if not hmac.compare_digest(signature, expected_signature):
                return False, "Invalid token signature"

            # Check expiration
            expires_at = datetime.fromisoformat(payload["expires_at"])
            if datetime.utcnow() > expires_at:
                return False, "Token has expired"

            # Verify action and target match
            if payload["action"] != action:
                return False, f"Token is for action '{payload['action']}', not '{action}'"

            if payload["target"] != target:
                return False, f"Token is for target '{payload['target']}', not '{target}'"

            return True, "Token is valid"

        except (json.JSONDecodeError, KeyError, ValueError) as e:
            return False, f"Invalid token format: {str(e)}"


# ============================================================================
# Response Formatters
# ============================================================================

class ResponseFormatter:
    """Formats responses in Markdown or JSON format."""

    @staticmethod
    def format_security_events(
        events: List[Dict[str, Any]],
        format_type: ResponseFormat = ResponseFormat.MARKDOWN
    ) -> str:
        """Format security events for display."""
        if format_type == ResponseFormat.JSON:
            return json.dumps(events, indent=2, default=str)

        # Markdown format
        if not events:
            return "No security events found."

        output = [f"# Security Events ({len(events)} total)\n"]

        for event in events:
            output.append(f"## Event: {event.get('event_id', 'Unknown')}")
            output.append(f"- **Timestamp**: {event.get('timestamp', 'N/A')}")
            output.append(f"- **Severity**: {event.get('severity', 'N/A').upper()}")
            output.append(f"- **Type**: {event.get('event_type', 'N/A').replace('_', ' ').title()}")
            output.append(f"- **Source IP**: {event.get('source_ip', 'N/A')}")

            if event.get('destination_ip'):
                output.append(f"- **Destination IP**: {event['destination_ip']}")
            if event.get('user'):
                output.append(f"- **User**: {event['user']}")
            if event.get('hostname'):
                output.append(f"- **Hostname**: {event['hostname']}")

            output.append(f"- **Description**: {event.get('description', 'No description')}")
            output.append("")

        return "\n".join(output)

    @staticmethod
    def format_threat_intel(
        results: List[Dict[str, Any]],
        format_type: ResponseFormat = ResponseFormat.MARKDOWN
    ) -> str:
        """Format threat intelligence results."""
        if format_type == ResponseFormat.JSON:
            return json.dumps(results, indent=2, default=str)

        if not results:
            return "No threat intelligence data found."

        output = [f"# Threat Intelligence Results\n"]

        for result in results:
            output.append(f"## Source: {result.get('source', 'Unknown')}")

            is_malicious = result.get('is_malicious', False)
            status = "🔴 MALICIOUS" if is_malicious else "✅ Clean"
            output.append(f"- **Status**: {status}")
            output.append(f"- **Confidence**: {result.get('confidence', 0):.0%}")

            categories = result.get('categories', [])
            if categories:
                output.append(f"- **Categories**: {', '.join(categories)}")

            if result.get('last_seen'):
                output.append(f"- **Last Seen**: {result['last_seen']}")

            output.append("")

        return "\n".join(output)

    @staticmethod
    def format_asset_info(
        asset: Dict[str, Any],
        format_type: ResponseFormat = ResponseFormat.MARKDOWN
    ) -> str:
        """Format asset information."""
        if format_type == ResponseFormat.JSON:
            return json.dumps(asset, indent=2, default=str)

        output = [f"# Asset Information\n"]
        output.append(f"## {asset.get('hostname', 'Unknown')}")
        output.append(f"- **Asset ID**: {asset.get('asset_id', 'N/A')}")
        output.append(f"- **IP Address**: {asset.get('ip_address', 'N/A')}")
        output.append(f"- **Owner**: {asset.get('owner', 'N/A')}")
        output.append(f"- **Department**: {asset.get('department', 'N/A')}")
        output.append(f"- **Criticality**: {asset.get('criticality', 'N/A').upper()}")
        output.append(f"- **Network Zone**: {asset.get('network_zone', 'N/A').upper()}")

        if asset.get('operating_system'):
            output.append(f"- **OS**: {asset['operating_system']}")

        if asset.get('last_scanned'):
            output.append(f"- **Last Scanned**: {asset['last_scanned']}")

        vulnerabilities = asset.get('vulnerabilities', [])
        if vulnerabilities:
            output.append(f"\n### Vulnerabilities ({len(vulnerabilities)})")
            for vuln in vulnerabilities[:10]:  # Limit to 10
                output.append(f"- {vuln}")

        return "\n".join(output)

    @staticmethod
    def format_correlation_graph(
        nodes: List[Dict[str, Any]],
        edges: List[Dict[str, Any]],
        format_type: ResponseFormat = ResponseFormat.MARKDOWN
    ) -> str:
        """Format correlation graph."""
        if format_type == ResponseFormat.JSON:
            return json.dumps({"nodes": nodes, "edges": edges}, indent=2, default=str)

        output = [f"# Event Correlation Graph\n"]
        output.append(f"**Total Events**: {len(nodes)}")
        output.append(f"**Correlations**: {len(edges)}\n")

        # Group nodes by hop distance
        by_hop: Dict[int, List[Dict]] = {}
        for node in nodes:
            hop = node.get('hop_distance', 0)
            if hop not in by_hop:
                by_hop[hop] = []
            by_hop[hop].append(node)

        for hop in sorted(by_hop.keys()):
            hop_nodes = by_hop[hop]
            output.append(f"## Hop {hop} ({len(hop_nodes)} events)")

            for node in hop_nodes:
                output.append(
                    f"- **{node['event_id']}**: "
                    f"{node['event_type']} ({node['severity']}) - "
                    f"{node['timestamp']}"
                )
            output.append("")

        output.append("## Correlations")
        for edge in edges[:20]:  # Limit display
            output.append(
                f"- {edge['from_event']} → {edge['to_event']} "
                f"({edge['correlation_type']}, confidence: {edge['confidence']:.0%})"
            )

        return "\n".join(output)


# ============================================================================
# Validators
# ============================================================================

def validate_ip_address(ip: str) -> bool:
    """Validate IP address format."""
    parts = ip.split('.')
    if len(parts) != 4:
        return False

    try:
        return all(0 <= int(part) <= 255 for part in parts)
    except (ValueError, TypeError):
        return False


def validate_domain(domain: str) -> bool:
    """Validate domain name format."""
    if len(domain) > 253:
        return False

    labels = domain.split('.')
    if len(labels) < 2:
        return False

    for label in labels:
        if not label or len(label) > 63:
            return False
        if not all(c.isalnum() or c == '-' for c in label):
            return False
        if label.startswith('-') or label.endswith('-'):
            return False

    return True


def generate_idempotency_hash(*args: Any) -> str:
    """Generate idempotency hash from arguments."""
    content = json.dumps([str(arg) for arg in args], sort_keys=True)
    return hashlib.sha256(content.encode()).hexdigest()
"""
Helper utilities for the Security SOC MCP server.
Includes circuit breakers, formatters, validators, and approval token management.
"""
import hashlib
import hmac
import secrets
import json
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Callable
from functools import wraps
import httpx
from tenacity import (
    retry,
    stop_after_attempt,
    wait_exponential,
    retry_if_exception_type,
    before_sleep_log
)

from src.config import settings
from src.utils.logging import get_logger
from src.models import ResponseFormat

logger = get_logger(__name__)


# ============================================================================
# Circuit Breaker
# ============================================================================

class CircuitBreaker:
    """
    Circuit breaker pattern implementation.
    Prevents cascading failures by stopping requests to failing services.
    """
    
    def __init__(
        self,
        failure_threshold: int = 5,
        recovery_timeout: int = 60,
        expected_exception: type = Exception
    ):
        self.failure_threshold = failure_threshold
        self.recovery_timeout = recovery_timeout
        self.expected_exception = expected_exception
        self.failure_count = 0
        self.last_failure_time: Optional[datetime] = None
        self.state = "closed"  # closed, open, half_open
    
    def call(self, func: Callable, *args, **kwargs):
        """Execute function with circuit breaker protection."""
        
        # Check if circuit is open
        if self.state == "open":
            if self._should_attempt_reset():
                self.state = "half_open"
                logger.info("Circuit breaker entering half-open state")
            else:
                raise Exception("Circuit breaker is OPEN - service unavailable")
        
        try:
            result = func(*args, **kwargs)
            self._on_success()
            return result
        except self.expected_exception as e:
            self._on_failure()
            raise e
    
    def _should_attempt_reset(self) -> bool:
        """Check if enough time has passed to attempt reset."""
        if self.last_failure_time is None:
            return True
        
        elapsed = (datetime.utcnow() - self.last_failure_time).total_seconds()
        return elapsed >= self.recovery_timeout
    
    def _on_success(self):
        """Handle successful call."""
        if self.state == "half_open":
            self.state = "closed"
            self.failure_count = 0
            logger.info("Circuit breaker CLOSED - service recovered")
    
    def _on_failure(self):
        """Handle failed call."""
        self.failure_count += 1
        self.last_failure_time = datetime.utcnow()
        
        if self.failure_count >= self.failure_threshold:
            self.state = "open"
            logger.error(
                "Circuit breaker OPEN - too many failures",
                failure_count=self.failure_count
            )


# ============================================================================
# Retry Decorator
# ============================================================================

def retry_with_backoff(
    max_attempts: int = 3,
    min_wait: int = 1,
    max_wait: int = 10
):
    """
    Retry decorator with exponential backoff.
    
    Args:
        max_attempts: Maximum number of retry attempts
        min_wait: Minimum wait time between retries (seconds)
        max_wait: Maximum wait time between retries (seconds)
    """
    return retry(
        stop=stop_after_attempt(max_attempts),
        wait=wait_exponential(multiplier=1, min=min_wait, max=max_wait),
        retry=retry_if_exception_type((httpx.HTTPError, httpx.TimeoutException)),
        before_sleep=before_sleep_log(logger, "WARNING"),
        reraise=True
    )


# ============================================================================
# Approval Token Management
# ============================================================================

class ApprovalTokenManager:
    """Manages approval tokens for destructive actions."""
    
    @staticmethod
    def generate_approval_token(
        action: str,
        target: str,
        requester: str,
        valid_for_minutes: int = 15
    ) -> str:
        """
        Generate an approval token for a destructive action.
        
        Args:
            action: Action type (e.g., "isolate_host")
            target: Target of action (e.g., IP address)
            requester: User requesting the action
            valid_for_minutes: Token validity period
        
        Returns:
            Approval token string
        """
        expires_at = datetime.utcnow() + timedelta(minutes=valid_for_minutes)
        
        payload = {
            "action": action,
            "target": target,
            "requester": requester,
            "expires_at": expires_at.isoformat(),
            "nonce": secrets.token_hex(16)
        }
        
        payload_str = json.dumps(payload, sort_keys=True)
        signature = hmac.new(
            settings.approval_token_secret.encode(),
            payload_str.encode(),
            hashlib.sha256
        ).hexdigest()
        
        token_data = {
            "payload": payload,
            "signature": signature
        }
        
        return json.dumps(token_data)
    
    @staticmethod
    def verify_approval_token(
        token: str,
        action: str,
        target: str
    ) -> tuple[bool, str]:
        """
        Verify an approval token.
        
        Args:
            token: Approval token to verify
            action: Expected action type
            target: Expected target
        
        Returns:
            Tuple of (is_valid, error_message)
        """
        try:
            token_data = json.loads(token)
            payload = token_data.get("payload", {})
            signature = token_data.get("signature", "")
            
            # Verify signature
            payload_str = json.dumps(payload, sort_keys=True)
            expected_signature = hmac.new(
                settings.approval_token_secret.encode(),
                payload_str.encode(),
                hashlib.sha256
            ).hexdigest()
            
            if not hmac.compare_digest(signature, expected_signature):
                return False, "Invalid token signature"
            
            # Check expiration
            expires_at = datetime.fromisoformat(payload["expires_at"])
            if datetime.utcnow() > expires_at:
                return False, "Token has expired"
            
            # Verify action and target match
            if payload["action"] != action:
                return False, f"Token is for action '{payload['action']}', not '{action}'"
            
            if payload["target"] != target:
                return False, f"Token is for target '{payload['target']}', not '{target}'"
            
            return True, "Token is valid"
            
        except (json.JSONDecodeError, KeyError, ValueError) as e:
            return False, f"Invalid token format: {str(e)}"


# ============================================================================
# Response Formatters
# ============================================================================

class ResponseFormatter:
    """Formats responses in Markdown or JSON format."""
    
    @staticmethod
    def format_security_events(
        events: List[Dict[str, Any]],
        format_type: ResponseFormat = ResponseFormat.MARKDOWN
    ) -> str:
        """Format security events for display."""
        if format_type == ResponseFormat.JSON:
            return json.dumps(events, indent=2, default=str)
        
        # Markdown format
        if not events:
            return "No security events found."
        
        output = [f"# Security Events ({len(events)} total)\n"]
        
        for event in events:
            output.append(f"## Event: {event.get('event_id', 'Unknown')}")
            output.append(f"- **Timestamp**: {event.get('timestamp', 'N/A')}")
            output.append(f"- **Severity**: {event.get('severity', 'N/A').upper()}")
            output.append(f"- **Type**: {event.get('event_type', 'N/A').replace('_', ' ').title()}")
            output.append(f"- **Source IP**: {event.get('source_ip', 'N/A')}")
            
            if event.get('destination_ip'):
                output.append(f"- **Destination IP**: {event['destination_ip']}")
            if event.get('user'):
                output.append(f"- **User**: {event['user']}")
            if event.get('hostname'):
                output.append(f"- **Hostname**: {event['hostname']}")
            
            output.append(f"- **Description**: {event.get('description', 'No description')}")
            output.append("")
        
        return "\n".join(output)
    
    @staticmethod
    def format_threat_intel(
        results: List[Dict[str, Any]],
        format_type: ResponseFormat = ResponseFormat.MARKDOWN
    ) -> str:
        """Format threat intelligence results."""
        if format_type == ResponseFormat.JSON:
            return json.dumps(results, indent=2, default=str)
        
        if not results:
            return "No threat intelligence data found."
        
        output = [f"# Threat Intelligence Results\n"]
        
        for result in results:
            output.append(f"## Source: {result.get('source', 'Unknown')}")
            
            is_malicious = result.get('is_malicious', False)
            status = "🔴 MALICIOUS" if is_malicious else "✅ Clean"
            output.append(f"- **Status**: {status}")
            output.append(f"- **Confidence**: {result.get('confidence', 0):.0%}")
            
            categories = result.get('categories', [])
            if categories:
                output.append(f"- **Categories**: {', '.join(categories)}")
            
            if result.get('last_seen'):
                output.append(f"- **Last Seen**: {result['last_seen']}")
            
            output.append("")
        
        return "\n".join(output)
    
    @staticmethod
    def format_asset_info(
        asset: Dict[str, Any],
        format_type: ResponseFormat = ResponseFormat.MARKDOWN
    ) -> str:
        """Format asset information."""
        if format_type == ResponseFormat.JSON:
            return json.dumps(asset, indent=2, default=str)
        
        output = [f"# Asset Information\n"]
        output.append(f"## {asset.get('hostname', 'Unknown')}")
        output.append(f"- **Asset ID**: {asset.get('asset_id', 'N/A')}")
        output.append(f"- **IP Address**: {asset.get('ip_address', 'N/A')}")
        output.append(f"- **Owner**: {asset.get('owner', 'N/A')}")
        output.append(f"- **Department**: {asset.get('department', 'N/A')}")
        output.append(f"- **Criticality**: {asset.get('criticality', 'N/A').upper()}")
        output.append(f"- **Network Zone**: {asset.get('network_zone', 'N/A').upper()}")
        
        if asset.get('operating_system'):
            output.append(f"- **OS**: {asset['operating_system']}")
        
        if asset.get('last_scanned'):
            output.append(f"- **Last Scanned**: {asset['last_scanned']}")
        
        vulnerabilities = asset.get('vulnerabilities', [])
        if vulnerabilities:
            output.append(f"\n### Vulnerabilities ({len(vulnerabilities)})")
            for vuln in vulnerabilities[:10]:  # Limit to 10
                output.append(f"- {vuln}")
        
        return "\n".join(output)
    
    @staticmethod
    def format_correlation_graph(
        nodes: List[Dict[str, Any]],
        edges: List[Dict[str, Any]],
        format_type: ResponseFormat = ResponseFormat.MARKDOWN
    ) -> str:
        """Format correlation graph."""
        if format_type == ResponseFormat.JSON:
            return json.dumps({"nodes": nodes, "edges": edges}, indent=2, default=str)
        
        output = [f"# Event Correlation Graph\n"]
        output.append(f"**Total Events**: {len(nodes)}")
        output.append(f"**Correlations**: {len(edges)}\n")
        
        # Group nodes by hop distance
        by_hop: Dict[int, List[Dict]] = {}
        for node in nodes:
            hop = node.get('hop_distance', 0)
            if hop not in by_hop:
                by_hop[hop] = []
            by_hop[hop].append(node)
        
        for hop in sorted(by_hop.keys()):
            hop_nodes = by_hop[hop]
            output.append(f"## Hop {hop} ({len(hop_nodes)} events)")
            
            for node in hop_nodes:
                output.append(
                    f"- **{node['event_id']}**: "
                    f"{node['event_type']} ({node['severity']}) - "
                    f"{node['timestamp']}"
                )
            output.append("")
        
        output.append("## Correlations")
        for edge in edges[:20]:  # Limit display
            output.append(
                f"- {edge['from_event']} → {edge['to_event']} "
                f"({edge['correlation_type']}, confidence: {edge['confidence']:.0%})"
            )
        
        return "\n".join(output)


# ============================================================================
# Validators
# ============================================================================

def validate_ip_address(ip: str) -> bool:
    """Validate IP address format."""
    parts = ip.split('.')
    if len(parts) != 4:
        return False
    
    try:
        return all(0 <= int(part) <= 255 for part in parts)
    except (ValueError, TypeError):
        return False


def validate_domain(domain: str) -> bool:
    """Validate domain name format."""
    if len(domain) > 253:
        return False
    
    labels = domain.split('.')
    if len(labels) < 2:
        return False
    
    for label in labels:
        if not label or len(label) > 63:
            return False
        if not all(c.isalnum() or c == '-' for c in label):
            return False
        if label.startswith('-') or label.endswith('-'):
            return False
    
    return True


def generate_idempotency_hash(*args: Any) -> str:
    """Generate idempotency hash from arguments."""
    content = json.dumps([str(arg) for arg in args], sort_keys=True)
    return hashlib.sha256(content.encode()).hexdigest()