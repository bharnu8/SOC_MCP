"""
High-performance correlation engine for security event analysis.
Performs multi-hop correlation with graph traversal in <500ms.
"""
import asyncio
from typing import List, Dict, Set, Tuple, Optional
from datetime import datetime, timedelta
from collections import defaultdict, deque
import time

from sqlalchemy import select, and_, or_
from sqlalchemy.ext.asyncio import AsyncSession

from src.database.models import SecurityEventDB, EventCorrelationDB
from src.models import CorrelationNode, CorrelationEdge
from src.utils.logging import get_logger
from src.config import settings

logger = get_logger(__name__)


class CorrelationEngine:
    """
    High-performance correlation engine.
    Builds correlation graphs with multi-hop traversal.
    """

    def __init__(self, db_session: AsyncSession):
        self.db = db_session
        self._cache: Dict[str, any] = {}

    async def correlate_events(
        self,
        seed_event_id: str,
        criteria: List[str],
        time_window_minutes: int = 60,
        max_hops: int = 3,
        tenant_id: Optional[str] = None
    ) -> Tuple[List[CorrelationNode], List[CorrelationEdge]]:
        """
        Correlate events starting from a seed event.

        Args:
            seed_event_id: Starting event ID
            criteria: Correlation criteria (ip, user, hostname, temporal)
            time_window_minutes: Time window for temporal correlation
            max_hops: Maximum correlation depth
            tenant_id: Tenant filter for multi-tenancy

        Returns:
            Tuple of (nodes, edges) representing correlation graph
        """
        start_time = time.time()

        # Get seed event
        seed_event = await self._get_event(seed_event_id, tenant_id)
        if not seed_event:
            logger.warning("Seed event not found", event_id=seed_event_id)
            return [], []

        # Initialize graph structures
        nodes: Dict[str, CorrelationNode] = {}
        edges: List[CorrelationEdge] = []
        visited: Set[str] = set()

        # BFS queue: (event_id, hop_distance)
        queue: deque = deque([(seed_event_id, 0)])

        # Add seed node
        nodes[seed_event_id] = CorrelationNode(
            event_id=seed_event.event_id,
            event_type=seed_event.event_type.value,
            timestamp=seed_event.timestamp,
            severity=seed_event.severity.value,
            hop_distance=0
        )
        visited.add(seed_event_id)

        # Perform BFS correlation
        while queue:
            current_id, current_hop = queue.popleft()

            if current_hop >= max_hops:
                continue

            current_event = await self._get_event(current_id, tenant_id)
            if not current_event:
                continue

            # Find correlated events
            correlated = await self._find_correlated_events(
                current_event,
                criteria,
                time_window_minutes,
                tenant_id
            )

            # Process correlated events
            for related_event, correlation_type, confidence in correlated:
                related_id = related_event.event_id

                # Add edge
                edges.append(CorrelationEdge(
                    from_event=current_id,
                    to_event=related_id,
                    correlation_type=correlation_type,
                    confidence=confidence
                ))

                # Add node if not visited
                if related_id not in visited:
                    nodes[related_id] = CorrelationNode(
                        event_id=related_id,
                        event_type=related_event.event_type.value,
                        timestamp=related_event.timestamp,
                        severity=related_event.severity.value,
                        hop_distance=current_hop + 1
                    )
                    visited.add(related_id)
                    queue.append((related_id, current_hop + 1))

        # Store correlations in database
        await self._store_correlations(edges, tenant_id)

        elapsed = (time.time() - start_time) * 1000
        logger.info(
            "Correlation completed",
            seed_event=seed_event_id,
            nodes=len(nodes),
            edges=len(edges),
            max_hop=max([n.hop_distance for n in nodes.values()]),
            elapsed_ms=f"{elapsed:.2f}"
        )

        return list(nodes.values()), edges

    async def _get_event(
        self,
        event_id: str,
        tenant_id: Optional[str] = None
    ) -> Optional[SecurityEventDB]:
        """Get event from database with caching."""
        cache_key = f"event:{event_id}"

        if cache_key in self._cache:
            return self._cache[cache_key]

        query = select(SecurityEventDB).where(
            SecurityEventDB.event_id == event_id
        )

        if tenant_id:
            query = query.where(SecurityEventDB.tenant_id == tenant_id)

        result = await self.db.execute(query)
        event = result.scalar_one_or_none()

        if event:
            self._cache[cache_key] = event

        return event

    async def _find_correlated_events(
        self,
        event: SecurityEventDB,
        criteria: List[str],
        time_window_minutes: int,
        tenant_id: Optional[str] = None
    ) -> List[Tuple[SecurityEventDB, str, float]]:
        """
        Find events correlated to the given event.

        Returns:
            List of (event, correlation_type, confidence)
        """
        conditions = []

        # Build correlation conditions
        if "ip" in criteria:
            if event.source_ip:
                conditions.append(
                    or_(
                        SecurityEventDB.source_ip == event.source_ip,
                        SecurityEventDB.destination_ip == event.source_ip
                    )
                )
            if event.destination_ip:
                conditions.append(
                    or_(
                        SecurityEventDB.source_ip == event.destination_ip,
                        SecurityEventDB.destination_ip == event.destination_ip
                    )
                )

        if "user" in criteria and event.user:
            conditions.append(SecurityEventDB.user == event.user)

        if "hostname" in criteria and event.hostname:
            conditions.append(SecurityEventDB.hostname == event.hostname)

        if "temporal" in criteria:
            time_start = event.timestamp - timedelta(minutes=time_window_minutes)
            time_end = event.timestamp + timedelta(minutes=time_window_minutes)
            conditions.append(
                and_(
                    SecurityEventDB.timestamp >= time_start,
                    SecurityEventDB.timestamp <= time_end
                )
            )

        if not conditions:
            return []

        # Build query
        query = select(SecurityEventDB).where(
            and_(
                SecurityEventDB.event_id != event.event_id,
                or_(*conditions)
            )
        ).limit(1000)  # Prevent overwhelming results

        if tenant_id:
            query = query.where(SecurityEventDB.tenant_id == tenant_id)

        # Execute query
        result = await self.db.execute(query)
        related_events = result.scalars().all()

        # Calculate correlation type and confidence
        correlated = []
        for related in related_events:
            correlation_type, confidence = self._determine_correlation(
                event, related, criteria
            )
            correlated.append((related, correlation_type, confidence))

        return correlated

    @staticmethod
    def _determine_correlation(
        event1: SecurityEventDB,
        event2: SecurityEventDB,
        criteria: List[str]
    ) -> Tuple[str, float]:
        """
        Determine correlation type and confidence between two events.

        Returns:
            Tuple of (correlation_type, confidence)
        """
        matches = []

        # Check each criterion
        if "ip" in criteria:
            if event1.source_ip == event2.source_ip:
                matches.append("same_source_ip")
            if event1.destination_ip == event2.destination_ip:
                matches.append("same_dest_ip")
            if event1.source_ip == event2.destination_ip:
                matches.append("ip_flip")

        if "user" in criteria and event1.user and event1.user == event2.user:
            matches.append("same_user")

        if "hostname" in criteria and event1.hostname and event1.hostname == event2.hostname:
            matches.append("same_hostname")

        if "temporal" in criteria:
            time_diff = abs((event1.timestamp - event2.timestamp).total_seconds())
            if time_diff < 300:  # Within 5 minutes
                matches.append("temporal_close")

        # Determine primary correlation type
        if not matches:
            correlation_type = "unknown"
            confidence = 0.5
        else:
            correlation_type = matches[0]
            # Higher confidence for multiple matches
            confidence = min(0.5 + (len(matches) * 0.15), 1.0)

        return correlation_type, confidence

    async def _store_correlations(
        self,
        edges: List[CorrelationEdge],
        tenant_id: Optional[str] = None
    ) -> None:
        """Store correlation edges in database."""
        if not edges or not settings.persist_correlations:
            return

        existing_query = select(
            EventCorrelationDB.from_event_id,
            EventCorrelationDB.to_event_id,
            EventCorrelationDB.correlation_type,
        ).where(
            EventCorrelationDB.from_event_id.in_([e.from_event for e in edges]),
            EventCorrelationDB.to_event_id.in_([e.to_event for e in edges]),
            EventCorrelationDB.correlation_type.in_([e.correlation_type for e in edges]),
        )

        existing_result = await self.db.execute(existing_query)
        existing = set(existing_result.all())

        for edge in edges:
            key = (edge.from_event, edge.to_event, edge.correlation_type)
            if key in existing:
                continue
            self.db.add(EventCorrelationDB(
                from_event_id=edge.from_event,
                to_event_id=edge.to_event,
                correlation_type=edge.correlation_type,
                confidence=edge.confidence,
                hop_distance=getattr(edge, "hop_distance", 1)
            ))

        try:
            await self.db.commit()
        except Exception as e:
            logger.error("Failed to store correlations", error=str(e))
            # Don't fail the entire operation

    async def get_correlation_summary(
        self,
        event_id: str,
        tenant_id: Optional[str] = None
    ) -> Dict[str, any]:
        """Get summary statistics for event correlations."""
        query = select(EventCorrelationDB).where(
            or_(
                EventCorrelationDB.from_event_id == event_id,
                EventCorrelationDB.to_event_id == event_id
            )
        )

        result = await self.db.execute(query)
        correlations = result.scalars().all()

        # Build summary
        summary = {
            "total_correlations": len(correlations),
            "by_type": defaultdict(int),
            "avg_confidence": 0.0,
            "related_events": set()
        }

        total_confidence = 0.0
        for corr in correlations:
            summary["by_type"][corr.correlation_type] += 1
            total_confidence += corr.confidence

            if corr.from_event_id == event_id:
                summary["related_events"].add(corr.to_event_id)
            else:
                summary["related_events"].add(corr.from_event_id)

        if correlations:
            summary["avg_confidence"] = total_confidence / len(correlations)

        summary["related_events"] = list(summary["related_events"])
        summary["by_type"] = dict(summary["by_type"])

        return summary
"""
High-performance correlation engine for security event analysis.
Performs multi-hop correlation with graph traversal in <500ms.
"""
import asyncio
from typing import List, Dict, Set, Tuple, Optional
from datetime import datetime, timedelta
from collections import defaultdict, deque
import time

from sqlalchemy import select, and_, or_
from sqlalchemy.ext.asyncio import AsyncSession

from src.database.models import SecurityEventDB, EventCorrelationDB
from src.models import CorrelationNode, CorrelationEdge
from src.utils.logging import get_logger

logger = get_logger(__name__)


class CorrelationEngine:
    """
    High-performance correlation engine.
    Builds correlation graphs with multi-hop traversal.
    """
    
    def __init__(self, db_session: AsyncSession):
        self.db = db_session
        self._cache: Dict[str, any] = {}
    
    async def correlate_events(
        self,
        seed_event_id: str,
        criteria: List[str],
        time_window_minutes: int = 60,
        max_hops: int = 3,
        tenant_id: Optional[str] = None
    ) -> Tuple[List[CorrelationNode], List[CorrelationEdge]]:
        """
        Correlate events starting from a seed event.
        
        Args:
            seed_event_id: Starting event ID
            criteria: Correlation criteria (ip, user, hostname, temporal)
            time_window_minutes: Time window for temporal correlation
            max_hops: Maximum correlation depth
            tenant_id: Tenant filter for multi-tenancy
        
        Returns:
            Tuple of (nodes, edges) representing correlation graph
        """
        start_time = time.time()
        
        # Get seed event
        seed_event = await self._get_event(seed_event_id, tenant_id)
        if not seed_event:
            logger.warning("Seed event not found", event_id=seed_event_id)
            return [], []
        
        # Initialize graph structures
        nodes: Dict[str, CorrelationNode] = {}
        edges: List[CorrelationEdge] = []
        visited: Set[str] = set()
        
        # BFS queue: (event_id, hop_distance)
        queue: deque = deque([(seed_event_id, 0)])
        
        # Add seed node
        nodes[seed_event_id] = CorrelationNode(
            event_id=seed_event.event_id,
            event_type=seed_event.event_type.value,
            timestamp=seed_event.timestamp,
            severity=seed_event.severity.value,
            hop_distance=0
        )
        visited.add(seed_event_id)
        
        # Perform BFS correlation
        while queue:
            current_id, current_hop = queue.popleft()
            
            if current_hop >= max_hops:
                continue
            
            current_event = await self._get_event(current_id, tenant_id)
            if not current_event:
                continue
            
            # Find correlated events
            correlated = await self._find_correlated_events(
                current_event,
                criteria,
                time_window_minutes,
                tenant_id
            )
            
            # Process correlated events
            for related_event, correlation_type, confidence in correlated:
                related_id = related_event.event_id
                
                # Add edge
                edges.append(CorrelationEdge(
                    from_event=current_id,
                    to_event=related_id,
                    correlation_type=correlation_type,
                    confidence=confidence
                ))
                
                # Add node if not visited
                if related_id not in visited:
                    nodes[related_id] = CorrelationNode(
                        event_id=related_id,
                        event_type=related_event.event_type.value,
                        timestamp=related_event.timestamp,
                        severity=related_event.severity.value,
                        hop_distance=current_hop + 1
                    )
                    visited.add(related_id)
                    queue.append((related_id, current_hop + 1))
        
        # Store correlations in database
        await self._store_correlations(edges, tenant_id)
        
        elapsed = (time.time() - start_time) * 1000
        logger.info(
            "Correlation completed",
            seed_event=seed_event_id,
            nodes=len(nodes),
            edges=len(edges),
            max_hop=max([n.hop_distance for n in nodes.values()]),
            elapsed_ms=f"{elapsed:.2f}"
        )
        
        return list(nodes.values()), edges
    
    async def _get_event(
        self,
        event_id: str,
        tenant_id: Optional[str] = None
    ) -> Optional[SecurityEventDB]:
        """Get event from database with caching."""
        cache_key = f"event:{event_id}"
        
        if cache_key in self._cache:
            return self._cache[cache_key]
        
        query = select(SecurityEventDB).where(
            SecurityEventDB.event_id == event_id
        )
        
        if tenant_id:
            query = query.where(SecurityEventDB.tenant_id == tenant_id)
        
        result = await self.db.execute(query)
        event = result.scalar_one_or_none()
        
        if event:
            self._cache[cache_key] = event
        
        return event
    
    async def _find_correlated_events(
        self,
        event: SecurityEventDB,
        criteria: List[str],
        time_window_minutes: int,
        tenant_id: Optional[str] = None
    ) -> List[Tuple[SecurityEventDB, str, float]]:
        """
        Find events correlated to the given event.
        
        Returns:
            List of (event, correlation_type, confidence)
        """
        conditions = []
        
        # Build correlation conditions
        if "ip" in criteria:
            if event.source_ip:
                conditions.append(
                    or_(
                        SecurityEventDB.source_ip == event.source_ip,
                        SecurityEventDB.destination_ip == event.source_ip
                    )
                )
            if event.destination_ip:
                conditions.append(
                    or_(
                        SecurityEventDB.source_ip == event.destination_ip,
                        SecurityEventDB.destination_ip == event.destination_ip
                    )
                )
        
        if "user" in criteria and event.user:
            conditions.append(SecurityEventDB.user == event.user)
        
        if "hostname" in criteria and event.hostname:
            conditions.append(SecurityEventDB.hostname == event.hostname)
        
        if "temporal" in criteria:
            time_start = event.timestamp - timedelta(minutes=time_window_minutes)
            time_end = event.timestamp + timedelta(minutes=time_window_minutes)
            conditions.append(
                and_(
                    SecurityEventDB.timestamp >= time_start,
                    SecurityEventDB.timestamp <= time_end
                )
            )
        
        if not conditions:
            return []
        
        # Build query
        query = select(SecurityEventDB).where(
            and_(
                SecurityEventDB.event_id != event.event_id,
                or_(*conditions)
            )
        ).limit(1000)  # Prevent overwhelming results
        
        if tenant_id:
            query = query.where(SecurityEventDB.tenant_id == tenant_id)
        
        # Execute query
        result = await self.db.execute(query)
        related_events = result.scalars().all()
        
        # Calculate correlation type and confidence
        correlated = []
        for related in related_events:
            correlation_type, confidence = self._determine_correlation(
                event, related, criteria
            )
            correlated.append((related, correlation_type, confidence))
        
        return correlated
    
    @staticmethod
    def _determine_correlation(
        event1: SecurityEventDB,
        event2: SecurityEventDB,
        criteria: List[str]
    ) -> Tuple[str, float]:
        """
        Determine correlation type and confidence between two events.
        
        Returns:
            Tuple of (correlation_type, confidence)
        """
        matches = []
        
        # Check each criterion
        if "ip" in criteria:
            if event1.source_ip == event2.source_ip:
                matches.append("same_source_ip")
            if event1.destination_ip == event2.destination_ip:
                matches.append("same_dest_ip")
            if event1.source_ip == event2.destination_ip:
                matches.append("ip_flip")
        
        if "user" in criteria and event1.user and event1.user == event2.user:
            matches.append("same_user")
        
        if "hostname" in criteria and event1.hostname and event1.hostname == event2.hostname:
            matches.append("same_hostname")
        
        if "temporal" in criteria:
            time_diff = abs((event1.timestamp - event2.timestamp).total_seconds())
            if time_diff < 300:  # Within 5 minutes
                matches.append("temporal_close")
        
        # Determine primary correlation type
        if not matches:
            correlation_type = "unknown"
            confidence = 0.5
        else:
            correlation_type = matches[0]
            # Higher confidence for multiple matches
            confidence = min(0.5 + (len(matches) * 0.15), 1.0)
        
        return correlation_type, confidence
    
    async def _store_correlations(
        self,
        edges: List[CorrelationEdge],
        tenant_id: Optional[str] = None
    ) -> None:
        """Store correlation edges in database."""
        if not edges or not settings.persist_correlations:
            return
        
        existing_query = select(
            EventCorrelationDB.from_event_id,
            EventCorrelationDB.to_event_id,
            EventCorrelationDB.correlation_type,
        ).where(
            EventCorrelationDB.from_event_id.in_([e.from_event for e in edges]),
            EventCorrelationDB.to_event_id.in_([e.to_event for e in edges]),
            EventCorrelationDB.correlation_type.in_([e.correlation_type for e in edges]),
        )

        existing_result = await self.db.execute(existing_query)
        existing = set(existing_result.all())

        for edge in edges:
            key = (edge.from_event, edge.to_event, edge.correlation_type)
            if key in existing:
                continue
            self.db.add(EventCorrelationDB(
                from_event_id=edge.from_event,
                to_event_id=edge.to_event,
                correlation_type=edge.correlation_type,
                confidence=edge.confidence,
                hop_distance=getattr(edge, "hop_distance", 1)
            ))
        
        try:
            await self.db.commit()
        except Exception as e:
            logger.error("Failed to store correlations", error=str(e))
            # Don't fail the entire operation
    
    async def get_correlation_summary(
        self,
        event_id: str,
        tenant_id: Optional[str] = None
    ) -> Dict[str, any]:
        """Get summary statistics for event correlations."""
        query = select(EventCorrelationDB).where(
            or_(
                EventCorrelationDB.from_event_id == event_id,
                EventCorrelationDB.to_event_id == event_id
            )
        )
        
        result = await self.db.execute(query)
        correlations = result.scalars().all()
        
        # Build summary
        summary = {
            "total_correlations": len(correlations),
            "by_type": defaultdict(int),
            "avg_confidence": 0.0,
            "related_events": set()
        }
        
        total_confidence = 0.0
        for corr in correlations:
            summary["by_type"][corr.correlation_type] += 1
            total_confidence += corr.confidence
            
            if corr.from_event_id == event_id:
                summary["related_events"].add(corr.to_event_id)
            else:
                summary["related_events"].add(corr.from_event_id)
        
        if correlations:
            summary["avg_confidence"] = total_confidence / len(correlations)
        
        summary["related_events"] = list(summary["related_events"])
        summary["by_type"] = dict(summary["by_type"])
        
        return summary