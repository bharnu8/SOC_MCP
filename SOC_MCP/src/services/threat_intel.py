"""
Threat intelligence service with circuit breaker pattern.
Aggregates results from multiple threat intelligence sources.
"""
import asyncio
from typing import List, Dict, Optional
from datetime import datetime, timedelta
import hashlib

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.database.models import ThreatIntelCacheDB
from src.models import ThreatIntelResult
from src.utils.helpers import CircuitBreaker, retry_with_backoff
from src.utils.logging import get_logger
from src.utils.redis_client import CacheManager

logger = get_logger(__name__)


# Mock threat intel sources (replace with real APIs in production)
THREAT_INTEL_SOURCES = {
    "VirusTotal": "https://www.virustotal.com/api/v3",
    "AbuseIPDB": "https://api.abuseipdb.com/api/v2",
    "AlienVault": "https://otx.alienvault.com/api/v1",
}


class ThreatIntelligenceService:
    """Aggregated threat intelligence lookup service."""

    def __init__(self, db_session: AsyncSession, cache_manager: CacheManager):
        self.db = db_session
        self.cache = cache_manager
        self.circuit_breakers = {
            source: CircuitBreaker(
                failure_threshold=5,
                recovery_timeout=60,
                expected_exception=httpx.HTTPError
            )
            for source in THREAT_INTEL_SOURCES
        }
        self.http_client = httpx.AsyncClient(timeout=10.0)

    async def lookup_indicator(
        self,
        indicator: str,
        indicator_type: str
    ) -> List[ThreatIntelResult]:
        """
        Lookup threat intelligence for an indicator.

        Args:
            indicator: IP address, domain, or file hash
            indicator_type: Type of indicator

        Returns:
            List of threat intelligence results
        """
        # Check cache first
        cached = await self._get_cached_intel(indicator, indicator_type)
        if cached:
            logger.info("Cache hit for threat intel", indicator=indicator)
            return cached

        # Query multiple sources concurrently
        tasks = [
            self._query_source(source, indicator, indicator_type)
            for source in THREAT_INTEL_SOURCES
        ]

        results = await asyncio.gather(*tasks, return_exceptions=True)

        # Filter out exceptions and None results
        valid_results = [
            r for r in results
            if isinstance(r, ThreatIntelResult)
        ]

        # Cache results
        if valid_results:
            await self._cache_intel(indicator, indicator_type, valid_results)

        logger.info(
            "Threat intel lookup completed",
            indicator=indicator,
            sources_queried=len(tasks),
            sources_responded=len(valid_results)
        )

        return valid_results

    @retry_with_backoff(max_attempts=2)
    async def _query_source(
        self,
        source: str,
        indicator: str,
        indicator_type: str
    ) -> Optional[ThreatIntelResult]:
        """Query a single threat intelligence source."""
        try:
            # Use circuit breaker
            result = self.circuit_breakers[source].call(
                self._mock_query_api,
                source,
                indicator,
                indicator_type
            )

            return result

        except Exception as e:
            logger.error(
                "Threat intel source query failed",
                source=source,
                indicator=indicator,
                error=str(e)
            )
            return None

    def _mock_query_api(
        self,
        source: str,
        indicator: str,
        indicator_type: str
    ) -> ThreatIntelResult:
        """Mock API query (replace with real API calls)."""
        # Simulate threat detection based on hash
        indicator_hash = int(hashlib.md5(indicator.encode()).hexdigest()[:8], 16)
        is_malicious = indicator_hash % 100 < 20  # 20% malicious rate

        return ThreatIntelResult(
            source=source,
            is_malicious=is_malicious,
            confidence=0.7 + (indicator_hash % 30) / 100,
            categories=["malware", "phishing"] if is_malicious else [],
            last_seen=datetime.utcnow() - timedelta(days=indicator_hash % 30),
            additional_info={"mock": True}
        )

    async def _get_cached_intel(
        self,
        indicator: str,
        indicator_type: str
    ) -> Optional[List[ThreatIntelResult]]:
        """Get cached threat intelligence."""
        query = select(ThreatIntelCacheDB).where(
            ThreatIntelCacheDB.indicator == indicator,
            ThreatIntelCacheDB.indicator_type == indicator_type,
            ThreatIntelCacheDB.expires_at > datetime.utcnow()
        )

        result = await self.db.execute(query)
        cached = result.scalar_one_or_none()

        if not cached:
            return None

        # Parse cached sources
        sources = cached.sources or []
        return [
            ThreatIntelResult(
                source=s["source"],
                is_malicious=cached.is_malicious,
                confidence=cached.confidence,
                categories=cached.categories or [],
                last_seen=cached.last_updated,
                additional_info=s.get("info", {})
            )
            for s in sources
        ]

    async def _cache_intel(
        self,
        indicator: str,
        indicator_type: str,
        results: List[ThreatIntelResult]
    ) -> None:
        """Cache threat intelligence results."""
        if not results:
            return

        # Aggregate results
        is_malicious = any(r.is_malicious for r in results)
        avg_confidence = sum(r.confidence for r in results) / len(results)
        all_categories = list(set(
            cat for r in results for cat in r.categories
        ))

        # Create cache entry
        cache_entry = ThreatIntelCacheDB(
            indicator=indicator,
            indicator_type=indicator_type,
            is_malicious=is_malicious,
            confidence=avg_confidence,
            sources=[
                {"source": r.source, "info": r.additional_info}
                for r in results
            ],
            categories=all_categories,
            last_updated=datetime.utcnow(),
            expires_at=datetime.utcnow() + timedelta(hours=24)
        )

        self.db.add(cache_entry)

        try:
            await self.db.flush()
        except Exception as e:
            logger.error("Failed to cache threat intel", error=str(e))

    async def close(self):
        """Close HTTP client."""
        await self.http_client.aclose()
"""
Threat intelligence service with circuit breaker pattern.
Aggregates results from multiple threat intelligence sources.
"""
import asyncio
from typing import List, Dict, Optional
from datetime import datetime, timedelta
import hashlib

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.database.models import ThreatIntelCacheDB
from src.models import ThreatIntelResult
from src.utils.helpers import CircuitBreaker, retry_with_backoff
from src.utils.logging import get_logger
from src.utils.redis_client import CacheManager

logger = get_logger(__name__)


# Mock threat intel sources (replace with real APIs in production)
THREAT_INTEL_SOURCES = {
    "VirusTotal": "https://www.virustotal.com/api/v3",
    "AbuseIPDB": "https://api.abuseipdb.com/api/v2",
    "AlienVault": "https://otx.alienvault.com/api/v1",
}


class ThreatIntelligenceService:
    """Aggregated threat intelligence lookup service."""
    
    def __init__(self, db_session: AsyncSession, cache_manager: CacheManager):
        self.db = db_session
        self.cache = cache_manager
        self.circuit_breakers = {
            source: CircuitBreaker(
                failure_threshold=5,
                recovery_timeout=60,
                expected_exception=httpx.HTTPError
            )
            for source in THREAT_INTEL_SOURCES
        }
        self.http_client = httpx.AsyncClient(timeout=10.0)
    
    async def lookup_indicator(
        self,
        indicator: str,
        indicator_type: str
    ) -> List[ThreatIntelResult]:
        """
        Lookup threat intelligence for an indicator.
        
        Args:
            indicator: IP address, domain, or file hash
            indicator_type: Type of indicator
        
        Returns:
            List of threat intelligence results
        """
        # Check cache first
        cached = await self._get_cached_intel(indicator, indicator_type)
        if cached:
            logger.info("Cache hit for threat intel", indicator=indicator)
            return cached
        
        # Query multiple sources concurrently
        tasks = [
            self._query_source(source, indicator, indicator_type)
            for source in THREAT_INTEL_SOURCES
        ]
        
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        # Filter out exceptions and None results
        valid_results = [
            r for r in results
            if isinstance(r, ThreatIntelResult)
        ]
        
        # Cache results
        if valid_results:
            await self._cache_intel(indicator, indicator_type, valid_results)
        
        logger.info(
            "Threat intel lookup completed",
            indicator=indicator,
            sources_queried=len(tasks),
            sources_responded=len(valid_results)
        )
        
        return valid_results
    
    @retry_with_backoff(max_attempts=2)
    async def _query_source(
        self,
        source: str,
        indicator: str,
        indicator_type: str
    ) -> Optional[ThreatIntelResult]:
        """Query a single threat intelligence source."""
        try:
            # Use circuit breaker
            result = self.circuit_breakers[source].call(
                self._mock_query_api,
                source,
                indicator,
                indicator_type
            )
            
            return result
            
        except Exception as e:
            logger.error(
                "Threat intel source query failed",
                source=source,
                indicator=indicator,
                error=str(e)
            )
            return None
    
    def _mock_query_api(
        self,
        source: str,
        indicator: str,
        indicator_type: str
    ) -> ThreatIntelResult:
        """Mock API query (replace with real API calls)."""
        # Simulate threat detection based on hash
        indicator_hash = int(hashlib.md5(indicator.encode()).hexdigest()[:8], 16)
        is_malicious = indicator_hash % 100 < 20  # 20% malicious rate
        
        return ThreatIntelResult(
            source=source,
            is_malicious=is_malicious,
            confidence=0.7 + (indicator_hash % 30) / 100,
            categories=["malware", "phishing"] if is_malicious else [],
            last_seen=datetime.utcnow() - timedelta(days=indicator_hash % 30),
            additional_info={"mock": True}
        )
    
    async def _get_cached_intel(
        self,
        indicator: str,
        indicator_type: str
    ) -> Optional[List[ThreatIntelResult]]:
        """Get cached threat intelligence."""
        query = select(ThreatIntelCacheDB).where(
            ThreatIntelCacheDB.indicator == indicator,
            ThreatIntelCacheDB.indicator_type == indicator_type,
            ThreatIntelCacheDB.expires_at > datetime.utcnow()
        )
        
        result = await self.db.execute(query)
        cached = result.scalar_one_or_none()
        
        if not cached:
            return None
        
        # Parse cached sources
        sources = cached.sources or []
        return [
            ThreatIntelResult(
                source=s["source"],
                is_malicious=cached.is_malicious,
                confidence=cached.confidence,
                categories=cached.categories or [],
                last_seen=cached.last_updated,
                additional_info=s.get("info", {})
            )
            for s in sources
        ]
    
    async def _cache_intel(
        self,
        indicator: str,
        indicator_type: str,
        results: List[ThreatIntelResult]
    ) -> None:
        """Cache threat intelligence results."""
        if not results:
            return
        
        # Aggregate results
        is_malicious = any(r.is_malicious for r in results)
        avg_confidence = sum(r.confidence for r in results) / len(results)
        all_categories = list(set(
            cat for r in results for cat in r.categories
        ))
        
        # Create cache entry
        cache_entry = ThreatIntelCacheDB(
            indicator=indicator,
            indicator_type=indicator_type,
            is_malicious=is_malicious,
            confidence=avg_confidence,
            sources=[
                {"source": r.source, "info": r.additional_info}
                for r in results
            ],
            categories=all_categories,
            last_updated=datetime.utcnow(),
            expires_at=datetime.utcnow() + timedelta(hours=24)
        )
        
        self.db.add(cache_entry)
        
        try:
            await self.db.flush()
        except Exception as e:
            logger.error("Failed to cache threat intel", error=str(e))
    
    async def close(self):
        """Close HTTP client."""
        await self.http_client.aclose()