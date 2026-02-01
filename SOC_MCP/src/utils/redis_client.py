"""
Redis connection and caching utilities.
Provides session management and caching capabilities.
"""
import json
import hashlib
from typing import Optional, Any
from datetime import timedelta
import redis.asyncio as redis
from redis.asyncio import Redis

from src.config import settings
from src.utils.logging import get_logger

logger = get_logger(__name__)

# Global Redis client
_redis_client: Optional[Redis] = None


async def get_redis() -> Redis:
    """Get or create Redis client."""
    global _redis_client

    if _redis_client is None:
        _redis_client = await redis.from_url(
            settings.redis_url,
            password=settings.redis_password,
            encoding="utf-8",
            decode_responses=True,
            socket_connect_timeout=5,
            socket_keepalive=True,
            health_check_interval=30,
        )
        logger.info("Redis client created")

    return _redis_client


async def close_redis() -> None:
    """Close Redis connection."""
    global _redis_client

    if _redis_client:
        await _redis_client.close()
        _redis_client = None
        logger.info("Redis connection closed")


class RateLimiter:
    """Rate limiting using Redis."""

    def __init__(self, redis_client: Redis):
        self.redis = redis_client

    async def check_rate_limit(
        self,
        key: str,
        max_requests: int,
        window_seconds: int
    ) -> tuple[bool, int]:
        """
        Check if rate limit is exceeded.

        Args:
            key: Unique identifier (e.g., tenant_id, session_id)
            max_requests: Maximum requests allowed
            window_seconds: Time window in seconds

        Returns:
            Tuple of (is_allowed, remaining_requests)
        """
        rate_key = f"rate_limit:{key}:{window_seconds}"

        try:
            # Increment counter
            current = await self.redis.incr(rate_key)

            # Set expiry on first request
            if current == 1:
                await self.redis.expire(rate_key, window_seconds)

            # Check limit
            is_allowed = current <= max_requests
            remaining = max(0, max_requests - current)

            return is_allowed, remaining

        except Exception as e:
            logger.error("Rate limit check failed", error=str(e))
            # Allow request on error (fail open)
            return True, max_requests


class CacheManager:
    """Caching manager using Redis."""

    def __init__(self, redis_client: Redis):
        self.redis = redis_client

    @staticmethod
    def _generate_cache_key(*args: Any, prefix: str = "cache") -> str:
        """Generate cache key from arguments."""
        key_parts = [str(arg) for arg in args]
        key_string = ":".join(key_parts)
        key_hash = hashlib.sha256(key_string.encode()).hexdigest()[:16]
        return f"{prefix}:{key_hash}"

    async def get(self, key: str) -> Optional[Any]:
        """Get value from cache."""
        try:
            value = await self.redis.get(key)
            if value:
                return json.loads(value)
            return None
        except Exception as e:
            logger.error("Cache get failed", key=key, error=str(e))
            return None

    async def set(
        self,
        key: str,
        value: Any,
        ttl_seconds: Optional[int] = None
    ) -> bool:
        """Set value in cache with optional TTL."""
        try:
            serialized = json.dumps(value)
            if ttl_seconds:
                await self.redis.setex(key, ttl_seconds, serialized)
            else:
                await self.redis.set(key, serialized)
            return True
        except Exception as e:
            logger.error("Cache set failed", key=key, error=str(e))
            return False

    async def delete(self, key: str) -> bool:
        """Delete value from cache."""
        try:
            await self.redis.delete(key)
            return True
        except Exception as e:
            logger.error("Cache delete failed", key=key, error=str(e))
            return False

    async def get_or_set(
        self,
        key: str,
        factory_func,
        ttl_seconds: Optional[int] = None
    ) -> Optional[Any]:
        """Get from cache or compute and cache if missing."""
        # Try to get from cache
        cached_value = await self.get(key)
        if cached_value is not None:
            return cached_value

        # Compute value
        try:
            value = await factory_func()
            if value is not None:
                await self.set(key, value, ttl_seconds)
            return value
        except Exception as e:
            logger.error("Cache factory function failed", key=key, error=str(e))
            return None


class SessionManager:
    """Session management using Redis."""

    def __init__(self, redis_client: Redis):
        self.redis = redis_client

    async def create_session(
        self,
        session_id: str,
        tenant_id: str,
        user_id: str,
        role: str,
        ttl_seconds: int = 3600
    ) -> bool:
        """Create a new session."""
        session_data = {
            "session_id": session_id,
            "tenant_id": tenant_id,
            "user_id": user_id,
            "role": role,
        }

        try:
            key = f"session:{session_id}"
            await self.redis.setex(
                key,
                ttl_seconds,
                json.dumps(session_data)
            )
            logger.info(
                "Session created",
                session_id=session_id,
                tenant_id=tenant_id,
                user_id=user_id
            )
            return True
        except Exception as e:
            logger.error("Session creation failed", error=str(e))
            return False

    async def get_session(self, session_id: str) -> Optional[dict]:
        """Get session data."""
        try:
            key = f"session:{session_id}"
            data = await self.redis.get(key)
            if data:
                return json.loads(data)
            return None
        except Exception as e:
            logger.error("Session retrieval failed", error=str(e))
            return None

    async def delete_session(self, session_id: str) -> bool:
        """Delete a session."""
        try:
            key = f"session:{session_id}"
            await self.redis.delete(key)
            logger.info("Session deleted", session_id=session_id)
            return True
        except Exception as e:
            logger.error("Session deletion failed", error=str(e))
            return False

    async def extend_session(self, session_id: str, ttl_seconds: int = 3600) -> bool:
        """Extend session TTL."""
        try:
            key = f"session:{session_id}"
            await self.redis.expire(key, ttl_seconds)
            return True
        except Exception as e:
            logger.error("Session extension failed", error=str(e))
            return False
"""
Redis connection and caching utilities.
Provides session management and caching capabilities.
"""
import json
import hashlib
from typing import Optional, Any
from datetime import timedelta
import redis.asyncio as redis
from redis.asyncio import Redis

from src.config import settings
from src.utils.logging import get_logger

logger = get_logger(__name__)

# Global Redis client
_redis_client: Optional[Redis] = None


async def get_redis() -> Redis:
    """Get or create Redis client."""
    global _redis_client
    
    if _redis_client is None:
        _redis_client = await redis.from_url(
            settings.redis_url,
            password=settings.redis_password,
            encoding="utf-8",
            decode_responses=True,
            socket_connect_timeout=5,
            socket_keepalive=True,
            health_check_interval=30,
        )
        logger.info("Redis client created")
    
    return _redis_client


async def close_redis() -> None:
    """Close Redis connection."""
    global _redis_client
    
    if _redis_client:
        await _redis_client.close()
        _redis_client = None
        logger.info("Redis connection closed")


class RateLimiter:
    """Rate limiting using Redis."""
    
    def __init__(self, redis_client: Redis):
        self.redis = redis_client
    
    async def check_rate_limit(
        self,
        key: str,
        max_requests: int,
        window_seconds: int
    ) -> tuple[bool, int]:
        """
        Check if rate limit is exceeded.
        
        Args:
            key: Unique identifier (e.g., tenant_id, session_id)
            max_requests: Maximum requests allowed
            window_seconds: Time window in seconds
        
        Returns:
            Tuple of (is_allowed, remaining_requests)
        """
        rate_key = f"rate_limit:{key}:{window_seconds}"
        
        try:
            # Increment counter
            current = await self.redis.incr(rate_key)
            
            # Set expiry on first request
            if current == 1:
                await self.redis.expire(rate_key, window_seconds)
            
            # Check limit
            is_allowed = current <= max_requests
            remaining = max(0, max_requests - current)
            
            return is_allowed, remaining
            
        except Exception as e:
            logger.error("Rate limit check failed", error=str(e))
            # Allow request on error (fail open)
            return True, max_requests


class CacheManager:
    """Caching manager using Redis."""
    
    def __init__(self, redis_client: Redis):
        self.redis = redis_client
    
    @staticmethod
    def _generate_cache_key(*args: Any, prefix: str = "cache") -> str:
        """Generate cache key from arguments."""
        key_parts = [str(arg) for arg in args]
        key_string = ":".join(key_parts)
        key_hash = hashlib.sha256(key_string.encode()).hexdigest()[:16]
        return f"{prefix}:{key_hash}"
    
    async def get(self, key: str) -> Optional[Any]:
        """Get value from cache."""
        try:
            value = await self.redis.get(key)
            if value:
                return json.loads(value)
            return None
        except Exception as e:
            logger.error("Cache get failed", key=key, error=str(e))
            return None
    
    async def set(
        self,
        key: str,
        value: Any,
        ttl_seconds: Optional[int] = None
    ) -> bool:
        """Set value in cache with optional TTL."""
        try:
            serialized = json.dumps(value)
            if ttl_seconds:
                await self.redis.setex(key, ttl_seconds, serialized)
            else:
                await self.redis.set(key, serialized)
            return True
        except Exception as e:
            logger.error("Cache set failed", key=key, error=str(e))
            return False
    
    async def delete(self, key: str) -> bool:
        """Delete value from cache."""
        try:
            await self.redis.delete(key)
            return True
        except Exception as e:
            logger.error("Cache delete failed", key=key, error=str(e))
            return False
    
    async def get_or_set(
        self,
        key: str,
        factory_func,
        ttl_seconds: Optional[int] = None
    ) -> Optional[Any]:
        """Get from cache or compute and cache if missing."""
        # Try to get from cache
        cached_value = await self.get(key)
        if cached_value is not None:
            return cached_value
        
        # Compute value
        try:
            value = await factory_func()
            if value is not None:
                await self.set(key, value, ttl_seconds)
            return value
        except Exception as e:
            logger.error("Cache factory function failed", key=key, error=str(e))
            return None


class SessionManager:
    """Session management using Redis."""
    
    def __init__(self, redis_client: Redis):
        self.redis = redis_client
    
    async def create_session(
        self,
        session_id: str,
        tenant_id: str,
        user_id: str,
        role: str,
        ttl_seconds: int = 3600
    ) -> bool:
        """Create a new session."""
        session_data = {
            "session_id": session_id,
            "tenant_id": tenant_id,
            "user_id": user_id,
            "role": role,
        }
        
        try:
            key = f"session:{session_id}"
            await self.redis.setex(
                key,
                ttl_seconds,
                json.dumps(session_data)
            )
            logger.info(
                "Session created",
                session_id=session_id,
                tenant_id=tenant_id,
                user_id=user_id
            )
            return True
        except Exception as e:
            logger.error("Session creation failed", error=str(e))
            return False
    
    async def get_session(self, session_id: str) -> Optional[dict]:
        """Get session data."""
        try:
            key = f"session:{session_id}"
            data = await self.redis.get(key)
            if data:
                return json.loads(data)
            return None
        except Exception as e:
            logger.error("Session retrieval failed", error=str(e))
            return None
    
    async def delete_session(self, session_id: str) -> bool:
        """Delete a session."""
        try:
            key = f"session:{session_id}"
            await self.redis.delete(key)
            logger.info("Session deleted", session_id=session_id)
            return True
        except Exception as e:
            logger.error("Session deletion failed", error=str(e))
            return False
    
    async def extend_session(self, session_id: str, ttl_seconds: int = 3600) -> bool:
        """Extend session TTL."""
        try:
            key = f"session:{session_id}"
            await self.redis.expire(key, ttl_seconds)
            return True
        except Exception as e:
            logger.error("Session extension failed", error=str(e))
            return False