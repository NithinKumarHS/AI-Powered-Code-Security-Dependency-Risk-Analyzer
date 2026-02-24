"""
Enhanced Cache Manager with LRU and TTL Support
Provides bounded memory usage and automatic cache invalidation
"""

import time
import hashlib
from pathlib import Path
from typing import Dict, Optional, Any, Tuple
from functools import lru_cache
from cachetools import TTLCache
import logging

logger = logging.getLogger(__name__)


class FileCacheManager:
    """
    Intelligent file caching with LRU eviction and TTL
    Features:
    - Bounded memory usage (max 128 entries)
    - Time-based expiration (5 minutes TTL)
    - File modification tracking
    - Automatic invalidation
    """
    
    def __init__(self, max_size: int = 128, ttl_seconds: int = 300):
        """
        Initialize cache manager
        
        Args:
            max_size: Maximum number of cached entries
            ttl_seconds: Time-to-live for cache entries in seconds
        """
        self.cache = TTLCache(maxsize=max_size, ttl=ttl_seconds)
        self.file_hashes = {}
        self.hits = 0
        self.misses = 0
        logger.info(f"FileCacheManager initialized (max_size={max_size}, ttl={ttl_seconds}s)")
    
    def _compute_file_hash(self, file_path: Path) -> str:
        """
        Compute MD5 hash of file content for change detection
        
        Args:
            file_path: Path to file
            
        Returns:
            MD5 hash as hex string
        """
        try:
            with open(file_path, 'rb') as f:
                return hashlib.md5(f.read()).hexdigest()
        except Exception as e:
            logger.warning(f"Failed to hash {file_path}: {e}")
            return ""
    
    def _get_file_mtime(self, file_path: Path) -> float:
        """Get file modification time"""
        try:
            return file_path.stat().st_mtime
        except Exception:
            return 0.0
    
    def get(self, file_path: Path) -> Optional[Dict]:
        """
        Retrieve cached scan results if valid
        
        Args:
            file_path: Path to file
            
        Returns:
            Cached results or None if cache miss/invalid
        """
        cache_key = str(file_path)
        
        # Check if in cache
        if cache_key not in self.cache:
            self.misses += 1
            logger.debug(f"Cache miss: {file_path.name}")
            return None
        
        cached_data = self.cache[cache_key]
        
        # Validate file hasn't changed using modification time (faster than hash)
        current_mtime = self._get_file_mtime(file_path)
        if current_mtime != cached_data.get('mtime', 0):
            # File modified, invalidate cache
            del self.cache[cache_key]
            self.misses += 1
            logger.debug(f"Cache invalidated (file modified): {file_path.name}")
            return None
        
        self.hits += 1
        logger.debug(f"Cache hit: {file_path.name}")
        return cached_data['results']
    
    def set(self, file_path: Path, results: Dict) -> None:
        """
        Cache scan results for a file
        
        Args:
            file_path: Path to file
            results: Scan results to cache
        """
        cache_key = str(file_path)
        mtime = self._get_file_mtime(file_path)
        
        self.cache[cache_key] = {
            'results': results,
            'mtime': mtime,
            'cached_at': time.time()
        }
        
        logger.debug(f"Cached results for: {file_path.name}")
    
    def invalidate(self, file_path: Path) -> None:
        """Manually invalidate cache entry"""
        cache_key = str(file_path)
        if cache_key in self.cache:
            del self.cache[cache_key]
            logger.debug(f"Cache entry invalidated: {file_path.name}")
    
    def clear(self) -> None:
        """Clear all cache entries"""
        self.cache.clear()
        self.hits = 0
        self.misses = 0
        logger.info("Cache cleared")
    
    def get_stats(self) -> Dict[str, Any]:
        """Get cache statistics"""
        total_requests = self.hits + self.misses
        hit_rate = (self.hits / total_requests * 100) if total_requests > 0 else 0
        
        return {
            'hits': self.hits,
            'misses': self.misses,
            'hit_rate': f"{hit_rate:.2f}%",
            'size': len(self.cache),
            'max_size': self.cache.maxsize
        }


# Global cache instance
_global_cache = None


def get_cache_manager(max_size: int = 128, ttl_seconds: int = 300) -> FileCacheManager:
    """Get or create global cache manager instance"""
    global _global_cache
    if _global_cache is None:
        _global_cache = FileCacheManager(max_size=max_size, ttl_seconds=ttl_seconds)
    return _global_cache
