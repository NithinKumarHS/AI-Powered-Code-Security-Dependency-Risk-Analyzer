import requests
import time
import json
import hashlib
from pathlib import Path
from datetime import datetime, timedelta
from typing import List, Dict, Optional
from .logger import logger
from .config import NVD_API_KEY, NVD_API_BASE_URL, CACHE_DIR

class NVDClient:
    """Client for interacting with NVD API with caching"""
    
    def __init__(self):
        self.api_key = NVD_API_KEY
        self.base_url = NVD_API_BASE_URL
        self.cache_dir = CACHE_DIR
        self.session = requests.Session()
        
        # Set API key if available (increases rate limit)
        if self.api_key:
            self.session.headers.update({"apiKey": self.api_key})
            self.rate_limit_delay = 0.6  # With API key: 50 requests per 30 seconds
        else:
            self.rate_limit_delay = 6  # Without API key: 5 requests per 30 seconds
            logger.warning("No NVD API key found. Using reduced rate limit.")
    
    def search_cve(self, cpe_name: str = None, keyword: str = None) -> List[Dict]:
        """Search CVE database"""
        # Create a safe cache key
        cache_key = self._create_safe_cache_key(cpe_name or keyword)
        cached_data = self._get_cached_data(cache_key)
        
        if cached_data:
            logger.info(f"Using cached data for: {cpe_name or keyword}")
            return cached_data
        
        params = {}
        if cpe_name:
            params["cpeName"] = cpe_name
        if keyword:
            params["keywordSearch"] = keyword
        
        try:
            logger.info(f"Querying NVD API for: {cpe_name or keyword}")
            response = self.session.get(self.base_url, params=params, timeout=30)
            
            # Rate limiting
            time.sleep(self.rate_limit_delay)
            
            if response.status_code == 200:
                data = response.json()
                vulnerabilities = data.get("vulnerabilities", [])
                self._cache_data(cache_key, vulnerabilities)
                logger.info(f"Found {len(vulnerabilities)} vulnerabilities")
                return vulnerabilities
            elif response.status_code == 403:
                logger.error("Access forbidden. Check your API key.")
                return []
            elif response.status_code == 404:
                logger.info(f"No vulnerabilities found for: {cpe_name or keyword}")
                # Cache empty result to avoid repeated queries
                self._cache_data(cache_key, [])
                return []
            else:
                logger.error(f"NVD API error: {response.status_code} - {response.text}")
                return []
                
        except requests.exceptions.RequestException as e:
            logger.error(f"Error querying NVD: {e}")
            return []
    
    def _create_safe_cache_key(self, key_string: str) -> str:
        """
        Create a filesystem-safe cache key from any string
        Uses MD5 hash to ensure valid filename on all platforms
        """
        if not key_string:
            key_string = "unknown"
        
        # For short, simple keys, sanitize and use directly
        if len(key_string) < 50 and all(c.isalnum() or c in '-_.' for c in key_string):
            safe_key = key_string.replace('/', '_').replace('\\', '_')
            return safe_key
        
        # For complex keys (like CPE strings), use hash
        # But keep a readable prefix
        prefix = key_string.split(':')[0] if ':' in key_string else key_string[:20]
        prefix = ''.join(c if c.isalnum() else '_' for c in prefix)
        
        # Create hash of full string
        hash_suffix = hashlib.md5(key_string.encode()).hexdigest()[:16]
        
        return f"{prefix}_{hash_suffix}"
    
    def _get_cached_data(self, cache_key: str, max_age_days: int = 7) -> Optional[List[Dict]]:
        """Get cached CVE data if available and not expired"""
        cache_file = self.cache_dir / f"{cache_key}.json"
        
        if cache_file.exists():
            try:
                # Check if cache is still valid
                file_age = datetime.now() - datetime.fromtimestamp(cache_file.stat().st_mtime)
                if file_age < timedelta(days=max_age_days):
                    with open(cache_file, 'r', encoding='utf-8') as f:
                        return json.load(f)
                else:
                    logger.debug(f"Cache expired for: {cache_key}")
            except Exception as e:
                logger.warning(f"Error reading cache file: {e}")
        
        return None
    
    def _cache_data(self, cache_key: str, data: List[Dict]):
        """Cache CVE data to disk"""
        try:
            cache_file = self.cache_dir / f"{cache_key}.json"
            with open(cache_file, 'w', encoding='utf-8') as f:
                json.dump(data, f, indent=2)
            logger.debug(f"Cached data for: {cache_key}")
        except Exception as e:
            logger.warning(f"Failed to cache data: {e}")
    
    def clear_cache(self):
        """Clear all cached CVE data"""
        try:
            for cache_file in self.cache_dir.glob("*.json"):
                cache_file.unlink()
            logger.info("Cache cleared successfully")
        except Exception as e:
            logger.error(f"Error clearing cache: {e}")
