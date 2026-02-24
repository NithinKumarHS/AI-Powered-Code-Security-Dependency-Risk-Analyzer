from typing import Dict, Optional
from ..utils.logger import logger  # Fixed import path

class CPEMapper:
    """Map package dependencies to CPE identifiers"""
    
    def __init__(self):
        # Common package to CPE vendor mappings
        self.vendor_map = {
            # Python packages
            'django': 'djangoproject',
            'flask': 'palletsprojects',
            'requests': 'python-requests',
            'numpy': 'numpy',
            'pandas': 'pandas-dev',
            'sqlalchemy': 'sqlalchemy',
            'pillow': 'python-pillow',
            'pyyaml': 'pyyaml',
            'jinja2': 'palletsprojects',
            
            # JavaScript packages
            'react': 'facebook',
            'angular': 'angular',
            'vue': 'vuejs',
            'express': 'expressjs',
            'lodash': 'lodash',
            'axios': 'axios',
            'webpack': 'webpack',
            'jquery': 'jquery',
            
            # Java libraries
            'org.springframework:spring-core': 'pivotal_software',
            'org.apache.struts:struts2-core': 'apache',
            'com.fasterxml.jackson.core:jackson-databind': 'fasterxml',
            
            # Ruby gems
            'rails': 'rubyonrails',
            'devise': 'heartcombo',
        }
    
    def map_to_cpe(self, dependency: Dict) -> Optional[str]:
        """
        Map a dependency to a CPE 2.3 identifier
        
        CPE Format: cpe:2.3:a:vendor:product:version:*:*:*:*:*:*:*
        """
        name = dependency.get('name', '').lower()
        version = dependency.get('version', '*')
        ecosystem = dependency.get('ecosystem', '')
        
        if not name:
            return None
        
        # Get vendor from mapping or use name as vendor
        vendor = self.vendor_map.get(name, name.replace('-', '_'))
        product = name.split(':')[-1] if ':' in name else name
        product = product.replace('-', '_')
        
        # Build CPE string
        cpe = f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*"
        
        logger.debug(f"Mapped {name} -> {cpe}")
        return cpe
    
    def get_search_terms(self, dependency: Dict) -> list:
        """Generate search terms for NVD lookup"""
        name = dependency.get('name', '').lower()
        version = dependency.get('version')
        
        search_terms = []
        
        # Primary search term
        search_terms.append(name)
        
        # Add version-specific search
        if version:
            search_terms.append(f"{name} {version}")
        
        # Add alternative names
        if ':' in name:  # Maven format
            parts = name.split(':')
            search_terms.append(parts[-1])  # artifact name only
        
        return search_terms
