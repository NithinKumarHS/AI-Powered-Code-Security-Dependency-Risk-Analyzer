import re
import json
from pathlib import Path
from typing import Dict, List, Optional
from packaging.version import parse as parse_version
from ..utils.logger import logger  # Fixed import path

class DependencyExtractor:
    """Extract dependencies from various project files"""
    
    def __init__(self):
        self.extractors = {
            'requirements.txt': self._extract_python_requirements,
            'package.json': self._extract_npm_packages,
            'pom.xml': self._extract_maven_dependencies,
            'Gemfile': self._extract_ruby_gems,
            'composer.json': self._extract_php_composer,
        }
    
    def extract_dependencies(self, file_path: str) -> List[Dict]:
        """Extract dependencies from a file"""
        path = Path(file_path)
        
        if not path.exists():
            logger.error(f"File not found: {file_path}")
            return []
        
        filename = path.name
        
        # Find appropriate extractor
        for supported_file, extractor in self.extractors.items():
            if filename == supported_file or filename.endswith(supported_file):
                logger.info(f"Extracting dependencies from {filename}")
                return extractor(path)
        
        logger.warning(f"Unsupported file type: {filename}")
        return []
    
    def _extract_python_requirements(self, path: Path) -> List[Dict]:
        """Extract Python dependencies from requirements.txt"""
        dependencies = []
        
        with open(path, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                line = line.strip()
                
                # Skip comments and empty lines
                if not line or line.startswith('#'):
                    continue
                
                # Parse dependency
                match = re.match(r'^([a-zA-Z0-9_-]+)\s*([><=!]+)\s*([0-9.]+)', line)
                if match:
                    name, operator, version = match.groups()
                    dependencies.append({
                        'name': name.lower(),
                        'version': version,
                        'ecosystem': 'pypi',
                        'operator': operator
                    })
                else:
                    # Package without version
                    name_match = re.match(r'^([a-zA-Z0-9_-]+)', line)
                    if name_match:
                        dependencies.append({
                            'name': name_match.group(1).lower(),
                            'version': None,
                            'ecosystem': 'pypi',
                            'operator': None
                        })
        
        logger.info(f"Found {len(dependencies)} Python dependencies")
        return dependencies
    
    def _extract_npm_packages(self, path: Path) -> List[Dict]:
        """Extract Node.js dependencies from package.json"""
        dependencies = []
        
        try:
            with open(path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            
            # Extract dependencies and devDependencies
            for dep_type in ['dependencies', 'devDependencies']:
                deps = data.get(dep_type, {})
                for name, version_spec in deps.items():
                    # Clean version (remove ^, ~, etc.)
                    version = re.sub(r'[^0-9.]', '', version_spec)
                    dependencies.append({
                        'name': name.lower(),
                        'version': version if version else None,
                        'ecosystem': 'npm',
                        'operator': '>=',
                        'dev': dep_type == 'devDependencies'
                    })
            
            logger.info(f"Found {len(dependencies)} npm dependencies")
            return dependencies
            
        except json.JSONDecodeError as e:
            logger.error(f"Error parsing package.json: {e}")
            return []
    
    def _extract_maven_dependencies(self, path: Path) -> List[Dict]:
        """Extract Java dependencies from pom.xml"""
        dependencies = []
        
        try:
            with open(path, 'r', encoding='utf-8') as f:
                content = f.read()
            
            # Simple regex-based extraction (not a full XML parser)
            pattern = r'<dependency>.*?<groupId>(.*?)</groupId>.*?<artifactId>(.*?)</artifactId>.*?<version>(.*?)</version>.*?</dependency>'
            matches = re.findall(pattern, content, re.DOTALL)
            
            for group_id, artifact_id, version in matches:
                dependencies.append({
                    'name': f"{group_id.strip()}:{artifact_id.strip()}",
                    'version': version.strip(),
                    'ecosystem': 'maven',
                    'operator': '=='
                })
            
            logger.info(f"Found {len(dependencies)} Maven dependencies")
            return dependencies
            
        except Exception as e:
            logger.error(f"Error parsing pom.xml: {e}")
            return []
    
    def _extract_ruby_gems(self, path: Path) -> List[Dict]:
        """Extract Ruby dependencies from Gemfile"""
        dependencies = []
        
        with open(path, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                line = line.strip()
                
                # Match gem specifications
                match = re.match(r"gem\s+['\"]([^'\"]+)['\"]\s*,\s*['\"]~>\s*([0-9.]+)['\"]", line)
                if match:
                    name, version = match.groups()
                    dependencies.append({
                        'name': name.lower(),
                        'version': version,
                        'ecosystem': 'rubygems',
                        'operator': '~>'
                    })
        
        logger.info(f"Found {len(dependencies)} Ruby gems")
        return dependencies
    
    def _extract_php_composer(self, path: Path) -> List[Dict]:
        """Extract PHP dependencies from composer.json"""
        dependencies = []
        
        try:
            with open(path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            
            for dep_type in ['require', 'require-dev']:
                deps = data.get(dep_type, {})
                for name, version_spec in deps.items():
                    if name == 'php':  # Skip PHP itself
                        continue
                    version = re.sub(r'[^0-9.]', '', version_spec)
                    dependencies.append({
                        'name': name.lower(),
                        'version': version if version else None,
                        'ecosystem': 'packagist',
                        'operator': '>=',
                        'dev': dep_type == 'require-dev'
                    })
            
            logger.info(f"Found {len(dependencies)} PHP dependencies")
            return dependencies
            
        except json.JSONDecodeError as e:
            logger.error(f"Error parsing composer.json: {e}")
            return []
