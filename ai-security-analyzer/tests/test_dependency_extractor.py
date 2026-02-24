import unittest
from pathlib import Path
import tempfile
import json
from src.core.dependency_extractor import DependencyExtractor

class TestDependencyExtractor(unittest.TestCase):
    """Test cases for DependencyExtractor"""
    
    def setUp(self):
        """Set up test fixtures"""
        self.extractor = DependencyExtractor()
        self.temp_dir = tempfile.mkdtemp()
    
    def test_extract_python_requirements(self):
        """Test extraction of Python requirements.txt"""
        # Create temporary requirements.txt
        requirements_content = """
django==3.2.0
flask>=1.1.2
requests
# This is a comment
numpy==1.19.5
"""
        temp_file = Path(self.temp_dir) / "requirements.txt"
        temp_file.write_text(requirements_content)
        
        # Extract dependencies
        dependencies = self.extractor.extract_dependencies(str(temp_file))
        
        # Assertions
        self.assertEqual(len(dependencies), 4)
        self.assertEqual(dependencies[0]['name'], 'django')
        self.assertEqual(dependencies[0]['version'], '3.2.0')
        self.assertEqual(dependencies[0]['ecosystem'], 'pypi')
        
        # Check flask with >= operator
        flask_dep = next(d for d in dependencies if d['name'] == 'flask')
        self.assertEqual(flask_dep['operator'], '>=')
        
        # Check requests without version
        requests_dep = next(d for d in dependencies if d['name'] == 'requests')
        self.assertIsNone(requests_dep['version'])
    
    def test_extract_npm_packages(self):
        """Test extraction of Node.js package.json"""
        package_json = {
            "name": "test-project",
            "version": "1.0.0",
            "dependencies": {
                "express": "^4.17.1",
                "lodash": "~4.17.19"
            },
            "devDependencies": {
                "webpack": "^5.0.0"
            }
        }
        
        temp_file = Path(self.temp_dir) / "package.json"
        temp_file.write_text(json.dumps(package_json))
        
        # Extract dependencies
        dependencies = self.extractor.extract_dependencies(str(temp_file))
        
        # Assertions
        self.assertEqual(len(dependencies), 3)
        
        # Check express
        express_dep = next(d for d in dependencies if d['name'] == 'express')
        self.assertEqual(express_dep['version'], '4.17.1')
        self.assertEqual(express_dep['ecosystem'], 'npm')
        self.assertFalse(express_dep.get('dev', False))
        
        # Check webpack (dev dependency)
        webpack_dep = next(d for d in dependencies if d['name'] == 'webpack')
        self.assertTrue(webpack_dep.get('dev', False))
    
    def test_extract_maven_pom(self):
        """Test extraction of Maven pom.xml"""
        pom_content = """
<?xml version="1.0" encoding="UTF-8"?>
<project>
    <dependencies>
        <dependency>
            <groupId>org.springframework</groupId>
            <artifactId>spring-core</artifactId>
            <version>5.3.0</version>
        </dependency>
        <dependency>
            <groupId>junit</groupId>
            <artifactId>junit</artifactId>
            <version>4.13.1</version>
        </dependency>
    </dependencies>
</project>
"""
        temp_file = Path(self.temp_dir) / "pom.xml"
        temp_file.write_text(pom_content)
        
        # Extract dependencies
        dependencies = self.extractor.extract_dependencies(str(temp_file))
        
        # Assertions
        self.assertEqual(len(dependencies), 2)
        self.assertEqual(dependencies[0]['name'], 'org.springframework:spring-core')
        self.assertEqual(dependencies[0]['version'], '5.3.0')
        self.assertEqual(dependencies[0]['ecosystem'], 'maven')
    
    def test_unsupported_file(self):
        """Test handling of unsupported file types"""
        temp_file = Path(self.temp_dir) / "random.txt"
        temp_file.write_text("random content")
        
        dependencies = self.extractor.extract_dependencies(str(temp_file))
        
        self.assertEqual(len(dependencies), 0)
    
    def test_nonexistent_file(self):
        """Test handling of non-existent files"""
        dependencies = self.extractor.extract_dependencies("/path/to/nonexistent/file.txt")
        
        self.assertEqual(len(dependencies), 0)

class TestDependencyParsing(unittest.TestCase):
    """Test edge cases in dependency parsing"""
    
    def setUp(self):
        self.extractor = DependencyExtractor()
        self.temp_dir = tempfile.mkdtemp()
    
    def test_complex_version_specifiers(self):
        """Test parsing of complex version specifiers"""
        requirements_content = """
package1>=1.0.0,<2.0.0
package2~=1.4.2
package3==1.0.*
package4!=1.2.3
"""
        temp_file = Path(self.temp_dir) / "requirements.txt"
        temp_file.write_text(requirements_content)
        
        dependencies = self.extractor.extract_dependencies(str(temp_file))
        
        # Should handle at least basic parsing
        self.assertGreater(len(dependencies), 0)
    
    def test_empty_file(self):
        """Test handling of empty dependency files"""
        temp_file = Path(self.temp_dir) / "requirements.txt"
        temp_file.write_text("")
        
        dependencies = self.extractor.extract_dependencies(str(temp_file))
        
        self.assertEqual(len(dependencies), 0)

if __name__ == '__main__':
    unittest.main()
