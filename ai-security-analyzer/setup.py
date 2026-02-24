from setuptools import setup, find_packages

setup(
    name="ai-security-analyzer",
    version="1.0.0",
    packages=find_packages(),
    install_requires=[
        "requests>=2.31.0",
        "packaging>=23.2",
        "python-dotenv>=1.0.0",
        "colorama>=0.4.6",
        "rich>=13.7.0",
        "click>=8.1.7",
        "pyyaml>=6.0.1",
        "tqdm>=4.66.1",
        "jinja2>=3.1.2",
        "pandas>=2.1.4",
        "openpyxl>=3.1.2",
        "cvss>=2.6",
        "defusedxml>=0.7.1",
    ],
    entry_points={
        'console_scripts': [
            'security-analyzer=src.api.cli:main',
        ],
    },
    author="Your Name",
    description="AI-Powered Code Security & Dependency Risk Analyzer",
    python_requires='>=3.8',
)
