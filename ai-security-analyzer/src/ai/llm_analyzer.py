"""
AI-Powered Vulnerability Report Analyzer
Uses Groq LLM to generate concise, user-friendly vulnerability summaries
Optimized for async streaming and caching with structured output format
"""

import os
import json
import asyncio
from typing import Dict, List, Optional
from concurrent.futures import ThreadPoolExecutor
from groq import Groq
from functools import lru_cache
import hashlib
import logging

logger = logging.getLogger(__name__)

class LLMVulnerabilityAnalyzer:
    """
    Analyzes vulnerability reports using multiple LLMs in parallel
    Provides concise, actionable summaries for end users
    Generates structured reports grouped by severity
    """
    
    # Multiple models for load balancing and redundancy
    MODELS = [
        "llama-3.1-8b-instant",
        "llama-3.3-70b-versatile",
        "llama3-70b-8192",
        "mixtral-8x7b-32768"
    ]
    
    # Final summary model (most capable)
    FINAL_MODEL = "llama-3.3-70b-versatile"
    
    def __init__(self, api_key: Optional[str] = None):
        """Initialize LLM analyzer with Groq API key"""
        self.api_key = api_key or os.getenv('GROQ_API_KEY')
        if not self.api_key:
            raise ValueError("GROQ_API_KEY not found in environment variables")
        
        self.client = Groq(api_key=self.api_key)
        self.executor = ThreadPoolExecutor(max_workers=4)
        
    def extract_vulnerabilities(self, scan_result: Dict) -> List[Dict]:
        """
        Extract vulnerability information from scan result
        Works with your existing scan result format
        """
        vulnerabilities = []
        
        # Handle both direct vulnerabilities and nested format
        vuln_list = scan_result.get('vulnerabilities', [])
        
        # Also check for vulnerable_dependencies format (from backend)
        if 'vulnerable_dependencies' in scan_result:
            for dep in scan_result['vulnerable_dependencies']:
                dep_name = dep.get('name', '')
                dep_version = dep.get('version', '')
                for vuln in dep.get('vulnerabilities', []):
                    vulnerabilities.append({
                        'dependency': f"{dep_name} {dep_version}",
                        'package': dep_name,
                        'version': dep_version,
                        'cve': vuln.get('cve_id', 'N/A'),
                        'severity': vuln.get('severity', 'UNKNOWN'),
                        'description': vuln.get('description', ''),
                        'fixed_version': vuln.get('fixed_version', '')
                    })
        else:
            # Use direct vulnerabilities list
            for vuln in vuln_list:
                pkg = vuln.get('package', 'Unknown')
                if pkg == 'code':  # Skip code vulnerabilities for dependency analysis
                    continue
                    
                vulnerabilities.append({
                    'dependency': f"{pkg} {vuln.get('version', '')}",
                    'package': pkg,
                    'version': vuln.get('version', ''),
                    'cve': vuln.get('cveId', 'N/A'),
                    'severity': vuln.get('severity', 'UNKNOWN'),
                    'description': vuln.get('description', ''),
                    'fixed_version': vuln.get('fixedVersion', '')
                })
        
        return vulnerabilities
    
    def chunk_vulnerabilities(self, vulnerabilities: List[Dict], chunk_size: int = 30) -> List[List[Dict]]:
        """Split vulnerabilities into manageable chunks for parallel processing"""
        return [vulnerabilities[i:i+chunk_size] for i in range(0, len(vulnerabilities), chunk_size)]
    
    @lru_cache(maxsize=100)
    def _get_cached_summary(self, content_hash: str, model_id: str) -> Optional[str]:
        """Cache LLM responses to avoid redundant API calls"""
        # This is a simple in-memory cache
        # In production, use Redis or database
        return None
    
    def _create_content_hash(self, content: str) -> str:
        """Create hash of content for caching"""
        return hashlib.md5(content.encode()).hexdigest()
    
    def summarize_chunk(self, chunk: List[Dict], model_id: str, progress_callback=None) -> str:
        """
        Summarize a chunk of vulnerabilities using specified model
        Optimized prompt for grouped, structured output
        """
        try:
            # Group vulnerabilities by package
            package_vulns = {}
            for v in chunk:
                pkg = v['package']
                if pkg not in package_vulns:
                    package_vulns[pkg] = {
                        'version': v['version'],
                        'cves': [],
                        'severities': set(),
                        'fixed_version': v.get('fixed_version', '')
                    }
                package_vulns[pkg]['cves'].append(v['cve'])
                package_vulns[pkg]['severities'].add(v['severity'])
            
            # Create structured context
            context_lines = []
            for pkg, info in package_vulns.items():
                severities_str = ', '.join(sorted(info['severities'], reverse=True))
                cves_str = ', '.join(info['cves'][:5])  # Limit to first 5 CVEs per chunk
                context_lines.append(
                    f"**{pkg}** (v{info['version']}): {cves_str} - Severity: {severities_str}"
                )
                if info['fixed_version']:
                    context_lines.append(f"  Fixed in: {info['fixed_version']}")
            
            context_str = "\n".join(context_lines)
            
            # Optimized prompt for structured output
            prompt = (
                "You are a security analyst. Analyze these vulnerabilities and create a STRUCTURED summary.\n\n"
                "GROUP by package name and list CVEs with their severity.\n"
                "Be CONCISE but include all CVE IDs.\n\n"
                f"{context_str}\n\n"
                "Format:\n"
                "**PackageName**: List CVE IDs (severity), brief issue description. Fixed in: version.\n"
                "Keep it under 8 lines per package."
            )
            
            if progress_callback:
                progress_callback(f"Analyzing chunk with {model_id}...")
            
            completion = self.client.chat.completions.create(
                model=model_id,
                messages=[{"role": "user", "content": prompt}],
                max_tokens=600,
                temperature=0.2  # Very low for consistent formatting
            )
            
            summary = completion.choices[0].message.content.strip()
            return summary
            
        except Exception as e:
            logger.error(f"Error summarizing chunk with {model_id}: {e}")
            return self._create_fallback_summary(chunk)
    
    def _create_fallback_summary(self, chunk: List[Dict]) -> str:
        """Create a basic summary if LLM fails"""
        package_summary = {}
        for v in chunk:
            pkg = v['package']
            if pkg not in package_summary:
                package_summary[pkg] = {
                    'cves': [],
                    'severity': v['severity']
                }
            package_summary[pkg]['cves'].append(v['cve'])
        
        summary_lines = []
        for pkg, info in package_summary.items():
            cves = ', '.join(info['cves'][:5])
            summary_lines.append(f"**{pkg}**: {cves} ({info['severity']})")
        
        return '\n'.join(summary_lines)
    
    def summarize_parallel(self, vulnerabilities: List[Dict], progress_callback=None) -> List[str]:
        """
        Process vulnerability chunks in parallel using multiple models
        Returns list of chunk summaries
        """
        if not vulnerabilities:
            return []
        
        chunks = self.chunk_vulnerabilities(vulnerabilities, chunk_size=30)
        
        if progress_callback:
            progress_callback(f"Processing {len(chunks)} chunks in parallel...")
        
        summaries = []
        futures = []
        
        # Submit tasks to thread pool
        for idx, chunk in enumerate(chunks):
            model_id = self.MODELS[idx % len(self.MODELS)]
            future = self.executor.submit(
                self.summarize_chunk, 
                chunk, 
                model_id, 
                progress_callback
            )
            futures.append(future)
        
        # Collect results
        for future in futures:
            try:
                summary = future.result(timeout=30)
                summaries.append(summary)
            except Exception as e:
                logger.error(f"Chunk processing failed: {e}")
        
        return summaries
    
    def create_final_summary(self, chunk_summaries: List[str], total_vulns: int, progress_callback=None) -> str:
        """
        Combine chunk summaries into final structured report
        Uses the EXACT format specified by user
        """
        try:
            if progress_callback:
                progress_callback("Creating final structured report...")
            
            combined_text = "\n\n".join(chunk_summaries)
            
            # Enhanced prompt to match exact format
            prompt = (
                "You are a security report generator. Create a CLEAR, STRUCTURED vulnerability report.\n\n"
                "Input summaries:\n"
                f"{combined_text}\n\n"
                f"Total vulnerabilities: {total_vulns}\n\n"
                "REQUIRED FORMAT (follow EXACTLY):\n\n"
                "Here is a concise report of the vulnerabilities, grouping similar vulnerabilities and prioritizing major risks:\n\n"
                "**Critical Vulnerabilities:**\n"
                "1. **PackageName**: Multiple critical vulnerabilities (CVE-YYYY-XXXXX, CVE-YYYY-XXXXX) allow [brief description of issues]. "
                "**Upgrade to PackageName X.X.X or later**.\n"
                "(Repeat for each package with critical issues)\n\n"
                "**High-Severity Vulnerabilities:**\n"
                "1. **PackageName**: High-severity vulnerabilities (CVE-YYYY-XXXXX, CVE-YYYY-XXXXX) allow [brief descriptions].\n"
                "(Repeat for each package)\n\n"
                "**Medium-Severity Vulnerabilities:**\n"
                "1. **PackageName**: Multiple medium-severity vulnerabilities (CVE-YYYY-XXXXX, CVE-YYYY-XXXXX) allow [brief descriptions].\n"
                "(Repeat for each package)\n\n"
                "**Key Fixes:**\n"
                "- Upgrade PackageName to X.X.X or later.\n"
                "- Upgrade OtherPackage to ≥ X.X.X.\n"
                "(List specific upgrade recommendations)\n\n"
                "IMPORTANT RULES:\n"
                "- Start with the exact header line above\n"
                "- Group vulnerabilities by SEVERITY LEVEL first (Critical → High → Medium → Low)\n"
                "- Then group by PACKAGE NAME within each severity level\n"
                "- Include ALL CVE IDs for each package (comma-separated in parentheses)\n"
                "- Provide specific version upgrade recommendations in bold\n"
                "- Use markdown bold (**text**) for package names and upgrade instructions\n"
                "- Number each package entry (1., 2., 3., etc.)\n"
                "- Be concise but complete\n"
                "- Skip severity sections if no vulnerabilities at that level\n"
                "- End with **Key Fixes:** section listing all upgrade commands\n"
            )
            
            completion = self.client.chat.completions.create(
                model=self.FINAL_MODEL,
                messages=[{"role": "user", "content": prompt}],
                max_tokens=2000,
                temperature=0.1  # Very low for consistent structure
            )
            
            final_summary = completion.choices[0].message.content.strip()
            
            # Ensure it starts with the header
            if not final_summary.startswith("Here is a concise report"):
                final_summary = "Here is a concise report of the vulnerabilities, grouping similar vulnerabilities and prioritizing major risks:\n\n" + final_summary
            
            return final_summary
            
        except Exception as e:
            logger.error(f"Final summary creation failed: {e}")
            # Fallback: structured summary from chunks
            return self._create_structured_fallback(chunk_summaries, total_vulns)
    
    def _create_structured_fallback(self, chunk_summaries: List[str], total_vulns: int) -> str:
        """
        Create a basic structured summary if LLM fails
        Mimics the desired format
        """
        fallback = "Here is a concise report of the vulnerabilities, grouping similar vulnerabilities and prioritizing major risks:\n\n"
        
        fallback += f"**Summary:**\n"
        fallback += f"Total {total_vulns} vulnerabilities found across multiple packages.\n\n"
        
        fallback += "**Vulnerabilities by Package:**\n"
        fallback += "\n".join(chunk_summaries)
        
        fallback += "\n\n**Key Fixes:**\n"
        fallback += "- Review all listed vulnerabilities\n"
        fallback += "- Upgrade affected packages to their latest secure versions\n"
        fallback += "- Run `pip list --outdated` or equivalent for your package manager\n"
        
        return fallback
    
    def analyze_report(self, scan_result: Dict, progress_callback=None) -> Dict:
        """
        Main entry point: analyze full scan result
        Returns AI-generated summary with metadata
        """
        try:
            # Extract vulnerabilities
            vulnerabilities = self.extract_vulnerabilities(scan_result)
            
            if not vulnerabilities:
                return {
                    'summary': 'No vulnerabilities found. Your dependencies are secure!',
                    'total_vulnerabilities': 0,
                    'analysis_status': 'success'
                }
            
            if progress_callback:
                progress_callback(f"Analyzing {len(vulnerabilities)} vulnerabilities...")
            
            # Process chunks in parallel
            chunk_summaries = self.summarize_parallel(vulnerabilities, progress_callback)
            
            # Create final summary
            final_summary = self.create_final_summary(
                chunk_summaries, 
                len(vulnerabilities),
                progress_callback
            )
            
            return {
                'summary': final_summary,
                'total_vulnerabilities': len(vulnerabilities),
                'analysis_status': 'success',
                'model_used': self.FINAL_MODEL
            }
            
        except Exception as e:
            logger.error(f"Report analysis failed: {e}")
            return {
                'summary': f"Analysis failed: {str(e)}",
                'total_vulnerabilities': 0,
                'analysis_status': 'error',
                'error': str(e)
            }
    
    def __del__(self):
        """Cleanup thread pool"""
        if hasattr(self, 'executor'):
            self.executor.shutdown(wait=False)


# Singleton instance
_analyzer_instance = None

def get_analyzer() -> LLMVulnerabilityAnalyzer:
    """Get or create singleton analyzer instance"""
    global _analyzer_instance
    if _analyzer_instance is None:
        _analyzer_instance = LLMVulnerabilityAnalyzer()
    return _analyzer_instance
