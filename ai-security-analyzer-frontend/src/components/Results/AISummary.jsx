import React, { useState, useEffect } from 'react';
import { 
  FiCpu, 
  FiRefreshCw, 
  FiCheckCircle, 
  FiAlertCircle, 
  FiAlertTriangle,
  FiShield,
  FiZap,
  FiPackage,
  FiArrowUp
} from 'react-icons/fi';
import apiClient from '../../services/api';
import './AISummary.css';

const AISummary = ({ scanId, scanType }) => {
  const [loading, setLoading] = useState(false);
  const [summary, setSummary] = useState(null);
  const [error, setError] = useState(null);
  const [checkingCache, setCheckingCache] = useState(true);

  // Check for cached AI summary when component loads
  useEffect(() => {
    const checkCachedSummary = async () => {
      if (scanType === 'code' || !scanId) {
        setCheckingCache(false);
        return;
      }

      try {
        const response = await apiClient.get(`/scan/ai-summary/${scanId}`);
        
        if (response.data.exists && response.data.summary) {
          // Load cached summary
          setSummary(response.data);
        }
      } catch (err) {
        console.log('No cached AI summary found');
      } finally {
        setCheckingCache(false);
      }
    };

    checkCachedSummary();
  }, [scanId, scanType]);

  const generateSummary = async () => {
    if (scanType === 'code') return;

    setLoading(true);
    setError(null);

    try {
      const response = await apiClient.post(`/scan/ai-summary/${scanId}`);
      setSummary(response.data);
    } catch (err) {
      console.error('AI summary failed:', err);
      setError(err.response?.data?.message || 'Failed to generate AI summary');
    } finally {
      setLoading(false);
    }
  };

  const getSeverityIcon = (text) => {
    const lower = text.toLowerCase();
    if (lower.includes('critical')) return <FiAlertCircle className="severity-icon" />;
    if (lower.includes('high')) return <FiAlertTriangle className="severity-icon" />;
    if (lower.includes('medium')) return <FiShield className="severity-icon" />;
    if (lower.includes('low')) return <FiZap className="severity-icon" />;
    return null;
  };

  const getSeverityClass = (text) => {
    const lower = text.toLowerCase();
    if (lower.includes('critical')) return 'critical-section';
    if (lower.includes('high')) return 'high-section';
    if (lower.includes('medium')) return 'medium-section';
    if (lower.includes('low')) return 'low-section';
    if (lower.includes('key fix')) return 'key-fixes-section';
    return '';
  };

  const formatSummaryText = (text) => {
    const lines = text.split('\n');
    const sections = [];
    let currentSection = null;
    let currentItems = [];

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const trimmed = line.trim();

      if (!trimmed) continue;

      // Skip main header
      if (trimmed.startsWith('Here is a concise report')) continue;

      // Section headers (e.g., **Critical Vulnerabilities:**)
      if (trimmed.match(/^\*\*.*Vulnerabilities?:\*\*$/i) || trimmed.match(/^\*\*Key Fixes?:\*\*$/i)) {
        // Save previous section if exists
        if (currentSection) {
          sections.push({
            type: 'section',
            header: currentSection.header,
            severityClass: currentSection.severityClass,
            items: [...currentItems]
          });
        }

        const sectionTitle = trimmed.replace(/\*\*/g, '');
        currentSection = {
          header: sectionTitle,
          severityClass: getSeverityClass(sectionTitle)
        };
        currentItems = [];
        continue;
      }

      // Numbered items (vulnerabilities)
      const numberedMatch = trimmed.match(/^(\d+)\.\s+\*\*(.*?)\*\*:(.*)/);
      if (numberedMatch && currentSection) {
        const [, num, packageName, description] = numberedMatch;
        
        // Extract CVEs
        const cveMatch = description.match(/\((CVE-[\d-]+(?:,?\s*CVE-[\d-]+)*)\)/);
        const cves = cveMatch ? cveMatch[1].split(/,\s*/) : [];
        
        // Extract upgrade instruction
        const upgradeMatch = description.match(/\*\*Upgrade to (.*?)\*\*/);
        const upgrade = upgradeMatch ? upgradeMatch[1] : null;

        const cleanDesc = description
          .replace(/\(CVE-.*?\)/, '')
          .replace(/\*\*.*?\*\*/, '')
          .trim();

        currentItems.push({
          type: 'vulnerability',
          number: num,
          package: packageName,
          cves: cves,
          description: cleanDesc,
          upgrade: upgrade
        });
        continue;
      }

      // Bullet points (Key Fixes)
      if (trimmed.startsWith('-') && currentSection) {
        const content = trimmed.substring(1).trim().replace(/\*\*/g, '');
        currentItems.push({
          type: 'fix',
          content: content
        });
      }
    }

    // Add last section
    if (currentSection) {
      sections.push({
        type: 'section',
        header: currentSection.header,
        severityClass: currentSection.severityClass,
        items: [...currentItems]
      });
    }

    // Render sections
    return sections.map((section, sectionIdx) => (
      <div key={sectionIdx} className={`section-block ${section.severityClass}`}>
        <div className="section-header-inline">
          {getSeverityIcon(section.header)}
          <h3>{section.header}</h3>
        </div>
        
        <div className="section-content">
          {section.items.map((item, itemIdx) => {
            if (item.type === 'vulnerability') {
              return (
                <div key={itemIdx} className="vuln-item-compact">
                  <div className="vuln-header-row">
                    <div className="vuln-number">{item.number}</div>
                    <div className="vuln-package-name">
                      <FiPackage className="package-icon" />
                      <strong>{item.package}</strong>
                    </div>
                  </div>
                  
                  {item.cves.length > 0 && (
                    <div className="cve-row">
                      {item.cves.map((cve, cveIdx) => (
                        <span key={cveIdx} className="cve-badge">{cve.trim()}</span>
                      ))}
                    </div>
                  )}
                  
                  <p className="vuln-desc">{item.description}</p>
                  
                  {item.upgrade && (
                    <div className="upgrade-inline">
                      <FiArrowUp className="upgrade-icon" />
                      <span>{item.upgrade}</span>
                    </div>
                  )}
                </div>
              );
            } else if (item.type === 'fix') {
              return (
                <div key={itemIdx} className="fix-item-compact">
                  <div className="fix-bullet">→</div>
                  <span>{item.content}</span>
                </div>
              );
            }
            return null;
          })}
        </div>
      </div>
    ));
  };

  if (scanType === 'code') return null;

  // Show loading while checking cache
  if (checkingCache) {
    return (
      <div className="ai-summary-container card">
        <div className="ai-loading-minimal">
          <FiCpu className="spin" style={{ fontSize: '2rem', color: 'var(--primary-color)' }} />
          <p>Checking for AI analysis...</p>
        </div>
      </div>
    );
  }

  return (
    <div className="ai-summary-container card">
      <div className="ai-summary-header">
        <div className="header-left">
          <div className="ai-badge">
            <FiCpu className="ai-badge-icon" />
            <span>AI Powered</span>
          </div>
          <div className="header-title">
            <h3>Intelligent Vulnerability Analysis</h3>
            <p className="header-subtitle">
              {summary && summary.cached ? 'Previously Generated' : 'Generated by Groq LLM'} • Structured & Prioritized
            </p>
          </div>
        </div>
        
        {!summary ? (
          <button 
            className="btn btn-primary generate-btn"
            onClick={generateSummary}
            disabled={loading}
          >
            {loading ? (
              <>
                <FiRefreshCw className="spin" /> Analyzing...
              </>
            ) : (
              <>
                <FiCpu /> Generate Report
              </>
            )}
          </button>
        ) : (
          <button 
            className="btn btn-secondary refresh-btn-small"
            onClick={generateSummary}
            disabled={loading}
            title="Regenerate AI Analysis"
          >
            <FiRefreshCw />
          </button>
        )}
      </div>

      {loading && (
        <div className="ai-loading">
          <div className="loading-container">
            <div className="loading-spinner-modern">
              <div className="spinner-ring"></div>
              <div className="spinner-ring"></div>
              <div className="spinner-ring"></div>
              <FiCpu className="spinner-icon" />
            </div>
            <h4>AI is analyzing your vulnerabilities</h4>
            <p className="loading-subtext">Processing with multiple LLM models...</p>
            <div className="loading-progress">
              <div className="progress-bar-animated"></div>
            </div>
          </div>
        </div>
      )}

      {error && (
        <div className="ai-error">
          <FiAlertCircle className="error-icon" />
          <div className="error-content">
            <h4>Analysis Failed</h4>
            <p>{error}</p>
            <button className="btn btn-secondary" onClick={generateSummary}>
              Try Again
            </button>
          </div>
        </div>
      )}

      {summary && !loading && (
        <div className="ai-summary-content">
          <div className="summary-status-bar">
            <div className="status-badge">
              <FiCheckCircle /> {summary.cached ? 'Previously Generated' : 'Analysis Complete'}
            </div>
            <div className="status-info">
              <span><strong>{summary.total_vulnerabilities}</strong> analyzed</span>
              <span className="info-divider">•</span>
              <span>Model: <strong>{summary.model_used}</strong></span>
            </div>
          </div>
          
          <div className="summary-content-box-compact">
            {formatSummaryText(summary.summary)}
          </div>

          <div className="summary-footer">
            <button 
              className="btn btn-secondary"
              onClick={generateSummary}
              disabled={loading}
            >
              <FiRefreshCw /> Regenerate
            </button>
            <div className="footer-note">
              <FiShield className="note-icon" />
              <span>AI-generated • Verify critical fixes</span>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

export default AISummary;

