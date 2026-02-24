import React, { useEffect, useState } from 'react';
import { useLocation, useNavigate, useParams } from 'react-router-dom';
import { FiArrowLeft, FiAlertTriangle, FiHome } from 'react-icons/fi';
import VulnerabilityTable from '../components/Results/VulnerabilityTable';
import SeverityChart from '../components/Results/SeverityChart';
import ExportResults from '../components/Results/ExportResults';
import AISummary from '../components/Results/AISummary';
import Loader from '../components/common/Loader';
import { scanService } from '../services/scanService';
import './ResultsPage.css';

const ResultsPage = () => {
  const location = useLocation();
  const navigate = useNavigate();
  const params = useParams();
  const [scanResult, setScanResult] = useState(null);
  const [scanType, setScanType] = useState('dependency');
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    loadScanResults();
  }, [location, params]);

  const loadScanResults = async () => {
    try {
      if (location.state?.scanResult) {
        setScanResult(location.state.scanResult);
        setScanType(location.state.scanType || 'dependency');
        setLoading(false);
      } else if (params.id) {
        const result = await scanService.getScanResults(params.id);
        setScanResult(result);
        setScanType(result.type || 'dependency');
        setLoading(false);
      } else {
        navigate('/scan');
      }
    } catch (error) {
      console.error('Failed to load scan results:', error);
      navigate('/scan');
    }
  };

  if (loading) {
    return <Loader message="Loading results..." />;
  }

  // Separate vulnerabilities for full scan
  const vulnerabilities = scanResult?.vulnerabilities || [];
  const dependencyVulns = scanType === 'full' 
    ? vulnerabilities.filter(v => v.package !== 'code')
    : [];
  const codeVulns = scanType === 'full'
    ? vulnerabilities.filter(v => v.package === 'code')
    : [];

  const totalVulns = vulnerabilities.length;
  const riskScore = scanResult?.riskScore || 0;

  const getScanTypeLabel = () => {
    switch(scanType) {
      case 'dependency': return 'Dependency Scan';
      case 'code': return 'Code Security Scan';
      case 'full': return 'Full Scan (Dependencies + Code)';
      default: return 'Security Scan';
    }
  };

  const getRiskLevel = (score) => {
    if (score >= 70) return { label: 'Critical', color: 'var(--critical)' };
    if (score >= 40) return { label: 'High', color: 'var(--high)' };
    if (score >= 20) return { label: 'Medium', color: 'var(--medium)' };
    return { label: 'Low', color: 'var(--low)' };
  };

  const riskLevel = getRiskLevel(riskScore);

  return (
    <div className="results-page container">
      <div className="results-header">
        <div className="header-actions">
          <button className="btn btn-secondary back-btn" onClick={() => navigate('/')}>
            <FiHome /> Dashboard
          </button>
          <button className="btn btn-secondary back-btn" onClick={() => navigate('/scan')}>
            <FiArrowLeft /> New Scan
          </button>
        </div>
        
        <div className="results-title-section">
          <h1>{getScanTypeLabel()} Results</h1>
          <div className="scan-metadata">
            <p className="scan-date">
              Scanned on {new Date(scanResult?.timestamp || Date.now()).toLocaleString()}
            </p>
            {scanResult?.name && (
              <p className="scan-name">File: {scanResult.name}</p>
            )}
          </div>
        </div>
      </div>

      <div className="results-overview">
        <div className="overview-card">
          <div className="overview-icon" style={{ color: 'var(--primary-color)' }}>
            <FiAlertTriangle />
          </div>
          <div>
            <h2>{totalVulns}</h2>
            <p>Total {scanType === 'code' ? 'Issues' : scanType === 'full' ? 'Issues' : 'Vulnerabilities'}</p>
          </div>
        </div>

        {scanType === 'full' && (
          <>
            <div className="overview-card">
              <div className="overview-icon" style={{ color: 'var(--high)' }}>
                <FiAlertTriangle />
              </div>
              <div>
                <h2>{dependencyVulns.length}</h2>
                <p>Dependency Issues</p>
              </div>
            </div>

            <div className="overview-card">
              <div className="overview-icon" style={{ color: 'var(--medium)' }}>
                <FiAlertTriangle />
              </div>
              <div>
                <h2>{codeVulns.length}</h2>
                <p>Code Issues</p>
              </div>
            </div>
          </>
        )}

        <div className="overview-card">
          <div className="overview-icon" style={{ color: riskLevel.color }}>
            <FiAlertTriangle />
          </div>
          <div>
            <h2>{riskScore}/100</h2>
            <p>Risk Score - {riskLevel.label}</p>
          </div>
        </div>

        <div className="overview-card">
          <div className="overview-icon" style={{ color: 'var(--low)' }}>
            <FiAlertTriangle />
          </div>
          <div>
            <h2>{scanResult?.scannedPackages || 0}</h2>
            <p>{scanType === 'code' ? 'Files Scanned' : 'Packages Scanned'}</p>
          </div>
        </div>
      </div>

      {totalVulns > 0 && (
        <SeverityChart vulnerabilities={vulnerabilities} />
      )}

      {/* AI-Powered Summary Section - Shows for dependency and full scans */}
      {totalVulns > 0 && scanType !== 'code' && (
        <AISummary 
          scanId={scanResult?.scanId || scanResult?.id} 
          scanType={scanType} 
        />
      )}

      <div className="results-actions">
        <h2>
          {scanType === 'code' 
            ? 'Code Issues' 
            : scanType === 'full' 
            ? 'Security Issues' 
            : 'Vulnerability Details'
          }
        </h2>
        <ExportResults 
          scanId={scanResult?.scanId || scanResult?.id} 
          vulnerabilities={vulnerabilities} 
        />
      </div>

      {totalVulns === 0 ? (
        <div className="card no-vulnerabilities">
          <h3>✅ No {scanType === 'code' ? 'Issues' : 'Vulnerabilities'} Found</h3>
          <p>Great! Your {scanType === 'code' ? 'code appears to be secure' : 'dependencies appear to be secure'}.</p>
        </div>
      ) : (
        <VulnerabilityTable 
          vulnerabilities={vulnerabilities} 
          scanType={scanType}
          dependencyVulns={dependencyVulns}
          codeVulns={codeVulns}
        />
      )}
    </div>
  );
};

export default ResultsPage;
