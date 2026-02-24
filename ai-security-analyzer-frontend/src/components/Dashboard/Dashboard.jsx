import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { FiShield, FiAlertTriangle, FiActivity, FiClock } from 'react-icons/fi';
import StatsCard from './StatsCard';
import { scanService } from '../../services/scanService';
import Loader from '../common/Loader';
import './Dashboard.css';

const Dashboard = () => {
  const [stats, setStats] = useState(null);
  const [recentScans, setRecentScans] = useState([]);
  const [loading, setLoading] = useState(true);
  const navigate = useNavigate();

  useEffect(() => {
    fetchDashboardData();
  }, []);

  const fetchDashboardData = async () => {
    try {
      const [statsData, historyData] = await Promise.all([
        scanService.getStatistics(),
        scanService.getScanHistory()
      ]);
      setStats(statsData);
      setRecentScans(historyData.slice(0, 10)); // Show last 10 scans
    } catch (error) {
      console.error('Failed to fetch dashboard data:', error);
    } finally {
      setLoading(false);
    }
  };

  const handleScanClick = async (scanId) => {
    try {
      // Fetch full scan results
      const scanResult = await scanService.getScanResults(scanId);
      
      // Navigate to results page with scan data
      navigate('/results', { 
        state: { 
          scanResult: scanResult,
          scanType: scanResult.type || 'dependency'
        } 
      });
    } catch (error) {
      console.error('Failed to fetch scan details:', error);
    }
  };

  const getScanTypeIcon = (type) => {
    switch(type) {
      case 'dependency':
        return '📦';
      case 'code':
        return '🔍';
      case 'full':
        return '🎯';
      default:
        return '📊';
    }
  };

  const getScanTypeLabel = (type) => {
    switch(type) {
      case 'dependency':
        return 'Dependency Scan';
      case 'code':
        return 'Code Scan';
      case 'full':
        return 'Full Scan';
      default:
        return 'Scan';
    }
  };

  if (loading) return <Loader message="Loading dashboard..." />;

  return (
    <div className="dashboard">
      <div className="dashboard-header">
        <div>
          <h1>Security Dashboard</h1>
          <p className="dashboard-subtitle">Monitor your code security and vulnerabilities</p>
        </div>
        <button className="btn btn-primary" onClick={() => navigate('/scan')}>
          <FiActivity /> New Scan
        </button>
      </div>

      <div className="stats-grid">
        <StatsCard
          title="Total Scans"
          value={stats?.totalScans || 0}
          icon={<FiActivity />}
          color="var(--primary-color)"
        />
        <StatsCard
          title="Vulnerabilities Found"
          value={stats?.totalVulnerabilities || 0}
          icon={<FiAlertTriangle />}
          color="var(--critical)"
        />
        <StatsCard
          title="Critical Issues"
          value={stats?.criticalIssues || 0}
          icon={<FiShield />}
          color="var(--high)"
        />
        {/* REMOVED: Resolved Issues Card */}
      </div>

      <div className="card recent-scans-card">
        <div className="card-header">
          <h2>Recent Scans</h2>
          {recentScans.length > 0 && (
            <span className="scan-count">{recentScans.length} scans</span>
          )}
        </div>
        
        {recentScans.length === 0 ? (
          <div className="empty-state">
            <FiActivity className="empty-icon" />
            <p>No scans yet. Start your first scan!</p>
            <button className="btn btn-primary" onClick={() => navigate('/scan')}>
              Start Scanning
            </button>
          </div>
        ) : (
          <div className="scans-list">
            {recentScans.map((scan) => {
              const totalIssues = (scan.critical || 0) + (scan.high || 0) + (scan.medium || 0) + (scan.low || 0);
              
              return (
                <div 
                  key={scan.id} 
                  className="scan-item" 
                  onClick={() => handleScanClick(scan.id)}
                >
                  <div className="scan-icon">
                    {getScanTypeIcon(scan.type)}
                  </div>
                  
                  <div className="scan-info">
                    <div className="scan-title-row">
                      <h4>{scan.name || 'Unnamed Scan'}</h4>
                      <span className="scan-type-badge">{getScanTypeLabel(scan.type)}</span>
                    </div>
                    <div className="scan-meta">
                      <span className="scan-date">
                        <FiClock /> {new Date(scan.createdAt).toLocaleString()}
                      </span>
                      <span className="scan-total">
                        {totalIssues} {totalIssues === 1 ? 'issue' : 'issues'} found
                      </span>
                    </div>
                  </div>
                  
                  <div className="scan-stats">
                    {scan.critical > 0 && (
                      <span className="badge badge-critical" title="Critical">
                        {scan.critical}
                      </span>
                    )}
                    {scan.high > 0 && (
                      <span className="badge badge-high" title="High">
                        {scan.high}
                      </span>
                    )}
                    {scan.medium > 0 && (
                      <span className="badge badge-medium" title="Medium">
                        {scan.medium}
                      </span>
                    )}
                    {scan.low > 0 && (
                      <span className="badge badge-low" title="Low">
                        {scan.low}
                      </span>
                    )}
                    {totalIssues === 0 && (
                      <span className="badge badge-success">✓ Clean</span>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
};

export default Dashboard;
