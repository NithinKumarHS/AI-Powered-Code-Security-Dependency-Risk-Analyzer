import React, { useState } from 'react';
import { FiDownload } from 'react-icons/fi';
import toast from 'react-hot-toast';
import { scanService } from '../../services/scanService';
import { downloadFile } from '../../utils/helpers';
import './ExportResults.css';

const ExportResults = ({ scanId, vulnerabilities }) => {
  const [exporting, setExporting] = useState(false);
  const [format, setFormat] = useState('csv');

  const handleExport = async () => {
    setExporting(true);
    try {
      // Export via API if scanId is available
      if (scanId) {
        const data = await scanService.exportResults(scanId, format);
        downloadFile(data, `scan-results-${scanId}.${format}`, 
          format === 'json' ? 'application/json' : 'text/csv');
      } else {
        // Export locally
        exportLocally();
      }
      toast.success(`Results exported as ${format.toUpperCase()}`);
    } catch (error) {
      console.error('Export failed:', error);
      toast.error('Failed to export results');
    } finally {
      setExporting(false);
    }
  };

  const exportLocally = () => {
    if (format === 'json') {
      const data = JSON.stringify(vulnerabilities, null, 2);
      downloadFile(data, `scan-results-${Date.now()}.json`, 'application/json');
    } else {
      const csv = convertToCSV(vulnerabilities);
      downloadFile(csv, `scan-results-${Date.now()}.csv`, 'text/csv');
    }
  };

  const convertToCSV = (data) => {
    const headers = ['Package', 'Version', 'Severity', 'CVE ID', 'CVSS Score', 'Description', 'Fixed Version'];
    const rows = data.map(vuln => [
      vuln.package || '',
      vuln.version || '',
      vuln.severity || '',
      vuln.cveId || '',
      vuln.cvssScore || '',
      (vuln.description || '').replace(/,/g, ';'),
      vuln.fixedVersion || ''
    ]);
    
    return [
      headers.join(','),
      ...rows.map(row => row.join(','))
    ].join('\n');
  };

  return (
    <div className="export-results">
      <div className="export-controls">
        <select 
          value={format} 
          onChange={(e) => setFormat(e.target.value)}
          className="export-select"
        >
          <option value="csv">CSV</option>
          <option value="json">JSON</option>
        </select>
        
        <button 
          className="btn btn-primary"
          onClick={handleExport}
          disabled={exporting || !vulnerabilities?.length}
        >
          <FiDownload />
          {exporting ? 'Exporting...' : 'Export Results'}
        </button>
      </div>
    </div>
  );
};

export default ExportResults;
