import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { FiUploadCloud, FiShield, FiZap } from 'react-icons/fi';
import toast, { Toaster } from 'react-hot-toast';
import FileUpload from '../components/Scanner/FileUpload';
import LiveScanProgress from '../components/Scanner/LiveScanProgress';
import apiClient from '../services/api';
import './ScanPage.css';

const ScanPage = () => {
  const [scanType, setScanType] = useState('dependency');
  const [selectedFile, setSelectedFile] = useState(null);
  const [scanning, setScanning] = useState(false);
  const [scanId, setScanId] = useState(null);
  const navigate = useNavigate();

  const handleScan = async () => {
    if (!selectedFile || (Array.isArray(selectedFile) && selectedFile.length === 0)) {
      toast.error('Please select files to scan');
      return;
    }

    setScanning(true);

    try {
      const formData = new FormData();
      
      if (Array.isArray(selectedFile)) {
        selectedFile.forEach(item => {
          formData.append('files', item.file, item.file.name);
        });
      } else {
        formData.append('file', selectedFile, selectedFile.name);
      }

      let result;
      if (scanType === 'dependency') {
        result = await apiClient.post('/scan/dependencies', formData, {
          headers: { 'Content-Type': 'multipart/form-data' }
        });
      } else if (scanType === 'code') {
        result = await apiClient.post('/scan/code', formData, {
          headers: { 'Content-Type': 'multipart/form-data' }
        });
      } else if (scanType === 'full') {
        result = await apiClient.post('/scan/full', formData, {
          headers: { 'Content-Type': 'multipart/form-data' }
        });
      }

      // Set scan ID to start streaming
      setScanId(result.data.scanId);

    } catch (error) {
      console.error('Scan failed:', error);
      toast.error(error.response?.data?.error || 'Scan failed. Please try again.');
      setScanning(false);
    }
  };

  const handleScanComplete = async (completedScanId) => {
    try {
      // Fetch final results
      const result = await apiClient.get(`/scan/result/${completedScanId}`);
      
      toast.success('Scan completed successfully!');
      
      setTimeout(() => {
        navigate('/results', { state: { scanResult: result.data, scanType } });
      }, 1000);
    } catch (error) {
      console.error('Failed to fetch results:', error);
      toast.error('Failed to load results');
      setScanning(false);
    }
  };

  const handleScanError = (error) => {
    toast.error(error);
    setScanning(false);
    setScanId(null);
  };

  const getScanDescription = () => {
    switch(scanType) {
      case 'dependency':
        return 'Scan dependency files (requirements.txt, package.json, pom.xml) for known vulnerabilities';
      case 'code':
        return 'Analyze source code files (.py, .js, .java, etc.) for security issues and bad practices';
      case 'full':
        return 'Complete comprehensive scan: dependencies + code security analysis together';
      default:
        return '';
    }
  };

  const getFileTypeLabel = () => {
    switch(scanType) {
      case 'dependency':
        return 'requirements.txt, package.json, pom.xml, Gemfile, etc.';
      case 'code':
        return '.py, .js, .jsx, .ts, .tsx, .java, .php, .go, .rb, .cpp, .c, .cs';
      case 'full':
        return 'All supported files (dependency + code files)';
      default:
        return '';
    }
  };

  return (
    <div className="scan-page container">
      <Toaster position="top-right" />
      
      <div className="scan-header">
        <h1>Security Scan</h1>
        <p>Choose your scan type and upload files to analyze vulnerabilities</p>
      </div>

      {!scanning ? (
        <>
          <div className="scan-type-selector">
            <button
              className={`type-btn ${scanType === 'dependency' ? 'active' : ''}`}
              onClick={() => {
                setScanType('dependency');
                setSelectedFile(null);
              }}
            >
              <FiUploadCloud />
              <div className="type-content">
                <span className="type-title">Dependency Scan</span>
                <small>Scan package dependencies</small>
              </div>
            </button>
            
            <button
              className={`type-btn ${scanType === 'code' ? 'active' : ''}`}
              onClick={() => {
                setScanType('code');
                setSelectedFile(null);
              }}
            >
              <FiShield />
              <div className="type-content">
                <span className="type-title">Code Scan</span>
                <small>Analyze source code security</small>
              </div>
            </button>
            
            <button
              className={`type-btn ${scanType === 'full' ? 'active' : ''}`}
              onClick={() => {
                setScanType('full');
                setSelectedFile(null);
              }}
            >
              <FiZap />
              <div className="type-content">
                <span className="type-title">Full Scan</span>
                <small>Dependencies + Code</small>
              </div>
            </button>
          </div>

          <div className="scan-description">
            <p>{getScanDescription()}</p>
            <span className="supported-files">
              <strong>Supported files:</strong> {getFileTypeLabel()}
            </span>
          </div>

          <div className="scan-content card">
            <FileUpload 
              onFileSelect={setSelectedFile}
              mode={scanType}
            />

            <button 
              className="btn btn-primary scan-btn"
              onClick={handleScan}
              disabled={scanning || !selectedFile || (Array.isArray(selectedFile) && selectedFile.length === 0)}
            >
              {scanType === 'full' 
                ? 'Start Full Scan' 
                : `Start ${scanType === 'dependency' ? 'Dependency' : 'Code'} Scan`
              }
            </button>
          </div>
        </>
      ) : (
        <div className="card">
          <LiveScanProgress
            scanId={scanId}
            apiUrl={process.env.REACT_APP_API_URL || 'http://localhost:5000/api'}
            onComplete={handleScanComplete}
            onError={handleScanError}
          />
        </div>
      )}
    </div>
  );
};

export default ScanPage;
