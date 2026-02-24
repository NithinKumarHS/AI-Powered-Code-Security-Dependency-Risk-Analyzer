import React from 'react';
import { FiActivity } from 'react-icons/fi';
import './ScanProgress.css';

const ScanProgress = ({ progress = 0, status = 'Scanning...' }) => {
  return (
    <div className="scan-progress-container">
      <div className="scan-progress-header">
        <FiActivity className="progress-icon rotating" />
        <h3>{status}</h3>
      </div>
      
      <div className="progress-bar-container">
        <div 
          className="progress-bar-fill" 
          style={{ width: `${progress}%` }}
        />
      </div>
      
      <p className="progress-text">{progress}% Complete</p>
    </div>
  );
};

export default ScanProgress;
