export const SEVERITY_LEVELS = {
  CRITICAL: 'CRITICAL',
  HIGH: 'HIGH',
  MEDIUM: 'MEDIUM',
  LOW: 'LOW',
  UNKNOWN: 'UNKNOWN'
};

export const SEVERITY_COLORS = {
  CRITICAL: '#dc2626',
  HIGH: '#ea580c',
  MEDIUM: '#f59e0b',
  LOW: '#10b981',
  UNKNOWN: '#6b7280'
};

export const API_ENDPOINTS = {
  SCAN_DEPENDENCIES: '/scan/dependencies',
  SCAN_CODE: '/scan/code',
  GET_SCAN_RESULTS: '/scan/results',
  GET_SCAN_HISTORY: '/scan/history',
  EXPORT_RESULTS: '/scan/export'
};

export const FILE_TYPES = {
  REQUIREMENTS: 'requirements.txt',
  PACKAGE_JSON: 'package.json',
  GEMFILE: 'Gemfile'
};
