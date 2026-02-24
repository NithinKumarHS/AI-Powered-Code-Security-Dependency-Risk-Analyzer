export const getSeverityColor = (severity) => {
  const colors = {
    CRITICAL: 'var(--critical)',
    HIGH: 'var(--high)',
    MEDIUM: 'var(--medium)',
    LOW: 'var(--low)',
    UNKNOWN: 'var(--text-muted)'
  };
  return colors[severity?.toUpperCase()] || 'var(--text-muted)';
};

export const formatDate = (dateString) => {
  const date = new Date(dateString);
  return date.toLocaleDateString('en-US', {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit'
  });
};

export const downloadFile = (data, filename, type = 'text/csv') => {
  const blob = new Blob([data], { type });
  const url = window.URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  window.URL.revokeObjectURL(url);
};

export const calculateRiskScore = (vulnerabilities) => {
  if (!vulnerabilities?.length) return 0;
  
  const weights = { CRITICAL: 10, HIGH: 7, MEDIUM: 4, LOW: 1 };
  const total = vulnerabilities.reduce((sum, vuln) => {
    return sum + (weights[vuln.severity?.toUpperCase()] || 0);
  }, 0);
  
  return Math.min(Math.round((total / vulnerabilities.length) * 10), 100);
};
