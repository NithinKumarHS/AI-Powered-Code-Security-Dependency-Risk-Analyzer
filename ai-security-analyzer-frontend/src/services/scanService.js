import apiClient from './api';

export const scanService = {
  // // Scan dependencies from file
  // scanDependencies: async (file) => {
  //   const formData = new FormData();
  //   formData.append('file', file);
    
  //   const response = await apiClient.post('/scan/dependencies', formData, {
  //     headers: { 'Content-Type': 'multipart/form-data' }
  //   });
  //   return response.data;
  // },

  // // Scan code from file
  // scanCode: async (file) => {
  //   const formData = new FormData();
  //   formData.append('file', file);
    
  //   const response = await apiClient.post('/scan/code', formData, {
  //     headers: { 'Content-Type': 'multipart/form-data' }
  //   });
  //   return response.data;
  // },

  // // Full scan (dependencies + code)
  // scanFull: async (file, scanCode = true) => {
  //   const formData = new FormData();
  //   formData.append('file', file);
  //   formData.append('scanCode', scanCode.toString());
    
  //   const response = await apiClient.post('/scan/full', formData, {
  //     headers: { 'Content-Type': 'multipart/form-data' }
  //   });
  //   return response.data;
  // },

    // Scan dependencies from file(s)
  scanDependencies: async (formData) => {
    const response = await apiClient.post('/scan/dependencies', formData, {
      headers: { 'Content-Type': 'multipart/form-data' }
    });
    return response.data;
  },

  // Scan code from file(s)
  scanCode: async (formData) => {
    const response = await apiClient.post('/scan/code', formData, {
      headers: { 'Content-Type': 'multipart/form-data' }
    });
    return response.data;
  },

  // Full scan
  scanFull: async (formData) => {
    const response = await apiClient.post('/scan/full', formData, {
      headers: { 'Content-Type': 'multipart/form-data' }
    });
    return response.data;
  },

  // Get scan results by ID
  getScanResults: async (scanId) => {
    const response = await apiClient.get(`/scan/results/${scanId}`);
    return response.data;
  },

  // Get scan history
  getScanHistory: async () => {
    const response = await apiClient.get('/scan/history');
    return response.data;
  },

  // Export results
  exportResults: async (scanId, format = 'csv') => {
    const response = await apiClient.get(`/scan/export/${scanId}`, {
      params: { format },
      responseType: 'blob'
    });
    return response.data;
  },

  // Get statistics
  getStatistics: async () => {
    const response = await apiClient.get('/scan/statistics');
    return response.data;
  }
};
