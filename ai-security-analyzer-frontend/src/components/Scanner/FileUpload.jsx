import React, { useState, useRef } from 'react';
import { FiUpload, FiFolder, FiX, FiFile } from 'react-icons/fi';
import toast from 'react-hot-toast';
import './FileUpload.css';

const FileUpload = ({ onFileSelect, mode = 'dependency' }) => {
  const [selectedFiles, setSelectedFiles] = useState([]);
  const [dragActive, setDragActive] = useState(false);
  const fileInputRef = useRef(null);
  const folderInputRef = useRef(null);

  const handleDrag = (e) => {
    e.preventDefault();
    e.stopPropagation();
    if (e.type === 'dragenter' || e.type === 'dragover') {
      setDragActive(true);
    } else if (e.type === 'dragleave') {
      setDragActive(false);
    }
  };

  const handleDrop = async (e) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);

    const items = e.dataTransfer.items;
    if (items) {
      const files = await getAllFiles(items);
      handleFileSelection(files);
    }
  };

  // Get all files from dropped items (including folders)
  const getAllFiles = async (dataTransferItems) => {
    const files = [];
    
    for (let i = 0; i < dataTransferItems.length; i++) {
      const item = dataTransferItems[i].webkitGetAsEntry();
      if (item) {
        await traverseFileTree(item, files);
      }
    }
    
    return files;
  };

  // Recursively traverse directory structure
  const traverseFileTree = async (item, files, path = '') => {
    if (item.isFile) {
      return new Promise((resolve) => {
        item.file((file) => {
          files.push({
            file: file,
            path: path + file.name,
            relativePath: path
          });
          resolve();
        });
      });
    } else if (item.isDirectory) {
      const dirReader = item.createReader();
      return new Promise((resolve) => {
        dirReader.readEntries(async (entries) => {
          for (const entry of entries) {
            await traverseFileTree(entry, files, path + item.name + '/');
          }
          resolve();
        });
      });
    }
  };

  const handleFileInput = (e) => {
    const files = Array.from(e.target.files);
    const formattedFiles = files.map(file => ({
      file: file,
      path: file.webkitRelativePath || file.name,
      relativePath: file.webkitRelativePath ? file.webkitRelativePath.split('/').slice(0, -1).join('/') + '/' : ''
    }));
    handleFileSelection(formattedFiles);
  };

  const handleFileSelection = (fileList) => {
    if (!fileList || fileList.length === 0) {
      toast.error('No files selected');
      return;
    }

    // Filter files based on mode
    const validFiles = fileList.filter(item => {
      const fileName = item.file.name.toLowerCase();
      
      if (mode === 'dependency') {
        return fileName.endsWith('.txt') || 
               fileName.endsWith('.json') || 
               fileName.endsWith('.xml') ||
               fileName.endsWith('.toml') ||
               fileName.endsWith('.lock') ||
               fileName.includes('requirements') ||
               fileName.includes('package.json') ||
               fileName.includes('pom.xml') ||
               fileName.includes('gemfile');
      } else if (mode === 'code') {
        const codeExtensions = ['.py', '.js', '.jsx', '.ts', '.tsx', '.java', '.php', '.go', '.rb', '.cpp', '.c', '.cs'];
        return codeExtensions.some(ext => fileName.endsWith(ext));
      } else if (mode === 'full') {
        return true; // Accept all files for full scan
      }
      return false;
    });

    if (validFiles.length === 0) {
      toast.error(`No valid ${mode === 'dependency' ? 'dependency' : 'code'} files found`);
      return;
    }

    // Calculate total size
    const totalSize = validFiles.reduce((sum, item) => sum + item.file.size, 0);
    
    if (totalSize > 50 * 1024 * 1024) { // 50MB limit
      toast.error('Total file size must be less than 50MB');
      return;
    }

    setSelectedFiles(validFiles);
    onFileSelect(validFiles);
    toast.success(`${validFiles.length} file(s) selected successfully`);
  };

  const removeFiles = () => {
    setSelectedFiles([]);
    onFileSelect(null);
    if (fileInputRef.current) fileInputRef.current.value = '';
    if (folderInputRef.current) folderInputRef.current.value = '';
  };

  const formatFileSize = (bytes) => {
    if (bytes === 0) return '0 Bytes';
    const k = 1024;
    const sizes = ['Bytes', 'KB', 'MB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return Math.round(bytes / Math.pow(k, i) * 100) / 100 + ' ' + sizes[i];
  };

  const getTotalSize = () => {
    return selectedFiles.reduce((sum, item) => sum + item.file.size, 0);
  };

  const getFileTypeLabel = () => {
    if (mode === 'dependency') {
      return 'requirements.txt, package.json, pom.xml, etc.';
    } else if (mode === 'code') {
      return '.py, .js, .java, .php, .go, .rb, .cpp, .c, .cs';
    } else if (mode === 'full') {
      return 'All files and folders';
    }
    return 'All supported files';
  };

  return (
    <div className="file-upload-container">
      <div
        className={`file-upload-zone ${dragActive ? 'drag-active' : ''} ${selectedFiles.length > 0 ? 'has-files' : ''}`}
        onDragEnter={handleDrag}
        onDragLeave={handleDrag}
        onDragOver={handleDrag}
        onDrop={handleDrop}
      >
        {selectedFiles.length > 0 ? (
          <div className="selected-files-container">
            <div className="files-header">
              <div className="files-summary">
                <FiFolder className="folder-icon" />
                <div>
                  <h4>{selectedFiles.length} file(s) selected</h4>
                  <p>Total size: {formatFileSize(getTotalSize())}</p>
                </div>
              </div>
              <button className="remove-btn" onClick={removeFiles}>
                <FiX />
              </button>
            </div>
            
            <div className="files-list">
              {selectedFiles.slice(0, 10).map((item, index) => (
                <div key={index} className="file-item">
                  <FiFile className="file-item-icon" />
                  <div className="file-item-info">
                    <span className="file-name">{item.path}</span>
                    <span className="file-size">{formatFileSize(item.file.size)}</span>
                  </div>
                </div>
              ))}
              {selectedFiles.length > 10 && (
                <div className="more-files">
                  +{selectedFiles.length - 10} more files...
                </div>
              )}
            </div>
          </div>
        ) : (
          <div className="upload-prompt">
            <FiUpload className="upload-icon" />
            <h3>Drop your project folder here</h3>
            <p>or click to browse files/folders</p>
            
            <div className="upload-buttons">
              <button 
                className="btn btn-secondary"
                onClick={(e) => {
                  e.stopPropagation();
                  fileInputRef.current?.click();
                }}
              >
                <FiFile /> Select Files
              </button>
              
              <button 
                className="btn btn-primary"
                onClick={(e) => {
                  e.stopPropagation();
                  folderInputRef.current?.click();
                }}
              >
                <FiFolder /> Select Folder
              </button>
            </div>
            
            <span className="file-types">Supports: {getFileTypeLabel()}</span>
          </div>
        )}

        {/* Hidden inputs */}
        <input
          ref={fileInputRef}
          type="file"
          multiple
          onChange={handleFileInput}
          style={{ display: 'none' }}
        />
        
        <input
          ref={folderInputRef}
          type="file"
          webkitdirectory="true"
          directory="true"
          multiple
          onChange={handleFileInput}
          style={{ display: 'none' }}
        />
      </div>
    </div>
  );
};

export default FileUpload;
