import React, { useEffect, useState, useRef } from 'react';
import { FiCheckCircle, FiAlertCircle, FiLoader } from 'react-icons/fi';
import './LiveScanProgress.css';

const LiveScanProgress = ({ scanId, apiUrl, onComplete, onError }) => {
  const [messages, setMessages] = useState([]);
  const [progress, setProgress] = useState(0);
  const [status, setStatus] = useState('running');
  const messagesEndRef = useRef(null);
  const eventSourceRef = useRef(null);

  useEffect(() => {
    if (!scanId) return;

    // Connect to SSE stream
    const eventSource = new EventSource(`${apiUrl}/scan/stream/${scanId}`);
    eventSourceRef.current = eventSource;

    eventSource.onmessage = (event) => {
      try {
        const data = JSON.parse(event.data);
        
        if (data.status === 'complete') {
          setStatus('complete');
          eventSource.close();
          // Fetch final results
          setTimeout(() => onComplete(scanId), 500);
        } else if (data.status === 'error') {
          setStatus('error');
          eventSource.close();
          onError(data.message);
        } else {
          // Add message to list
          setMessages(prev => [...prev, {
            text: data.message,
            status: data.status || 'info',
            timestamp: Date.now()
          }]);
          
          // Update progress if provided
          if (data.progress) {
            setProgress(data.progress);
          }
        }
      } catch (e) {
        console.error('Error parsing SSE data:', e);
      }
    };

    eventSource.onerror = (error) => {
      console.error('SSE Error:', error);
      eventSource.close();
      setStatus('error');
      onError('Connection lost');
    };

    return () => {
      if (eventSourceRef.current) {
        eventSourceRef.current.close();
      }
    };
  }, [scanId, apiUrl]);

  useEffect(() => {
    // Auto-scroll to bottom
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages]);

  const getStatusIcon = (msgStatus) => {
    switch(msgStatus) {
      case 'success':
        return <FiCheckCircle className="icon-success" />;
      case 'error':
        return <FiAlertCircle className="icon-error" />;
      case 'warning':
        return <FiAlertCircle className="icon-warning" />;
      default:
        return <FiLoader className="icon-loading spin" />;
    }
  };

  return (
    <div className="live-scan-progress">
      {/* Animated Header */}
      <div className="scan-header-animation">
        <div className="pulse-circle">
          <div className="pulse-ring"></div>
          <div className="pulse-ring-delay"></div>
          <FiLoader className="pulse-icon spin" />
        </div>
        <h3>Analyzing Your Project...</h3>
        <p>Please wait while we scan for security vulnerabilities</p>
      </div>

      {/* Progress Bar */}
      <div className="progress-container">
        <div className="progress-bar">
          <div 
            className="progress-fill"
            style={{ width: `${progress}%` }}
          >
            <span className="progress-text">{progress}%</span>
          </div>
        </div>
      </div>

      {/* Live Messages Terminal */}
      <div className="messages-terminal">
        <div className="terminal-header">
          <span className="terminal-dot red"></span>
          <span className="terminal-dot yellow"></span>
          <span className="terminal-dot green"></span>
          <span className="terminal-title">Scan Progress</span>
        </div>
        
        <div className="terminal-body">
          {messages.map((msg, index) => (
            <div key={index} className={`terminal-line ${msg.status}`}>
              {getStatusIcon(msg.status)}
              <span className="message-text">{msg.text}</span>
            </div>
          ))}
          <div ref={messagesEndRef} />
          
          {status === 'running' && (
            <div className="terminal-cursor">
              <span className="cursor-blink">_</span>
            </div>
          )}
        </div>
      </div>

      {/* Floating Particles Animation */}
      <div className="particles">
        {[...Array(20)].map((_, i) => (
          <div key={i} className="particle" style={{
            left: `${Math.random() * 100}%`,
            animationDelay: `${Math.random() * 3}s`,
            animationDuration: `${3 + Math.random() * 2}s`
          }}></div>
        ))}
      </div>
    </div>
  );
};

export default LiveScanProgress;
