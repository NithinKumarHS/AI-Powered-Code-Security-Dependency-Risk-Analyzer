import React from 'react';
import { Link, useLocation } from 'react-router-dom';
import { FiShield, FiHome, FiActivity, FiFileText } from 'react-icons/fi';
import './Header.css';

const Header = () => {
  const location = useLocation();

  const navItems = [
    { path: '/', label: 'Dashboard', icon: <FiHome /> },
    { path: '/scan', label: 'Scan', icon: <FiActivity /> },
    { path: '/results', label: 'Results', icon: <FiFileText /> }
  ];

  return (
    <header className="header">
      <div className="container">
        <div className="header-content">
          <Link to="/" className="logo">
            <FiShield className="logo-icon" />
            <span className="logo-text">AI Powered Code Security & Risk Dependency Analyzer</span>
          </Link>

          <nav className="nav">
            {navItems.map((item) => (
              <Link
                key={item.path}
                to={item.path}
                className={`nav-item ${location.pathname === item.path ? 'active' : ''}`}
              >
                {item.icon}
                <span>{item.label}</span>
              </Link>
            ))}
          </nav>
        </div>
      </div>
    </header>
  );
};

export default Header;
