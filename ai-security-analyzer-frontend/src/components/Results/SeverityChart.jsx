import React from 'react';
import { PieChart, Pie, Cell, ResponsiveContainer, Legend, Tooltip } from 'recharts';
import { SEVERITY_COLORS } from '../../utils/constants';
import './SeverityChart.css';

const SeverityChart = ({ vulnerabilities = [] }) => {
  const severityCounts = vulnerabilities.reduce((acc, vuln) => {
    const severity = vuln.severity?.toUpperCase() || 'UNKNOWN';
    acc[severity] = (acc[severity] || 0) + 1;
    return acc;
  }, {});

  const data = Object.entries(severityCounts).map(([name, value]) => ({
    name,
    value,
    color: SEVERITY_COLORS[name] || '#6b7280'
  }));

  return (
    <div className="severity-chart-container card">
      <h3>Vulnerabilities by Severity</h3>
      
      <ResponsiveContainer width="100%" height={300}>
        <PieChart>
          <Pie
            data={data}
            cx="50%"
            cy="50%"
            labelLine={false}
            label={({ name, percent }) => `${name} ${(percent * 100).toFixed(0)}%`}
            outerRadius={80}
            fill="#8884d8"
            dataKey="value"
          >
            {data.map((entry, index) => (
              <Cell key={`cell-${index}`} fill={entry.color} />
            ))}
          </Pie>
          <Tooltip 
            contentStyle={{
              background: 'var(--bg-secondary)',
              border: '1px solid var(--border-color)',
              borderRadius: 'var(--radius-md)',
              color: 'var(--text-primary)'
            }}
          />
          <Legend 
            verticalAlign="bottom" 
            height={36}
            wrapperStyle={{ color: 'var(--text-primary)' }}
          />
        </PieChart>
      </ResponsiveContainer>

      <div className="severity-summary">
        {data.map((item) => (
          <div key={item.name} className="severity-item">
            <div 
              className="severity-color" 
              style={{ background: item.color }}
            />
            <span className="severity-name">{item.name}</span>
            <span className="severity-count">{item.value}</span>
          </div>
        ))}
      </div>
    </div>
  );
};

export default SeverityChart;
