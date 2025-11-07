import React, { useState, useEffect } from'react';

// Flask API server URL
const API_URL = 'http://127.0.0.1:5000/api/scan';

function Dashboard() {
  const [report, setReport] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const fetchData = async () => {
    setLoading(true);
    setError(null);
    try {
      const response = await fetch(API_URL);
      if (!response.ok) {
        throw new Error(`HTTP error! status: ${response.status}`);
      }
      const data = await response.json();
      setReport(data);
    } catch (e) {
      setError("Failed to fetch scan data. Is the Python server running?");
      console.error("Fetch error:", e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchData(); // Initial scan when component mounts
  }, []);

  if (loading) return <div>Loading and running security scan...</div>;
  if (error) return <div style={{ color: 'red' }}>Error: {error}</div>;
  if (!report) return <div>No data available.</div>;

  return (
    <div style={{ padding: '20px' }}>
      <h2>Keylogger Detector Dashboard</h2>
      <p>Last Scanned: {new Date(report.timestamp).toLocaleString()}</p>
      <button onClick={fetchData} style={{ padding: '10px', backgroundColor: '#4CAF50', color: 'white', border: 'none', borderRadius: '5px', cursor: 'pointer' }}>
        Run New Scan
      </button>

      <div style={{ marginTop: '20px', padding: '15px', border: '1px solid #ccc', borderRadius: '5px' }}>
        <h2>System Status</h2>
        <h3 style={{ color: report.status === 'ALERT' ? 'red' : 'green' }}>
          {report.status} ({report.total_flags} flags)
        </h3>
      </div>
      
      {/* --- Flagged Processes --- */}
      <div style={{ marginTop: '30px' }}>
        <h2>Flagged Processes ({report.processes_flagged.length})</h2>
        {report.processes_flagged.length === 0 ? (
          <p>No suspicious processes detected.</p>
        ) : (
          <ul style={{ listStyleType: 'none', padding: 0 }}>
            {report.processes_flagged.map((proc, index) => (
              <li key={index} style={{ borderBottom: '1px dotted #eee', padding: '10px 0' }}>
                <strong>PID {proc.pid}</strong> ({proc.name}) - Risk: {proc.risk} - Path: {proc.path}
              </li>
            ))}
          </ul>
        )}
      </div>

      {/* --- Flagged Persistence Entries --- */}
      <div style={{ marginTop: '30px' }}>
        <h2>Flagged Startup Entries ({report.registry_flagged.length})</h2>
        {report.registry_flagged.length === 0 ? (
          <p>No suspicious startup entries detected.</p>
        ) : (
          <ul style={{ listStyleType: 'none', padding: 0 }}>
            {report.registry_flagged.map((reg, index) => (
              <li key={index} style={{ borderBottom: '1px dotted #eee', padding: '10px 0' }}>
                <strong>Key:</strong> {reg.key} - **Name:** {reg.name} - **Value:** {reg.value}
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}

export default Dashboard;