import React, { useState, useEffect } from 'react';
import TargetForm from './components/TargetForm';
import LivePipeline from './components/LivePipeline';
import FindingCard from './components/FindingCard';
import ReportViewer from './components/ReportViewer';
import { startScan, getScanStatus, API_BASE_URL } from './api/scanner';

export default function App() {
  const [scanId, setScanId] = useState(null);
  const [scanData, setScanData] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  const handleStartScan = async (url, token) => {
    try {
      setLoading(true);
      setError(null);
      setScanData(null);
      const res = await startScan(url, token);
      setScanId(res.scan_id);
    } catch (err) {
      setError(err.message);
      setLoading(false);
    }
  };

  useEffect(() => {
    if (!scanId) return;

    // Connect to Server-Sent Events (SSE) stream
    const eventSource = new EventSource(`${API_BASE_URL}/api/scan/stream/${scanId}`);

    eventSource.onmessage = async (event) => {
      try {
        const statusData = await getScanStatus(scanId);
        setScanData(statusData);

        if (statusData.status === 'completed' || statusData.status === 'failed') {
          eventSource.close();
          setLoading(false);
        }
      } catch (err) {
        console.error("Error updating scan status", err);
      }
    };

    eventSource.onerror = () => {
      eventSource.close();
      setLoading(false);
    };

    return () => {
      eventSource.close();
    };
  }, [scanId]);

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 font-sans p-6 md:p-12">
      <div className="max-w-4xl mx-auto">
        <header className="mb-10 text-center">
          <h1 className="text-3xl md:text-4xl font-extrabold text-white mb-2">AI Security Scanner Dashboard</h1>
          <p className="text-slate-400">Multi-Agent Security Configuration Auditor powered by LangGraph & Mistral AI</p>
        </header>

        {error && (
          <div className="bg-rose-500/20 border border-rose-500 text-rose-300 p-4 rounded-lg mb-6 text-sm">
            {error}
          </div>
        )}

        <TargetForm onStartScan={handleStartScan} isLoading={loading} />

        {scanData && (
          <>
            <LivePipeline currentStep={scanData.current_step} status={scanData.status} />

            {scanData.confirmed_findings && scanData.confirmed_findings.length > 0 && (
              <div className="bg-slate-800 p-6 rounded-xl border border-slate-700 shadow-lg mb-8">
                <h3 className="text-lg font-semibold text-white mb-4">Confirmed Security Findings</h3>
                {scanData.confirmed_findings.map((f, idx) => (
                  <FindingCard key={idx} finding={f} />
                ))}
              </div>
            )}

            {scanData.report_markdown && (
              <ReportViewer markdown={scanData.report_markdown} />
            )}
          </>
        )}
      </div>
    </div>
  );
}
