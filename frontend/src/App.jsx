import React, { useState, useEffect, useMemo } from 'react';
import { ShieldCheck, AlertOctagon, Activity, CheckCircle2, XCircle, Clock } from 'lucide-react';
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

    eventSource.onmessage = async () => {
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

  const severityCounts = useMemo(() => {
    const counts = { critical: 0, high: 0, medium: 0, low: 0 };
    if (!scanData?.confirmed_findings) return counts;
    for (const f of scanData.confirmed_findings) {
      const sev = f.severity?.toLowerCase();
      if (sev in counts) counts[sev] += 1;
    }
    return counts;
  }, [scanData]);

  const renderHeaderStatus = () => {
    if (loading || (scanData && scanData.status === 'running')) {
      return (
        <span className="inline-flex items-center gap-2 px-2.5 py-1 rounded text-xs font-medium bg-[#0EA5E9]/10 text-[#38BDF8] border border-[#0EA5E9]/30">
          <Activity className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
          <span>Assessment Running</span>
        </span>
      );
    }
    if (scanData?.status === 'completed') {
      return (
        <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded text-xs font-medium bg-[#10B981]/10 text-[#34D399] border border-[#10B981]/30">
          <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
          <span>Assessment Complete</span>
        </span>
      );
    }
    if (scanData?.status === 'failed') {
      return (
        <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded text-xs font-medium bg-[#EF4444]/10 text-[#F87171] border border-[#EF4444]/30">
          <XCircle className="w-3.5 h-3.5" aria-hidden="true" />
          <span>Assessment Halted</span>
        </span>
      );
    }
    return (
      <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded text-xs font-medium bg-[#161C24] text-[#9AA7B8] border border-[#242C37]">
        <Clock className="w-3.5 h-3.5" aria-hidden="true" />
        <span>Engine Ready</span>
      </span>
    );
  };

  return (
    <div className="min-h-screen bg-[#0B0F14] text-[#E6EDF3]">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-3 focus:left-3 focus:z-50 focus:px-3 focus:py-2 focus:rounded focus:bg-[#161C24] focus:text-[#E6EDF3] focus:border focus:border-[#38BDF8]"
      >
        Skip to main content
      </a>

      <header className="border-b border-[#242C37] bg-[#11161D]/95 backdrop-blur sticky top-0 z-30">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-14 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <div className="w-8 h-8 rounded bg-[#0EA5E9]/10 border border-[#0EA5E9]/30 flex items-center justify-center shrink-0">
              <ShieldCheck className="w-4 h-4 text-[#38BDF8]" aria-hidden="true" />
            </div>
            <div className="min-w-0">
              <h1 className="text-sm font-semibold tracking-tight text-[#F0F6FC] truncate">
                SecAudit Console
              </h1>
              <p className="text-[11px] text-[#707D8F] truncate hidden sm:block">
                Automated Security Configuration &amp; Vulnerability Auditor
              </p>
            </div>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            {scanId && (
              <span className="hidden md:inline-block text-[11px] font-mono text-[#707D8F] bg-[#0D1218] px-2 py-1 rounded border border-[#242C37] tabular-nums">
                ID: {scanId.slice(0, 8)}
              </span>
            )}
            {renderHeaderStatus()}
          </div>
        </div>
      </header>

      <main id="main-content" tabIndex={-1} className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-6">
        {error && (
          <div
            role="alert"
            className="mb-6 flex items-start gap-3 bg-[#2A1215] border border-[#EF4444]/40 text-[#FCA5A5] px-4 py-3 rounded-md text-sm"
          >
            <AlertOctagon className="w-4 h-4 text-[#F87171] shrink-0 mt-0.5" aria-hidden="true" />
            <div>
              <span className="font-semibold text-[#FECACA]">Scan Request Failed: </span>
              <span>{error}</span>
            </div>
          </div>
        )}

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          {/* Left Rail: Target Configuration & Live Execution Pipeline */}
          <div className="lg:col-span-4 space-y-6">
            <TargetForm onStartScan={handleStartScan} isLoading={loading} />
            {scanData && (
              <LivePipeline currentStep={scanData.current_step} status={scanData.status} />
            )}
          </div>

          {/* Right Workspace: Findings, Severity Breakdown & Executive Report */}
          <div className="lg:col-span-8 space-y-6">
            {!scanData && !loading && (
              <section className="surface-card bg-[#11161D] border border-[#242C37] rounded-md p-6">
                <h2 className="text-sm font-semibold text-[#F0F6FC] uppercase tracking-wider mb-2">
                  Assessment Workspace
                </h2>
                <p className="text-sm text-[#9AA7B8] leading-relaxed mb-5">
                  Configure a target URL in the control panel to run an authorized security configuration audit. Findings are triaged with CVSS v3.1 scoring and compiled into an exportable report.
                </p>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
                  <div className="bg-[#0D1218] border border-[#242C37] rounded p-3">
                    <div className="font-semibold text-[#E6EDF3] mb-1">1. Ownership Gate</div>
                    <div className="text-[#707D8F]">DNS TXT or HTTP token verification before active checks.</div>
                  </div>
                  <div className="bg-[#0D1218] border border-[#242C37] rounded p-3">
                    <div className="font-semibold text-[#E6EDF3] mb-1">2. Recon &amp; Nuclei</div>
                    <div className="text-[#707D8F]">Header, TLS, and baseline template vulnerability checks.</div>
                  </div>
                  <div className="bg-[#0D1218] border border-[#242C37] rounded p-3">
                    <div className="font-semibold text-[#E6EDF3] mb-1">3. CVSS v3.1 Triage</div>
                    <div className="text-[#707D8F]">Deduplicated severity scoring and PDF-ready reporting.</div>
                  </div>
                </div>
              </section>
            )}

            {scanData?.errors && scanData.errors.length > 0 && (
              <div
                role="alert"
                className="bg-[#2A1215] border border-[#EF4444]/40 text-[#FCA5A5] px-4 py-3 rounded-md text-sm space-y-1"
              >
                <div className="flex items-center gap-2 font-semibold text-[#FECACA]">
                  <AlertOctagon className="w-4 h-4 text-[#F87171]" aria-hidden="true" />
                  <span>Pipeline Warnings / Errors</span>
                </div>
                <ul className="list-disc list-inside text-xs text-[#FCA5A5] space-y-0.5 pl-1">
                  {scanData.errors.map((errMsg, idx) => (
                    <li key={idx}>{errMsg}</li>
                  ))}
                </ul>
              </div>
            )}

            {scanData?.confirmed_findings && scanData.confirmed_findings.length > 0 && (
              <section className="surface-card bg-[#11161D] border border-[#242C37] rounded-md p-5">
                <div className="flex flex-wrap items-center justify-between gap-3 pb-4 mb-4 border-b border-[#242C37]">
                  <div>
                    <h2 className="text-base font-semibold text-[#F0F6FC]">
                      Confirmed Security Findings
                    </h2>
                    <p className="text-xs text-[#707D8F] mt-0.5">
                      Triaged against evidence with FIRST.org CVSS v3.1 base scores
                    </p>
                  </div>

                  <div className="flex items-center gap-2 text-xs font-medium tabular-nums">
                    <span className="px-2 py-1 rounded bg-[#2A1215] text-[#F87171] border border-[#EF4444]/30">
                      Critical: {severityCounts.critical}
                    </span>
                    <span className="px-2 py-1 rounded bg-[#2B170A] text-[#FB923C] border border-[#F97316]/30">
                      High: {severityCounts.high}
                    </span>
                    <span className="px-2 py-1 rounded bg-[#261D09] text-[#FBBF24] border border-[#F59E0B]/30">
                      Medium: {severityCounts.medium}
                    </span>
                    <span className="px-2 py-1 rounded bg-[#0C1F2E] text-[#38BDF8] border border-[#0EA5E9]/30">
                      Low: {severityCounts.low}
                    </span>
                  </div>
                </div>

                <div className="space-y-3">
                  {scanData.confirmed_findings.map((f, idx) => (
                    <FindingCard key={f.id || idx} finding={f} />
                  ))}
                </div>
              </section>
            )}

            {scanData?.report_markdown && (
              <ReportViewer markdown={scanData.report_markdown} />
            )}
          </div>
        </div>
      </main>
    </div>
  );
}
