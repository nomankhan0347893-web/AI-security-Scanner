import React from 'react';

export default function FindingCard({ finding }) {
  const getSeverityStyle = (severity) => {
    switch (severity?.toLowerCase()) {
      case 'critical': return 'bg-purple-500/20 text-purple-400 border-purple-500/30';
      case 'high': return 'bg-rose-500/20 text-rose-400 border-rose-500/30';
      case 'medium': return 'bg-amber-500/20 text-amber-400 border-amber-500/30';
      case 'low': return 'bg-blue-500/20 text-blue-400 border-blue-500/30';
      default: return 'bg-slate-700 text-slate-300';
    }
  };

  return (
    <div className="bg-slate-900 border border-slate-700 rounded-lg p-5 mb-4 shadow">
      <div className="flex items-center justify-between mb-2">
        <h4 className="text-md font-bold text-white">[{finding.id}] {finding.title}</h4>
        <span className={`text-xs px-2.5 py-1 rounded-full font-bold border ${getSeverityStyle(finding.severity)}`}>
          {finding.severity} ({finding.cvss_score})
        </span>
      </div>

      <div className="text-xs font-mono text-slate-400 mb-3 bg-slate-950 p-2 rounded border border-slate-800">
        CVSS Vector: {finding.vector_string}
      </div>

      <p className="text-sm text-slate-300 mb-3">{finding.description}</p>
      
      <div className="bg-slate-800 p-3 rounded text-xs text-emerald-400 border border-slate-700">
        <strong className="block text-slate-200 mb-1">Recommended Remediation:</strong>
        {finding.remediation}
      </div>
    </div>
  );
}
