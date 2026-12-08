import React from 'react';
import { ShieldAlert, Wrench } from 'lucide-react';

export default function FindingCard({ finding }) {
  const getSeverityTheme = (severity) => {
    switch (severity?.toLowerCase()) {
      case 'critical':
        return {
          badge: 'bg-[#2A1215] text-[#FCA5A5] border-[#EF4444]/50',
          borderAccent: 'border-l-[#EF4444]',
        };
      case 'high':
        return {
          badge: 'bg-[#2B170A] text-[#FDBA74] border-[#F97316]/50',
          borderAccent: 'border-l-[#F97316]',
        };
      case 'medium':
        return {
          badge: 'bg-[#261D09] text-[#FCD34D] border-[#F59E0B]/50',
          borderAccent: 'border-l-[#F59E0B]',
        };
      case 'low':
        return {
          badge: 'bg-[#0C1F2E] text-[#7DD3FC] border-[#0EA5E9]/50',
          borderAccent: 'border-l-[#0EA5E9]',
        };
      default:
        return {
          badge: 'bg-[#161C24] text-[#9AA7B8] border-[#333E4D]',
          borderAccent: 'border-l-[#707D8F]',
        };
    }
  };

  const theme = getSeverityTheme(finding.severity);

  return (
    <article
      className={`bg-[#0D1218] border border-[#242C37] border-l-4 ${theme.borderAccent} rounded-md p-4`}
    >
      <div className="flex flex-wrap items-start justify-between gap-3 mb-2.5">
        <div className="flex items-start gap-2 min-w-0">
          <ShieldAlert className="w-4 h-4 text-[#9AA7B8] shrink-0 mt-0.5" aria-hidden="true" />
          <h3 className="text-sm font-semibold text-[#F0F6FC] leading-snug">
            <span className="font-mono text-xs text-[#707D8F] mr-1.5">[{finding.id}]</span>
            {finding.title}
          </h3>
        </div>

        <span
          className={`inline-flex items-center gap-1.5 text-[11px] px-2.5 py-0.5 rounded font-semibold uppercase tracking-wide border tabular-nums shrink-0 ${theme.badge}`}
        >
          <span>{finding.severity}</span>
          <span aria-hidden="true">·</span>
          <span>CVSS {finding.cvss_score}</span>
        </span>
      </div>

      <div className="text-xs font-mono text-[#9AA7B8] mb-3 bg-[#11161D] px-3 py-1.5 rounded border border-[#242C37] break-all">
        <span className="text-[#707D8F] select-none mr-2">VECTOR</span>
        {finding.vector_string}
      </div>

      <p className="text-sm text-[#9AA7B8] leading-relaxed mb-3">{finding.description}</p>

      <div className="bg-[#0B1914] border border-[#10B981]/25 rounded px-3.5 py-2.5 text-xs">
        <div className="flex items-center gap-1.5 font-semibold text-[#6EE7B7] mb-1">
          <Wrench className="w-3.5 h-3.5" aria-hidden="true" />
          <span>Recommended Remediation</span>
        </div>
        <p className="text-[#A7F3D0]/90 leading-relaxed">{finding.remediation}</p>
      </div>
    </article>
  );
}
