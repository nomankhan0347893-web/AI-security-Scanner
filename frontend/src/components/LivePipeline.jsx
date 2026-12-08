import React from 'react';
import { CheckCircle2, Loader2, XCircle, Circle, GitBranch } from 'lucide-react';

const steps = [
  { id: 'authorization', name: 'Authorization Check' },
  { id: 'orchestrator', name: 'Orchestrator Planning' },
  { id: 'reconnaissance', name: 'Reconnaissance' },
  { id: 'vulnerability_scanning', name: 'Vulnerability Scanning' },
  { id: 'triage', name: 'Analysis & Triage' },
  { id: 'reporting', name: 'Reporting' },
];

export default function LivePipeline({ currentStep, status }) {
  const getStepStatus = (stepId) => {
    const currentIndex = steps.findIndex((s) => s.id === currentStep);
    const stepIndex = steps.findIndex((s) => s.id === stepId);

    if (status === 'failed' && stepId === currentStep) return 'failed';
    if (stepIndex < currentIndex || status === 'completed') return 'completed';
    if (stepIndex === currentIndex) return 'in_progress';
    return 'pending';
  };

  const renderBadge = (st) => {
    switch (st) {
      case 'completed':
        return (
          <span className="inline-flex items-center gap-1.5 text-[11px] px-2 py-0.5 rounded font-medium bg-[#10B981]/10 text-[#34D399] border border-[#10B981]/30">
            <CheckCircle2 className="w-3 h-3" aria-hidden="true" />
            <span>Complete</span>
          </span>
        );
      case 'in_progress':
        return (
          <span className="inline-flex items-center gap-1.5 text-[11px] px-2 py-0.5 rounded font-medium bg-[#0EA5E9]/10 text-[#38BDF8] border border-[#0EA5E9]/30">
            <Loader2 className="w-3 h-3 animate-spin" aria-hidden="true" />
            <span>Running</span>
          </span>
        );
      case 'failed':
        return (
          <span className="inline-flex items-center gap-1.5 text-[11px] px-2 py-0.5 rounded font-medium bg-[#EF4444]/10 text-[#F87171] border border-[#EF4444]/30">
            <XCircle className="w-3 h-3" aria-hidden="true" />
            <span>Blocked</span>
          </span>
        );
      default:
        return (
          <span className="inline-flex items-center gap-1.5 text-[11px] px-2 py-0.5 rounded font-medium bg-[#161C24] text-[#707D8F] border border-[#242C37]">
            <Circle className="w-3 h-3" aria-hidden="true" />
            <span>Pending</span>
          </span>
        );
    }
  };

  return (
    <section className="surface-card bg-[#11161D] border border-[#242C37] rounded-md p-5">
      <div className="flex items-center justify-between pb-3 mb-4 border-b border-[#242C37]">
        <h2 className="text-sm font-semibold text-[#F0F6FC] uppercase tracking-wider flex items-center gap-2">
          <GitBranch className="w-4 h-4 text-[#38BDF8]" aria-hidden="true" />
          <span>Execution Pipeline</span>
        </h2>
        <span className="text-[11px] font-mono text-[#707D8F] tabular-nums">
          {steps.length} stages
        </span>
      </div>

      <ol className="space-y-2">
        {steps.map((step, idx) => {
          const st = getStepStatus(step.id);
          return (
            <li
              key={step.id}
              className={`flex items-center justify-between gap-3 px-3 py-2.5 rounded border text-sm transition-colors ${
                st === 'in_progress'
                  ? 'bg-[#0C1F2E]/50 border-[#0EA5E9]/40'
                  : st === 'failed'
                  ? 'bg-[#2A1215]/50 border-[#EF4444]/40'
                  : 'bg-[#0D1218] border-[#242C37]'
              }`}
            >
              <div className="flex items-center gap-2.5 min-w-0">
                <span className="text-[11px] font-mono text-[#707D8F] tabular-nums">
                  {String(idx + 1).padStart(2, '0')}
                </span>
                <span className="text-xs font-medium text-[#E6EDF3] truncate">
                  {step.name}
                </span>
              </div>
              <div className="shrink-0">{renderBadge(st)}</div>
            </li>
          );
        })}
      </ol>
    </section>
  );
}
