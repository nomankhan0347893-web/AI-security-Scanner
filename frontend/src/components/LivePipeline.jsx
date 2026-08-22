import React from 'react';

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
    const currentIndex = steps.findIndex(s => s.id === currentStep);
    const stepIndex = steps.findIndex(s => s.id === stepId);

    if (status === 'failed' && stepId === currentStep) return 'failed';
    if (stepIndex < currentIndex || status === 'completed') return 'completed';
    if (stepIndex === currentIndex) return 'in_progress';
    return 'pending';
  };

  return (
    <div className="bg-slate-800 p-6 rounded-xl border border-slate-700 shadow-lg mb-8">
      <h3 className="text-lg font-semibold text-white mb-4">Multi-Agent Workflow Progress</h3>
      
      <div className="space-y-3">
        {steps.map((step) => {
          const st = getStepStatus(step.id);
          return (
            <div key={step.id} className="flex items-center justify-between p-3 rounded-lg bg-slate-900 border border-slate-700">
              <span className="text-slate-200 font-medium">{step.name}</span>
              <span className={`text-xs px-3 py-1 rounded-full font-semibold ${
                st === 'completed' ? 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/30' :
                st === 'in_progress' ? 'bg-blue-500/20 text-blue-400 border border-blue-500/30 animate-pulse' :
                st === 'failed' ? 'bg-rose-500/20 text-rose-400 border border-rose-500/30' :
                'bg-slate-800 text-slate-500'
              }`}>
                {st === 'completed' ? '✓ Complete' : st === 'in_progress' ? '● Running...' : st === 'failed' ? '✕ Blocked' : 'Pending'}
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}
