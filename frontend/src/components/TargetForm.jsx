import React, { useState, useId } from 'react';
import { Crosshair, KeyRound, Play, Loader2 } from 'lucide-react';

const PRESET_TARGETS = [
  { label: 'httpbin.org', url: 'https://httpbin.org' },
  { label: 'ai-security-scanner-three.vercel.app', url: 'https://ai-security-scanner-three.vercel.app' },
  { label: 'testphp.vulnweb.com', url: 'http://testphp.vulnweb.com' },
  { label: '127.0.0.1:8000', url: 'http://127.0.0.1:8000' },
];

export default function TargetForm({ onStartScan, isLoading }) {
  const [url, setUrl] = useState('');
  const [token, setToken] = useState('');
  const urlId = useId();
  const urlHintId = useId();
  const tokenId = useId();

  const handleSubmit = (e) => {
    e.preventDefault();
    if (!url.trim()) return;
    onStartScan(url.trim(), token.trim());
  };

  return (
    <form
      onSubmit={handleSubmit}
      className="surface-card bg-[#11161D] border border-[#242C37] rounded-md p-5"
    >
      <div className="flex items-center justify-between pb-3 mb-4 border-b border-[#242C37]">
        <h2 className="text-sm font-semibold text-[#F0F6FC] uppercase tracking-wider flex items-center gap-2">
          <Crosshair className="w-4 h-4 text-[#38BDF8]" aria-hidden="true" />
          <span>Target Scope</span>
        </h2>
        <span className="text-[11px] font-mono text-[#707D8F]">HTTPS / HTTP</span>
      </div>

      <div className="mb-4">
        <label htmlFor={urlId} className="block text-xs font-medium text-[#E6EDF3] mb-1.5">
          Target URL
        </label>
        <p id={urlHintId} className="text-[11px] text-[#707D8F] mb-2">
          Localhost, 127.0.0.1, and sandbox targets auto-pass ownership checks.
        </p>
        <input
          id={urlId}
          type="url"
          required
          aria-describedby={urlHintId}
          placeholder="https://example.com"
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          className="w-full px-3 py-2 bg-[#0D1218] border border-[#333E4D] rounded text-sm text-[#F0F6FC] placeholder-[#707D8F] focus:outline-none focus:border-[#0EA5E9] transition-colors"
        />

        <div className="mt-2.5 flex flex-wrap items-center gap-1.5">
          <span className="text-[11px] text-[#707D8F] mr-1">Test targets:</span>
          {PRESET_TARGETS.map((preset) => (
            <button
              key={preset.url}
              type="button"
              onClick={() => setUrl(preset.url)}
              className="px-2 py-1 min-h-[24px] text-[11px] font-mono rounded bg-[#161C24] hover:bg-[#1E2631] text-[#9AA7B8] hover:text-[#E6EDF3] border border-[#242C37] transition-colors"
            >
              {preset.label}
            </button>
          ))}
        </div>
      </div>

      <div className="mb-5">
        <label htmlFor={tokenId} className="block text-xs font-medium text-[#E6EDF3] mb-1.5 flex items-center gap-1.5">
          <KeyRound className="w-3.5 h-3.5 text-[#707D8F]" aria-hidden="true" />
          <span>Verification Token (Optional)</span>
        </label>
        <input
          id={tokenId}
          type="text"
          placeholder="ai-security-token=12345"
          value={token}
          onChange={(e) => setToken(e.target.value)}
          className="w-full px-3 py-2 bg-[#0D1218] border border-[#333E4D] rounded text-sm font-mono text-[#F0F6FC] placeholder-[#707D8F] focus:outline-none focus:border-[#0EA5E9] transition-colors"
        />
      </div>

      <button
        type="submit"
        disabled={isLoading}
        className="w-full min-h-[40px] px-4 py-2 bg-[#0284C7] hover:bg-[#0369A1] active:bg-[#075985] text-white font-semibold text-sm rounded transition-colors disabled:opacity-50 disabled:cursor-not-allowed flex items-center justify-center gap-2"
      >
        {isLoading ? (
          <>
            <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
            <span>Running Assessment...</span>
          </>
        ) : (
          <>
            <Play className="w-4 h-4" aria-hidden="true" />
            <span>Start Assessment</span>
          </>
        )}
      </button>
    </form>
  );
}
