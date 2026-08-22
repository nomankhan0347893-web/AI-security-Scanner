import React, { useState } from 'react';

export default function TargetForm({ onStartScan, isLoading }) {
  const [url, setUrl] = useState('');
  const [token, setToken] = useState('');

  const handleSubmit = (e) => {
    e.preventDefault();
    if (!url) return;
    onStartScan(url, token);
  };

  return (
    <form onSubmit={handleSubmit} className="bg-slate-800 p-6 rounded-xl border border-slate-700 shadow-lg mb-8">
      <h2 className="text-xl font-bold text-white mb-4">Target Website Analysis</h2>
      
      <div className="mb-4">
        <label className="block text-sm font-medium text-slate-300 mb-1">Target Website URL</label>
        <input
          type="url"
          required
          placeholder="https://example.com or http://localhost:8000"
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          className="w-full px-4 py-2 bg-slate-900 border border-slate-700 rounded-lg text-white placeholder-slate-500 focus:outline-none focus:border-blue-500"
        />
        <p className="text-xs text-slate-400 mt-1">Local targets (localhost / 127.0.0.1) auto-pass authorization.</p>
      </div>

      <div className="mb-6">
        <label className="block text-sm font-medium text-slate-300 mb-1">Authorization Token (Optional for DNS TXT / File verify)</label>
        <input
          type="text"
          placeholder="ai-security-token=12345"
          value={token}
          onChange={(e) => setToken(e.target.value)}
          className="w-full px-4 py-2 bg-slate-900 border border-slate-700 rounded-lg text-white placeholder-slate-500 focus:outline-none focus:border-blue-500"
        />
      </div>

      <button
        type="submit"
        disabled={isLoading}
        className="w-full py-3 bg-blue-600 hover:bg-blue-700 text-white font-semibold rounded-lg shadow transition disabled:opacity-50"
      >
        {isLoading ? 'Initializing Agents...' : 'Start Assessment'}
      </button>
    </form>
  );
}
