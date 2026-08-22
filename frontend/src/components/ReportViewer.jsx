import React from 'react';
import { marked } from 'marked';

export default function ReportViewer({ markdown }) {
  if (!markdown) return null;

  // Helper to remove enclosing ```markdown or ``` code fences if the LLM outputted them
  const cleanMarkdown = (raw) => {
    if (!raw) return '';
    let text = raw.trim();
    if (text.startsWith('```')) {
      const lines = text.split('\n');
      if (lines[0].startsWith('```')) {
        lines.shift();
      }
      if (lines.length > 0 && lines[lines.length - 1].trim().startsWith('```')) {
        lines.pop();
      }
      text = lines.join('\n').trim();
    }
    return text;
  };

  // Convert raw Markdown string into pure, clean HTML elements
  const htmlContent = marked.parse(cleanMarkdown(markdown));

  const handleDownloadPDF = () => {
    // Open a dedicated print window with standard desktop dimensions so the browser prints the report itself
    const printWindow = window.open('', '_blank', 'width=900,height=800');
    if (!printWindow) {
      alert("Please allow popups for this site to generate the PDF.");
      return;
    }

    printWindow.document.open();
    printWindow.document.write(`
      <!DOCTYPE html>
      <html>
        <head>
          <meta charset="utf-8">
          <title>Security Assessment Report</title>
          <style>
            @page {
              margin: 15mm 15mm 15mm 15mm;
              size: A4 portrait;
            }
            body {
              font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
              color: #1e293b;
              background-color: #ffffff;
              margin: 0;
              padding: 20px;
              font-size: 13px;
              line-height: 1.6;
            }
            h1 {
              font-size: 22px;
              color: #0f172a;
              font-weight: 700;
              border-bottom: 2.5px solid #2563eb;
              padding-bottom: 8px;
              margin-top: 0;
              margin-bottom: 16px;
            }
            h2 {
              font-size: 16px;
              color: #1e3a8a;
              font-weight: 700;
              border-bottom: 1px solid #cbd5e1;
              padding-bottom: 6px;
              margin-top: 22px;
              margin-bottom: 12px;
              page-break-after: avoid;
            }
            h3 {
              font-size: 14px;
              color: #0f172a;
              font-weight: 600;
              margin-top: 16px;
              margin-bottom: 6px;
              page-break-after: avoid;
            }
            p { margin: 6px 0; color: #334155; }
            strong { font-weight: 600; color: #0f172a; }
            ul, ol { margin: 6px 0 10px 22px; padding: 0; }
            li { margin: 3px 0; color: #334155; }
            code {
              background-color: #f1f5f9;
              padding: 2px 6px;
              border-radius: 4px;
              font-family: Consolas, "Courier New", monospace;
              font-size: 11.5px;
              border: 1px solid #e2e8f0;
              color: #0f172a;
            }
            pre {
              background-color: #f8fafc;
              border: 1px solid #e2e8f0;
              border-radius: 6px;
              padding: 12px;
              font-family: Consolas, "Courier New", monospace;
              font-size: 11px;
              white-space: pre-wrap;
              word-break: break-all;
              margin: 10px 0;
            }
            blockquote {
              border-left: 4px solid #3b82f6;
              background-color: #eff6ff;
              margin: 12px 0;
              padding: 8px 16px;
              color: #1e40af;
              border-radius: 0 6px 6px 0;
            }
            hr { border: none; border-top: 1px solid #e2e8f0; margin: 18px 0; }
            table {
              width: 100%;
              border-collapse: collapse;
              margin: 14px 0;
              font-size: 11.5px;
              page-break-inside: avoid;
            }
            th {
              background-color: #f1f5f9;
              color: #0f172a;
              font-weight: 600;
              text-align: left;
              padding: 8px 10px;
              border: 1px solid #cbd5e1;
            }
            td {
              padding: 7px 10px;
              border: 1px solid #e2e8f0;
              color: #334155;
            }
            tr:nth-child(even) td { background-color: #f8fafc; }
            a { color: #2563eb; text-decoration: none; }
          </style>
        </head>
        <body>
          ${htmlContent}
        </body>
      </html>
    `);
    printWindow.document.close();
    printWindow.focus();

    // Trigger the print / save-as-pdf dialog
    setTimeout(() => {
      printWindow.print();
    }, 400);
  };

  return (
    <div className="bg-slate-800 p-6 rounded-xl border border-slate-700 shadow-lg mt-8 text-slate-200">
      <div className="flex justify-between items-center border-b border-slate-700 pb-3 mb-5">
        <h3 className="text-xl font-bold text-white flex items-center gap-2">
          <svg className="w-5 h-5 text-indigo-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z" />
          </svg>
          Final Security Assessment Report
        </h3>
        <button
          onClick={handleDownloadPDF}
          className="bg-indigo-600 hover:bg-indigo-700 active:bg-indigo-800 text-white px-5 py-2.5 rounded-lg font-semibold text-sm transition-all shadow-md flex items-center gap-2"
        >
          <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M12 10v6m0 0l-3-3m3 3l3-3m2 8H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z" />
          </svg>
          Save as PDF
        </button>
      </div>

      {/* Styled on-screen HTML report */}
      <div
        className="prose-report p-6 bg-slate-900 rounded-lg border border-slate-700/60 overflow-x-auto text-slate-300"
        dangerouslySetInnerHTML={{ __html: htmlContent }}
      />

      <style>{`
        .prose-report h1 { font-size: 1.5rem; font-weight: 700; color: #ffffff; margin: 1.2rem 0 0.8rem; border-bottom: 2px solid #3b82f6; padding-bottom: 0.4rem; }
        .prose-report h2 { font-size: 1.25rem; font-weight: 600; color: #93c5fd; margin: 1.2rem 0 0.6rem; border-bottom: 1px solid #334155; padding-bottom: 0.3rem; }
        .prose-report h3 { font-size: 1.05rem; font-weight: 600; color: #e2e8f0; margin: 1rem 0 0.4rem; }
        .prose-report p { margin: 0.5rem 0; line-height: 1.6; color: #cbd5e1; }
        .prose-report strong { color: #f8fafc; font-weight: 600; }
        .prose-report ul, .prose-report ol { margin: 0.5rem 0 0.8rem 1.5rem; padding: 0; }
        .prose-report li { margin: 0.25rem 0; color: #cbd5e1; }
        .prose-report code { background-color: #1e293b; color: #38bdf8; padding: 0.15rem 0.4rem; border-radius: 0.25rem; font-size: 0.875rem; border: 1px solid #334155; font-family: monospace; }
        .prose-report pre { background-color: #0f172a; border: 1px solid #334155; border-radius: 0.375rem; padding: 0.75rem; margin: 0.75rem 0; overflow-x: auto; font-size: 0.85rem; }
        .prose-report hr { border: none; border-top: 1px solid #334155; margin: 1.25rem 0; }
        .prose-report table { width: 100%; border-collapse: collapse; margin: 1rem 0; font-size: 0.9rem; }
        .prose-report th { background-color: #1e293b; color: #f8fafc; font-weight: 600; text-align: left; padding: 0.6rem 0.75rem; border: 1px solid #334155; }
        .prose-report td { padding: 0.5rem 0.75rem; border: 1px solid #334155; color: #cbd5e1; }
        .prose-report tr:nth-child(even) td { background-color: #0f172a; }
        .prose-report a { color: #60a5fa; text-decoration: underline; }
      `}</style>
    </div>
  );
}
