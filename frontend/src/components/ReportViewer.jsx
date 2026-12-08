import React from 'react';
import { marked } from 'marked';
import { FileText, Download } from 'lucide-react';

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

  // Convert raw Markdown string into HTML
  const htmlContent = marked.parse(cleanMarkdown(markdown));

  const handleDownloadPDF = () => {
    const printWindow = window.open('', '_blank', 'width=900,height=800');
    if (!printWindow) {
      alert('Please allow popups for this site to generate the PDF.');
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
              border-bottom: 2px solid #0284c7;
              padding-bottom: 8px;
              margin-top: 0;
              margin-bottom: 16px;
            }
            h2 {
              font-size: 16px;
              color: #0c4a6e;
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
              border-left: 4px solid #0284c7;
              background-color: #f0f9ff;
              margin: 12px 0;
              padding: 8px 16px;
              color: #075985;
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
            a { color: #0284c7; text-decoration: none; }
          </style>
        </head>
        <body>
          ${htmlContent}
        </body>
      </html>
    `);
    printWindow.document.close();
    printWindow.focus();

    setTimeout(() => {
      printWindow.print();
    }, 400);
  };

  return (
    <section className="surface-card bg-[#11161D] border border-[#242C37] rounded-md p-5">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#242C37] pb-4 mb-5">
        <div>
          <h2 className="text-base font-semibold text-[#F0F6FC] flex items-center gap-2">
            <FileText className="w-4 h-4 text-[#38BDF8]" aria-hidden="true" />
            <span>Executive Security Report</span>
          </h2>
          <p className="text-xs text-[#707D8F] mt-0.5">
            Formatted assessment summary ready for print or PDF export
          </p>
        </div>

        <button
          type="button"
          onClick={handleDownloadPDF}
          className="min-h-[36px] bg-[#0284C7] hover:bg-[#0369A1] active:bg-[#075985] text-white px-4 py-2 rounded font-semibold text-xs transition-colors flex items-center gap-2"
        >
          <Download className="w-3.5 h-3.5" aria-hidden="true" />
          <span>Export PDF</span>
        </button>
      </div>

      <div
        className="prose-report p-5 bg-[#0D1218] rounded border border-[#242C37] overflow-x-auto text-[#9AA7B8]"
        dangerouslySetInnerHTML={{ __html: htmlContent }}
      />

      <style>{`
        .prose-report h1 { font-size: 1.35rem; font-weight: 700; color: #f0f6fc; margin: 0.75rem 0 0.75rem; border-bottom: 1px solid #333e4d; padding-bottom: 0.5rem; }
        .prose-report h2 { font-size: 1.1rem; font-weight: 600; color: #e6edf3; margin: 1.25rem 0 0.5rem; border-bottom: 1px solid #242c37; padding-bottom: 0.35rem; }
        .prose-report h3 { font-size: 0.95rem; font-weight: 600; color: #e6edf3; margin: 1rem 0 0.35rem; }
        .prose-report p { margin: 0.5rem 0; line-height: 1.6; font-size: 0.875rem; color: #9aa7b8; }
        .prose-report strong { color: #f0f6fc; font-weight: 600; }
        .prose-report ul, .prose-report ol { margin: 0.5rem 0 0.75rem 1.25rem; padding: 0; font-size: 0.875rem; }
        .prose-report li { margin: 0.25rem 0; color: #9aa7b8; }
        .prose-report code { background-color: #161c24; color: #7dd3fc; padding: 0.125rem 0.375rem; border-radius: 0.25rem; font-size: 0.8rem; border: 1px solid #242c37; font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }
        .prose-report pre { background-color: #0b0f14; border: 1px solid #242c37; border-radius: 0.375rem; padding: 0.75rem; margin: 0.75rem 0; overflow-x: auto; font-size: 0.8rem; }
        .prose-report hr { border: none; border-top: 1px solid #242c37; margin: 1.25rem 0; }
        .prose-report table { width: 100%; border-collapse: collapse; margin: 1rem 0; font-size: 0.8125rem; font-variant-numeric: tabular-nums; }
        .prose-report th { background-color: #161c24; color: #f0f6fc; font-weight: 600; text-align: left; padding: 0.5rem 0.75rem; border: 1px solid #242c37; }
        .prose-report td { padding: 0.5rem 0.75rem; border: 1px solid #242c37; color: #9aa7b8; }
        .prose-report tr:nth-child(even) td { background-color: #11161d; }
        .prose-report a { color: #38bdf8; text-decoration: underline; }
      `}</style>
    </section>
  );
}
