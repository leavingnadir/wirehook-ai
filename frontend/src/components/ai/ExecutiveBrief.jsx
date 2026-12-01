// eslint-disable-next-line no-unused-vars
import React from "react";
import { Download, Printer, Sparkles } from "lucide-react";
import RemediationActions from "./RemediationActions";

export default function ExecutiveBrief({ synthesis, pcapData, phishingData, onGenerate, loading }) {
  const handleDownloadJson = () => {
    const bundle = { generated_at: new Date().toISOString(), synthesis, pcapData, phishingData };
    const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `wirehook-case-report-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  if (!synthesis) {
    return (
      <div className="bg-white p-8 rounded-lg border border-slate-200 text-center space-y-3">
        <p className="text-sm font-semibold text-slate-900">No Executive Brief Generated Yet</p>
        <p className="text-xs text-slate-500">Analyze a PCAP capture and/or Phishing email first, then click Synthesize.</p>
        <button
          onClick={onGenerate}
          disabled={(!pcapData && !phishingData) || loading}
          className="inline-flex items-center gap-1.5 text-xs font-semibold text-white bg-indigo-600 hover:bg-indigo-700 disabled:bg-slate-300 px-4 py-2 rounded-md"
        >
          <Sparkles className="w-3.5 h-3.5" />
          {loading ? "Synthesizing..." : "Generate Unified SOC Brief"}
        </button>
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3 bg-white p-4 rounded-lg border border-slate-200 no-print">
        <div>
          <h3 className="text-sm font-bold text-slate-900">SOC Incident Executive Brief</h3>
          <p className="text-xs text-slate-500">{synthesis.correlation?.correlation_summary}</p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={handleDownloadJson}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 px-3 py-2 rounded-md border border-slate-200"
          >
            <Download className="w-3.5 h-3.5" />
            Download Raw JSON Report
          </button>
          <button
            onClick={() => window.print()}
            className="inline-flex items-center gap-1.5 text-xs font-semibold text-white bg-indigo-600 hover:bg-indigo-700 px-3 py-2 rounded-md"
          >
            <Printer className="w-3.5 h-3.5" />
            Print / Export PDF
          </button>
        </div>
      </div>

      <div className="bg-white p-6 rounded-lg border border-slate-200 shadow-sm">
        <div className="prose prose-sm max-w-none text-xs sm:text-sm text-slate-800 whitespace-pre-line leading-relaxed">
          {synthesis.executive_brief_markdown}
        </div>
      </div>

      <RemediationActions firewallRules={synthesis.firewall_remediation} />
    </div>
  );
}