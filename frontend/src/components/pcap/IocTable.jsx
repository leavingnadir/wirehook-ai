// eslint-disable-next-line no-unused-vars
import React, { useState } from "react";
import { Copy, Check } from "lucide-react";

function copyTextFallback(text) {
  if (navigator.clipboard && window.isSecureContext) {
    navigator.clipboard.writeText(text);
    return;
  }
  const textarea = document.createElement("textarea");
  textarea.value = text;
  textarea.style.position = "fixed";
  textarea.style.opacity = "0";
  document.body.appendChild(textarea);
  textarea.select();
  document.execCommand("copy");
  document.body.removeChild(textarea);
}

export default function IocTable({ extractedIps = [], extractedDomains = [], enrichedIocs = [] }) {
  const [filter, setFilter] = useState("");
  const [copiedItem, setCopiedItem] = useState("");

  const scoreMap = Object.fromEntries(enrichedIocs.map((e) => [e.indicator, e]));

  const rows = [
    ...extractedIps.map((ip) => ({ indicator: ip, type: "IPv4", enriched: scoreMap[ip] })),
    ...extractedDomains.map((dom) => ({ indicator: dom, type: "Domain/SNI", enriched: scoreMap[dom] })),
  ].filter((r) => r.indicator.toLowerCase().includes(filter.toLowerCase()));

  const handleCopy = (val) => {
    copyTextFallback(val);
    setCopiedItem(val);
    setTimeout(() => setCopiedItem(""), 1500);
  };

  return (
    <div className="bg-white p-5 rounded-lg border border-slate-200 shadow-sm space-y-3">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
        <h3 className="text-sm font-bold text-slate-900">Extracted External Indicators ({rows.length})</h3>
        <input
          type="text"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          placeholder="Filter IPs or domains..."
          className="text-xs bg-slate-50 border border-slate-200 rounded-md px-3 py-1.5 w-full sm:w-64"
        />
      </div>

      <div className="overflow-x-auto">
        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="border-b border-slate-200 text-slate-500 uppercase text-[11px]">
              <th className="py-2 px-3">Indicator</th>
              <th className="py-2 px-3">Type</th>
              <th className="py-2 px-3">Risk Score</th>
              <th className="py-2 px-3">Threat Intel</th>
              <th className="py-2 px-3 text-right">Copy</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {rows.map((row) => {
              const score = row.enriched?.risk_score ?? null;
              return (
                <tr key={row.indicator} className="hover:bg-slate-50">
                  <td className="py-2 px-3 font-mono font-medium text-slate-900">{row.indicator}</td>
                  <td className="py-2 px-3 text-slate-600">{row.type}</td>
                  <td className="py-2 px-3 font-mono">
                    {score !== null ? (
                      <span className={`px-2 py-0.5 rounded font-bold ${score >= 50 ? "bg-rose-100 text-rose-800" : "bg-emerald-100 text-emerald-800"}`}>
                        {score}/100
                      </span>
                    ) : (
                      <span className="text-slate-400">Not scored</span>
                    )}
                  </td>
                  <td className="py-2 px-3 text-slate-600">
                    {row.enriched?.virustotal ? `VT Malicious: ${row.enriched.virustotal.malicious}` : "—"}
                    {row.enriched?.abuseipdb ? ` | AbuseIPDB: ${row.enriched.abuseipdb.abuse_confidence_score}%` : ""}
                  </td>
                  <td className="py-2 px-3 text-right">
                    <button
                      onClick={() => handleCopy(row.indicator)}
                      className="inline-flex items-center gap-1 text-slate-500 hover:text-indigo-600 p-1"
                    >
                      {copiedItem === row.indicator ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
                    </button>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}