import React from "react";
import { ArrowRight } from "lucide-react";

export default function RelayTimeline({ hops = [] }) {
  if (hops.length === 0) return null;
  return (
    <div className="bg-white p-5 rounded-lg border border-slate-200 shadow-sm space-y-3">
      <h3 className="text-sm font-bold text-slate-900">SMTP Relay Hop Chain ({hops.length} Hops)</h3>
      <div className="flex items-center gap-2 overflow-x-auto pb-2">
        {hops.map((hop, idx) => (
          <React.Fragment key={hop.hop_number}>
            <div className="min-w-[200px] p-3 rounded-md border border-slate-200 bg-slate-50 text-xs space-y-1 shrink-0">
              <span className="font-mono text-[10px] font-bold text-indigo-700">HOP #{hop.hop_number}</span>
              <p className="font-mono text-slate-900 truncate">From: {hop.from_host || "Unknown"}</p>
              <p className="font-mono text-slate-600 truncate">By: {hop.by_host || "Unknown"}</p>
              {hop.ip_address && <p className="font-mono text-emerald-700">IP: {hop.ip_address}</p>}
            </div>
            {idx < hops.length - 1 && <ArrowRight className="w-4 h-4 text-slate-400 shrink-0" />}
          </React.Fragment>
        ))}
      </div>
    </div>
  );
}