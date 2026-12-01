// eslint-disable-next-line no-unused-vars
import React from "react";
import { AlertTriangle } from "lucide-react";

const BADGE_STYLE = {
  CRITICAL: "bg-rose-100 text-rose-800 border-rose-200",
  HIGH: "bg-amber-100 text-amber-800 border-amber-200",
  MEDIUM: "bg-sky-100 text-sky-800 border-sky-200",
  LOW: "bg-slate-100 text-slate-700 border-slate-200",
};

export default function AnomalyList({ anomalies = [] }) {
  return (
    <div className="bg-white p-5 rounded-lg border border-slate-200 shadow-sm space-y-3">
      <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
        <AlertTriangle className="w-4 h-4 text-amber-600" />
        Detected Network Anomalies ({anomalies.length})
      </h3>
      {anomalies.length === 0 ? (
        <p className="text-xs text-slate-500">No rule-based anomalies triggered in this capture.</p>
      ) : (
        <div className="space-y-2.5 max-h-64 overflow-y-auto pr-1">
          {anomalies.map((alert, idx) => (
            <div key={idx} className="p-3 rounded-md border border-slate-200 bg-slate-50 space-y-1">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-slate-900">{alert.title}</span>
                <span className={`text-[10px] font-mono font-bold px-2 py-0.5 rounded border ${BADGE_STYLE[alert.severity] || BADGE_STYLE.LOW}`}>
                  {alert.severity}
                </span>
              </div>
              <p className="text-xs text-slate-600">{alert.description}</p>
              {alert.evidence?.length > 0 && (
                <p className="text-[11px] font-mono text-slate-500">{alert.evidence.join(" | ")}</p>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}