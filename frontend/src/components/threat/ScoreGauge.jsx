// eslint-disable-next-line no-unused-vars
import React from "react";

export default function ScoreGauge({ score = 0, label = "Overall Risk Score" }) {
  const color =
    score >= 70 ? "text-rose-600 border-rose-500 bg-rose-50" :
    score >= 35 ? "text-amber-600 border-amber-500 bg-amber-50" :
    "text-emerald-600 border-emerald-500 bg-emerald-50";

  return (
    <div className="bg-white p-5 rounded-lg border border-slate-200 shadow-sm flex flex-col items-center justify-center text-center">
      <div className={`w-24 h-24 rounded-full border-4 flex items-center justify-center font-mono text-2xl font-bold ${color}`}>
        {score}
      </div>
      <p className="mt-3 text-xs font-bold text-slate-900">{label}</p>
      <span className="text-[11px] text-slate-500">Scale: 0 (Benign) – 100 (Critical)</span>
    </div>
  );
}