// eslint-disable-next-line no-unused-vars
import React from "react";

export default function AuthStatusBadges({ authResults = {}, isSpoofed = false, spoofingReasons = [] }) {
  const pillClass = (status) => {
    if (status === "pass") return "bg-emerald-100 text-emerald-800 border-emerald-200";
    if (status === "fail" || status === "softfail") return "bg-rose-100 text-rose-800 border-rose-200";
    return "bg-slate-100 text-slate-700 border-slate-200";
  };

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center gap-2">
        {["spf", "dkim", "dmarc"].map((mech) => {
          const val = (authResults[mech] || "none").toLowerCase();
          return (
            <span key={mech} className={`text-xs font-mono font-bold px-2.5 py-1 rounded border uppercase ${pillClass(val)}`}>
              {mech}: {val}
            </span>
          );
        })}
        <span className={`text-xs font-mono font-bold px-2.5 py-1 rounded border ${isSpoofed ? "bg-rose-100 text-rose-800 border-rose-200" : "bg-emerald-100 text-emerald-800 border-emerald-200"}`}>
          {isSpoofed ? "SPOOFING DETECTED" : "ALIGNMENT OK"}
        </span>
      </div>
      {spoofingReasons.length > 0 && (
        <p className="text-xs text-rose-700 font-medium">{spoofingReasons.join(" ")}</p>
      )}
    </div>
  );
}