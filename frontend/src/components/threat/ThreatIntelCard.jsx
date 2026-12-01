// eslint-disable-next-line no-unused-vars
import React from "react";

export default function ThreatIntelCard({ ioc, redirectChain = [] }) {
  const { indicator, indicator_type, risk_score, virustotal, abuseipdb, whois, ssl_cert } = ioc;

  return (
    <div className="bg-white p-4 rounded-lg border border-slate-200 shadow-sm space-y-3 text-xs">
      <div className="flex items-center justify-between gap-2 border-b border-slate-100 pb-2">
        <span className="font-mono font-bold text-slate-900 truncate">{indicator}</span>
        <span className="text-[11px] font-mono bg-slate-100 px-2 py-0.5 rounded uppercase">{indicator_type} • Risk {risk_score}/100</span>
      </div>

      {redirectChain.length > 1 && (
        <div className="bg-amber-50 border border-amber-200 p-2 rounded text-[11px] font-mono text-amber-900">
          Redirect Chain: {redirectChain.join(" -> ")}
        </div>
      )}

      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
        {virustotal && (
          <div className="p-2.5 rounded bg-slate-50 border border-slate-200">
            <span className="font-semibold text-slate-800 block mb-1">VirusTotal v3</span>
            {virustotal.error ? (
              <span className="text-slate-500">{virustotal.error}</span>
            ) : (
              <p className="font-mono">Malicious: <strong className="text-rose-600">{virustotal.malicious}</strong> | Suspicious: {virustotal.suspicious} | Harmless: {virustotal.harmless}</p>
            )}
          </div>
        )}

        {abuseipdb && (
          <div className="p-2.5 rounded bg-slate-50 border border-slate-200">
            <span className="font-semibold text-slate-800 block mb-1">AbuseIPDB v2</span>
            {abuseipdb.error ? (
              <span className="text-slate-500">{abuseipdb.error}</span>
            ) : (
              <p className="font-mono">Confidence: <strong>{abuseipdb.abuse_confidence_score}%</strong> ({abuseipdb.country_code || "N/A"} • {abuseipdb.isp || "Unknown ISP"})</p>
            )}
          </div>
        )}

        {whois && (
          <div className="p-2.5 rounded bg-slate-50 border border-slate-200">
            <span className="font-semibold text-slate-800 block mb-1">WHOIS Domain Age</span>
            {whois.error ? (
              <span className="text-slate-500">{whois.error}</span>
            ) : (
              <p className="font-mono">
                Age: <strong>{whois.age_in_days ?? "Unknown"} days</strong>{" "}
                {whois.is_newly_registered && <span className="text-rose-600 font-bold">(NEW &lt;30d)</span>}
              </p>
            )}
          </div>
        )}

        {ssl_cert && (
          <div className="p-2.5 rounded bg-slate-50 border border-slate-200">
            <span className="font-semibold text-slate-800 block mb-1">TLS/SSL Certificate</span>
            {ssl_cert.error ? (
              <span className="text-slate-500">{ssl_cert.error}</span>
            ) : (
              <p className="font-mono">Status: <strong className={ssl_cert.is_valid ? "text-emerald-700" : "text-rose-600"}>{ssl_cert.is_valid ? "VALID" : "INVALID/SELF-SIGNED"}</strong></p>
            )}
          </div>
        )}
      </div>
    </div>
  );
}