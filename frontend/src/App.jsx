import { useEffect, useState } from "react";
import {
  Shield,
  Activity,
  MailWarning,
  Search,
  FileCheck2,
  RotateCcw,
  Home,
  Cpu,
  Zap,
  ArrowRight,
  CheckCircle2,
  XCircle,
  Server,
  Globe,
} from "lucide-react";
import PcapUploader from "./components/pcap/PcapUploader";
import ProtocolCharts from "./components/pcap/ProtocolCharts";
import AnomalyList from "./components/pcap/AnomalyList";
import IocTable from "./components/pcap/IocTable";
import PhishingForm from "./components/phishing/PhishingForm";
import AuthStatusBadges from "./components/phishing/AuthStatusBadges";
import RelayTimeline from "./components/phishing/RelayTimeline";
import ThreatIntelCard from "./components/threat/ThreatIntelCard";
import ScoreGauge from "./components/threat/ScoreGauge";
import ExecutiveBrief from "./components/ai/ExecutiveBrief";
import api, { lookupThreatIndicator, synthesizeIncidentReport } from "./services/api";

const TABS = [
  { id: "home", label: "Overview", icon: Home },
  { id: "pcap", label: "PCAP Analysis", icon: Activity },
  { id: "phishing", label: "Phishing Sandbox", icon: MailWarning },
  { id: "threat", label: "Threat Intel Lookup", icon: Search },
  { id: "brief", label: "Unified Executive Brief", icon: FileCheck2 },
];

export default function App() {
  const [activeTab, setActiveTab] = useState("home");
  const [backendOnline, setBackendOnline] = useState(null);

  // Global Investigation State
  const [pcapData, setPcapData] = useState(null);
  const [phishingData, setPhishingData] = useState(null);
  const [synthesisData, setSynthesisData] = useState(null);
  const [synthesizing, setSynthesizing] = useState(false);

  // Standalone Threat Intel Lookup State
  const [lookupQuery, setLookupQuery] = useState("");
  const [lookupType, setLookupType] = useState("ip");
  const [lookupResult, setLookupResult] = useState(null);
  const [lookupLoading, setLookupLoading] = useState(false);

  // Check FastAPI /health on initial load
  useEffect(() => {
    let mounted = true;
    api
      .get("/health")
      .then((res) => {
        if (mounted) setBackendOnline(res.data?.status === "ok");
      })
      .catch(() => {
        if (mounted) setBackendOnline(false);
      });
    return () => {
      mounted = false;
    };
  }, []);

  const handleRunSynthesis = async () => {
    if (!pcapData && !phishingData) return;
    setSynthesizing(true);
    try {
      const report = await synthesizeIncidentReport(pcapData, phishingData);
      setSynthesisData(report);
      setActiveTab("brief");
    } catch (err) {
      alert(err?.response?.data?.detail || "Failed to generate Executive Brief.");
    } finally {
      setSynthesizing(false);
    }
  };

  const handleStandaloneLookup = async (e) => {
    e.preventDefault();
    if (!lookupQuery.trim()) return;
    setLookupLoading(true);
    try {
      const res = await lookupThreatIndicator(lookupQuery.trim(), lookupType);
      setLookupResult(res);
    } catch (err) {
      alert(err?.response?.data?.detail || "Threat Intel lookup failed.");
    } finally {
      setLookupLoading(false);
    }
  };

  const resetWorkspace = () => {
    setPcapData(null);
    setPhishingData(null);
    setSynthesisData(null);
    setLookupResult(null);
  };

  return (
    <div className="min-h-screen bg-slate-50 text-slate-800 flex flex-col">
      {/* Sticky Top Header */}
      <header className="sticky top-0 z-30 bg-white/95 backdrop-blur border-b border-slate-200 shadow-sm no-print">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-3.5 flex flex-wrap items-center justify-between gap-4">
          <div
            onClick={() => setActiveTab("home")}
            className="flex items-center gap-3 cursor-pointer group"
          >
            <div className="bg-indigo-600 group-hover:bg-indigo-700 text-white p-2 rounded-lg shadow-sm transition-colors">
              <Shield className="w-5 h-5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="font-bold text-slate-900 text-base tracking-tight">WIREHOOK AI</h1>
                <span className="text-[11px] font-mono bg-indigo-50 text-indigo-700 px-2 py-0.5 rounded border border-indigo-200">
                  SOC Workbench v1.0
                </span>
                {backendOnline === true && (
                  <span className="inline-flex items-center gap-1 text-[11px] font-mono bg-emerald-50 text-emerald-700 px-2 py-0.5 rounded border border-emerald-200">
                    <CheckCircle2 className="w-3 h-3" /> API Online
                  </span>
                )}
                {backendOnline === false && (
                  <span className="inline-flex items-center gap-1 text-[11px] font-mono bg-rose-50 text-rose-700 px-2 py-0.5 rounded border border-rose-200">
                    <XCircle className="w-3 h-3" /> API Offline
                  </span>
                )}
              </div>
              <p className="text-xs text-slate-500">
                Unified Network Packet Inspection & Spear-Phishing Hook Sandbox
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            <button
              onClick={handleRunSynthesis}
              disabled={(!pcapData && !phishingData) || synthesizing}
              className="inline-flex items-center gap-1.5 text-xs font-semibold text-white bg-indigo-600 hover:bg-indigo-700 disabled:bg-slate-300 px-3.5 py-2 rounded-md shadow-sm transition-colors"
            >
              <FileCheck2 className="w-3.5 h-3.5" />
              {synthesizing ? "Synthesizing..." : "Synthesize SOC Brief"}
            </button>
            <button
              onClick={resetWorkspace}
              className="inline-flex items-center gap-1 text-xs font-medium text-slate-600 bg-slate-100 hover:bg-slate-200 px-3 py-2 rounded-md border border-slate-200 transition-colors"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              Reset Case
            </button>
          </div>
        </div>

        {/* Navigation Tabs */}
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 flex gap-1 overflow-x-auto border-t border-slate-100">
          {TABS.map(({ id, label, icon: Icon }) => {
            const active = activeTab === id;
            return (
              <button
                key={id}
                onClick={() => setActiveTab(id)}
                className={`flex items-center gap-2 px-4 py-2.5 text-xs font-semibold border-b-2 transition-colors whitespace-nowrap ${
                  active
                    ? "border-indigo-600 text-indigo-700 bg-indigo-50/40"
                    : "border-transparent text-slate-600 hover:text-slate-900 hover:bg-slate-50"
                }`}
              >
                <Icon className="w-4 h-4" />
                {label}
                {id === "pcap" && pcapData && (
                  <span className="w-2 h-2 rounded-full bg-emerald-500" title="PCAP Loaded" />
                )}
                {id === "phishing" && phishingData && (
                  <span className="w-2 h-2 rounded-full bg-emerald-500" title="Phishing Data Loaded" />
                )}
                {id === "brief" && synthesisData && (
                  <span className="w-2 h-2 rounded-full bg-indigo-600" title="Brief Ready" />
                )}
              </button>
            );
          })}
        </div>
      </header>

      {/* Main Content Workspace */}
      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 lg:px-8 py-6 space-y-6">
        {/* ============================================================== */}
        {/* TAB 0: DEFAULT HOMEPAGE / WORKBENCH OVERVIEW                   */}
        {/* ============================================================== */}
        {activeTab === "home" && (
          <div className="space-y-6">
            {/* Hero Banner */}
            <div className="bg-white p-6 sm:p-8 rounded-xl border border-slate-200 shadow-sm flex flex-col lg:flex-row lg:items-center justify-between gap-6">
              <div className="space-y-2.5 max-w-3xl">
                <span className="inline-block text-[11px] font-mono font-bold uppercase tracking-wider text-indigo-700 bg-indigo-50 border border-indigo-200 px-2.5 py-0.5 rounded">
                  AI-Assisted Tier-3 SOC Triage Workbench
                </span>
                <h2 className="text-xl sm:text-2xl font-bold text-slate-900 tracking-tight">
                  Correlate Raw Network Captures with Spear-Phishing Hooks
                </h2>
                <p className="text-xs sm:text-sm text-slate-600 leading-relaxed">
                  WireHook AI pairs binary <code className="font-mono text-indigo-700">.pcap</code> /{" "}
                  <code className="font-mono text-indigo-700">.pcapng</code> packet inspection with RFC-822 email
                  header forensics, unshortened URL sandboxing, live VirusTotal/AbuseIPDB/WHOIS/SSL enrichment,
                  and Gemini LLM executive reporting.
                </p>
              </div>
              <div className="flex flex-wrap sm:flex-nowrap gap-2.5 shrink-0">
                <button
                  onClick={() => setActiveTab("pcap")}
                  className="inline-flex items-center gap-1.5 text-xs font-semibold text-white bg-indigo-600 hover:bg-indigo-700 px-4 py-2.5 rounded-lg shadow-sm transition-colors"
                >
                  <Activity className="w-4 h-4" />
                  Inspect PCAP
                </button>
                <button
                  onClick={() => setActiveTab("phishing")}
                  className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-800 bg-slate-100 hover:bg-slate-200 border border-slate-200 px-4 py-2.5 rounded-lg transition-colors"
                >
                  <MailWarning className="w-4 h-4 text-emerald-600" />
                  Analyze Email
                </button>
              </div>
            </div>

            {/* Active Investigation Status Strip */}
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
              <div className="bg-white p-4 rounded-lg border border-slate-200 shadow-sm">
                <span className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">
                  Active PCAP Capture
                </span>
                <p className="text-sm font-mono font-bold text-slate-900 mt-1 truncate">
                  {pcapData ? `${pcapData.filename} (${pcapData.total_packets} pkts)` : "No capture loaded"}
                </p>
                <span className="text-[11px] text-slate-500">
                  {pcapData ? `${pcapData.anomalies.length} network anomalies detected` : "Upload in PCAP Analysis"}
                </span>
              </div>

              <div className="bg-white p-4 rounded-lg border border-slate-200 shadow-sm">
                <span className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">
                  Phishing Sandbox Status
                </span>
                <p className="text-sm font-mono font-bold text-slate-900 mt-1">
                  {phishingData ? `Risk Score: ${phishingData.risk_score}/100` : "No email analyzed"}
                </p>
                <span className="text-[11px] text-slate-500">
                  {phishingData
                    ? `${phishingData.inspected_urls.length} URL(s) • ${phishingData.is_spoofed ? "Spoofed" : "Aligned"}`
                    : "Paste headers in Phishing Sandbox"}
                </span>
              </div>

              <div className="bg-white p-4 rounded-lg border border-slate-200 shadow-sm">
                <span className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">
                  Extracted External IOCs
                </span>
                <p className="text-sm font-mono font-bold text-indigo-700 mt-1">
                  {(pcapData?.extracted_ips?.length || 0) +
                    (pcapData?.extracted_domains?.length || 0) +
                    (phishingData?.inspected_urls?.length || 0)}{" "}
                  Indicators
                </p>
                <span className="text-[11px] text-slate-500">Auto-enriched via VT, AbuseIPDB & WHOIS</span>
              </div>

              <div className="bg-white p-4 rounded-lg border border-slate-200 shadow-sm">
                <span className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">
                  Cross-Vector Correlation
                </span>
                <p className="text-sm font-mono font-bold text-slate-900 mt-1">
                  {synthesisData
                    ? synthesisData.correlation?.is_correlated
                      ? "MATCH DETECTED"
                      : "No Overlap"
                    : "Pending Synthesis"}
                </p>
                <span className="text-[11px] text-slate-500">
                  {synthesisData ? "Executive Brief ready" : "Run Synthesize SOC Brief"}
                </span>
              </div>
            </div>

            {/* 3 Core Architectural Engines */}
            <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
              {/* Engine 1 */}
              <div className="bg-white p-5 rounded-lg border border-slate-200 shadow-sm flex flex-col justify-between space-y-4">
                <div className="space-y-2">
                  <div className="flex items-center gap-2 text-indigo-700 font-bold text-sm">
                    <Cpu className="w-4 h-4" />
                    1. PCAP Packet & Anomaly Engine
                  </div>
                  <p className="text-xs text-slate-600 leading-relaxed">
                    Hybrid <strong>Scapy</strong> and <strong>PyShark</strong> dissector extracts protocol
                    distributions, top bandwidth talkers, DNS queries, and TLS SNIs while flagging Port Scans,
                    C2 Periodic Beaconing, High-Entropy DNS Tunneling, and Cleartext Credentials.
                  </p>
                  <div className="flex flex-wrap gap-1.5 pt-1">
                    {["Scapy", "PyShark", "Entropy DNS", "C2 Jitter"].map((tag) => (
                      <span
                        key={tag}
                        className="text-[10px] font-mono bg-slate-100 text-slate-700 px-2 py-0.5 rounded border border-slate-200"
                      >
                        {tag}
                      </span>
                    ))}
                  </div>
                </div>
                <button
                  onClick={() => setActiveTab("pcap")}
                  className="inline-flex items-center gap-1 text-xs font-semibold text-indigo-600 hover:text-indigo-800"
                >
                  Open PCAP Analyzer <ArrowRight className="w-3.5 h-3.5" />
                </button>
              </div>

              {/* Engine 2 */}
              <div className="bg-white p-5 rounded-lg border border-slate-200 shadow-sm flex flex-col justify-between space-y-4">
                <div className="space-y-2">
                  <div className="flex items-center gap-2 text-emerald-700 font-bold text-sm">
                    <MailWarning className="w-4 h-4" />
                    2. Phishing Header & URL Sandbox
                  </div>
                  <p className="text-xs text-slate-600 leading-relaxed">
                    Parses raw RFC-822 headers to trace SMTP <code className="font-mono">Received</code> relay
                    hops, detect <code className="font-mono">From</code> vs{" "}
                    <code className="font-mono">Return-Path</code> spoofing, evaluate SPF/DKIM/DMARC alignment,
                    unshorten redirect chains safely, and inspect WHOIS domain age & live X.509 SSL certs.
                  </p>
                  <div className="flex flex-wrap gap-1.5 pt-1">
                    {["SPF/DKIM/DMARC", "SMTP Hops", "WHOIS Age", "X.509 SSL"].map((tag) => (
                      <span
                        key={tag}
                        className="text-[10px] font-mono bg-slate-100 text-slate-700 px-2 py-0.5 rounded border border-slate-200"
                      >
                        {tag}
                      </span>
                    ))}
                  </div>
                </div>
                <button
                  onClick={() => setActiveTab("phishing")}
                  className="inline-flex items-center gap-1 text-xs font-semibold text-emerald-700 hover:text-emerald-900"
                >
                  Open Phishing Sandbox <ArrowRight className="w-3.5 h-3.5" />
                </button>
              </div>

              {/* Engine 3 */}
              <div className="bg-white p-5 rounded-lg border border-indigo-200 bg-indigo-50/20 shadow-sm flex flex-col justify-between space-y-4">
                <div className="space-y-2">
                  <div className="flex items-center gap-2 text-indigo-900 font-bold text-sm">
                    <Zap className="w-4 h-4 text-indigo-600" />
                    3. Cross-Enrichment & AI Synthesis
                  </div>
                  <p className="text-xs text-slate-600 leading-relaxed">
                    Auto-scores top network talkers against <strong>VirusTotal v3</strong> and{" "}
                    <strong>AbuseIPDB v2</strong>, cross-correlates email links with network traffic, and uses{" "}
                    <strong>Gemini LLM</strong> to generate an executive brief plus copy-paste{" "}
                    <code className="font-mono">iptables</code> & Cisco ACL containment rules.
                  </p>
                  <div className="flex flex-wrap gap-1.5 pt-1">
                    {["VirusTotal v3", "AbuseIPDB v2", "IOC Correlator", "Gemini AI"].map((tag) => (
                      <span
                        key={tag}
                        className="text-[10px] font-mono bg-indigo-100 text-indigo-800 px-2 py-0.5 rounded border border-indigo-200"
                      >
                        {tag}
                      </span>
                    ))}
                  </div>
                </div>
                <button
                  onClick={() => setActiveTab("threat")}
                  className="inline-flex items-center gap-1 text-xs font-semibold text-indigo-700 hover:text-indigo-900"
                >
                  Query Threat Intel Directly <ArrowRight className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>

            {/* SOC Triage Workflow Guide */}
            <div className="bg-white p-5 rounded-lg border border-slate-200 shadow-sm space-y-3">
              <h3 className="text-xs font-bold uppercase tracking-wider text-slate-700">
                Recommended 4-Step SOC Triage Playbook
              </h3>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
                <div className="p-3 rounded-md bg-slate-50 border border-slate-200">
                  <span className="font-mono font-bold text-indigo-600">STEP 01</span>
                  <p className="font-semibold text-slate-900 mt-0.5">Upload Network Capture</p>
                  <p className="text-slate-600 mt-1">
                    Drop a suspect <code className="font-mono">.pcap</code> file to extract protocol ratios, top talkers, and automated anomaly alerts.
                  </p>
                </div>
                <div className="p-3 rounded-md bg-slate-50 border border-slate-200">
                  <span className="font-mono font-bold text-indigo-600">STEP 02</span>
                  <p className="font-semibold text-slate-900 mt-0.5">Inspect Phishing Email</p>
                  <p className="text-slate-600 mt-1">
                    Paste raw email headers and body copy to trace relay hops, SPF/DKIM/DMARC status, and unshortened links.
                  </p>
                </div>
                <div className="p-3 rounded-md bg-slate-50 border border-slate-200">
                  <span className="font-mono font-bold text-indigo-600">STEP 03</span>
                  <p className="font-semibold text-slate-900 mt-0.5">Verify IOC Reputation</p>
                  <p className="text-slate-600 mt-1">
                    Review auto-enriched VirusTotal, AbuseIPDB, WHOIS age, and SSL scores or query custom indicators.
                  </p>
                </div>
                <div className="p-3 rounded-md bg-slate-50 border border-slate-200">
                  <span className="font-mono font-bold text-indigo-600">STEP 04</span>
                  <p className="font-semibold text-slate-900 mt-0.5">Synthesize & Contain</p>
                  <p className="text-slate-600 mt-1">
                    Generate the unified AI Executive Brief, deploy firewall block rules, and export JSON or PDF evidence.
                  </p>
                </div>
              </div>
            </div>
          </div>
        )}

        {/* ============================================================== */}
        {/* TAB 1: PCAP ANALYSIS                                           */}
        {/* ============================================================== */}
        {activeTab === "pcap" && (
          <div className="space-y-6">
            <PcapUploader onAnalysisComplete={setPcapData} />
            {pcapData && (
              <>
                {/* Summary KPI Cards */}
                <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                  <div className="bg-white p-4 rounded-lg border border-slate-200">
                    <span className="text-xs text-slate-500">Capture File</span>
                    <p className="text-sm font-mono font-bold text-slate-900 truncate mt-1">
                      {pcapData.filename}
                    </p>
                    {pcapData.start_time && (
                      <p className="text-[10px] font-mono text-slate-400 truncate mt-0.5">
                        Start: {pcapData.start_time}
                      </p>
                    )}
                  </div>
                  <div className="bg-white p-4 rounded-lg border border-slate-200">
                    <span className="text-xs text-slate-500">Total Packets</span>
                    <p className="text-lg font-mono font-bold text-indigo-700 mt-0.5">
                      {pcapData.total_packets}
                    </p>
                  </div>
                  <div className="bg-white p-4 rounded-lg border border-slate-200">
                    <span className="text-xs text-slate-500">Capture Duration</span>
                    <p className="text-lg font-mono font-bold text-slate-900 mt-0.5">
                      {pcapData.capture_duration_seconds}s
                    </p>
                    {pcapData.end_time && (
                      <p className="text-[10px] font-mono text-slate-400 truncate mt-0.5">
                        End: {pcapData.end_time}
                      </p>
                    )}
                  </div>
                  <div className="bg-white p-4 rounded-lg border border-slate-200">
                    <span className="text-xs text-slate-500">Anomalies Flagged</span>
                    <p className="text-lg font-mono font-bold text-rose-600 mt-0.5">
                      {pcapData.anomalies.length}
                    </p>
                  </div>
                </div>

                {/* AI PCAP Summary */}
                {pcapData.ai_summary && (
                  <div className="bg-white p-5 rounded-lg border border-indigo-200 shadow-sm">
                    <h3 className="text-xs font-bold uppercase tracking-wider text-indigo-700 mb-2">
                      AI Network Incident Summary
                    </h3>
                    <p className="text-xs sm:text-sm text-slate-700 whitespace-pre-line leading-relaxed">
                      {pcapData.ai_summary}
                    </p>
                  </div>
                )}

                {/* Charts & Anomalies */}
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                  <ProtocolCharts
                    protocolDistribution={pcapData.protocol_distribution}
                    topTalkers={pcapData.top_talkers}
                  />
                  <AnomalyList anomalies={pcapData.anomalies} />
                </div>

                {/* Top Bandwidth Talkers Table */}
                {pcapData.top_talkers?.length > 0 && (
                  <div className="bg-white p-5 rounded-lg border border-slate-200 shadow-sm space-y-3">
                    <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
                      <Server className="w-4 h-4 text-indigo-600" />
                      Top Bandwidth Talkers ({pcapData.top_talkers.length})
                    </h3>
                    <div className="overflow-x-auto">
                      <table className="w-full text-left border-collapse text-xs">
                        <thead>
                          <tr className="border-b border-slate-200 text-slate-500 uppercase text-[11px]">
                            <th className="py-2 px-3">Source IP</th>
                            <th className="py-2 px-3">Destination IP</th>
                            <th className="py-2 px-3">Packet Count</th>
                            <th className="py-2 px-3">Total Bytes</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-100 font-mono">
                          {pcapData.top_talkers.map((t, i) => (
                            <tr key={i} className="hover:bg-slate-50">
                              <td className="py-2 px-3 text-slate-900">{t.src_ip}</td>
                              <td className="py-2 px-3 text-slate-900">{t.dst_ip}</td>
                              <td className="py-2 px-3 text-indigo-700 font-semibold">{t.packet_count}</td>
                              <td className="py-2 px-3 text-slate-600">{t.byte_count.toLocaleString()} B</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}

                {/* Extracted & Enriched IOC Table */}
                <IocTable
                  extractedIps={pcapData.extracted_ips}
                  extractedDomains={pcapData.extracted_domains}
                  enrichedIocs={pcapData.enriched_iocs}
                />
              </>
            )}
          </div>
        )}

        {/* ============================================================== */}
        {/* TAB 2: PHISHING SANDBOX                                        */}
        {/* ============================================================== */}
        {activeTab === "phishing" && (
          <div className="space-y-6">
            <PhishingForm onAnalysisComplete={setPhishingData} />
            {phishingData && (
              <div className="space-y-6">
                <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
                  <ScoreGauge
                    score={phishingData.risk_score}
                    label={phishingData.attack_category || "Phishing Risk Score"}
                  />
                  <div className="lg:col-span-2 bg-white p-5 rounded-lg border border-slate-200 shadow-sm space-y-4">
                    <AuthStatusBadges
                      authResults={phishingData.auth_results}
                      isSpoofed={phishingData.is_spoofed}
                      spoofingReasons={phishingData.spoofing_reasons}
                    />
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs border-t border-slate-100 pt-3">
                      <div>
                        <span className="text-slate-500">From:</span>{" "}
                        <span className="font-mono">{phishingData.sender || "N/A"}</span>
                      </div>
                      <div>
                        <span className="text-slate-500">Return-Path:</span>{" "}
                        <span className="font-mono">{phishingData.return_path || "N/A"}</span>
                      </div>
                      <div>
                        <span className="text-slate-500">Reply-To:</span>{" "}
                        <span className="font-mono">{phishingData.reply_to || "N/A"}</span>
                      </div>
                      <div>
                        <span className="text-slate-500">Origin IP:</span>{" "}
                        <span className="font-mono">{phishingData.originating_ip || "N/A"}</span>
                      </div>
                      <div className="sm:col-span-2">
                        <span className="text-slate-500">Subject:</span>{" "}
                        <span className="font-medium">{phishingData.subject || "N/A"}</span>
                      </div>
                    </div>
                    {phishingData.phishing_tactics_found?.length > 0 && (
                      <div className="border-t border-slate-100 pt-3">
                        <span className="text-xs font-semibold text-slate-700">
                          Detected Social Engineering Tactics:
                        </span>
                        <ul className="mt-1.5 list-disc list-inside text-xs text-slate-600 space-y-1">
                          {phishingData.phishing_tactics_found.map((t, idx) => (
                            <li key={idx}>{t}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </div>
                </div>

                {/* Originating Relay IP Threat Intel Card */}
                {phishingData.origin_ip_enrichment && (
                  <div className="space-y-2">
                    <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
                      <Globe className="w-4 h-4 text-indigo-600" />
                      Originating Relay IP Reputation
                    </h3>
                    <ThreatIntelCard ioc={phishingData.origin_ip_enrichment} />
                  </div>
                )}

                <RelayTimeline hops={phishingData.relay_hops} />

                {phishingData.inspected_urls?.length > 0 && (
                  <div className="space-y-3">
                    <h3 className="text-sm font-bold text-slate-900">
                      Inspected URLs & Enriched Indicators ({phishingData.inspected_urls.length})
                    </h3>
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                      {phishingData.inspected_urls.map((item, i) =>
                        item.enrichment ? (
                          <ThreatIntelCard
                            key={i}
                            ioc={item.enrichment}
                            redirectChain={item.redirect_chain}
                          />
                        ) : null
                      )}
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        {/* ============================================================== */}
        {/* TAB 3: THREAT INTEL LOOKUP                                     */}
        {/* ============================================================== */}
        {activeTab === "threat" && (
          <div className="space-y-6">
            <form
              onSubmit={handleStandaloneLookup}
              className="bg-white p-5 rounded-lg border border-slate-200 shadow-sm flex flex-col sm:flex-row gap-3"
            >
              <select
                value={lookupType}
                onChange={(e) => setLookupType(e.target.value)}
                className="text-xs font-mono bg-slate-50 border border-slate-200 rounded-md px-3 py-2 text-slate-800"
              >
                <option value="ip">IPv4 Address</option>
                <option value="domain">Domain Name</option>
                <option value="url">Full URL</option>
              </select>
              <input
                type="text"
                value={lookupQuery}
                onChange={(e) => setLookupQuery(e.target.value)}
                placeholder="e.g., 45.33.32.156 or login-verify-account.xyz"
                className="flex-1 text-xs bg-slate-50 border border-slate-200 rounded-md px-3 py-2 focus:outline-none focus:ring-2 focus:ring-indigo-500"
              />
              <button
                type="submit"
                disabled={lookupLoading}
                className="text-xs font-semibold text-white bg-indigo-600 hover:bg-indigo-700 px-4 py-2 rounded-md"
              >
                {lookupLoading ? "Enriching..." : "Enrich Indicator"}
              </button>
            </form>

            {lookupResult && (
              <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
                <ScoreGauge score={lookupResult.risk_score} label="Composite Threat Score" />
                <div className="lg:col-span-2">
                  <ThreatIntelCard ioc={lookupResult} />
                </div>
              </div>
            )}
          </div>
        )}

        {/* ============================================================== */}
        {/* TAB 4: UNIFIED EXECUTIVE BRIEF                                 */}
        {/* ============================================================== */}
        {activeTab === "brief" && (
          <ExecutiveBrief
            synthesis={synthesisData}
            pcapData={pcapData}
            phishingData={phishingData}
            onGenerate={handleRunSynthesis}
            loading={synthesizing}
          />
        )}
      </main>
    </div>
  );
}