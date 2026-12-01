// eslint-disable-next-line no-unused-vars
import React, { useState } from "react";
import { UploadCloud, Loader2 } from "lucide-react";
import { uploadPcapFile } from "../../services/api";

export default function PcapUploader({ onAnalysisComplete }) {
  const [dragging, setDragging] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const handleFile = async (file) => {
    if (!file) return;
    setError("");
    setLoading(true);
    try {
      const result = await uploadPcapFile(file);
      onAnalysisComplete(result);
    } catch (err) {
      setError(err?.response?.data?.detail || "Failed to analyze PCAP file.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div
      onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
      onDragLeave={() => setDragging(false)}
      onDrop={(e) => {
        e.preventDefault();
        setDragging(false);
        handleFile(e.dataTransfer.files?.[0]);
      }}
      className={`bg-white p-8 rounded-lg border-2 border-dashed text-center transition-colors ${
        dragging ? "border-indigo-500 bg-indigo-50/40" : "border-slate-300 hover:border-indigo-400"
      }`}
    >
      {loading ? (
        <div className="flex flex-col items-center gap-2 py-2">
          <Loader2 className="w-8 h-8 text-indigo-600 animate-spin" />
          <p className="text-xs font-medium text-slate-700">Inspecting packets & enriching external IOCs...</p>
        </div>
      ) : (
        <label className="cursor-pointer flex flex-col items-center gap-2">
          <UploadCloud className="w-9 h-9 text-indigo-600" />
          <span className="text-sm font-semibold text-slate-900">
            Drag & drop a <code className="font-mono text-indigo-700">.pcap</code> or <code className="font-mono text-indigo-700">.pcapng</code> capture here
          </span>
          <span className="text-xs text-slate-500">or click to browse (max 50 MB)</span>
          <input
            type="file"
            accept=".pcap,.pcapng"
            className="hidden"
            onChange={(e) => handleFile(e.target.files?.[0])}
          />
        </label>
      )}
      {error && <p className="mt-3 text-xs font-medium text-rose-600">{error}</p>}
    </div>
  );
}