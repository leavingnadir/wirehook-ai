// eslint-disable-next-line no-unused-vars
import React, { useState } from "react";
import { analyzePhishingPayload } from "../../services/api";

export default function PhishingForm({ onAnalysisComplete }) {
  const [rawHeaders, setRawHeaders] = useState("");
  const [emailBody, setEmailBody] = useState("");
  const [targetUrl, setTargetUrl] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError("");
    setLoading(true);
    try {
      const payload = {
        raw_headers: rawHeaders,
        email_body: emailBody,
        target_urls: targetUrl.trim() ? [targetUrl.trim()] : [],
      };
      const data = await analyzePhishingPayload(payload);
      onAnalysisComplete(data);
    } catch (err) {
      setError(err?.response?.data?.detail || "Phishing analysis failed.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <form onSubmit={handleSubmit} className="bg-white p-5 rounded-lg border border-slate-200 shadow-sm space-y-4">
      <h3 className="text-sm font-bold text-slate-900">Email Header & URL Sandbox</h3>
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div>
          <label className="block text-xs font-semibold text-slate-700 mb-1">Raw RFC-822 Email Headers</label>
          <textarea
            rows={6}
            value={rawHeaders}
            onChange={(e) => setRawHeaders(e.target.value)}
            placeholder="Paste Received, From, Return-Path, Authentication-Results headers..."
            className="w-full text-xs font-mono bg-slate-50 border border-slate-200 rounded-md p-2.5 focus:outline-none focus:ring-2 focus:ring-indigo-500"
          />
        </div>
        <div className="space-y-3">
          <div>
            <label className="block text-xs font-semibold text-slate-700 mb-1">Email Body Copy (Plain Text / HTML)</label>
            <textarea
              rows={3}
              value={emailBody}
              onChange={(e) => setEmailBody(e.target.value)}
              placeholder="Paste suspicious email message body..."
              className="w-full text-xs bg-slate-50 border border-slate-200 rounded-md p-2.5 focus:outline-none focus:ring-2 focus:ring-indigo-500"
            />
          </div>
          <div>
            <label className="block text-xs font-semibold text-slate-700 mb-1">Standalone Suspicious URL (Optional)</label>
            <input
              type="text"
              value={targetUrl}
              onChange={(e) => setTargetUrl(e.target.value)}
              placeholder="https://bit.ly/suspicious-link"
              className="w-full text-xs font-mono bg-slate-50 border border-slate-200 rounded-md px-3 py-2 focus:outline-none focus:ring-2 focus:ring-indigo-500"
            />
          </div>
        </div>
      </div>
      {error && <p className="text-xs text-rose-600 font-medium">{error}</p>}
      <button
        type="submit"
        disabled={loading}
        className="text-xs font-semibold text-white bg-indigo-600 hover:bg-indigo-700 px-4 py-2 rounded-md shadow-sm"
      >
        {loading ? "Inspecting Headers & Links..." : "Analyze Phishing Hook"}
      </button>
    </form>
  );
}