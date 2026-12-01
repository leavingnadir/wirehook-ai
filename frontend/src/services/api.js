import axios from "axios";

const api = axios.create({
  baseURL: "http://localhost:8000",
  timeout: 60000,
});

export const uploadPcapFile = async (file) => {
  const formData = new FormData();
  formData.append("file", file);
  const { data } = await api.post("/api/pcap/upload", formData, {
    headers: { "Content-Type": "multipart/form-data" },
  });
  return data;
};

export const analyzePhishingPayload = async (payload) => {
  const { data } = await api.post("/api/phishing/analyze", payload);
  return data;
};

export const synthesizeIncidentReport = async (pcapAnalysis, phishingAnalysis) => {
  const { data } = await api.post("/api/analysis/synthesize", {
    pcap_analysis: pcapAnalysis,
    phishing_analysis: phishingAnalysis,
  });
  return data;
};

export const lookupThreatIndicator = async (indicator, indicatorType) => {
  const { data } = await api.get("/api/threat/lookup", {
    params: { indicator, indicator_type: indicatorType },
  });
  return data;
};

export default api;