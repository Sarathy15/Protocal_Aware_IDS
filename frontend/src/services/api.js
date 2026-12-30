const BASE = '';

async function request(path, options = {}) {
  const res = await fetch(`${BASE}${path}`, {
    headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
    ...options,
  });
  const text = await res.text();
  let data;
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    data = { detail: text };
  }
  if (!res.ok) {
    throw new Error(data.detail || `Request failed (${res.status})`);
  }
  return data;
}

export const api = {
  health: () => request('/api/health'),
  overview: () => request('/api/overview'),
  systemConfig: () => request('/api/system/config'),

  // Network
  networkStatus: () => request('/api/network/status'),
  networkStart: (iface) =>
    request('/api/network/start', {
      method: 'POST',
      body: JSON.stringify({ interface: iface || null }),
    }),
  networkStop: () => request('/api/network/stop', { method: 'POST' }),
  networkEvents: (params = {}) => {
    const qs = new URLSearchParams(
      Object.entries(params).filter(([, v]) => v !== '' && v != null)
    ).toString();
    return request(`/api/network/events${qs ? `?${qs}` : ''}`);
  },
  ingestReplay: (source, content) =>
    request('/api/network/ingest-replay', {
      method: 'POST',
      body: JSON.stringify({ source, content }),
    }),
  benchmarkSamples: (limit = 30) => request(`/api/network/benchmark-samples?limit=${limit}`),
  captureWindowsSockets: (maxEvents = 30) =>
    request(`/api/network/capture-windows-sockets?max_events=${maxEvents}`, { method: 'POST' }),
  ingestBenchmarkBatch: (count = 10) =>
    request(`/api/network/ingest-benchmark-batch?count=${count}`, { method: 'POST' }),

  // Detection
  modelInfo: () => request('/api/detection/model-info'),
  predict: (record, source = 'api') =>
    request('/api/detection/predict', {
      method: 'POST',
      body: JSON.stringify({ record, source }),
    }),
  predictBatch: (records, source = 'batch') =>
    request('/api/detection/batch', {
      method: 'POST',
      body: JSON.stringify({ records, source }),
    }),
  detectionHistory: (params = {}) => {
    const qs = new URLSearchParams(
      Object.entries(params).filter(([, v]) => v !== '' && v != null)
    ).toString();
    return request(`/api/detection/history${qs ? `?${qs}` : ''}`);
  },

  // Explainability
  globalShap: (maxSamples = 50) => request(`/api/explain/comparison?max_samples=${maxSamples}`),
  explainShap: (record, top_k = 12) =>
    request('/api/explain/shap', {
      method: 'POST',
      body: JSON.stringify({ record, top_k }),
    }),
  explainLime: (record, top_k = 12, num_samples = 400) =>
    request('/api/explain/lime', {
      method: 'POST',
      body: JSON.stringify({ record, top_k, num_samples }),
    }),
  explainCompare: (record, top_k = 10, num_samples = 400) =>
    request('/api/explain/comparison', {
      method: 'POST',
      body: JSON.stringify({ record, top_k, num_samples }),
    }),

  // Threat Intelligence
  threatProviders: () => request('/api/threat-intelligence/providers'),
  lookupIp: (ip) =>
    request('/api/threat-intelligence/ip', {
      method: 'POST',
      body: JSON.stringify({ ip }),
    }),
  lookupDomain: (indicator) =>
    request('/api/threat-intelligence/domain', {
      method: 'POST',
      body: JSON.stringify({ indicator }),
    }),
  threatHistory: (limit = 100) => request(`/api/threat-intelligence/history?limit=${limit}`),

  // Constraints & Verification
  constraintRules: () => request('/api/verification/rules'),
  validateRecord: (record, check_dependencies = true) =>
    request('/api/verification/validate', {
      method: 'POST',
      body: JSON.stringify({ record, check_dependencies }),
    }),
  modifyFeature: (payload) =>
    request('/api/verification/modify', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  runVerification: (payload) =>
    request('/api/verification/run', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  verificationHistory: (limit = 50) => request(`/api/verification/history?limit=${limit}`),
  experiments: (status = '') =>
    request(`/api/verification/experiments?limit=100${status ? `&status=${status}` : ''}`),

  // Reliability
  reliabilityMetrics: () => request('/api/reliability/metrics'),
  analyzeReliability: () => request('/api/reliability/analyze', { method: 'POST' }),

  // Report Download URLs
  reportUrl: (kind, format) => `/api/reports/${kind}?format=${format}`,
};

