const sameOrigin = typeof window !== 'undefined' && window.location.protocol.startsWith('http');

export const API_BASE = sameOrigin ? `${window.location.origin}/api` : '/api';

export const WS_URL = sameOrigin
  ? `${window.location.protocol === 'https:' ? 'wss:' : 'ws:'}//${window.location.host}/ws`
  : 'ws://127.0.0.1:8080/ws';

async function parse(res) {
  const text = await res.text();
  try {
    return text ? JSON.parse(text) : null;
  } catch {
    return text;
  }
}

function getAuthHeaders() {
  const token = typeof window !== 'undefined' ? localStorage.getItem('aawaf_token') : null;
  return token ? { Authorization: `Bearer ${token}` } : {};
}

export async function apiGet(path) {
  const res = await fetch(`${API_BASE}${path}`, {
    credentials: 'include',
    headers: {
      ...getAuthHeaders(),
    },
  });
  const data = await parse(res);
  if (!res.ok) throw new Error(data?.error || res.statusText);
  return data;
}

export async function apiSend(path, method, body) {
  const headers = {
    ...getAuthHeaders(),
    ...(body ? { 'Content-Type': 'application/json' } : {}),
  };
  const res = await fetch(`${API_BASE}${path}`, {
    method,
    credentials: 'include',
    headers,
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await parse(res);
  if (!res.ok) throw new Error(data?.error || res.statusText);
  return data;
}

export const wafApi = {
  stats: (range = '30days', category = 'ip_rank') =>
    apiGet(`/stats?range=${encodeURIComponent(range)}&category=${encodeURIComponent(category)}`),
  logs: ({ limit = 500, page = 1, ip = '', type = '', q = '', time_filter = '', date_from = '', date_to = '', site = '', severity = '' } = {}) => {
    const qs = new URLSearchParams({ limit: String(limit), page: String(page) });
    if (ip) qs.set('ip', ip);
    if (type) qs.set('type', type);
    if (q) qs.set('q', q);
    if (time_filter) qs.set('time_filter', time_filter);
    if (date_from) qs.set('date_from', date_from);
    if (date_to) qs.set('date_to', date_to);
    if (site) qs.set('site', site);
    if (severity) qs.set('severity', severity);
    return apiGet(`/logs?${qs.toString()}`);
  },
  ipRules: () => apiGet('/ip-rules'),
  rules: () => apiGet('/rules'),
  telegram: () => apiGet('/telegram'),
  saveTelegram: (cfg) => apiSend('/telegram', 'POST', cfg),
  testTelegram: () => apiSend('/telegram/test', 'POST'),
  verifyTelegram: (bot_token) => apiSend('/telegram/verify', 'POST', { bot_token }),
  detectTelegramChatId: (token) => apiGet('/telegram/detect-chat-id' + (token ? '?token=' + encodeURIComponent(token) : '')),
  emailSettings: () => apiGet('/email/settings'),
  saveEmailSettings: (payload) => apiSend('/email/settings', 'POST', payload),
  sendTestEmail: (payload) => apiSend('/email/send-test', 'POST', typeof payload === 'string' ? { recipient: payload } : (payload || {})),
  testEmail: (payload) => apiSend('/email/send-test', 'POST', typeof payload === 'string' ? { recipient: payload } : (payload || {})),
  sendReportEmail: (payload) => apiSend('/email/send-report', 'POST', typeof payload === 'string' ? { recipient: payload } : (payload || {})),
  botDefense: () => apiGet('/bot-defense'),
  saveBotDefense: (payload) => apiSend('/bot-defense', 'POST', payload),
  addIpRule: (payload) => apiSend('/ip-rules', 'POST', payload),
  deleteIpRule: (id) => apiSend(`/ip-rules/${id}`, 'DELETE'),
  sites: () => apiGet('/sites'),
  addSite: (payload) => apiSend('/sites', 'POST', payload),
  updateSite: (id, payload) => apiSend(`/sites/${id}`, 'PUT', payload),
  deleteSite: (id) => apiSend(`/sites/${id}`, 'DELETE'),
  toggleSiteWAF: (id, payload = {}) => apiSend(`/sites/${id}/toggle`, 'POST', payload),
  pingSite: (id) => apiSend(`/sites/${id}/ping`, 'POST'),
  testWAFSite: (id) => apiSend(`/sites/${id}/test-waf`, 'POST'),
  pingUpstream: (target) => apiSend('/sites/ping-upstream', 'POST', { target }),
  simulate: (type = 'sqli') => apiSend(`/simulate-attack?type=${encodeURIComponent(type)}`, 'POST'),
  systemFix: () => apiSend('/system/fix', 'POST'),
  systemReboot: () => apiSend('/system/reboot', 'POST'),
  exportLogs: (format = 'json', filters = {}) => {
    const qs = new URLSearchParams({ format });
    if (filters.type) qs.set('type', filters.type);
    if (filters.ip) qs.set('ip', filters.ip);
    if (filters.q) qs.set('q', filters.q);
    if (filters.time_filter) qs.set('time_filter', filters.time_filter);
    if (filters.date_from) qs.set('date_from', filters.date_from);
    if (filters.date_to) qs.set('date_to', filters.date_to);
    if (filters.site) qs.set('site', filters.site);
    if (filters.severity) qs.set('severity', filters.severity);
    if (filters.limit) qs.set('limit', String(filters.limit));
    return `${API_BASE}/logs/export?${qs.toString()}`;
  },
  customRules: () => apiGet('/custom-rules'),
  addCustomRule: (payload) => apiSend('/custom-rules', 'POST', payload),
  updateCustomRule: (id, payload) => apiSend(`/custom-rules/${id}`, 'PUT', payload),
  deleteCustomRule: (id) => apiSend(`/custom-rules/${id}`, 'DELETE'),
  toggleCustomRule: (id) => apiSend(`/custom-rules/${id}/toggle`, 'POST'),
  testCustomRule: (payload) => apiSend('/custom-rules/test-eval', 'POST', payload),
  settings: () => apiGet('/settings'),
  saveSettings: (payload) => apiSend('/settings', 'POST', payload),
  backupSettingsUrl: () => `${API_BASE}/settings/backup`,
  restoreSettings: (payload) => apiSend('/settings/restore', 'POST', payload),
  updatePassword: (payload) => apiSend('/settings/password', 'POST', payload),
  settingsDiagnostics: () => apiGet('/settings/diagnostics'),
  reloadWafEngines: () => apiSend('/settings/reload-engines', 'POST'),
  testAdminWhitelist: (ip) => apiSend('/settings/test-whitelist', 'POST', { ip }),
  logStorageStats: () => apiGet('/logs/storage-stats'),
  pruneLogs: (days) => apiSend('/logs/prune', 'POST', days ? { days } : {}),
  archiveLogsNow: () => apiSend('/logs/archive-now', 'POST'),
  logArchives: () => apiGet('/logs/archives'),
  downloadArchiveUrl: (filename) => `${API_BASE}/logs/archives/${encodeURIComponent(filename)}`,
  clearAllLogs: () => apiSend('/logs/clear-all', 'POST'),
  // Auth, Captcha, QR Auth & RBAC
  authCaptcha: () => apiGet('/auth/captcha'),
  authQRGenerate: () => apiGet('/auth/qr/generate'),
  authQRStatus: (ticket) => apiGet(`/auth/qr/status?ticket=${encodeURIComponent(ticket)}`),
  authQRApprove: (ticket, role, matchCode = 0, securityPin = '888999') =>
    apiSend('/auth/qr/approve', 'POST', {
      ticket_id: ticket,
      role,
      match_code: matchCode,
      security_pin: securityPin,
    }),
  getUsers: () => apiGet('/users'),
  createUser: (payload) => apiSend('/users', 'POST', payload),
  updateUser: (id, payload) => apiSend(`/users/${id}`, 'PUT', payload),
  deleteUser: (id) => apiSend(`/users/${id}`, 'DELETE'),
  // 2FA TOTP (Google Authenticator / Microsoft Authenticator)
  get2FAStatus: () => apiGet('/auth/2fa/status'),
  setup2FA: () => apiGet('/auth/2fa/setup'),
  enable2FA: (secret, code) => apiSend('/auth/2fa/enable', 'POST', { secret, code }),
  disable2FA: () => apiSend('/auth/2fa/disable', 'POST', {}),
  // Rule Exclusions (False-Positive Suppressor)
  ruleExclusions: () => apiGet('/rule-exclusions'),
  addRuleExclusion: (payload) => apiSend('/rule-exclusions', 'POST', payload),
  deleteRuleExclusion: (id) => apiSend(`/rule-exclusions/${id}`, 'DELETE'),
  bulkDeleteRuleExclusions: async (ids) => {
    try {
      return await apiSend('/rule-exclusions/bulk-delete', 'POST', { ids });
    } catch {
      // Fallback: delete sequentially if bulk endpoint is not yet reloaded
      await Promise.all(ids.map((id) => apiSend(`/rule-exclusions/${id}`, 'DELETE')));
      return { message: 'Đã xóa các ngoại lệ đã chọn' };
    }
  },
  toggleRuleExclusion: (id) => apiSend(`/rule-exclusions/${id}/toggle`, 'POST'),
  // Rate Limiting & Anti-Brute Force
  rateLimitRules: () => apiGet('/rate-limit-rules'),
  addRateLimitRule: (payload) => apiSend('/rate-limit-rules', 'POST', payload),
  deleteRateLimitRule: (id) => apiSend(`/rate-limit-rules/${id}`, 'DELETE'),
  toggleRateLimitRule: (id) => apiSend(`/rate-limit-rules/${id}/toggle`, 'POST'),
  // External SIEM / SOC Forwarder
  siemConfig: () => apiGet('/siem-config'),
  saveSiemConfig: (payload) => apiSend('/siem-config', 'POST', payload),
  testSiemConfig: (payload) => apiSend('/siem-config/test', 'POST', payload),
  // Let's Encrypt ACME Auto SSL & Custom SSL Upload
  issueAcmeSSL: (siteId) => apiSend(`/sites/${siteId}/issue-acme`, 'POST'),
  uploadCustomSSL: (siteId, certPem, keyPem) => apiSend(`/sites/${siteId}/ssl/upload`, 'POST', { cert_pem: certPem, key_pem: keyPem }),
  // Admin Audit Trail (ISO 27001 / SOC 2 Compliance)
  getAuditLogs: (params = {}) => {
    const q = new URLSearchParams(params).toString();
    return apiGet(`/audit/logs${q ? '?' + q : ''}`);
  },
  getAuditStats: () => apiGet('/audit/stats'),
  exportAuditLogsUrl: (format = 'csv') => `${API_BASE}/audit/export?format=${format}`,
  // Executive Security Assessment & PDF Print Report
  getExecutiveSummaryReport: () => apiGet('/reports/executive-summary'),
  // Multi-Channel Webhook Dispatcher (Discord / Slack)
  getWebhooks: () => apiGet('/webhooks'),
  saveWebhooks: (payload) => apiSend('/webhooks', 'POST', payload),
  testDiscordWebhook: (webhook_url) => apiSend('/webhooks/test-discord', 'POST', { webhook_url }),
  testSlackWebhook: (webhook_url) => apiSend('/webhooks/test-slack', 'POST', { webhook_url }),
  // Geo-Fencing (Country Access Control)
  getGeoRules: () => apiGet('/geo-rules'),
  addGeoRule: (payload) => apiSend('/geo-rules', 'POST', payload),
  deleteGeoRule: (id) => apiSend(`/geo-rules/${id}`, 'DELETE'),
  toggleGeoRule: (id) => apiSend(`/geo-rules/${id}/toggle`, 'POST'),
  simulateGeofence: (country = 'CN') => apiSend(`/simulate-attack?type=geofence&country=${encodeURIComponent(country)}`, 'POST'),
  // Web Terminal CLI (MobaXterm Console)
  execTerminalCommand: (command) => apiSend('/terminal/exec', 'POST', { command }),
  // AI WAF Anomaly Detector (Random Forest & Entropy Scoring)
  inspectAI: (payload) => apiSend('/ai/inspect', 'POST', payload),
  // TLS Fingerprinting (JA3 / JA4 & User-Agent Spoofing Guard)
  inspectTLS: (payload) => apiSend('/tls/inspect', 'POST', payload),
  getTLSSignatures: () => apiGet('/tls/signatures'),
  // Open-Source Pluggable Module Hub
  getModules: () => apiGet('/modules'),
  switchModule: (id, endpoint = '') => apiSend('/modules/switch', 'POST', { id, endpoint }),
  registerModule: (payload) => apiSend('/modules/register', 'POST', payload),
  deleteModule: (id) => apiSend(`/modules/${encodeURIComponent(id)}`, 'DELETE'),
  testModule: (id, endpoint = '') => apiSend('/modules/test', 'POST', { id, endpoint }),
  getAdapterConfig: (provider) => apiGet(`/modules/adapter-config?provider=${encodeURIComponent(provider)}`),
  // OWASP CRS Lifecycle Updater (Backup & 1-Click Rollback)
  getCRSStatus: () => apiGet('/crs/status'),
  checkCRSUpdate: () => apiGet('/crs/check-update'),
  updateCRS: (version = '') => apiSend('/crs/update', 'POST', { version }),
  rollbackCRS: (filename) => apiSend('/crs/rollback', 'POST', { filename }),
  // Dry-Run HAProxy Validator & Git-style Rule Versioning / Diff
  validateHAProxyConfig: () => apiGet('/settings/validate-haproxy'),
  getRuleVersions: (file = '') => apiGet(`/rule-versions${file ? `?file=${encodeURIComponent(file)}` : ''}`),
  getRuleVersionDiff: (id) => apiGet(`/rule-versions/diff?id=${encodeURIComponent(id)}`),
  restoreRuleVersion: (id) => apiSend('/rule-versions/restore', 'POST', { id }),
};

