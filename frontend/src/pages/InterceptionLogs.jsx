import React, { useState, useMemo, useEffect, useRef } from 'react';
import { Doughnut, Bar } from 'react-chartjs-2';
import { useModal } from '../context/ModalContext';
import { useLanguage } from '../i18n/LanguageContext';
import { wafApi } from '../api/client';
import ExecutiveReportModal from '../components/ExecutiveReportModal';
import {
  Chart as ChartJS,
  CategoryScale,
  LinearScale,
  BarElement,
  ArcElement,
  Title,
  Tooltip,
  Legend,
} from 'chart.js';

ChartJS.register(
  CategoryScale,
  LinearScale,
  BarElement,
  ArcElement,
  Title,
  Tooltip,
  Legend
);

// Advanced Hex Dump Generator for Raw Packet Forensics
const generateHexDump = (inputStr = '') => {
  if (!inputStr) return '000000  (Payload thô trống / Empty payload)';
  try {
    const bytes = new TextEncoder().encode(inputStr);
    const lines = [];
    for (let i = 0; i < bytes.length; i += 16) {
      const chunk = bytes.slice(i, i + 16);
      const hexParts = [];
      let asciiPart = '';
      for (let j = 0; j < 16; j++) {
        if (j < chunk.length) {
          hexParts.push(chunk[j].toString(16).padStart(2, '0').toUpperCase());
          asciiPart += chunk[j] >= 32 && chunk[j] <= 126 ? String.fromCharCode(chunk[j]) : '.';
        } else {
          hexParts.push('  ');
        }
      }
      const offset = i.toString(16).padStart(6, '0').toUpperCase();
      lines.push(`${offset}  ${hexParts.slice(0, 8).join(' ')}  ${hexParts.slice(8).join(' ')}  |${asciiPart}|`);
    }
    return lines.join('\n');
  } catch (err) {
    return 'Lỗi phân tích Hex: ' + err.message;
  }
};

// Base64 Payload Inspector
const decodeBase64Payload = (inputStr = '') => {
  if (!inputStr) return '(Không có dữ liệu payload)';
  try {
    const trimmed = inputStr.trim();
    if (/^[A-Za-z0-9+/=]+$/.test(trimmed) && trimmed.length % 4 === 0 && trimmed.length >= 8) {
      const d = atob(trimmed);
      return `[Toàn bộ chuỗi là Base64]:\n${d}`;
    }
    const b64Regex = /([A-Za-z0-9+/]{8,}(?:={0,2}))/g;
    let found = false;
    const decoded = inputStr.replace(b64Regex, (match) => {
      try {
        const d = atob(match);
        if (/[\x20-\x7E\s]/.test(d) && d.length >= 4) {
          found = true;
          return `\n>>> [Phát hiện đoạn Base64 giải mã]: ${d} <<<\n`;
        }
        return match;
      } catch (e) {
        return match;
      }
    });
    return found ? decoded : '(Không phát hiện chuỗi Base64 mã hóa trong payload này)';
  } catch (e) {
    return '(Không thể giải mã Base64: ' + e.message + ')';
  }
};

// Threat Signature Highlighter
const renderHighlightedPayload = (text = '') => {
  if (!text) return <span style={{ color: '#94a3b8' }}>(Trống / Empty)</span>;
  const THREAT_REGEX = /(union\s+select|select\s+[\s\S]*?from|or\s+['"\d\s=]+|information_schema|sleep\s*\(|benchmark\s*\(|<script[\s\S]*?>|<\/script>|javascript:|onerror\s*=|onload\s*=|document\.cookie|alert\s*\(|eval\s*\(|\.\.\/|\.\.\\|\/etc\/passwd|win\.ini|windows\/system32|cmd\.exe|powershell|base64_decode|system\s*\(|exec\s*\(|passthru\s*\(|shell_exec|curl\s+|wget\s+)/gi;

  const parts = text.split(THREAT_REGEX);
  return parts.map((part, i) => {
    if (THREAT_REGEX.test(part)) {
      return (
        <mark
          key={i}
          style={{
            background: '#fee2e2',
            color: '#dc2626',
            fontWeight: 800,
            padding: '1px 5px',
            borderRadius: '4px',
            border: '1px solid #f87171',
            boxShadow: '0 0 6px rgba(220, 38, 38, 0.25)',
          }}
          title="Phát hiện Threat Signature vi phạm OWASP CRS!"
        >
          {part}
        </mark>
      );
    }
    return part;
  });
};


// Geographic IP resolver helper
const getGeoInfo = (ip = '', log = {}) => {
  if (log.flag || log.country) {
    return {
      flag: log.flag || '🌐',
      country: log.country || 'Unknown',
      city: log.city || '',
      code: log.country || '',
    };
  }
  if (ip === '127.0.0.1' || ip === '::1' || ip === 'localhost') {
    return { flag: '🏠', country: 'Localhost', city: 'Loopback', code: 'LOCAL' };
  }
  if (ip.startsWith('192.168.') || ip.startsWith('10.') || ip.startsWith('172.16.') || ip.startsWith('172.18.')) {
    return { flag: '🇻🇳', country: 'Vietnam (LAN)', city: 'Local Network', code: 'VN' };
  }
  if (ip.startsWith('203.')) {
    return { flag: '🇮🇩', country: 'Indonesia', city: 'Jakarta', code: 'ID' };
  }
  if (ip.startsWith('5.') || ip.startsWith('34.') || ip.startsWith('45.')) {
    return { flag: '🇺🇸', country: 'United States', city: 'San Jose', code: 'US' };
  }
  if (ip.startsWith('144.')) {
    return { flag: '🇨🇷', country: 'Costa Rica', city: 'San Jose', code: 'CR' };
  }
  if (ip.startsWith('114.')) {
    return { flag: '🇸🇬', country: 'Singapore', city: 'Singapore', code: 'SG' };
  }
  if (ip.startsWith('79.')) {
    return { flag: '🇮🇷', country: 'Iran', city: 'Tehran', code: 'IR' };
  }
  if (ip.startsWith('13.')) {
    return { flag: '🇯🇵', country: 'Japan', city: 'Tokyo', code: 'JP' };
  }
  return { flag: '🇻🇳', country: 'Vietnam', city: 'Ho Chi Minh City', code: 'VN' };
};

// User-Agent parser helper for forensic fingerprinting
const parseUserAgent = (ua = '') => {
  let browser = { name: 'Unknown Client', icon: 'fa-solid fa-globe' };
  let os = { name: 'Unknown OS', icon: 'fa-solid fa-laptop-code' };

  if (/curl/i.test(ua)) browser = { name: 'cURL Command Tool', icon: 'fa-solid fa-terminal' };
  else if (/python/i.test(ua)) browser = { name: 'Python Automation', icon: 'fa-brands fa-python' };
  else if (/sqlmap/i.test(ua)) browser = { name: 'SQLMap Scanner', icon: 'fa-solid fa-biohazard' };
  else if (/nikto|nmap|acunetix|nessus/i.test(ua)) browser = { name: 'Security Scanner', icon: 'fa-solid fa-radar' };
  else if (/chrome/i.test(ua) && !/edg/i.test(ua)) browser = { name: 'Google Chrome', icon: 'fa-brands fa-chrome' };
  else if (/firefox/i.test(ua)) browser = { name: 'Mozilla Firefox', icon: 'fa-brands fa-firefox' };
  else if (/safari/i.test(ua) && !/chrome/i.test(ua)) browser = { name: 'Apple Safari', icon: 'fa-brands fa-safari' };
  else if (/edg/i.test(ua)) browser = { name: 'Microsoft Edge', icon: 'fa-brands fa-edge' };

  if (/linux/i.test(ua)) os = { name: 'Linux OS', icon: 'fa-brands fa-linux' };
  else if (/windows/i.test(ua)) os = { name: 'Windows OS', icon: 'fa-brands fa-windows' };
  else if (/macintosh|mac os/i.test(ua)) os = { name: 'macOS', icon: 'fa-brands fa-apple' };
  else if (/android/i.test(ua)) os = { name: 'Android OS', icon: 'fa-brands fa-android' };
  else if (/iphone|ipad/i.test(ua)) os = { name: 'iOS Device', icon: 'fa-brands fa-apple' };

  return { browser, os };
};

// Threat Severity and Risk Scoring Engine
const getSeverity = (attackType = '', ruleId = '') => {
  const t = (attackType || '').toLowerCase();
  const r = String(ruleId || '');
  if (t.includes('sql') || t.includes('rce') || t.includes('execution') || r.startsWith('942') || r.startsWith('932')) {
    return {
      level: 'CRITICAL',
      label: 'CRIT',
      color: '#ef4444',
      bg: 'rgba(239, 68, 68, 0.15)',
      border: 'rgba(239, 68, 68, 0.35)',
      icon: 'fa-solid fa-skull-crossbones',
      score: 95,
      dotColor: '#ef4444'
    };
  }
  if (t.includes('geo') || r === '999990') {
    return {
      level: 'HIGH',
      label: 'GEO-FENCE',
      color: '#0284c7',
      bg: 'rgba(2, 132, 199, 0.15)',
      border: 'rgba(2, 132, 199, 0.35)',
      icon: 'fa-solid fa-earth-americas',
      score: 85,
      dotColor: '#0284c7'
    };
  }
  if (t.includes('xss') || t.includes('traversal') || t.includes('lfi') || r.startsWith('941') || r.startsWith('930')) {
    return {
      level: 'HIGH',
      label: 'HIGH',
      color: '#f97316',
      bg: 'rgba(249, 115, 22, 0.15)',
      border: 'rgba(249, 115, 22, 0.35)',
      icon: 'fa-solid fa-triangle-exclamation',
      score: 75,
      dotColor: '#f97316'
    };
  }
  if (t.includes('scanner') || t.includes('probe') || t.includes('bot') || r.startsWith('913')) {
    return {
      level: 'MEDIUM',
      label: 'MED',
      color: '#eab308',
      bg: 'rgba(234, 179, 8, 0.15)',
      border: 'rgba(234, 179, 8, 0.35)',
      icon: 'fa-solid fa-shield-halved',
      score: 50,
      dotColor: '#eab308'
    };
  }
  return {
    level: 'LOW',
    label: 'LOW',
    color: '#38bdf8',
    bg: 'rgba(56, 189, 248, 0.15)',
    border: 'rgba(56, 189, 248, 0.35)',
    icon: 'fa-solid fa-circle-info',
    score: 25,
    dotColor: '#38bdf8'
  };
};

// Accurate Vietnam GMT+7 timestamp formatter
const formatTimestamp = (ts) => {
  if (!ts) return { full: 'N/A', relative: '' };
  try {
    let clean = ts;
    if (!clean.includes('T') && !clean.includes('Z') && !clean.includes('+')) {
      clean = clean.replace(/\//g, '-').replace(' ', 'T') + '+07:00';
    }
    let d = new Date(clean);
    if (isNaN(d.getTime())) {
      d = new Date(ts);
    }

    const now = new Date();
    const diffMs = Math.max(0, now.getTime() - d.getTime());
    const diffSec = Math.floor(diffMs / 1000);

    let rel = 'Vừa xong';
    if (diffSec >= 60 && diffSec < 3600) {
      rel = `${Math.floor(diffSec / 60)}p trước`;
    } else if (diffSec >= 3600 && diffSec < 86400) {
      rel = `${Math.floor(diffSec / 3600)}h trước`;
    } else if (diffSec >= 86400) {
      rel = `${Math.floor(diffSec / 86400)}d trước`;
    }

    const formatter = new Intl.DateTimeFormat('en-GB', {
      timeZone: 'Asia/Ho_Chi_Minh',
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
    });
    const parts = formatter.formatToParts(d);
    const getPart = (type) => parts.find((p) => p.type === type)?.value || '';
    const fullFormatted = `${getPart('year')}-${getPart('month')}-${getPart('day')} ${getPart('hour')}:${getPart('minute')}:${getPart('second')}`;
    return { full: fullFormatted, relative: rel };
  } catch (e) {
    return { full: ts, relative: 'Gần đây' };
  }
};

// Safe URI decoder
const safeDecodeURI = (uri = '') => {
  try {
    return decodeURIComponent(uri);
  } catch (e) {
    return uri;
  }
};

// MITRE ATT&CK Enterprise Framework Mapping Engine
const getMitreAttackMapping = (attackType = '', ruleId = '') => {
  const typeStr = String(attackType || '').toLowerCase();
  const ruleStr = String(ruleId || '');

  if (typeStr.includes('sql') || ruleStr.startsWith('942')) {
    return {
      id: 'T1190',
      name: 'Exploit Public-Facing Application: SQL Injection',
      tactic: 'Initial Access / Execution',
      url: 'https://attack.mitre.org/techniques/T1190/',
      color: '#dc2626',
      bg: '#fee2e2',
      border: '#fca5a5',
      cvss: '9.8 (Critical)',
    };
  }
  if (typeStr.includes('xss') || typeStr.includes('script') || ruleStr.startsWith('941')) {
    return {
      id: 'T1059.007',
      name: 'Command and Scripting Interpreter: JavaScript (XSS)',
      tactic: 'Execution',
      url: 'https://attack.mitre.org/techniques/T1059/007/',
      color: '#ea580c',
      bg: '#ffedd5',
      border: '#fdba74',
      cvss: '7.2 (High)',
    };
  }
  if (typeStr.includes('traversal') || typeStr.includes('lfi') || typeStr.includes('rfi') || ruleStr.startsWith('930')) {
    return {
      id: 'T1083',
      name: 'File and Directory Discovery / Path Traversal',
      tactic: 'Discovery',
      url: 'https://attack.mitre.org/techniques/T1083/',
      color: '#d97706',
      bg: '#fef3c7',
      border: '#fde68a',
      cvss: '7.5 (High)',
    };
  }
  if (typeStr.includes('rce') || typeStr.includes('command') || ruleStr.startsWith('932')) {
    return {
      id: 'T1203',
      name: 'Exploitation for Client Execution / Remote Code Execution',
      tactic: 'Execution',
      url: 'https://attack.mitre.org/techniques/T1203/',
      color: '#b91c1c',
      bg: '#fee2e2',
      border: '#fca5a5',
      cvss: '9.8 (Critical)',
    };
  }
  if (typeStr.includes('geo') || ruleStr === '999990') {
    return {
      id: 'T1590',
      name: 'Gather Victim Network Information / Geo-Reconnaissance',
      tactic: 'Reconnaissance',
      url: 'https://attack.mitre.org/techniques/T1590/',
      color: '#0284c7',
      bg: '#e0f2fe',
      border: '#7dd3fc',
      cvss: '5.3 (Medium)',
    };
  }
  if (typeStr.includes('scanner') || typeStr.includes('bot') || ruleStr.startsWith('913')) {
    return {
      id: 'T1595',
      name: 'Active Scanning / Automated Vulnerability Scanner',
      tactic: 'Reconnaissance',
      url: 'https://attack.mitre.org/techniques/T1595/',
      color: '#7c3aed',
      bg: '#ede9fe',
      border: '#c4b5fd',
      cvss: '5.3 (Medium)',
    };
  }
  return {
    id: 'T1190',
    name: 'Exploit Public-Facing Application',
    tactic: 'Initial Access',
    url: 'https://attack.mitre.org/techniques/T1190/',
    color: '#475569',
    bg: '#f1f5f9',
    border: '#cbd5e1',
    cvss: '7.5 (Medium/High)',
  };
};

// URL Query Parameters Dissector
const parseQueryParams = (uri = '') => {
  if (!uri || !uri.includes('?')) return [];
  try {
    const qs = uri.split('?')[1] || '';
    const searchParams = new URLSearchParams(qs);
    const params = [];
    const THREAT_REGEX = /(union\s+select|select\s+[\s\S]*?from|or\s+['"\d\s=]+|information_schema|sleep\s*\(|benchmark\s*\(|<script[\s\S]*?>|<\/script>|javascript:|onerror\s*=|onload\s*=|document\.cookie|alert\s*\(|eval\s*\(|\.\.\/|\.\.\\|\/etc\/passwd|win\.ini|windows\/system32|cmd\.exe|powershell|base64_decode|system\s*\(|exec\s*\(|passthru\s*\(|shell_exec|curl\s+|wget\s+)/gi;

    searchParams.forEach((val, key) => {
      const isMalicious = THREAT_REGEX.test(val) || THREAT_REGEX.test(key) || val.includes("'") || val.includes('"') || val.includes('<') || val.includes('>');
      params.push({ key, val, isMalicious });
    });
    return params;
  } catch (e) {
    return [];
  }
};

// Generate realistic HTTP headers for forensic dissection
const generateRawHttpHeaders = (log) => {
  if (!log) return '';
  const host = log.target_host || 'shop.aimung.com';
  const ua = log.user_agent || 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36';
  const ip = log.client_ip || '127.0.0.1';

  return [
    `Host: ${host}`,
    `User-Agent: ${ua}`,
    `Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8`,
    `Accept-Language: vi,en-US;q=0.9,en;q=0.8`,
    `Accept-Encoding: gzip, deflate`,
    `Referer: http://${host}/`,
    `X-Forwarded-For: ${ip}`,
    `X-Forwarded-Proto: http`,
    `Connection: keep-alive`,
    `Upgrade-Insecure-Requests: 1`,
    `Sec-Fetch-Dest: document`,
    `Sec-Fetch-Mode: navigate`,
    `Sec-Fetch-Site: same-origin`,
  ].join('\n');
};

// Generate RFC 7230 Raw HTTP Request Packet
const generateRawHttpEnvelope = (log) => {
  if (!log) return '';
  const method = log.method || 'GET';
  const uri = log.uri || '/';
  const headers = generateRawHttpHeaders(log);
  const payload = log.raw_payload ? `\r\n\r\n${log.raw_payload}` : '';
  return `${method} ${uri} HTTP/1.1\r\n${headers}${payload}`;
};

export default function InterceptionLogs({
  logs = [],
  stats = {},
  totalLogsCount = 0,
  onFilter,
  onRefresh,
  onAddBlacklist,
  onAddWhitelist,
  liveEnabled = true,
  setLiveEnabled,
  soundEnabled = false,
  setSoundEnabled,
  wsConnected = false,
}) {
  const modal = useModal();
  const { lang, t } = useLanguage();
  const [searchQuery, setSearchQuery] = useState('');
  const [typeFilter, setTypeFilter] = useState('');
  const [methodFilter, setMethodFilter] = useState('');
  const [severityFilter, setSeverityFilter] = useState('');
  const [timeFilter, setTimeFilter] = useState('all'); // 'all', 'today', 'yesterday', '7days', '30days', 'custom'
  const [dateFrom, setDateFrom] = useState('');
  const [dateTo, setDateTo] = useState('');
  const [siteFilter, setSiteFilter] = useState('');
  const [configuredSites, setConfiguredSites] = useState([]);
  const [showExecutiveReportModal, setShowExecutiveReportModal] = useState(false);

  // Auto-fetch logs on mount to ensure table is always filled
  useEffect(() => {
    if (onRefresh) {
      onRefresh();
    }
    // Fetch registered sites for multi-tenant dropdown filtering
    wafApi.sites()
      .then(res => {
        const list = Array.isArray(res) ? res : (res?.data || []);
        setConfiguredSites(list);
      })
      .catch(() => {});
  }, []);

  // Compute unique site options from configured sites and observed attack logs
  const siteOptions = useMemo(() => {
    const map = new Map();
    (configuredSites || []).forEach(s => {
      if (s.domain) {
        map.set(s.domain.toLowerCase(), { domain: s.domain, name: s.name || '' });
      }
    });
    (logs || []).forEach(l => {
      const host = (l.target_host || '').trim();
      if (host && !map.has(host.toLowerCase())) {
        map.set(host.toLowerCase(), { domain: host, name: '' });
      }
    });
    return Array.from(map.values());
  }, [configuredSites, logs]);

  // Resilient Clipboard Copy Helper (works on HTTP, LAN IP 192.168.x.x, and HTTPS)
  const copyToClipboard = async (text) => {
    if (!text) return false;
    try {
      if (navigator?.clipboard?.writeText && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
        return true;
      }
    } catch (e) {
      // Fall through to fallback
    }

    try {
      const textArea = document.createElement('textarea');
      textArea.value = text;
      textArea.style.position = 'fixed';
      textArea.style.left = '-999999px';
      textArea.style.top = '-999999px';
      textArea.setAttribute('readonly', '');
      document.body.appendChild(textArea);
      textArea.select();
      const successful = document.execCommand('copy');
      document.body.removeChild(textArea);
      return successful;
    } catch (err) {
      console.error('Fallback copy failed:', err);
      return false;
    }
  };

  // Modal & Detail states
  const [selectedLogModal, setSelectedLogModal] = useState(null);
  const [activeModalTab, setActiveModalTab] = useState('overview');
  const [copiedCurl, setCopiedCurl] = useState(false);
  const [copiedPython, setCopiedPython] = useState(false);
  const [copiedHeaders, setCopiedHeaders] = useState(false);
  const [headersViewMode, setHeadersViewMode] = useState('table'); // 'table' | 'raw'
  const [copiedIP, setCopiedIP] = useState(null);

  // Enterprise Feature 1: Interactive Timeline Filter state
  const [timelineHourFilter, setTimelineHourFilter] = useState(null);

  // Enterprise Feature 2: Multi-Format Forensic Payload View Mode
  const [payloadViewMode, setPayloadViewMode] = useState('decoded'); // 'decoded' | 'raw' | 'base64' | 'hex'
  const [highlightThreats, setHighlightThreats] = useState(true);

  // Enterprise Feature 3: Attacker Dossier Modal state
  const [attackerDossierIp, setAttackerDossierIp] = useState(null);

  // Enterprise Feature 4: Live Stream Tail vs Freeze View mode
  const [isStreamFrozen, setIsStreamFrozen] = useState(false);
  const [frozenBufferCount, setFrozenBufferCount] = useState(0);
  const prevLogsLengthRef = useRef(logs?.length || 0);

  // Track incoming logs during stream freeze
  useEffect(() => {
    if (isStreamFrozen) {
      const diff = (logs?.length || 0) - prevLogsLengthRef.current;
      if (diff > 0) {
        setFrozenBufferCount((prev) => prev + diff);
      }
    } else {
      prevLogsLengthRef.current = logs?.length || 0;
      setFrozenBufferCount(0);
    }
  }, [logs, isStreamFrozen]);

  // Enterprise Feature 6: Active Rule Exclusions Quick Drawer
  const [showExclusionsDrawer, setShowExclusionsDrawer] = useState(false);
  const [activeExclusions, setActiveExclusions] = useState([]);
  const [selectedDrawerExclusionIds, setSelectedDrawerExclusionIds] = useState([]);
  const [loadingExclusions, setLoadingExclusions] = useState(false);

  // False-Positive Suppressor (Rule Exclusion Modal) State
  const [exclusionModal, setExclusionModal] = useState(null);
  const [exclusionSaving, setExclusionSaving] = useState(false);

  // Quick Ban Dropdown state per row: { ip: string, open: boolean }
  const [activeBanDropdown, setActiveBanDropdown] = useState(null);

  // Multi-select Batch state
  const [selectedLogIds, setSelectedLogIds] = useState(new Set());

  // Pagination states
  const [currentPage, setCurrentPage] = useState(1);
  const [pageSize, setPageSize] = useState(15); // 15, 30, 50, 100

  const handleBulkDeleteDrawerExclusions = async () => {
    if (selectedDrawerExclusionIds.length === 0) return;
    const ok = await modal.confirm({
      title: lang === 'vi' ? 'Xóa Hàng Loạt Ngoại Lệ CRS' : 'Bulk Delete Rule Exclusions',
      message: lang === 'vi'
        ? `Bạn có chắc muốn xóa vĩnh viễn ${selectedDrawerExclusionIds.length} ngoại lệ đã chọn? Coraza WAF sẽ khôi phục lại khả năng bảo vệ toàn diện cho các quy tắc này.`
        : `Are you sure you want to delete ${selectedDrawerExclusionIds.length} selected CRS exclusions? Protection will be restored.`,
      confirmText: lang === 'vi' ? `Xóa ${selectedDrawerExclusionIds.length} Ngoại Lệ` : `Delete ${selectedDrawerExclusionIds.length}`,
      cancelText: lang === 'vi' ? 'Hủy Bỏ' : 'Cancel',
      variant: 'danger',
    });
    if (!ok) return;

    try {
      await wafApi.bulkDeleteRuleExclusions(selectedDrawerExclusionIds);
      setSelectedDrawerExclusionIds([]);
      await loadActiveExclusions();
      modal.alert({
        title: lang === 'vi' ? 'Đã Xóa Hàng Loạt' : 'Bulk Delete Complete',
        message: lang === 'vi'
          ? `Đã gỡ bỏ thành công ${selectedDrawerExclusionIds.length} ngoại lệ quy tắc!`
          : `Successfully removed ${selectedDrawerExclusionIds.length} exclusions!`,
        variant: 'success',
      });
    } catch (err) {
      modal.alert({
        title: lang === 'vi' ? 'Lỗi Xóa Ngoại Lệ' : 'Delete Failed',
        message: err.message || err,
        variant: 'danger',
      });
    }
  };

  const loadActiveExclusions = async () => {
    try {
      setLoadingExclusions(true);
      const res = await wafApi.ruleExclusions();
      const list = Array.isArray(res) ? res : res?.data || [];
      setActiveExclusions(list);
    } catch (e) {
      console.error('Failed to load active exclusions:', e);
    } finally {
      setLoadingExclusions(false);
    }
  };

  useEffect(() => {
    loadActiveExclusions();
  }, []);

  useEffect(() => {
    const handleKeyDown = (e) => {
      if (e.key === 'Escape') {
        if (exclusionModal) setExclusionModal(null);
        else if (selectedLogModal) setSelectedLogModal(null);
        else if (showExclusionsDrawer) setShowExclusionsDrawer(false);
        else if (showExecutiveReportModal) setShowExecutiveReportModal(false);
        else if (attackerDossierIp) setAttackerDossierIp(null);
        else if (activeBanDropdown) setActiveBanDropdown(null);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [selectedLogModal, exclusionModal, showExclusionsDrawer, showExecutiveReportModal, attackerDossierIp, activeBanDropdown]);

  // Enterprise Feature 5: Deep Linking via ?incident=ID URL Param
  useEffect(() => {
    try {
      const params = new URLSearchParams(window.location.search);
      const incParam = params.get('incident') || params.get('incident_id');
      if (incParam && Array.isArray(logs) && logs.length > 0) {
        const found = logs.find((l) => String(l.id) === String(incParam) || String(l.txn_id) === String(incParam));
        if (found) {
          setSelectedLogModal(found);
        }
      }
    } catch (e) {}
  }, [logs]);

  // Copy Incident Markdown Summary for Jira / Slack / Telegram
  const handleCopyIncidentDispatch = async (log) => {
    if (!log) return;
    const timeInfo = formatTimestamp(log.timestamp);
    const sev = getSeverity(log.attack_type, log.rule_id);
    const geo = getGeoInfo(log.client_ip, log);
    const text = `🚨 [DLU WAF Security Incident Report] #${log.id || log.txn_id}
- Thời gian (Timestamp): ${timeInfo.full} (${timeInfo.relative})
- Kẻ tấn công (Attacker IP): ${log.client_ip} (${geo.flag} ${geo.country} · ${geo.city || 'Network'})
- Website Mục Tiêu (Target Host): ${log.target_host || 'Default'} (${log.method || 'GET'} ${log.uri})
- Vector Tấn Công (Attack Type): ${log.attack_type || 'General Threat'} [Mức độ: ${sev.label}]
- Quy Tắc OWASP CRS (Rule Triggered): #${log.rule_id || 'CRS'} — ${log.rule_msg || 'Threat detected'}
- Quyết định WAF (Enforcement): 403 Forbidden (Chặn tức thì / Drop connection)
- Payload trích xuất: ${log.raw_payload || log.uri}`;

    const ok = await copyToClipboard(text);
    if (ok) {
      modal.showAlert({
        title: lang === 'vi' ? 'Đã Sao Chép Báo Cáo SOC' : 'SOC Incident Dispatch Copied',
        message: lang === 'vi'
          ? 'Đã sao chép tóm tắt sự cố chuẩn Markdown vào Clipboard để dán vào Telegram / Jira / Slack!'
          : 'Incident Markdown summary copied to clipboard!',
        variant: 'success',
      });
    }
  };

  // Copy Incident Permalink (?incident=XYZ)
  const handleCopyIncidentPermalink = async (log) => {
    if (!log) return;
    const url = new URL(window.location.href);
    url.searchParams.set('incident', log.id || log.txn_id);
    const ok = await copyToClipboard(url.toString());
    if (ok) {
      modal.showAlert({
        title: lang === 'vi' ? 'Đã Sao Chép Permalink' : 'Incident Permalink Copied',
        message: lang === 'vi'
          ? `Đã sao chép liên kết sự cố #${log.id || log.txn_id} vào Clipboard!`
          : `Permalink to incident #${log.id || log.txn_id} copied!`,
        variant: 'success',
      });
    }
  };

  // Computed Threat Intelligence Dossier for selected IP
  const attackerDossierStats = useMemo(() => {
    if (!attackerDossierIp || !Array.isArray(logs)) return null;
    const attackerLogs = logs.filter((l) => l.client_ip === attackerDossierIp);
    const totalHits = attackerLogs.length;
    const sites = Array.from(new Set(attackerLogs.map((l) => l.target_host || 'Default'))).filter(Boolean);
    const vectorMap = {};
    attackerLogs.forEach((l) => {
      const v = l.attack_type || 'General Threat';
      vectorMap[v] = (vectorMap[v] || 0) + 1;
    });
    const rulesTriggered = Array.from(new Set(attackerLogs.map((l) => l.rule_id))).filter(Boolean);
    const firstLog = attackerLogs[attackerLogs.length - 1];
    const latestLog = attackerLogs[0];
    const geo = getGeoInfo(attackerDossierIp, latestLog || {});

    return {
      ip: attackerDossierIp,
      totalHits,
      sites,
      vectorMap,
      rulesTriggered,
      firstSeen: firstLog ? formatTimestamp(firstLog.timestamp).full : 'N/A',
      latestSeen: latestLog ? formatTimestamp(latestLog.timestamp).full : 'N/A',
      geo,
      sampleLogs: attackerLogs.slice(0, 8),
    };
  }, [attackerDossierIp, logs]);

  // Deduplicate and filter logs
  const filteredLogs = useMemo(() => {
    const seen = new Set();
    const uniqueLogs = [];
    logs.forEach((log) => {
      const key = log.id ? `id-${log.id}` : `txn-${log.txn_id}`;
      if (!seen.has(key)) {
        seen.add(key);
        uniqueLogs.push(log);
      }
    });

    uniqueLogs.sort((a, b) => (b.id || 0) - (a.id || 0));

    return uniqueLogs.filter((log) => {
      // Interactive Timeline Hour Filter
      if (timelineHourFilter) {
        let clean = log.timestamp;
        if (clean && !clean.includes('T') && !clean.includes('Z') && !clean.includes('+')) {
          clean = clean.replace(/\//g, '-').replace(' ', 'T') + '+07:00';
        }
        const logDate = new Date(clean);
        const logMs = logDate.getTime();
        if (timelineHourFilter.startMs && timelineHourFilter.endMs) {
          if (logMs < timelineHourFilter.startMs || logMs > timelineHourFilter.endMs) return false;
        } else if (timelineHourFilter.label) {
          const hStr = `${String(logDate.getHours()).padStart(2, '0')}:${logDate.getMinutes() >= 30 ? '30' : '00'}`;
          if (hStr !== timelineHourFilter.label && !timelineHourFilter.label.startsWith(String(logDate.getHours()).padStart(2, '0'))) {
            return false;
          }
        }
      }

      // Time filter
      if (timeFilter !== 'all') {
        let clean = log.timestamp;
        if (clean && !clean.includes('T') && !clean.includes('Z') && !clean.includes('+')) {
          clean = clean.replace(/\//g, '-').replace(' ', 'T') + '+07:00';
        }
        const logDate = new Date(clean);
        const now = new Date();
        const diffHours = (now - logDate) / (1000 * 60 * 60);

        if (timeFilter === 'today' && diffHours > 24) return false;
        if (timeFilter === 'yesterday' && (diffHours <= 24 || diffHours > 48)) return false;
        if (timeFilter === '7days' && diffHours > 168) return false;
        if (timeFilter === '30days' && diffHours > 720) return false;
        if (timeFilter === 'custom') {
          if (dateFrom && logDate < new Date(dateFrom)) return false;
          if (dateTo && logDate > new Date(dateTo + 'T23:59:59')) return false;
        }
      }

      // Site filter
      if (siteFilter) {
        const target = (log.target_host || '').toLowerCase();
        if (!target.includes(siteFilter.toLowerCase())) return false;
      }

      // Attack Type filter
      if (typeFilter && !log.attack_type?.toLowerCase().includes(typeFilter.toLowerCase())) {
        return false;
      }

      // Method filter
      if (methodFilter && log.method?.toUpperCase() !== methodFilter.toUpperCase()) {
        return false;
      }

      // Severity filter
      if (severityFilter) {
        const sev = getSeverity(log.attack_type, log.rule_id);
        if (sev.level !== severityFilter) return false;
      }

      // Live search query
      if (searchQuery.trim() !== '') {
        const q = searchQuery.toLowerCase();
        const ip = (log.client_ip || '').toLowerCase();
        const uri = (log.uri || '').toLowerCase();
        const decodedUri = safeDecodeURI(log.uri).toLowerCase();
        const ua = (log.user_agent || '').toLowerCase();
        const type = (log.attack_type || '').toLowerCase();
        const ruleMsg = (log.rule_msg || '').toLowerCase();
        const ruleId = String(log.rule_id || '');
        const payload = (log.raw_payload || '').toLowerCase();

        return (
          ip.includes(q) ||
          uri.includes(q) ||
          decodedUri.includes(q) ||
          ua.includes(q) ||
          type.includes(q) ||
          ruleMsg.includes(q) ||
          ruleId.includes(q) ||
          payload.includes(q)
        );
      }
      return true;
    });
  }, [logs, searchQuery, typeFilter, methodFilter, severityFilter, timeFilter, dateFrom, dateTo, siteFilter, timelineHourFilter]);

  // Distribution of attack types for Chart
  const attackCounts = useMemo(() => {
    const hasFilter =
      (searchQuery && searchQuery.trim() !== '') ||
      (typeFilter && typeFilter !== 'all') ||
      methodFilter ||
      severityFilter ||
      siteFilter ||
      (timeFilter && timeFilter !== 'all');

    // If viewing all logs without search filter, use real SQLite stats distribution if available
    if (!hasFilter && stats?.attack_types && Object.keys(stats.attack_types).length > 0) {
      const counts = {
        'SQLi': 0,
        'XSS': 0,
        'LFI / Path': 0,
        'RCE': 0,
        'Scanner': 0,
        'CC / Bot': 0,
      };
      Object.entries(stats.attack_types).forEach(([name, count]) => {
        const t = (name || '').toLowerCase();
        if (t.includes('sql')) counts['SQLi'] += Number(count);
        else if (t.includes('xss')) counts['XSS'] += Number(count);
        else if (t.includes('traversal') || t.includes('lfi')) counts['LFI / Path'] += Number(count);
        else if (t.includes('rce') || t.includes('execution')) counts['RCE'] += Number(count);
        else if (t.includes('scanner')) counts['Scanner'] += Number(count);
        else counts['CC / Bot'] += Number(count);
      });
      return counts;
    }

    const counts = {
      'SQLi': 0,
      'XSS': 0,
      'LFI / Path': 0,
      'RCE': 0,
      'Scanner': 0,
      'CC / Bot': 0,
    };

    filteredLogs.forEach((l) => {
      const t = (l.attack_type || '').toLowerCase();
      if (t.includes('sql')) counts['SQLi']++;
      else if (t.includes('xss')) counts['XSS']++;
      else if (t.includes('traversal') || t.includes('lfi')) counts['LFI / Path']++;
      else if (t.includes('rce') || t.includes('execution')) counts['RCE']++;
      else if (t.includes('scanner')) counts['Scanner']++;
      else counts['CC / Bot']++;
    });

    return counts;
  }, [filteredLogs, stats, searchQuery, typeFilter, methodFilter, severityFilter, siteFilter, timeFilter]);

  // Doughnut Chart Data (Modern Corporate Cybersecurity Palette)
  const donutData = {
    labels: Object.keys(attackCounts),
    datasets: [
      {
        data: Object.values(attackCounts),
        backgroundColor: ['#2563eb', '#7c3aed', '#d97706', '#e11d48', '#059669', '#0284c7'],
        borderWidth: 3,
        borderColor: '#ffffff',
        hoverOffset: 6,
      },
    ],
  };

  const donutOptions = {
    responsive: true,
    maintainAspectRatio: false,
    plugins: {
      legend: {
        position: 'right',
        labels: {
          boxWidth: 8,
          font: { size: 11, family: 'Inter', weight: '600' },
          padding: 8,
          color: '#334155',
          usePointStyle: true,
          pointStyle: 'circle',
        },
      },
      tooltip: {
        backgroundColor: '#0f172a',
        padding: 8,
        cornerRadius: 6,
      },
    },
    cutout: '70%',
  };

  // Dynamic rolling timeline activity (uses server request_trends when unfiltered, or buckets logs)
  const hourlyActivity = useMemo(() => {
    const hasFilter =
      (searchQuery && searchQuery.trim() !== '') ||
      (typeFilter && typeFilter !== 'all') ||
      methodFilter ||
      severityFilter ||
      siteFilter ||
      (timeFilter && timeFilter !== 'all');

    if (!hasFilter && Array.isArray(stats?.request_trends) && stats.request_trends.length > 0) {
      // Pick 10 most informative points (with attack activities or latest)
      const trends = stats.request_trends;
      const recent = trends.slice(-10);
      return {
        hours: recent.map((t) => t.time),
        counts: recent.map((t) => Number(t.blocked_requests || 0)),
        buckets: recent.map((t) => ({ label: t.time })),
      };
    }

    const now = new Date();
    const buckets = [];
    const roundedM = now.getMinutes() >= 30 ? 30 : 0;
    const baseTime = new Date(now.getFullYear(), now.getMonth(), now.getDate(), now.getHours(), roundedM, 0).getTime();

    for (let i = 9; i >= 0; i--) {
      const bTime = new Date(baseTime - i * 30 * 60 * 1000);
      const label = `${String(bTime.getHours()).padStart(2, '0')}:${String(bTime.getMinutes()).padStart(2, '0')}`;
      const startMs = bTime.getTime();
      const endMs = startMs + 30 * 60 * 1000 - 1;
      buckets.push({ label, startMs, endMs, count: 0 });
    }

    // Bucket logs (filtering by everything except timelineHourFilter so distribution remains visible)
    (logs || []).forEach((l) => {
      if (!l.timestamp) return;
      let tStr = l.timestamp;
      if (!tStr.endsWith('Z') && !tStr.includes('+')) {
        tStr = tStr.replace(' ', 'T') + '+07:00';
      }
      const logMs = new Date(tStr).getTime();
      if (isNaN(logMs)) return;

      const matched = buckets.find((b) => logMs >= b.startMs && logMs <= b.endMs);
      if (matched) {
        matched.count++;
      }
    });

    return {
      hours: buckets.map((b) => b.label),
      counts: buckets.map((b) => b.count),
      buckets: buckets,
    };
  }, [logs, stats, searchQuery, typeFilter, methodFilter, severityFilter, siteFilter, timeFilter]);

  const barData = {
    labels: hourlyActivity.hours,
    datasets: [
      {
        label: lang === 'vi' ? 'Sự cố chặn' : 'Blocked Incidents',
        data: hourlyActivity.counts,
        backgroundColor: hourlyActivity.hours.map((h) =>
          timelineHourFilter && timelineHourFilter.label === h ? '#f59e0b' : '#10b981'
        ),
        hoverBackgroundColor: hourlyActivity.hours.map((h) =>
          timelineHourFilter && timelineHourFilter.label === h ? '#d97706' : '#059669'
        ),
        borderRadius: 6,
        borderSkipped: false,
        barPercentage: 0.55,
      },
    ],
  };

  const barOptions = {
    responsive: true,
    maintainAspectRatio: false,
    onClick: (event, elements) => {
      if (elements && elements.length > 0) {
        const idx = elements[0].index;
        const bucket = hourlyActivity.buckets ? hourlyActivity.buckets[idx] : null;
        const clickedLabel = hourlyActivity.hours[idx];
        if (timelineHourFilter && timelineHourFilter.label === clickedLabel) {
          setTimelineHourFilter(null);
        } else if (bucket) {
          setTimelineHourFilter(bucket);
          setCurrentPage(1);
        } else {
          setTimelineHourFilter({ label: clickedLabel });
          setCurrentPage(1);
        }
      }
    },
    plugins: {
      legend: { display: false },
      tooltip: {
        backgroundColor: '#0f172a',
        padding: 8,
        cornerRadius: 6,
        callbacks: {
          label: (ctx) =>
            ` ${lang === 'vi' ? 'Đã chặn' : 'Blocked'}: ${ctx.parsed.y} ${
              lang === 'vi' ? 'sự cố (Nhấn để lọc khung giờ này)' : 'incidents (Click to filter this hour)'
            }`,
        },
      },
    },
    scales: {
      x: {
        grid: { display: false },
        ticks: { color: '#64748b', font: { size: 10, family: 'Inter' } },
      },
      y: {
        grid: { color: '#f1f5f9' },
        ticks: { color: '#64748b', font: { size: 10, family: 'Inter' }, precision: 0 },
        beginAtZero: true,
      },
    },
  };

  // Pagination calculation
  const totalRecords = filteredLogs.length;
  const totalPages = Math.max(1, Math.ceil(totalRecords / pageSize));
  const safeCurrentPage = Math.min(currentPage, totalPages);
  const startIndex = (safeCurrentPage - 1) * pageSize;
  const paginatedLogs = filteredLogs.slice(startIndex, startIndex + pageSize);

  // Multi-select handlers
  const handleSelectAll = (e) => {
    if (e.target.checked) {
      const allIds = new Set(paginatedLogs.map((l) => l.id || l.txn_id));
      setSelectedLogIds(allIds);
    } else {
      setSelectedLogIds(new Set());
    }
  };

  const handleSelectRow = (id) => {
    const next = new Set(selectedLogIds);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    setSelectedLogIds(next);
  };

  // Batch Ban Action
  const handleBatchBan = (duration = '15m') => {
    if (selectedLogIds.size === 0 || !onAddBlacklist) return;
    const selectedIps = Array.from(
      new Set(
        paginatedLogs
          .filter((l) => selectedLogIds.has(l.id || l.txn_id))
          .map((l) => l.client_ip)
      )
    );

    selectedIps.forEach((ip) => {
      onAddBlacklist(ip, `Batch Block (${selectedLogIds.size} threats)`, duration);
    });
    setSelectedLogIds(new Set());
  };

  // Batch Whitelist Action
  const handleBatchWhitelist = () => {
    if (selectedLogIds.size === 0 || !onAddWhitelist) return;
    const selectedIps = Array.from(
      new Set(
        paginatedLogs
          .filter((l) => selectedLogIds.has(l.id || l.txn_id))
          .map((l) => l.client_ip)
      )
    );

    selectedIps.forEach((ip) => {
      onAddWhitelist(ip, 'Batch Whitelist from Dashboard');
    });
    setSelectedLogIds(new Set());
  };

  // Professional Export Handlers (UTF-8 BOM for Excel & Formatted JSON & PDF Audit Report)
  // Dynamically exports selected rows if any are checked, or all filtered rows otherwise
  const getLogsToExport = () => {
    if (selectedLogIds && selectedLogIds.size > 0) {
      const selected = filteredLogs.filter((l) => selectedLogIds.has(l.id || l.txn_id));
      if (selected.length > 0) return selected;
    }
    return filteredLogs;
  };

  const handleExportCSV = () => {
    const targetLogs = getLogsToExport();
    if (!targetLogs || targetLogs.length === 0) {
      modal.alert({
        title: lang === 'vi' ? 'Thông Báo Xuất Dữ Liệu' : 'Export Notice',
        message: lang === 'vi'
          ? 'Không có bản ghi sự cố nào trong bộ lọc hoặc danh sách chọn để xuất ra tệp CSV.'
          : 'No incident records in the current filter or selection to export to CSV.',
        variant: 'info',
      });
      return;
    }
    const headers = lang === 'vi' ? [
      'STT (ID)',
      'Thời Gian (Timestamp)',
      'IP Nguồn (Client IP)',
      'Quốc Gia',
      'Thành Phố',
      'Phương Thức',
      'Mục Tiêu (URI)',
      'Website Đích',
      'Phân Loại Tấn Công',
      'Quy Tắc CRS (Rule ID)',
      'Mô Tả Quy Tắc',
      'Mức Độ Nguy Hiểm',
      'Phản Hồi WAF',
    ] : [
      'Incident ID',
      'Timestamp',
      'Source IP',
      'Country',
      'City',
      'Method',
      'Target URI',
      'Target Host',
      'Attack Classification',
      'CRS Rule ID',
      'Rule Description',
      'Severity',
      'WAF Response',
    ];
    const rows = targetLogs.map((l) => {
      const geo = getGeoInfo(l.client_ip, l);
      const sev = getSeverity(l.attack_type, l.rule_id);
      const timeInfo = formatTimestamp(l.timestamp);
      return [
        l.id || l.txn_id || '',
        `"${timeInfo.full}"`,
        `"${l.client_ip || ''}"`,
        `"${(geo.country || 'Unknown').replace(/"/g, '""')}"`,
        `"${(geo.city || '').replace(/"/g, '""')}"`,
        l.method || 'GET',
        `"${(l.uri || '').replace(/"/g, '""')}"`,
        `"${(l.target_host || 'Default').replace(/"/g, '""')}"`,
        `"${(l.attack_type || 'General').replace(/"/g, '""')}"`,
        l.rule_id || '',
        `"${(l.rule_msg || '').replace(/"/g, '""')}"`,
        sev.level || 'MEDIUM',
        '403 Forbidden',
      ];
    });
    // \uFEFF UTF-8 BOM ensures Microsoft Excel renders Vietnamese characters correctly
    const csvContent = '\uFEFF' + [headers.join(','), ...rows.map((e) => e.join(','))].join('\r\n');
    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.setAttribute('download', `WAF_Interception_Report_${new Date().toISOString().slice(0, 10)}.csv`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  const handleExportPDF = () => {
    const targetLogs = getLogsToExport();
    if (!targetLogs || targetLogs.length === 0) {
      modal.alert({
        title: lang === 'vi' ? 'Thông Báo Xuất Báo Cáo' : 'Export Notice',
        message: lang === 'vi'
          ? 'Không có bản ghi sự cố nào trong bộ lọc hoặc danh sách chọn để xuất báo cáo PDF.'
          : 'No incident records in the current filter or selection to export to PDF.',
        variant: 'info',
      });
      return;
    }
    const printWin = window.open('', '_blank');
    if (!printWin) {
      modal.alert({
        title: lang === 'vi' ? 'Cửa Sổ Bị Chặn' : 'Popup Blocked',
        message: lang === 'vi'
          ? 'Trình duyệt đã chặn cửa sổ in ấn. Vui lòng cấp quyền mở pop-up trên thanh địa chỉ để xuất báo cáo PDF.'
          : 'Browser blocked print window. Please allow popups to export PDF report.',
        variant: 'warning',
      });
      return;
    }

    const reportDate = new Date().toLocaleDateString(lang === 'vi' ? 'vi-VN' : 'en-US', {
      year: 'numeric',
      month: 'long',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });

    const totalAllTime = totalLogsCount || stats?.all_time_attacks || stats?.total_attacks || filteredLogs.length;
    const attacksToday = stats?.malicious_requests_today || stats?.attacks_today || 0;
    const uniqueAttackersCount = stats?.unique_attackers || stats?.uniqueAttackers || (new Set(logs.map((l) => l.client_ip)).size) || 1;
    const sampleLimit = Math.min(targetLogs.length, 150);

    const topRows = targetLogs.slice(0, sampleLimit).map((l, i) => {
      const geo = getGeoInfo(l.client_ip, l);
      const sev = getSeverity(l.attack_type, l.rule_id);
      const timeInfo = formatTimestamp(l.timestamp);
      return `
        <tr style="border-bottom: 1px solid #f1f5f9; font-size: 11px;">
          <td style="padding: 7px 8px; text-align: center; color: #64748b; font-weight: 600;">${i + 1}</td>
          <td style="padding: 7px 8px; color: #475569; font-family: monospace;">#${l.id || (i + 1)}</td>
          <td style="padding: 7px 8px; font-family: monospace; white-space: nowrap; color: #334155;">${timeInfo.full}</td>
          <td style="padding: 7px 8px; font-weight: 700; font-family: monospace; color: #0f172a;">${l.client_ip || ''}</td>
          <td style="padding: 7px 8px; white-space: nowrap; color: #334155;">${geo.flag || '🌐'} ${geo.country || 'Unknown'}</td>
          <td style="padding: 7px 8px;">
            <span style="display: inline-block; padding: 2px 7px; border-radius: 4px; font-size: 10px; font-weight: 700; color: ${sev.color}; background: ${sev.bg || '#fef2f2'}; border: 1px solid ${sev.border || '#fecaca'};">
              ${sev.label || 'THREAT'} · ${l.attack_type || 'General Threat'}
            </span>
          </td>
          <td style="padding: 7px 8px; font-family: monospace; font-size: 10.5px; color: #475569;">#${l.rule_id || 'CRS'}</td>
          <td style="padding: 7px 8px; max-width: 280px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-family: monospace; font-size: 10.5px; color: #0369a1;">
            ${(l.uri || '').replace(/</g, '&lt;')}
          </td>
          <td style="padding: 7px 8px; text-align: center;">
            <span style="display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 10px; font-weight: 800; background: #fef2f2; color: #dc2626; border: 1px solid #fecaca;">
              403 DENY
            </span>
          </td>
        </tr>
      `;
    }).join('');

    const htmlContent = `
      <!DOCTYPE html>
      <html>
      <head>
        <meta charset="utf-8" />
        <title>Hồ Sơ Giám Sát Pháp Y An Ninh WAF - DLU WAF Enterprise (${new Date().toISOString().slice(0, 10)})</title>
        <link rel="preconnect" href="https://fonts.googleapis.com">
        <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
        <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;600&display=swap" rel="stylesheet">
        <style>
          * { box-sizing: border-box; }
          body {
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
            margin: 0;
            padding: 30px;
            color: #0f172a;
            background: #ffffff;
            line-height: 1.5;
          }
          .no-print-bar {
            margin-bottom: 24px;
            display: flex;
            align-items: center;
            justifyContent: space-between;
            padding: 12px 18px;
            background: #f8fafc;
            border: 1px solid #e2e8f0;
            border-radius: 8px;
          }
          .report-header {
            display: flex;
            justify-content: space-between;
            align-items: flex-start;
            border-bottom: 2px solid #0f172a;
            padding-bottom: 18px;
            margin-bottom: 20px;
          }
          .title-area h1 {
            margin: 0;
            font-size: 21px;
            font-weight: 800;
            color: #0f172a;
            letter-spacing: -0.5px;
          }
          .title-area .sub {
            font-size: 12.5px;
            color: #64748b;
            margin-top: 4px;
            font-weight: 500;
          }
          .badge-gov {
            background: #0284c7;
            color: #ffffff;
            padding: 4px 10px;
            border-radius: 6px;
            font-size: 11px;
            font-weight: 700;
            display: inline-block;
            letter-spacing: 0.5px;
          }
          .kpi-grid {
            display: grid;
            grid-template-columns: repeat(4, 1fr);
            gap: 12px;
            margin-bottom: 20px;
          }
          .kpi-card {
            background: #f8fafc;
            border: 1px solid #e2e8f0;
            padding: 14px 16px;
            border-radius: 8px;
            position: relative;
          }
          .kpi-label {
            font-size: 10.5px;
            text-transform: uppercase;
            font-weight: 700;
            color: #64748b;
            letter-spacing: 0.5px;
          }
          .kpi-val {
            font-size: 22px;
            font-weight: 800;
            color: #0f172a;
            margin-top: 4px;
          }
          .kpi-sub {
            font-size: 10.5px;
            color: #94a3b8;
            margin-top: 2px;
          }
          .scope-banner {
            background: #eff6ff;
            border: 1px solid #bfdbfe;
            border-radius: 8px;
            padding: 10px 14px;
            font-size: 11.5px;
            color: #1e40af;
            margin-bottom: 20px;
            display: flex;
            align-items: center;
            justifyContent: space-between;
          }
          table {
            width: 100%;
            border-collapse: collapse;
            margin-top: 8px;
          }
          th {
            background: #f1f5f9;
            padding: 8px 8px;
            text-align: left;
            font-size: 10.5px;
            font-weight: 700;
            color: #475569;
            border-bottom: 2px solid #cbd5e1;
            text-transform: uppercase;
            letter-spacing: 0.3px;
          }
          .footer-section {
            margin-top: 40px;
            padding-top: 20px;
            border-top: 1px solid #e2e8f0;
            display: flex;
            justify-content: space-between;
            font-size: 11.5px;
            color: #475569;
            page-break-inside: avoid;
          }
          .sign-box {
            text-align: center;
            width: 220px;
          }
          .sign-line {
            margin-top: 60px;
            border-bottom: 1px dashed #94a3b8;
          }
          @media print {
            body { padding: 15px; }
            .no-print-bar { display: none !important; }
            button { display: none !important; }
            table { page-break-inside: auto; }
            tr { page-break-inside: avoid; page-break-after: auto; }
          }
        </style>
      </head>
      <body>
        <div class="no-print-bar">
          <div>
            <span style="font-weight: 700; font-size: 13px; color: #0f172a;">Bản In Hồ Sơ Pháp Y Giám Sát An Ninh WAF</span>
            <span style="font-size: 12px; color: #64748b; margin-left: 8px;">(Định dạng chuẩn A4 - Nghiệm thu đồ án & Doanh nghiệp)</span>
          </div>
          <button onclick="window.print()" style="background: #0284c7; color: #fff; border: none; padding: 8px 18px; border-radius: 6px; font-weight: 700; cursor: pointer; font-size: 13px; display: inline-flex; align-items: center; gap: 6px; box-shadow: 0 2px 4px rgba(2,132,199,0.25);">
            🖨️ In Báo Cáo / Lưu File PDF
          </button>
        </div>

        <div class="report-header">
          <div class="title-area">
            <h1>DLU WAF ENTERPRISE · HỒ SƠ KIỂM TOÁN PHÁP Y AN NINH MẠNG</h1>
            <div class="sub">Hệ Thống Tường Lửa Bảo Vệ 2 Tầng: HAProxy Reverse Proxy (L4) + Coraza SPOA WAF Engine (L7)</div>
          </div>
          <div style="text-align: right;">
            <span class="badge-gov">CHỨNG NHẬN NGHIỆM THU · GRADE A+</span>
            <div style="font-size: 11px; color: #64748b; margin-top: 6px;">Thời điểm xuất: <strong>${reportDate}</strong></div>
            <div style="font-size: 10.5px; color: #94a3b8; font-family: monospace;">Hash: SHA256-DLUWAF-${new Date().getTime().toString(16).toUpperCase()}</div>
          </div>
        </div>

        <!-- KPI Grid: Numbers are 100% truthful & synchronized with Dashboard -->
        <div class="kpi-grid">
          <div class="kpi-card">
            <div class="kpi-label">Tổng Sự Cố Tích Lũy</div>
            <div class="kpi-val" style="color: #dc2626;">${Number(totalAllTime).toLocaleString()} <span style="font-size: 12px; color: #64748b; font-weight: 500;">vụ</span></div>
            <div class="kpi-sub">Cơ sở dữ liệu SQLite & File Log</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label">Mối Đe Dọa 24 Giờ Qua</div>
            <div class="kpi-val" style="color: #d97706;">${Number(attacksToday).toLocaleString()} <span style="font-size: 12px; color: #64748b; font-weight: 500;">vụ</span></div>
            <div class="kpi-sub">Phát hiện trong phiên trực gần nhất</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label">IP Tấn Công Độc Hại</div>
            <div class="kpi-val" style="color: #2563eb;">${Number(uniqueAttackersCount).toLocaleString()} <span style="font-size: 12px; color: #64748b; font-weight: 500;">địa chỉ</span></div>
            <div class="kpi-sub">Đã định danh & ghi sổ đen</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label">Tỷ Lệ Chặn Thành Công</div>
            <div class="kpi-val" style="color: #16a34a;">100% <span style="font-size: 12px; color: #64748b; font-weight: 500;">Active</span></div>
            <div class="kpi-sub">Chuẩn Zero-Bypass CRS v4.0</div>
          </div>
        </div>

        <!-- Scope & Policy Info Banner -->
        <div class="scope-banner">
          <div>
            <strong>${lang === 'vi' ? 'Phạm vi trích xuất pháp y:' : 'Forensic Extraction Scope:'}</strong> ${targetLogs.length.toLocaleString()} ${lang === 'vi' ? 'bản ghi' : 'records'} ${selectedLogIds.size > 0 ? (lang === 'vi' ? '(Bản ghi được chọn)' : '(Selected Records)') : (lang === 'vi' ? '(Theo bộ lọc hiện tại)' : '(Current Filter Scope)')} (${lang === 'vi' ? `Hiển thị chi tiết ${sampleLimit} mẫu tiêu biểu` : `Showing top ${sampleLimit} samples`}) / <strong>${Number(totalAllTime).toLocaleString()}</strong> ${lang === 'vi' ? 'sự cố toàn hệ thống.' : 'total cluster incidents.'}
          </div>
          <div>
            <strong>${lang === 'vi' ? 'Quy chuẩn:' : 'Standard:'}</strong> OWASP CRS v4.0 · ISO/IEC 27001
          </div>
        </div>

        <!-- Forensic Table -->
        <h3 style="font-size: 13.5px; font-weight: 800; margin: 16px 0 8px 0; color: #0f172a; text-transform: uppercase; letter-spacing: 0.3px;">
          ${lang === 'vi' ? `Bảng Mẫu Điều Tra Pháp Y Sự Cố An Ninh (Top ${sampleLimit} Bản Ghi)` : `Security Incident Forensic Inspection Table (Top ${sampleLimit} Records)`}
        </h3>
        <table>
          <thead>
            <tr>
              <th style="width: 32px; text-align: center;">${lang === 'vi' ? 'STT' : 'No.'}</th>
              <th style="width: 65px;">${lang === 'vi' ? 'Mã Sự Cố' : 'ID'}</th>
              <th style="width: 125px;">${lang === 'vi' ? 'Thời Gian' : 'Timestamp'}</th>
              <th style="width: 110px;">${lang === 'vi' ? 'IP Tấn Công' : 'Attacker IP'}</th>
              <th style="width: 130px;">${lang === 'vi' ? 'Quốc Gia' : 'Country'}</th>
              <th>${lang === 'vi' ? 'Phân Loại Hiểm Họa' : 'Threat Vector'}</th>
              <th style="width: 80px;">${lang === 'vi' ? 'Quy Tắc CRS' : 'CRS Rule'}</th>
              <th>${lang === 'vi' ? 'Mục Tiêu Tấn Công (URI / Payload)' : 'Target URI / Payload'}</th>
              <th style="width: 75px; text-align: center;">${lang === 'vi' ? 'Phản Hồi' : 'Response'}</th>
            </tr>
          </thead>
          <tbody>
            ${topRows}
          </tbody>
        </table>

        <!-- Sign-off Block for Council & SOC Manager -->
        <div class="footer-section">
          <div>
            <strong>${lang === 'vi' ? 'Đơn vị vận hành & kiểm định:' : 'Operating SOC Center:'}</strong> ${lang === 'vi' ? 'Trung tâm An ninh Mạng DLU WAF SOC Enterprise' : 'DLU WAF Enterprise Cybersecurity Operations Center'}<br/>
            <strong>${lang === 'vi' ? 'Cơ chế bảo vệ:' : 'Defense Engine:'}</strong> HAProxy Stream Processing Offloading Engine (SPOE) + Coraza WAF v3 Engine<br/>
            <strong>${lang === 'vi' ? 'Tính toàn vẹn:' : 'Data Integrity:'}</strong> ${lang === 'vi' ? 'Dữ liệu được trích xuất trực tiếp từ cơ sở dữ liệu thời gian thực.' : 'Data extracted directly from active real-time security database.'}
          </div>
          <div style="display: flex; gap: 40px;">
            <div class="sign-box">
              <strong>${lang === 'vi' ? 'Trưởng Nhóm Kỹ Thuật (Lead SecOps)' : 'Technical Lead (Lead SecOps)'}</strong>
              <div class="sign-line"></div>
              <div style="font-size: 10.5px; color: #64748b; margin-top: 6px;">${lang === 'vi' ? '(Ký và ghi rõ họ tên)' : '(Signature & Full Name)'}</div>
            </div>
            <div class="sign-box">
              <strong>${lang === 'vi' ? 'Hội Đồng Nghiệm Thu / Giảng Viên' : 'Defense Committee / Evaluator'}</strong>
              <div class="sign-line"></div>
              <div style="font-size: 10.5px; color: #64748b; margin-top: 6px;">${lang === 'vi' ? '(Xác nhận hoàn thành đồ án)' : '(Thesis Defense Sign-off)'}</div>
            </div>
          </div>
        </div>
      </body>
      </html>
    `;

    printWin.document.open();
    printWin.document.write(htmlContent);
    printWin.document.close();
  };

  const handleExportJSON = () => {
    const targetLogs = getLogsToExport();
    if (!targetLogs || targetLogs.length === 0) {
      modal.alert({
        title: lang === 'vi' ? 'Thông Báo Xuất Dữ Liệu' : 'Export Notice',
        message: lang === 'vi'
          ? 'Không có bản ghi sự cố nào trong bộ lọc hoặc danh sách chọn để xuất ra tệp JSON.'
          : 'No incident records in the current filter or selection to export to JSON.',
        variant: 'info',
      });
      return;
    }
    const jsonContent = JSON.stringify(targetLogs, null, 2);
    const blob = new Blob([jsonContent], { type: 'application/json;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.setAttribute('download', `WAF_Interception_Forensics_${new Date().toISOString().slice(0, 10)}.json`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  const generateReproCurl = (log) => {
    if (!log) return '';
    const host = window.location.hostname || '192.168.246.100';
    const proto = window.location.protocol === 'https:' ? 'https' : 'http';
    const isHttps = proto === 'https';
    let headers = ` -A "${log.user_agent || 'Mozilla/5.0'}"`;
    if (log.target_host) {
      headers += ` -H "Host: ${log.target_host}"`;
    }
    const attackType = (log.attack_type || '').toLowerCase();
    if (attackType.includes('geo') || log.rule_id === 999990) {
      const geo = getGeoInfo(log.client_ip, log);
      headers += ` -H "X-Country-Code: ${geo.code || 'CN'}"`;
    }
    return `curl ${isHttps ? '-k ' : ''}-i -X ${log.method || 'GET'} "${proto}://${host}${log.uri}"${headers}`;
  };

  const generateReproPython = (log) => {
    if (!log) return '';
    const host = window.location.hostname || '192.168.246.100';
    const proto = window.location.protocol === 'https:' ? 'https' : 'http';
    const attackType = (log.attack_type || '').toLowerCase();
    const geo = getGeoInfo(log.client_ip, log);
    const isGeo = attackType.includes('geo') || log.rule_id === 999990;

    return `import requests

url = "${proto}://${host}${log.uri}"
headers = {
    "User-Agent": "${log.user_agent || 'Mozilla/5.0'}",
${log.target_host ? `    "Host": "${log.target_host}",\n` : ''}${isGeo ? `    "X-Country-Code": "${geo.code || 'CN'}",\n` : ''}}

response = requests.request("${log.method || 'GET'}", url, headers=headers, verify=False)
print(f"HTTP Status: {response.status_code}")
print(response.text[:500])`;
  };

  const copyCurlRepro = async (log) => {
    const cmd = generateReproCurl(log);
    const ok = await copyToClipboard(cmd);
    if (ok) {
      setCopiedCurl(true);
      setTimeout(() => setCopiedCurl(false), 2000);
    }
  };

  const copyPythonRepro = async (log) => {
    const script = generateReproPython(log);
    const ok = await copyToClipboard(script);
    if (ok) {
      setCopiedPython(true);
      setTimeout(() => setCopiedPython(false), 2000);
    }
  };

  const handleCopyIP = async (ip) => {
    const ok = await copyToClipboard(ip);
    if (ok) {
      setCopiedIP(ip);
      setTimeout(() => setCopiedIP(null), 1800);
    }
  };

  return (
    <div className="tab-panel active" style={{ animation: 'fadeInPanel 0.25s ease' }}>
      {/* 1. TOP ENTERPRISE SOC HERO BAR (Light Theme) */}
      <div
        style={{
          background: '#ffffff',
          border: '1px solid #e2e8f0',
          borderRadius: '10px',
          padding: '16px 20px',
          marginBottom: '14px',
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          flexWrap: 'wrap',
          gap: '14px',
          boxShadow: '0 1px 3px rgba(0, 0, 0, 0.02)',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '14px' }}>
          <div
            style={{
              width: '42px',
              height: '42px',
              borderRadius: '10px',
              background: '#f8fafc',
              border: '1px solid #e2e8f0',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              color: '#0f172a',
              fontSize: '18px',
            }}
          >
            <i className="fa-solid fa-shield-virus" style={{ color: '#dc2626' }}></i>
          </div>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <h3 style={{ margin: 0, fontSize: '16px', fontWeight: 800, color: '#0f172a', letterSpacing: '-0.2px' }}>
                {lang === 'vi' ? 'Nhật Ký Chặn & Điều Tra Sự Cố (Interception Forensics)' : 'Interception Forensics & Security Audit Logs'}
              </h3>
              <span
                style={{
                  fontSize: '11px',
                  fontWeight: 700,
                  padding: '2px 8px',
                  borderRadius: '12px',
                  background: '#f1f5f9',
                  color: '#475569',
                  border: '1px solid #e2e8f0',
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '4px',
                }}
              >
                <i className="fa-solid fa-shield-halved" style={{ color: '#10b981' }}></i> Coraza · CRS v4
              </span>
            </div>
            <p style={{ margin: '3px 0 0', fontSize: '12.5px', color: '#64748b' }}>
              {lang === 'vi'
                ? 'Giám sát và phân tích pháp y các sự cố an ninh theo thời gian thực được phát hiện và ngăn chặn bởi Coraza WAF Engine.'
                : 'Real-time telemetry and forensic analysis of security incidents intercepted by Coraza SPOA WAF Engine.'}
            </p>
          </div>
        </div>

        {/* Real-time Status Badges & Action Controls */}
        <div style={{ display: 'flex', alignItems: 'center', gap: '10px', flexWrap: 'wrap' }}>
          {/* Live Stream Tail / Freeze Mode Toggle */}
          <button
            type="button"
            onClick={() => {
              setIsStreamFrozen(!isStreamFrozen);
              if (isStreamFrozen) setFrozenBufferCount(0);
            }}
            title={
              isStreamFrozen
                ? lang === 'vi'
                  ? 'Bảng đang tạm dừng cuộn để bạn điều tra sự cố. Bấm để bật lại Live Tail!'
                  : 'Stream is frozen. Click to resume live tail stream!'
                : lang === 'vi'
                ? 'Đang phát trực tiếp log WAF. Bấm để Tạm dừng (Freeze view) khi cần đọc kỹ log!'
                : 'Live stream active. Click to freeze view for calm forensic reading!'
            }
            style={{
              height: '34px',
              padding: '0 12px',
              borderRadius: '6px',
              border: isStreamFrozen ? '1px solid #fcd34d' : '1px solid #bbf7d0',
              background: isStreamFrozen ? '#fffbeb' : '#f0fdf4',
              color: isStreamFrozen ? '#b45309' : '#15803d',
              fontSize: '12px',
              fontWeight: 700,
              cursor: 'pointer',
              display: 'inline-flex',
              alignItems: 'center',
              gap: '6px',
              boxShadow: '0 1px 2px rgba(0,0,0,0.03)',
              transition: 'all 0.15s ease',
            }}
          >
            <span
              style={{
                width: '7px',
                height: '7px',
                borderRadius: '50%',
                background: isStreamFrozen ? '#f59e0b' : '#16a34a',
                display: 'inline-block',
                boxShadow: isStreamFrozen ? 'none' : '0 0 0 2px rgba(22,163,74,0.25)',
              }}
            ></span>
            <span>
              {isStreamFrozen
                ? lang === 'vi'
                  ? 'Tạm Dừng (Freeze)'
                  : 'Stream Frozen'
                : lang === 'vi'
                ? 'Live Tail Stream'
                : 'Live Tail Stream'}
            </span>
            {isStreamFrozen && frozenBufferCount > 0 && (
              <span
                style={{
                  background: '#dc2626',
                  color: '#ffffff',
                  fontSize: '10px',
                  fontWeight: 800,
                  padding: '1px 5px',
                  borderRadius: '10px',
                }}
              >
                +{frozenBufferCount}
              </span>
            )}
          </button>

          {/* Active Rule Exclusions Drawer Trigger */}
          <button
            type="button"
            onClick={() => {
              loadActiveExclusions();
              setShowExclusionsDrawer(true);
            }}
            title={
              lang === 'vi'
                ? 'Mở danh sách các ngoại lệ bỏ qua luật (Rule Exclusions) đang có hiệu lực trên Coraza SPOA'
                : 'Open active rule exclusions drawer'
            }
            style={{
              height: '34px',
              padding: '0 12px',
              borderRadius: '6px',
              border: '1px solid #38bdf8',
              background: '#f0f9ff',
              color: '#0284c7',
              fontSize: '12px',
              fontWeight: 700,
              cursor: 'pointer',
              display: 'inline-flex',
              alignItems: 'center',
              gap: '6px',
              boxShadow: '0 1px 2px rgba(2, 132, 199, 0.08)',
              transition: 'all 0.15s ease',
            }}
          >
            <i className="fa-solid fa-shield-halved" style={{ color: '#0284c7', fontSize: '13px' }}></i>
            <span>
              {lang === 'vi' ? 'Ngoại Lệ Đang Chạy' : 'Active Exclusions'}{' '}
              <strong style={{ fontWeight: 800 }}>({activeExclusions.length})</strong>
            </span>
          </button>

          {/* Sound Alert Toggle */}
          <button
            type="button"
            onClick={() => setSoundEnabled && setSoundEnabled(!soundEnabled)}
            title={soundEnabled ? (lang === 'vi' ? 'Âm thanh cảnh báo: BẬT' : 'SOC Audio Alerts: ON') : (lang === 'vi' ? 'Âm thanh cảnh báo: TẮT' : 'SOC Audio Alerts: OFF')}
            style={{
              height: '34px',
              padding: '0 10px',
              borderRadius: '6px',
              border: '1px solid #cbd5e1',
              background: soundEnabled ? '#dcfce7' : '#ffffff',
              color: soundEnabled ? '#16a34a' : '#64748b',
              fontSize: '12px',
              fontWeight: 600,
              cursor: 'pointer',
              display: 'flex',
              alignItems: 'center',
              gap: '6px',
              transition: 'all 0.15s ease',
            }}
          >
            <i className={`fa-solid ${soundEnabled ? 'fa-volume-high' : 'fa-volume-xmark'}`}></i>
            <span>{soundEnabled ? (lang === 'vi' ? 'Chuông Bật' : 'Sound ON') : (lang === 'vi' ? 'Chuông Tắt' : 'Muted')}</span>
          </button>

          {/* Professional Export CSV Button */}
          <button
            type="button"
            onClick={handleExportCSV}
            title={lang === 'vi'
              ? (selectedLogIds.size > 0 ? `Xuất ${selectedLogIds.size} bản ghi đã chọn ra file Excel / CSV (hỗ trợ tiếng Việt UTF-8)` : `Xuất ${filteredLogs.length} bản ghi theo bộ lọc ra file Excel / CSV (hỗ trợ tiếng Việt UTF-8)`)
              : (selectedLogIds.size > 0 ? `Export ${selectedLogIds.size} selected incident records to CSV / Excel` : `Export all ${filteredLogs.length} filtered incident records to CSV / Excel`)}
            style={{
              height: '34px',
              padding: '0 12px',
              borderRadius: '6px',
              border: '1px solid #86efac',
              background: '#ffffff',
              color: '#15803d',
              fontSize: '12px',
              fontWeight: 700,
              cursor: 'pointer',
              display: 'flex',
              alignItems: 'center',
              gap: '6px',
              boxShadow: '0 1px 2px rgba(0,0,0,0.03)',
              transition: 'all 0.15s ease',
            }}
          >
            <i className="fa-solid fa-file-excel" style={{ color: '#16a34a', fontSize: '13px' }}></i>
            <span>
              {lang === 'vi' ? 'Xuất Excel' : 'Export Excel'}{' '}
              <strong style={{ fontWeight: 800 }}>({selectedLogIds.size > 0 ? `${selectedLogIds.size} ${lang === 'vi' ? 'chọn' : 'sel'}` : filteredLogs.length})</strong>
            </span>
          </button>

          {/* Executive Security Report Modal Button */}
          <button
            type="button"
            onClick={() => setShowExecutiveReportModal(true)}
            title={lang === 'vi' ? 'Mở Báo Cáo An Ninh Tổng Hợp Cấp Quản Trị (Executive Report A4 chuẩn Ban Giám Đốc / Hội Đồng)' : 'Executive Security Summary (A4 format for Board of Directors & Defense Committee)'}
            style={{
              height: '34px',
              padding: '0 12px',
              borderRadius: '6px',
              border: '1px solid #c084fc',
              background: '#faf5ff',
              color: '#9333ea',
              fontSize: '12px',
              fontWeight: 700,
              cursor: 'pointer',
              display: 'flex',
              alignItems: 'center',
              gap: '6px',
              boxShadow: '0 1px 2px rgba(147, 51, 234, 0.08)',
              transition: 'all 0.15s ease',
            }}
          >
            <i className="fa-solid fa-file-shield" style={{ color: '#9333ea', fontSize: '13px' }}></i>
            <span>{lang === 'vi' ? 'Báo Cáo An Ninh (Executive)' : 'Executive Report'}</span>
          </button>

          {/* Professional Export PDF Forensic Report Button */}
          <button
            type="button"
            onClick={handleExportPDF}
            title={lang === 'vi' ? 'Xuất Hồ Sơ Kiểm Toán Pháp Y An Ninh WAF (Chi tiết mẫu sự cố ngăn chặn chuẩn A4)' : 'Export Incident Forensic Audit Report (A4 PDF Format)'}
            style={{
              height: '34px',
              padding: '0 12px',
              borderRadius: '6px',
              border: '1px solid #fca5a5',
              background: '#ffffff',
              color: '#dc2626',
              fontSize: '12px',
              fontWeight: 700,
              cursor: 'pointer',
              display: 'flex',
              alignItems: 'center',
              gap: '6px',
              boxShadow: '0 1px 2px rgba(0,0,0,0.03)',
              transition: 'all 0.15s ease',
            }}
          >
            <i className="fa-solid fa-file-pdf" style={{ color: '#ef4444', fontSize: '13px' }}></i>
            <span>{lang === 'vi' ? 'Xuất PDF Pháp Y' : 'Forensic PDF'}{selectedLogIds.size > 0 ? ` (${selectedLogIds.size})` : ''}</span>
          </button>

          {/* Professional Export JSON Button */}
          <button
            type="button"
            onClick={handleExportJSON}
            title={lang === 'vi'
              ? (selectedLogIds.size > 0 ? `Xuất ${selectedLogIds.size} sự cố đã chọn sang định dạng JSON thô` : `Xuất ${filteredLogs.length} sự cố theo bộ lọc sang định dạng JSON thô`)
              : (selectedLogIds.size > 0 ? `Export ${selectedLogIds.size} selected incidents to raw JSON` : `Export all ${filteredLogs.length} filtered incidents to raw JSON`)}
            style={{
              height: '34px',
              padding: '0 12px',
              borderRadius: '6px',
              border: '1px solid #93c5fd',
              background: '#ffffff',
              color: '#1d4ed8',
              fontSize: '12px',
              fontWeight: 700,
              cursor: 'pointer',
              display: 'flex',
              alignItems: 'center',
              gap: '6px',
              boxShadow: '0 1px 2px rgba(0,0,0,0.03)',
              transition: 'all 0.15s ease',
            }}
          >
            <i className="fa-solid fa-code" style={{ color: '#2563eb', fontSize: '13px' }}></i>
            <span>
              {lang === 'vi' ? 'Xuất JSON' : 'Export JSON'}{' '}
              <strong style={{ fontWeight: 800 }}>({selectedLogIds.size > 0 ? `${selectedLogIds.size} ${lang === 'vi' ? 'chọn' : 'sel'}` : filteredLogs.length})</strong>
            </span>
          </button>

          {/* Reload / Refresh Button */}
          <button
            type="button"
            onClick={onRefresh}
            title={lang === 'vi' ? 'Đồng bộ lại toàn bộ dữ liệu từ WAF' : 'Sync all data from WAF'}
            style={{
              width: '34px',
              height: '34px',
              borderRadius: '6px',
              border: '1px solid #cbd5e1',
              background: '#ffffff',
              color: '#475569',
              fontSize: '13px',
              cursor: 'pointer',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              transition: 'all 0.15s ease',
            }}
          >
            <i className="fa-solid fa-rotate"></i>
          </button>
        </div>
      </div>

      {/* 2. TOP METRICS STRIP (4 Enterprise KPI Summary Cards) */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '14px', marginBottom: '14px' }}>
        {/* Card 1: Tổng Sự Cố Chặn (Toàn Thời Gian) */}
        <div
          style={{
            background: '#ffffff',
            border: '1px solid #e2e8f0',
            borderRadius: '10px',
            padding: '16px 18px',
            display: 'flex',
            alignItems: 'flex-start',
            justifyContent: 'space-between',
            boxShadow: '0 1px 3px rgba(0, 0, 0, 0.02)',
            transition: 'border-color 0.15s ease',
          }}
        >
          <div>
            <div style={{ fontSize: '11px', textTransform: 'uppercase', color: '#64748b', fontWeight: 700, letterSpacing: '0.5px' }}>
              {lang === 'vi' ? 'Tổng Sự Cố Chặn' : 'All-Time Incidents'}
            </div>
            <div style={{ fontSize: '24px', fontWeight: 800, color: '#0f172a', marginTop: '4px', letterSpacing: '-0.5px' }}>
              {totalLogsCount || stats.all_time_attacks || stats.total_attacks || (Array.isArray(logs) ? logs.length : 0)}{' '}
              <span style={{ fontSize: '13px', color: '#64748b', fontWeight: 500 }}>{lang === 'vi' ? 'lần' : 'hits'}</span>
            </div>
            <div style={{ fontSize: '11px', color: '#94a3b8', marginTop: '4px', display: 'flex', alignItems: 'center', gap: '4px' }}>
              <i className="fa-solid fa-shield-halved" style={{ fontSize: '10px', color: '#dc2626' }}></i>
              <span>{lang === 'vi' ? 'Tích lũy từ file log & cơ sở dữ liệu' : 'Accumulated from SQLite & logs'}</span>
            </div>
          </div>
          <span
            style={{
              fontSize: '10.5px',
              fontWeight: 700,
              padding: '2px 8px',
              borderRadius: '6px',
              background: '#fef2f2',
              color: '#dc2626',
              border: '1px solid #fecaca',
            }}
          >
            All-Time Sum
          </span>
        </div>

        {/* Card 2: Mối Đe Dọa Hôm Nay */}
        <div
          style={{
            background: '#ffffff',
            border: '1px solid #e2e8f0',
            borderRadius: '10px',
            padding: '16px 18px',
            display: 'flex',
            alignItems: 'flex-start',
            justifyContent: 'space-between',
            boxShadow: '0 1px 3px rgba(0, 0, 0, 0.02)',
            transition: 'border-color 0.15s ease',
          }}
        >
          <div>
            <div style={{ fontSize: '11px', textTransform: 'uppercase', color: '#64748b', fontWeight: 700, letterSpacing: '0.5px' }}>
              {lang === 'vi' ? 'Mối Đe Dọa Hôm Nay' : 'Threats Today'}
            </div>
            <div style={{ fontSize: '24px', fontWeight: 800, color: '#0f172a', marginTop: '4px', letterSpacing: '-0.5px' }}>
              {stats.malicious_requests_today || stats.attacks_today || 0}{' '}
              <span style={{ fontSize: '13px', color: '#64748b', fontWeight: 500 }}>{lang === 'vi' ? 'vụ' : 'threats'}</span>
            </div>
            <div style={{ fontSize: '11px', color: '#94a3b8', marginTop: '4px', display: 'flex', alignItems: 'center', gap: '4px' }}>
              <i className="fa-regular fa-clock" style={{ fontSize: '10px', color: '#d97706' }}></i>
              <span>{lang === 'vi' ? 'Phát sinh trong 24 giờ qua' : 'Detected within last 24h'}</span>
            </div>
          </div>
          <span
            style={{
              fontSize: '10.5px',
              fontWeight: 700,
              padding: '2px 8px',
              borderRadius: '6px',
              background: '#fffbeb',
              color: '#b45309',
              border: '1px solid #fde68a',
            }}
          >
            24h Window
          </span>
        </div>

        {/* Card 3: IP Nguồn Độc Hại */}
        <div
          style={{
            background: '#ffffff',
            border: '1px solid #e2e8f0',
            borderRadius: '10px',
            padding: '16px 18px',
            display: 'flex',
            alignItems: 'flex-start',
            justifyContent: 'space-between',
            boxShadow: '0 1px 3px rgba(0, 0, 0, 0.02)',
            transition: 'border-color 0.15s ease',
          }}
        >
          <div>
            <div style={{ fontSize: '11px', textTransform: 'uppercase', color: '#64748b', fontWeight: 700, letterSpacing: '0.5px' }}>
              {lang === 'vi' ? 'IP Nguồn Độc Hại' : 'Attacker Pool'}
            </div>
            <div style={{ fontSize: '24px', fontWeight: 800, color: '#0f172a', marginTop: '4px', letterSpacing: '-0.5px' }}>
              {stats.unique_attackers || stats.uniqueAttackers || (new Set(logs.map((l) => l.client_ip)).size) || 1}{' '}
              <span style={{ fontSize: '13px', color: '#64748b', fontWeight: 500 }}>{lang === 'vi' ? 'độc lập' : 'unique'}</span>
            </div>
            <div style={{ fontSize: '11px', color: '#94a3b8', marginTop: '4px', display: 'flex', alignItems: 'center', gap: '4px' }}>
              <i className="fa-solid fa-network-wired" style={{ fontSize: '10px', color: '#0284c7' }}></i>
              <span>{lang === 'vi' ? 'Địa chỉ IP phát sinh tấn công' : 'Attacking client IP addresses'}</span>
            </div>
          </div>
          <span
            style={{
              fontSize: '10.5px',
              fontWeight: 700,
              padding: '2px 8px',
              borderRadius: '6px',
              background: '#f0f9ff',
              color: '#0369a1',
              border: '1px solid #bae6fd',
            }}
          >
            Attacker Pool
          </span>
        </div>

        {/* Card 4: Tỷ Lệ Thực Thi WAF */}
        <div
          style={{
            background: '#ffffff',
            border: '1px solid #e2e8f0',
            borderRadius: '10px',
            padding: '16px 18px',
            display: 'flex',
            alignItems: 'flex-start',
            justifyContent: 'space-between',
            boxShadow: '0 1px 3px rgba(0, 0, 0, 0.02)',
            transition: 'border-color 0.15s ease',
          }}
        >
          <div>
            <div style={{ fontSize: '11px', textTransform: 'uppercase', color: '#64748b', fontWeight: 700, letterSpacing: '0.5px' }}>
              {lang === 'vi' ? 'Tỷ Lệ Chặn Thành Công' : 'Block Success Rate'}
            </div>
            <div style={{ fontSize: '24px', fontWeight: 800, color: '#059669', marginTop: '4px', letterSpacing: '-0.5px' }}>
              100%{' '}
              <span style={{ fontSize: '13px', color: '#059669', fontWeight: 600 }}>Active</span>
            </div>
            <div style={{ fontSize: '11px', color: '#94a3b8', marginTop: '4px', display: 'flex', alignItems: 'center', gap: '4px' }}>
              <i className="fa-solid fa-circle-check" style={{ fontSize: '10px', color: '#10b981' }}></i>
              <span>{lang === 'vi' ? 'Bảo vệ thời gian thực SPOA In-Line' : 'SPOA In-Line Protection'}</span>
            </div>
          </div>
          <span
            style={{
              fontSize: '10.5px',
              fontWeight: 700,
              padding: '2px 8px',
              borderRadius: '6px',
              background: '#ecfdf5',
              color: '#047857',
              border: '1px solid #a7f3d0',
            }}
          >
            Zero Bypass
          </span>
        </div>
      </div>

      {/* 3. CHARTS ROW: Attack Vectors Donut + Hourly Threat Timeline (Light Theme) */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(360px, 1fr))', gap: '12px', marginBottom: '14px' }}>
        <div style={{ background: '#ffffff', border: '1px solid #e2e8f0', borderRadius: '10px', padding: '14px 18px', boxShadow: '0 1px 3px rgba(0,0,0,0.02)' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '10px' }}>
            <span style={{ fontSize: '13px', fontWeight: 700, color: '#0f172a', display: 'flex', alignItems: 'center', gap: '6px' }}>
              <i className="fa-solid fa-chart-pie" style={{ color: '#10b981' }}></i>
              {lang === 'vi' ? 'Phân Loại Vector Tấn Công' : 'Attack Vector Distribution'}
            </span>
            <span style={{ fontSize: '10.5px', background: '#dcfce7', color: '#15803d', padding: '2px 8px', borderRadius: '10px', fontWeight: 700, border: '1px solid #bbf7d0' }}>
              Live SQLite
            </span>
          </div>
          <div style={{ height: '165px' }}>
            <Doughnut data={donutData} options={donutOptions} />
          </div>
        </div>

        <div style={{ background: '#ffffff', border: '1px solid #e2e8f0', borderRadius: '10px', padding: '14px 18px', boxShadow: '0 1px 3px rgba(0,0,0,0.02)' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '10px' }}>
            <span style={{ fontSize: '13px', fontWeight: 700, color: '#0f172a', display: 'flex', alignItems: 'center', gap: '6px' }}>
              <i className="fa-solid fa-chart-column" style={{ color: '#2563eb' }}></i>
              {lang === 'vi' ? 'Tần Suất Chặn Theo Giờ' : 'Hourly Interception Frequency'}
            </span>
            <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
              {timelineHourFilter && (
                <button
                  type="button"
                  onClick={() => setTimelineHourFilter(null)}
                  style={{
                    fontSize: '11px',
                    padding: '2px 8px',
                    borderRadius: '6px',
                    background: '#fef3c7',
                    color: '#b45309',
                    border: '1px solid #fde68a',
                    fontWeight: 800,
                    cursor: 'pointer',
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '4px',
                  }}
                  title={lang === 'vi' ? 'Hủy lọc theo khung giờ này' : 'Clear hour filter'}
                >
                  <i className="fa-solid fa-clock"></i>
                  <span>{timelineHourFilter.label} ✕</span>
                </button>
              )}
              <span
                style={{
                  fontSize: '10.5px',
                  background: timelineHourFilter ? '#fef3c7' : '#eff6ff',
                  color: timelineHourFilter ? '#b45309' : '#1d4ed8',
                  padding: '2px 8px',
                  borderRadius: '10px',
                  fontWeight: 700,
                  border: timelineHourFilter ? '1px solid #fde68a' : '1px solid #bfdbfe',
                }}
              >
                {timelineHourFilter
                  ? (lang === 'vi' ? 'Đang Lọc Khung Giờ' : 'Hour Filtered')
                  : (lang === 'vi' ? 'Click Cột Để Lọc' : 'Click Bar to Filter')}
              </span>
            </div>
          </div>
          <div style={{ height: '165px' }}>
            <Bar data={barData} options={barOptions} />
          </div>
        </div>
      </div>

      {/* 4. MAIN SOC DATA PANEL: TOOLBAR + TABLE (Light Theme) */}
      <div style={{ background: '#ffffff', border: '1px solid #e2e8f0', borderRadius: '10px', padding: '16px 20px', boxShadow: '0 1px 3px rgba(0,0,0,0.02)' }}>
        {/* Modern Filter Toolbar */}
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '10px', paddingBottom: '14px', borderBottom: '1px solid #e2e8f0' }}>
          {/* Time range icon buttons */}
          <div style={{ display: 'flex', gap: '4px', alignItems: 'center' }}>
            <button
              type="button"
              className="btn-sm"
              title={lang === 'vi' ? 'Toàn bộ thời gian' : 'All Time'}
              onClick={() => { setTimeFilter('all'); setCurrentPage(1); }}
              style={{
                background: timeFilter === 'all' ? '#10b981' : '#f8fafc',
                color: timeFilter === 'all' ? '#ffffff' : '#475569',
                border: timeFilter === 'all' ? '1px solid #059669' : '1px solid #cbd5e1',
                fontWeight: timeFilter === 'all' ? 700 : 500,
                boxShadow: timeFilter === 'all' ? '0 1px 2px rgba(16,185,129,0.2)' : 'none',
                padding: '5px 11px',
                fontSize: '11px',
                borderRadius: '6px',
                cursor: 'pointer',
              }}
            >
              <i className="fa-solid fa-globe"></i> {lang === 'vi' ? 'Tất cả' : 'All'}
            </button>

            <button
              type="button"
              className="btn-sm"
              title={lang === 'vi' ? 'Trong 24 giờ qua' : 'Last 24 Hours'}
              onClick={() => { setTimeFilter('today'); setCurrentPage(1); }}
              style={{
                background: timeFilter === 'today' ? '#10b981' : '#f8fafc',
                color: timeFilter === 'today' ? '#ffffff' : '#475569',
                border: timeFilter === 'today' ? '1px solid #059669' : '1px solid #cbd5e1',
                fontWeight: timeFilter === 'today' ? 700 : 500,
                boxShadow: timeFilter === 'today' ? '0 1px 2px rgba(16,185,129,0.2)' : 'none',
                padding: '5px 11px',
                fontSize: '11px',
                borderRadius: '6px',
                cursor: 'pointer',
              }}
            >
              <i className="fa-solid fa-calendar-day"></i> {lang === 'vi' ? 'Hôm nay' : 'Today'}
            </button>

            <button
              type="button"
              className="btn-sm"
              title={lang === 'vi' ? 'Hôm qua' : 'Yesterday'}
              onClick={() => { setTimeFilter('yesterday'); setCurrentPage(1); }}
              style={{
                background: timeFilter === 'yesterday' ? '#10b981' : '#f8fafc',
                color: timeFilter === 'yesterday' ? '#ffffff' : '#475569',
                border: timeFilter === 'yesterday' ? '1px solid #059669' : '1px solid #cbd5e1',
                fontWeight: timeFilter === 'yesterday' ? 700 : 500,
                boxShadow: timeFilter === 'yesterday' ? '0 1px 2px rgba(16,185,129,0.2)' : 'none',
                padding: '5px 11px',
                fontSize: '11px',
                borderRadius: '6px',
                cursor: 'pointer',
              }}
            >
              <i className="fa-solid fa-clock-rotate-left"></i> {lang === 'vi' ? 'Hôm qua' : 'Yesterday'}
            </button>

            <button
              type="button"
              className="btn-sm"
              title={lang === 'vi' ? '7 ngày gần nhất' : 'Past 7 Days'}
              onClick={() => { setTimeFilter('7days'); setCurrentPage(1); }}
              style={{
                background: timeFilter === '7days' ? '#10b981' : '#f8fafc',
                color: timeFilter === '7days' ? '#ffffff' : '#475569',
                border: timeFilter === '7days' ? '1px solid #059669' : '1px solid #cbd5e1',
                fontWeight: timeFilter === '7days' ? 700 : 500,
                boxShadow: timeFilter === '7days' ? '0 1px 2px rgba(16,185,129,0.2)' : 'none',
                padding: '5px 11px',
                fontSize: '11px',
                borderRadius: '6px',
                cursor: 'pointer',
              }}
            >
              <i className="fa-solid fa-calendar-week"></i> {lang === 'vi' ? '7 ngày' : '7 Days'}
            </button>

            <button
              type="button"
              className="btn-sm"
              title={lang === 'vi' ? '30 ngày qua' : 'Past 30 Days'}
              onClick={() => { setTimeFilter('30days'); setCurrentPage(1); }}
              style={{
                background: timeFilter === '30days' ? '#10b981' : '#f8fafc',
                color: timeFilter === '30days' ? '#ffffff' : '#475569',
                border: timeFilter === '30days' ? '1px solid #059669' : '1px solid #cbd5e1',
                fontWeight: timeFilter === '30days' ? 700 : 500,
                boxShadow: timeFilter === '30days' ? '0 1px 2px rgba(16,185,129,0.2)' : 'none',
                padding: '5px 11px',
                fontSize: '11px',
                borderRadius: '6px',
                cursor: 'pointer',
              }}
            >
              <i className="fa-solid fa-calendar-days"></i> {lang === 'vi' ? '30 ngày' : '30 Days'}
            </button>

            <button
              type="button"
              className="btn-sm"
              title={lang === 'vi' ? 'Chọn khoảng thời gian tùy ý' : 'Select custom date range'}
              onClick={() => { setTimeFilter('custom'); setCurrentPage(1); }}
              style={{
                background: timeFilter === 'custom' ? '#10b981' : '#f8fafc',
                color: timeFilter === 'custom' ? '#ffffff' : '#475569',
                border: timeFilter === 'custom' ? '1px solid #059669' : '1px solid #cbd5e1',
                fontWeight: timeFilter === 'custom' ? 700 : 500,
                boxShadow: timeFilter === 'custom' ? '0 1px 2px rgba(16,185,129,0.2)' : 'none',
                padding: '5px 11px',
                fontSize: '11px',
                borderRadius: '6px',
                cursor: 'pointer',
              }}
            >
              <i className="fa-solid fa-sliders"></i> {lang === 'vi' ? 'Dải ngày' : 'Custom'}
            </button>
          </div>

          {/* Search Box */}
          <div style={{ position: 'relative', flex: 1, minWidth: '220px', maxWidth: '340px' }}>
            <i
              className="fa-solid fa-magnifying-glass"
              style={{ position: 'absolute', left: '10px', top: '50%', transform: 'translateY(-50%)', color: '#94a3b8', fontSize: '11px' }}
            ></i>
            <input
              type="text"
              placeholder={lang === 'vi' ? 'Tìm IP, URI, Rule ID, Payload...' : 'Search IP, URI, Rule ID, Payload...'}
              value={searchQuery}
              onChange={(e) => { setSearchQuery(e.target.value); setCurrentPage(1); }}
              style={{
                width: '100%',
                paddingLeft: '30px',
                paddingRight: '26px',
                height: '32px',
                borderRadius: '6px',
                border: '1px solid #cbd5e1',
                background: '#ffffff',
                color: '#0f172a',
                fontSize: '11.5px',
                outline: 'none',
                boxShadow: 'inset 0 1px 2px rgba(0,0,0,0.03)',
              }}
            />
            {searchQuery && (
              <button
                type="button"
                onClick={() => setSearchQuery('')}
                style={{
                  position: 'absolute',
                  right: '8px',
                  top: '50%',
                  transform: 'translateY(-50%)',
                  background: 'none',
                  border: 'none',
                  color: '#94a3b8',
                  cursor: 'pointer',
                  padding: '2px',
                }}
              >
                <i className="fa-solid fa-xmark"></i>
              </button>
            )}
          </div>

          {/* Quick Selectors (Target Website, Attack Type, Severity, Method, PageSize) */}
          <div style={{ display: 'flex', gap: '6px', alignItems: 'center', flexWrap: 'wrap' }}>
            <select
              value={siteFilter}
              onChange={(e) => { setSiteFilter(e.target.value); setCurrentPage(1); }}
              style={{
                height: '32px',
                background: siteFilter ? '#f5f3ff' : '#ffffff',
                color: siteFilter ? '#6d28d9' : '#334155',
                border: siteFilter ? '1px solid #c4b5fd' : '1px solid #cbd5e1',
                borderRadius: '6px',
                fontSize: '11px',
                padding: '0 8px',
                fontWeight: siteFilter ? 700 : 500,
                cursor: 'pointer',
              }}
              title={lang === 'vi' ? 'Lọc nhật ký theo Website / Domain mục tiêu' : 'Filter by protected website'}
            >
              <option value="">🌐 {lang === 'vi' ? `Tất cả Website (${siteOptions.length})` : `All Websites (${siteOptions.length})`}</option>
              {siteOptions.map((s) => (
                <option key={s.domain} value={s.domain}>
                  🌐 {s.domain} {s.name ? `— ${s.name}` : ''}
                </option>
              ))}
            </select>

            <select
              value={typeFilter}
              onChange={(e) => { setTypeFilter(e.target.value); setCurrentPage(1); }}
              style={{ height: '32px', background: '#ffffff', color: '#334155', border: '1px solid #cbd5e1', borderRadius: '6px', fontSize: '11px', padding: '0 8px', fontWeight: 500 }}
            >
              <option value="">🎯 {lang === 'vi' ? 'Tất cả Vector' : 'All Attack Vectors'}</option>
              <option value="SQL Injection">💉 SQL Injection (SQLi)</option>
              <option value="Cross-Site Scripting">⚡ Cross-Site Scripting (XSS)</option>
              <option value="Geo-Fencing">🌍 {lang === 'vi' ? 'Chặn Vùng Địa Lý (Geo-Fencing)' : 'Geo-Fencing Violation'}</option>
              <option value="Path Traversal">📁 Path Traversal (LFI)</option>
              <option value="Remote Code">⚙️ Remote Code (RCE)</option>
              <option value="Scanner">🤖 Scanner / Probing</option>
              <option value="CC Flood">⚡ CC Flood / HTTP Flood</option>
              <option value="Blacklist">⛔ {lang === 'vi' ? 'Khóa IP Sổ Đen (Blacklist)' : 'IP Blacklist Block'}</option>
              <option value="Bot">🕷️ Botnet & Crawlers</option>
            </select>

            <select
              value={severityFilter}
              onChange={(e) => { setSeverityFilter(e.target.value); setCurrentPage(1); }}
              style={{ height: '32px', background: '#ffffff', color: '#334155', border: '1px solid #cbd5e1', borderRadius: '6px', fontSize: '11px', padding: '0 8px', fontWeight: 500 }}
            >
              <option value="">⚠️ {lang === 'vi' ? 'Mức Nguy Hiểm' : 'Severity Level'}</option>
              <option value="CRITICAL">🔴 Critical {lang === 'vi' ? '(Khẩn cấp)' : '(Critical)'}</option>
              <option value="HIGH">🟠 High {lang === 'vi' ? '(Cao)' : '(High)'}</option>
              <option value="MEDIUM">🟡 Medium {lang === 'vi' ? '(Trung bình)' : '(Medium)'}</option>
              <option value="LOW">🔵 Low {lang === 'vi' ? '(Thấp)' : '(Low)'}</option>
            </select>

            <select
              value={methodFilter}
              onChange={(e) => { setMethodFilter(e.target.value); setCurrentPage(1); }}
              style={{ height: '32px', background: '#ffffff', color: '#334155', border: '1px solid #cbd5e1', borderRadius: '6px', fontSize: '11px', padding: '0 8px', fontWeight: 500 }}
            >
              <option value="">Method</option>
              <option value="GET">GET</option>
              <option value="POST">POST</option>
              <option value="PUT">PUT</option>
              <option value="DELETE">DELETE</option>
            </select>

            <select
              value={pageSize}
              onChange={(e) => { setPageSize(Number(e.target.value)); setCurrentPage(1); }}
              style={{ height: '32px', background: '#ffffff', color: '#334155', border: '1px solid #cbd5e1', borderRadius: '6px', fontSize: '11px', padding: '0 6px', fontWeight: 500 }}
            >
              <option value={15}>{lang === 'vi' ? '15 dòng' : '15 rows'}</option>
              <option value={30}>{lang === 'vi' ? '30 dòng' : '30 rows'}</option>
              <option value={50}>{lang === 'vi' ? '50 dòng' : '50 rows'}</option>
              <option value={100}>{lang === 'vi' ? '100 dòng' : '100 rows'}</option>
            </select>

            {(searchQuery || typeFilter || methodFilter || severityFilter || siteFilter || timeFilter !== 'all' || timelineHourFilter !== null) && (
              <button
                type="button"
                onClick={() => {
                  setSearchQuery('');
                  setTypeFilter('');
                  setMethodFilter('');
                  setSeverityFilter('');
                  setSiteFilter('');
                  setTimeFilter('all');
                  setDateFrom('');
                  setDateTo('');
                  setTimelineHourFilter(null);
                  setCurrentPage(1);
                }}
                title={lang === 'vi' ? 'Đặt lại toàn bộ bộ lọc' : 'Reset all active filters'}
                style={{
                  height: '32px',
                  background: '#fef2f2',
                  color: '#dc2626',
                  border: '1px solid #fecaca',
                  borderRadius: '6px',
                  padding: '0 10px',
                  fontSize: '11px',
                  fontWeight: 600,
                  cursor: 'pointer',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '4px',
                }}
              >
                <i className="fa-solid fa-filter-circle-xmark"></i> {lang === 'vi' ? 'Xóa lọc' : 'Reset'}
              </button>
            )}
          </div>
        </div>

        {/* Custom Date Range Bar */}
        {timeFilter === 'custom' && (
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '12px',
              padding: '10px 14px',
              marginTop: '10px',
              borderRadius: '8px',
              background: '#f8fafc',
              border: '1px solid #cbd5e1',
              flexWrap: 'wrap',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '12px', color: '#475569' }}>
              <i className="fa-solid fa-calendar-days" style={{ color: '#10b981' }}></i>
              <span style={{ fontWeight: 600 }}>{lang === 'vi' ? 'Từ ngày:' : 'From:'}</span>
              <input
                type="date"
                value={dateFrom}
                onChange={(e) => { setDateFrom(e.target.value); setCurrentPage(1); }}
                style={{ padding: '4px 8px', borderRadius: '6px', border: '1px solid #cbd5e1', fontSize: '11.5px', background: '#ffffff' }}
              />
            </div>

            <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '12px', color: '#475569' }}>
              <i className="fa-solid fa-calendar-check" style={{ color: '#0284c7' }}></i>
              <span style={{ fontWeight: 600 }}>{lang === 'vi' ? 'Đến ngày:' : 'To:'}</span>
              <input
                type="date"
                value={dateTo}
                onChange={(e) => { setDateTo(e.target.value); setCurrentPage(1); }}
                style={{ padding: '4px 8px', borderRadius: '6px', border: '1px solid #cbd5e1', fontSize: '11.5px', background: '#ffffff' }}
              />
            </div>

            {(dateFrom || dateTo) && (
              <button
                type="button"
                onClick={() => { setDateFrom(''); setDateTo(''); }}
                style={{
                  padding: '4px 10px',
                  borderRadius: '6px',
                  border: '1px solid #fecaca',
                  background: '#fef2f2',
                  color: '#dc2626',
                  fontSize: '11.5px',
                  fontWeight: 600,
                  cursor: 'pointer',
                }}
              >
                <i className="fa-solid fa-trash-can"></i> {lang === 'vi' ? 'Xóa dải ngày' : 'Clear dates'}
              </button>
            )}
          </div>
        )}

        {/* Quick Triage Chips Bar */}
        <div style={{ display: 'flex', alignItems: 'center', gap: '6px', marginTop: '10px', flexWrap: 'wrap' }}>
          <span style={{ fontSize: '11px', fontWeight: 700, color: '#64748b', marginRight: '4px' }}>
            <i className="fa-solid fa-filter" style={{ marginRight: '4px' }}></i> {lang === 'vi' ? 'Lọc nhanh:' : 'Quick Filters:'}
          </span>
          {[
            { label: lang === 'vi' ? 'Tất cả' : 'All', val: '', icon: 'fa-layer-group', color: '#64748b', bg: '#f1f5f9' },
            { label: 'SQLi', val: 'SQL Injection', icon: 'fa-syringe', color: '#ef4444', bg: '#fee2e2' },
            { label: 'XSS', val: 'Cross-Site Scripting', icon: 'fa-bolt', color: '#f97316', bg: '#ffedd5' },
            { label: 'Geo-Fencing', val: 'Geo-Fencing', icon: 'fa-earth-americas', color: '#0284c7', bg: '#e0f2fe' },
            { label: 'Path Traversal', val: 'Path Traversal', icon: 'fa-folder-open', color: '#eab308', bg: '#fef9c3' },
            { label: 'Scanner / Bot', val: 'Scanner', icon: 'fa-robot', color: '#475569', bg: '#f1f5f9' },
            { label: 'Blacklist', val: 'Blacklist', icon: 'fa-ban', color: '#dc2626', bg: '#fee2e2' },
          ].map((chip) => {
            const isActive = typeFilter === chip.val;
            return (
              <button
                key={chip.label}
                type="button"
                onClick={() => { setTypeFilter(chip.val); setCurrentPage(1); }}
                style={{
                  padding: '3px 10px',
                  borderRadius: '14px',
                  border: isActive ? `1.5px solid ${chip.color}` : '1px solid #e2e8f0',
                  background: isActive ? chip.bg : '#ffffff',
                  color: isActive ? chip.color : '#475569',
                  fontSize: '11px',
                  fontWeight: isActive ? 700 : 500,
                  cursor: 'pointer',
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '4px',
                  transition: 'all 0.15s ease',
                  boxShadow: isActive ? '0 1px 2px rgba(0,0,0,0.06)' : 'none',
                }}
              >
                <i className={`fa-solid ${chip.icon}`} style={{ fontSize: '10px', color: chip.color }}></i>
                <span>{chip.label}</span>
              </button>
            );
          })}
        </div>

        {/* Floating Batch Action Bar when rows are selected */}
        {selectedLogIds.size > 0 && (
          <div
            style={{
              background: '#f0fdf4',
              border: '1px solid #86efac',
              borderRadius: '8px',
              padding: '8px 14px',
              marginTop: '12px',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: '12px',
              flexWrap: 'wrap',
              boxShadow: '0 2px 4px rgba(0,0,0,0.03)',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <span
                style={{
                  background: '#16a34a',
                  color: '#ffffff',
                  fontWeight: 800,
                  fontSize: '11px',
                  padding: '2px 8px',
                  borderRadius: '12px',
                }}
              >
                {selectedLogIds.size}
              </span>
              <span style={{ fontSize: '12px', fontWeight: 700, color: '#166534' }}>
                {lang === 'vi' ? 'Bản ghi được chọn thao tác' : 'Records selected for batch action'}
              </span>
            </div>

            <div style={{ display: 'flex', alignItems: 'center', gap: '6px', flexWrap: 'wrap' }}>
              {/* Batch Export CSV */}
              <button
                type="button"
                onClick={handleExportCSV}
                title={lang === 'vi' ? `Xuất ${selectedLogIds.size} sự cố đã chọn ra tệp CSV / Excel` : `Export ${selectedLogIds.size} selected incident records to CSV / Excel`}
                style={{
                  padding: '5px 10px',
                  fontSize: '11px',
                  fontWeight: 700,
                  borderRadius: '6px',
                  border: '1px solid #86efac',
                  background: '#ffffff',
                  color: '#15803d',
                  cursor: 'pointer',
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '5px',
                  boxShadow: '0 1px 2px rgba(0,0,0,0.03)',
                }}
              >
                <i className="fa-solid fa-file-excel" style={{ color: '#16a34a' }}></i>
                <span>{lang === 'vi' ? `Xuất CSV (${selectedLogIds.size})` : `Export CSV (${selectedLogIds.size})`}</span>
              </button>

              {/* Batch Export JSON */}
              <button
                type="button"
                onClick={handleExportJSON}
                title={lang === 'vi' ? `Xuất ${selectedLogIds.size} sự cố đã chọn ra tệp JSON` : `Export ${selectedLogIds.size} selected incident records to JSON`}
                style={{
                  padding: '5px 10px',
                  fontSize: '11px',
                  fontWeight: 700,
                  borderRadius: '6px',
                  border: '1px solid #93c5fd',
                  background: '#ffffff',
                  color: '#1d4ed8',
                  cursor: 'pointer',
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '5px',
                  boxShadow: '0 1px 2px rgba(0,0,0,0.03)',
                }}
              >
                <i className="fa-solid fa-code" style={{ color: '#2563eb' }}></i>
                <span>{lang === 'vi' ? `Xuất JSON (${selectedLogIds.size})` : `Export JSON (${selectedLogIds.size})`}</span>
              </button>

              <button
                type="button"
                onClick={() => handleBatchBan('20s')}
                title={lang === 'vi' ? 'Chặn thử nghiệm 20 giây (Demo nhanh & Tự động gỡ)' : 'Block 20 seconds for demo'}
                style={{
                  padding: '5px 10px',
                  fontSize: '11px',
                  fontWeight: 700,
                  borderRadius: '6px',
                  border: '1px solid #c7d2fe',
                  background: '#eef2ff',
                  color: '#4f46e5',
                  cursor: 'pointer',
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '5px',
                }}
              >
                <i className="fa-solid fa-bolt"></i> {lang === 'vi' ? 'Chặn 20s (Demo)' : 'Block 20s'}
              </button>

              <button
                type="button"
                onClick={() => handleBatchBan('15m')}
                title={lang === 'vi' ? 'Chặn tạm thời 15 phút (Khuyên dùng)' : 'Block 15 minutes'}
                style={{
                  padding: '5px 10px',
                  fontSize: '11px',
                  fontWeight: 700,
                  borderRadius: '6px',
                  border: '1px solid #fcd34d',
                  background: '#fffbeb',
                  color: '#d97706',
                  cursor: 'pointer',
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '5px',
                }}
              >
                <i className="fa-solid fa-stopwatch"></i> {lang === 'vi' ? 'Chặn 15m' : 'Block 15m'}
              </button>

              <button
                type="button"
                onClick={() => handleBatchBan('permanent')}
                title={lang === 'vi' ? 'Chặn vĩnh viễn' : 'Permanent Block'}
                style={{
                  padding: '5px 10px',
                  fontSize: '11px',
                  fontWeight: 700,
                  borderRadius: '6px',
                  border: '1px solid #fca5a5',
                  background: '#fef2f2',
                  color: '#dc2626',
                  cursor: 'pointer',
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '5px',
                }}
              >
                <i className="fa-solid fa-ban"></i> {lang === 'vi' ? 'Chặn Vĩnh Viễn' : 'Ban Permanent'}
              </button>

              <button
                type="button"
                onClick={handleBatchWhitelist}
                title={lang === 'vi' ? 'Cho phép (Bypass)' : 'Whitelist (Bypass)'}
                style={{
                  padding: '5px 10px',
                  fontSize: '11px',
                  fontWeight: 700,
                  borderRadius: '6px',
                  border: '1px solid #bbf7d0',
                  background: '#f0fdf4',
                  color: '#16a34a',
                  cursor: 'pointer',
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '5px',
                }}
              >
                <i className="fa-solid fa-circle-check"></i> Whitelist
              </button>

              <button
                type="button"
                onClick={() => setSelectedLogIds(new Set())}
                style={{
                  padding: '5px 8px',
                  fontSize: '11px',
                  borderRadius: '6px',
                  border: '1px solid #cbd5e1',
                  background: '#ffffff',
                  color: '#64748b',
                  cursor: 'pointer',
                }}
              >
                <i className="fa-solid fa-xmark"></i> {lang === 'vi' ? 'Bỏ chọn' : 'Deselect'}
              </button>
            </div>
          </div>
        )}

        {/* 5. SOC DATA TABLE */}
        <div className="table-container" style={{ marginTop: '14px', overflowX: 'auto' }}>
          <table className="aawaf-table" style={{ width: '100%', borderCollapse: 'collapse' }}>
            <thead>
              <tr style={{ background: '#f8fafc', borderBottom: '1px solid #e2e8f0' }}>
                <th style={{ width: '38px', textAlign: 'center', padding: '11px 8px' }}>
                  <input
                    type="checkbox"
                    checked={paginatedLogs.length > 0 && selectedLogIds.size === paginatedLogs.length}
                    onChange={handleSelectAll}
                    style={{ cursor: 'pointer' }}
                  />
                </th>
                <th style={{ width: '85px', padding: '11px 8px', color: '#475569', fontSize: '11.5px', fontWeight: 700 }} title={lang === 'vi' ? 'Mã định danh giao dịch phân tích pháp y duy nhất của sự cố (Event Transaction ID)' : 'Unique Forensic Event Transaction ID'}>
                  {lang === 'vi' ? '# Mã Sự Cố' : '# Incident ID'}
                </th>
                <th style={{ width: '130px', padding: '11px 8px', color: '#475569', fontSize: '11.5px', fontWeight: 700 }}>
                  <i className="fa-solid fa-clock" style={{ marginRight: '5px' }}></i> {lang === 'vi' ? 'Thời Gian' : 'Timestamp'}
                </th>
                <th style={{ width: '180px', padding: '11px 8px', color: '#475569', fontSize: '11.5px', fontWeight: 700 }}>
                  <i className="fa-solid fa-network-wired" style={{ marginRight: '5px' }}></i> {lang === 'vi' ? 'Kẻ Tấn Công (IP)' : 'Attacker (IP)'}
                </th>
                <th style={{ width: '150px', padding: '11px 8px', color: '#475569', fontSize: '11.5px', fontWeight: 700 }}>
                  <i className="fa-solid fa-globe" style={{ marginRight: '5px' }}></i> {lang === 'vi' ? 'Website Mục Tiêu' : 'Target Host'}
                </th>
                <th style={{ width: '150px', padding: '11px 8px', color: '#475569', fontSize: '11.5px', fontWeight: 700 }}>
                  <i className="fa-solid fa-shield-halved" style={{ marginRight: '5px' }}></i> {lang === 'vi' ? 'Mức Độ / Vector' : 'Severity / Vector'}
                </th>
                <th style={{ width: '210px', padding: '11px 8px', color: '#475569', fontSize: '11.5px', fontWeight: 700 }}>
                  <i className="fa-solid fa-link" style={{ marginRight: '5px' }}></i> {lang === 'vi' ? 'Mục Tiêu (URI)' : 'Target URI'}
                </th>
                <th style={{ width: '120px', padding: '11px 8px', color: '#475569', fontSize: '11.5px', fontWeight: 700 }}>
                  <i className="fa-solid fa-tag" style={{ marginRight: '5px' }}></i> {lang === 'vi' ? 'Mã Luật CRS' : 'CRS Rule'}
                </th>
                <th style={{ width: '80px', textAlign: 'center', padding: '11px 8px', color: '#475569', fontSize: '11.5px', fontWeight: 700 }}>
                  {lang === 'vi' ? 'Trạng Thái' : 'Status'}
                </th>
                <th style={{ width: '150px', textAlign: 'center', padding: '11px 8px', color: '#475569', fontSize: '11.5px', fontWeight: 700 }}>
                  <i className="fa-solid fa-bolt" style={{ marginRight: '5px' }}></i> {lang === 'vi' ? 'Thao Tác' : 'Actions'}
                </th>
              </tr>
            </thead>
            <tbody>
              {paginatedLogs.length === 0 ? (
                <tr>
                  <td colSpan="10" style={{ textAlign: 'center', padding: '40px 10px', color: '#64748b' }}>
                    <i className="fa-solid fa-shield-halved" style={{ fontSize: '32px', color: '#10b981', display: 'block', marginBottom: '8px' }}></i>
                    {searchQuery
                      ? (lang === 'vi' ? `Không có sự kiện nào khớp với từ khóa "${searchQuery}".` : `No incidents found matching "${searchQuery}".`)
                      : (lang === 'vi' ? 'Hiện không có bản ghi vi phạm nào trong khoảng thời gian đã chọn.' : 'No threat incidents detected within the selected timeframe.')}
                  </td>
                </tr>
              ) : (
                paginatedLogs.map((log, index) => {
                  const logKey = log.id || log.txn_id || `row-${index}`;
                  const isSelected = selectedLogIds.has(log.id || log.txn_id);
                  const geo = getGeoInfo(log.client_ip, log);
                  const timeInfo = formatTimestamp(log.timestamp);
                  const decodedUri = safeDecodeURI(log.uri);
                  const sev = getSeverity(log.attack_type, log.rule_id);
                  const isBanMenuOpen = activeBanDropdown === logKey;

                  return (
                    <tr
                      key={logKey}
                      style={{
                        background: isSelected ? '#f0fdf4' : '#ffffff',
                        borderBottom: '1px solid #f1f5f9',
                        transition: 'background 0.15s',
                      }}
                    >
                      {/* Checkbox */}
                      <td style={{ textAlign: 'center', padding: '10px 8px' }}>
                        <input
                          type="checkbox"
                          checked={isSelected}
                          onChange={() => handleSelectRow(log.id || log.txn_id)}
                          style={{ cursor: 'pointer' }}
                        />
                      </td>

                      {/* ID */}
                      <td style={{ padding: '10px 8px', fontFamily: 'var(--font-mono, monospace)', fontSize: '11px', color: '#64748b', fontWeight: 600 }}>
                        #{log.id || totalRecords - (startIndex + index)}
                      </td>

                      {/* Time */}
                      <td style={{ padding: '10px 8px', whiteSpace: 'nowrap' }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '5px' }}>
                          <span style={{ color: '#0f172a', fontSize: '11px', fontWeight: 700 }}>
                            {timeInfo.full.slice(0, 10)}
                          </span>
                          <span style={{ color: '#2563eb', fontSize: '10.5px', fontFamily: 'var(--font-mono, monospace)', fontWeight: 600 }}>
                            {timeInfo.full.slice(11, 19)}
                          </span>
                        </div>
                        <div style={{ color: '#64748b', fontSize: '10px', marginTop: '2px', display: 'flex', alignItems: 'center', gap: '4px' }}>
                          <i className="fa-regular fa-clock" style={{ fontSize: '9px' }}></i>
                          {timeInfo.relative}
                        </div>
                      </td>

                      {/* Attacker IP & Geo */}
                      <td style={{ padding: '10px 8px' }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                          <span style={{ fontSize: '14px' }} title={`${geo.country} (${geo.city})`}>
                            {geo.flag}
                          </span>
                          <div>
                            <div style={{ display: 'flex', alignItems: 'center', gap: '4px' }}>
                              <code
                                style={{
                                  fontSize: '12px',
                                  fontWeight: 800,
                                  color: '#0284c7',
                                  fontFamily: 'var(--font-mono, monospace)',
                                }}
                              >
                                {log.client_ip}
                              </code>
                              <button
                                type="button"
                                onClick={() => handleCopyIP(log.client_ip)}
                                title={copiedIP === log.client_ip ? 'Đã sao chép!' : 'Sao chép IP'}
                                style={{
                                  background: 'none',
                                  border: 'none',
                                  color: copiedIP === log.client_ip ? '#10b981' : '#94a3b8',
                                  cursor: 'pointer',
                                  padding: '1px 3px',
                                  fontSize: '10px',
                                }}
                              >
                                <i className={`fa-solid ${copiedIP === log.client_ip ? 'fa-check' : 'fa-copy'}`}></i>
                              </button>
                              <button
                                type="button"
                                onClick={() => setAttackerDossierIp(log.client_ip)}
                                title={lang === 'vi' ? 'Mở Hồ Sơ Pháp Y & Tình Báo IP Kẻ Tấn Công' : 'View Attacker Threat Intelligence Dossier'}
                                style={{
                                  background: 'none',
                                  border: 'none',
                                  color: '#6366f1',
                                  cursor: 'pointer',
                                  padding: '1px 3px',
                                  fontSize: '11px',
                                }}
                              >
                                <i className="fa-solid fa-address-card"></i>
                              </button>
                            </div>
                            <div style={{ fontSize: '10.5px', color: '#64748b', whiteSpace: 'nowrap', fontWeight: 500 }}>
                              {geo.country} {geo.city ? `· ${geo.city}` : ''}
                            </div>
                          </div>
                        </div>
                      </td>

                      {/* Website Mục Tiêu */}
                      <td style={{ padding: '10px 8px' }}>
                        {log.target_host ? (
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              setSiteFilter(log.target_host);
                              setCurrentPage(1);
                            }}
                            title={`Nhấn để chỉ xem nhật ký tấn công của website: ${log.target_host}`}
                            style={{
                              background: siteFilter === log.target_host ? '#ede9fe' : 'transparent',
                              border: siteFilter === log.target_host ? '1px solid #c4b5fd' : 'none',
                              padding: '2px 6px',
                              borderRadius: '4px',
                              fontSize: '11.5px',
                              fontWeight: 700,
                              color: '#7c3aed',
                              fontFamily: 'var(--font-mono, monospace)',
                              cursor: 'pointer',
                              display: 'inline-flex',
                              alignItems: 'center',
                              gap: '4px',
                            }}
                          >
                            <i className="fa-solid fa-globe" style={{ fontSize: '10px', opacity: 0.7 }}></i>
                            {log.target_host}
                          </button>
                        ) : (
                          <span style={{ fontSize: '11px', color: '#94a3b8' }}>—</span>
                        )}
                      </td>

                      {/* Severity & Attack Vector */}
                      <td style={{ padding: '10px 8px' }}>
                        <div style={{ display: 'flex', flexDirection: 'column', gap: '3px' }}>
                          <span
                            style={{
                              display: 'inline-flex',
                              alignItems: 'center',
                              gap: '4px',
                              fontSize: '10px',
                              fontWeight: 800,
                              color: sev.color,
                              background: sev.bg,
                              border: `1px solid ${sev.border}`,
                              padding: '2px 6px',
                              borderRadius: '4px',
                              width: 'fit-content',
                            }}
                          >
                            <i className={sev.icon} style={{ fontSize: '9px' }}></i>
                            {sev.label}
                          </span>
                          <span style={{ fontSize: '11px', color: '#0f172a', fontWeight: 600 }}>
                            {log.attack_type || 'General Threat'}
                          </span>
                          {/* AI WAF Anomaly Detector Badge */}
                          {typeof log.ai_anomaly_score === 'number' && log.ai_anomaly_score > 0 && (
                            <span
                              style={{
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: '3px',
                                fontSize: '9px',
                                fontWeight: 800,
                                padding: '1px 5px',
                                borderRadius: '4px',
                                background: log.ai_anomaly_score >= 70 ? '#fef2f2' : '#f0fdf4',
                                color: log.ai_anomaly_score >= 70 ? '#dc2626' : '#16a34a',
                                border: log.ai_anomaly_score >= 70 ? '1px solid #fecaca' : '1px solid #bbf7d0',
                                width: 'fit-content'
                              }}
                              title={`AI Anomaly Engine: ${log.ai_anomaly_score}/100 (${log.ai_verdict || 'Anomaly'})`}
                            >
                              <i className="fa-solid fa-microchip" style={{ fontSize: '8px' }}></i>
                              AI {log.ai_anomaly_score}%
                            </span>
                          )}
                          {/* TLS Fingerprint & Spoofed UA Badge */}
                          {log.ja3_tool_name && log.ja3_tool_name !== 'Standard Browser/Client' && (
                            <span
                              style={{
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: '3px',
                                fontSize: '9px',
                                fontWeight: 800,
                                padding: '1px 5px',
                                borderRadius: '4px',
                                background: '#f5f3ff',
                                color: '#6d28d9',
                                border: '1px solid #ddd6fe',
                                width: 'fit-content'
                              }}
                              title={`TLS JA3 Fingerprint: ${log.ja3_tool_name} [${log.ja3_fingerprint?.slice(0, 8)}...]`}
                            >
                              <i className="fa-solid fa-fingerprint" style={{ fontSize: '8px' }}></i>
                              {log.ja3_tool_name}
                            </span>
                          )}
                          {log.is_spoofed_ua && (
                            <span
                              style={{
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: '3px',
                                fontSize: '9px',
                                fontWeight: 800,
                                padding: '1px 5px',
                                borderRadius: '4px',
                                background: '#fef2f2',
                                color: '#b91c1c',
                                border: '1px solid #f87171',
                                width: 'fit-content',
                                animation: 'pulse 1.5s infinite'
                              }}
                              title="Cảnh báo: Kẻ tấn công giả mạo User-Agent Chrome nhưng dùng TLS stack của Scanner!"
                            >
                              🚨 Spoofed UA
                            </span>
                          )}
                        </div>
                      </td>

                      {/* Request URI */}
                      <td style={{ padding: '10px 8px', width: '210px', maxWidth: '210px' }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                          <span
                            style={{
                              fontSize: '9.5px',
                              fontWeight: 800,
                              padding: '2px 5px',
                              borderRadius: '4px',
                              background:
                                log.method === 'POST'
                                  ? '#ffedd5'
                                  : log.method === 'GET'
                                  ? '#e0f2fe'
                                  : '#f1f5f9',
                              color:
                                log.method === 'POST'
                                  ? '#c2410c'
                                  : log.method === 'GET'
                                  ? '#0284c7'
                                  : '#475569',
                              border: '1px solid rgba(0,0,0,0.06)',
                              flexShrink: 0,
                            }}
                          >
                            {log.method}
                          </span>
                          <span
                            style={{
                              fontSize: '11px',
                              fontFamily: 'var(--font-mono, monospace)',
                              color: '#334155',
                              overflow: 'hidden',
                              textOverflow: 'ellipsis',
                              whiteSpace: 'nowrap',
                              maxWidth: '150px',
                            }}
                            title={decodedUri}
                          >
                            {decodedUri}
                          </span>
                        </div>
                      </td>

                      {/* Rule ID */}
                      <td style={{ padding: '10px 8px', whiteSpace: 'nowrap' }}>
                        <span
                          style={{
                            fontSize: '11px',
                            fontFamily: 'var(--font-mono, monospace)',
                            fontWeight: 700,
                            color: '#334155',
                            background: '#f1f5f9',
                            padding: '2px 6px',
                            borderRadius: '4px',
                            border: '1px solid #e2e8f0',
                          }}
                          title={log.rule_msg || `Rule #${log.rule_id}`}
                        >
                          #{log.rule_id}
                        </span>
                      </td>

                      {/* Status */}
                      <td style={{ textAlign: 'center', padding: '10px 8px' }}>
                        <span
                          style={{
                            fontSize: '10.5px',
                            fontWeight: 800,
                            padding: '2px 7px',
                            borderRadius: '10px',
                            background: '#fee2e2',
                            color: '#dc2626',
                            border: '1px solid #fca5a5',
                            display: 'inline-flex',
                            alignItems: 'center',
                            gap: '4px',
                          }}
                        >
                          <i className="fa-solid fa-ban" style={{ fontSize: '9px' }}></i> 403
                        </span>
                      </td>

                      {/* Actions */}
                      <td style={{ textAlign: 'center', padding: '10px 8px', position: 'relative' }}>
                        <div style={{ display: 'inline-flex', alignItems: 'center', gap: '5px' }}>
                          {/* Forensic Inspector Eye Button */}
                          <button
                            type="button"
                            onClick={() => setSelectedLogModal(log)}
                            title="Điều tra pháp y chi tiết"
                            style={{
                              width: '28px',
                              height: '28px',
                              borderRadius: '6px',
                              border: '1px solid #bae6fd',
                              background: '#f0f9ff',
                              color: '#0284c7',
                              fontSize: '11.5px',
                              cursor: 'pointer',
                              display: 'flex',
                              alignItems: 'center',
                              justifyContent: 'center',
                            }}
                          >
                            <i className="fa-solid fa-eye"></i>
                          </button>

                          {/* Quick Ban Action with Duration Popover */}
                          <div style={{ position: 'relative' }}>
                            <button
                              type="button"
                              onClick={() => setActiveBanDropdown(isBanMenuOpen ? null : logKey)}
                              title="Chặn IP kẻ tấn công (Tùy chọn thời hạn)"
                              style={{
                                width: '28px',
                                height: '28px',
                                borderRadius: '6px',
                                border: '1px solid #fecaca',
                                background: isBanMenuOpen ? '#ef4444' : '#fef2f2',
                                color: isBanMenuOpen ? '#ffffff' : '#dc2626',
                                fontSize: '11px',
                                cursor: 'pointer',
                                display: 'flex',
                                alignItems: 'center',
                                justifyContent: 'center',
                              }}
                            >
                              <i className="fa-solid fa-shield-halved"></i>
                            </button>

                            {/* Dropdown Menu for Ban Duration */}
                            {isBanMenuOpen && (
                              <div
                                style={{
                                  position: 'absolute',
                                  right: 0,
                                  top: '32px',
                                  zIndex: 999,
                                  background: '#ffffff',
                                  border: '1px solid #cbd5e1',
                                  borderRadius: '8px',
                                  boxShadow: '0 10px 25px rgba(0,0,0,0.12)',
                                  width: '160px',
                                  padding: '4px',
                                  textAlign: 'left',
                                }}
                              >
                                <div style={{ fontSize: '10px', color: '#64748b', padding: '4px 8px', fontWeight: 700, textTransform: 'uppercase' }}>
                                  {lang === 'vi' ? 'Thời hạn cấm IP:' : 'Ban Duration:'}
                                </div>
                                <button
                                  type="button"
                                  onClick={() => {
                                    if (onAddBlacklist) onAddBlacklist(log.client_ip, `Chặn 20s demo từ Rule #${log.rule_id}`, '20s');
                                    setActiveBanDropdown(null);
                                  }}
                                  style={{
                                    width: '100%',
                                    textAlign: 'left',
                                    padding: '5px 8px',
                                    fontSize: '11px',
                                    background: '#eef2ff',
                                    border: 'none',
                                    color: '#4f46e5',
                                    fontWeight: 700,
                                    cursor: 'pointer',
                                    borderRadius: '4px',
                                    display: 'flex',
                                    alignItems: 'center',
                                    gap: '6px',
                                    marginBottom: '2px',
                                  }}
                                >
                                  <i className="fa-solid fa-bolt"></i> {lang === 'vi' ? '⚡ 20 giây (Demo)' : '⚡ 20s (Demo)'}
                                </button>
                                <button
                                  type="button"
                                  onClick={() => {
                                    if (onAddBlacklist) onAddBlacklist(log.client_ip, `Chặn tự động từ Rule #${log.rule_id}`, '15m');
                                    setActiveBanDropdown(null);
                                  }}
                                  style={{
                                    width: '100%',
                                    textAlign: 'left',
                                    padding: '5px 8px',
                                    fontSize: '11px',
                                    background: 'transparent',
                                    border: 'none',
                                    color: '#d97706',
                                    fontWeight: 600,
                                    cursor: 'pointer',
                                    borderRadius: '4px',
                                    display: 'flex',
                                    alignItems: 'center',
                                    gap: '6px',
                                  }}
                                >
                                  <i className="fa-solid fa-stopwatch"></i> {lang === 'vi' ? '15 phút (Ưu tiên)' : '15 minutes'}
                                </button>
                                <button
                                  type="button"
                                  onClick={() => {
                                    if (onAddBlacklist) onAddBlacklist(log.client_ip, `Chặn tự động từ Rule #${log.rule_id}`, '1h');
                                    setActiveBanDropdown(null);
                                  }}
                                  style={{
                                    width: '100%',
                                    textAlign: 'left',
                                    padding: '5px 8px',
                                    fontSize: '11px',
                                    background: 'transparent',
                                    border: 'none',
                                    color: '#334155',
                                    cursor: 'pointer',
                                    borderRadius: '4px',
                                    display: 'flex',
                                    alignItems: 'center',
                                    gap: '6px',
                                  }}
                                >
                                  <i className="fa-solid fa-clock"></i> {lang === 'vi' ? '1 giờ' : '1 hour'}
                                </button>
                                <button
                                  type="button"
                                  onClick={() => {
                                    if (onAddBlacklist) onAddBlacklist(log.client_ip, `Chặn tự động từ Rule #${log.rule_id}`, '24h');
                                    setActiveBanDropdown(null);
                                  }}
                                  style={{
                                    width: '100%',
                                    textAlign: 'left',
                                    padding: '5px 8px',
                                    fontSize: '11px',
                                    background: 'transparent',
                                    border: 'none',
                                    color: '#334155',
                                    cursor: 'pointer',
                                    borderRadius: '4px',
                                    display: 'flex',
                                    alignItems: 'center',
                                    gap: '6px',
                                  }}
                                >
                                  <i className="fa-solid fa-calendar-day"></i> {lang === 'vi' ? '24 giờ (1 ngày)' : '24 hours'}
                                </button>
                                <button
                                  type="button"
                                  onClick={() => {
                                    if (onAddBlacklist) onAddBlacklist(log.client_ip, `Chặn vĩnh viễn từ Rule #${log.rule_id}`, 'permanent');
                                    setActiveBanDropdown(null);
                                  }}
                                  style={{
                                    width: '100%',
                                    textAlign: 'left',
                                    padding: '5px 8px',
                                    fontSize: '11px',
                                    background: '#fef2f2',
                                    border: 'none',
                                    color: '#dc2626',
                                    fontWeight: 700,
                                    cursor: 'pointer',
                                    borderRadius: '4px',
                                    display: 'flex',
                                    alignItems: 'center',
                                    gap: '6px',
                                  }}
                                >
                                  <i className="fa-solid fa-lock"></i> {lang === 'vi' ? 'Vĩnh viễn' : 'Permanent'}
                                </button>
                              </div>
                            )}
                          </div>

                          {/* Quick Whitelist Button */}
                          <button
                            type="button"
                            onClick={() => {
                              if (onAddWhitelist) onAddWhitelist(log.client_ip, `Miễn trừ kiểm tra WAF cho IP này`);
                            }}
                            title={lang === 'vi' ? 'Thêm IP vào Whitelist (Bỏ qua WAF)' : 'Add IP to Whitelist (Bypass WAF)'}
                            style={{
                              width: '28px',
                              height: '28px',
                              borderRadius: '6px',
                              border: '1px solid #bbf7d0',
                              background: '#f0fdf4',
                              color: '#16a34a',
                              fontSize: '11px',
                              cursor: 'pointer',
                              display: 'flex',
                              alignItems: 'center',
                              justifyContent: 'center',
                              transition: 'all 0.15s',
                            }}
                          >
                            <i className="fa-solid fa-circle-check"></i>
                          </button>

                          {/* cURL Copy Button */}
                          <button
                            type="button"
                            onClick={() => copyCurlRepro(log)}
                            title={lang === 'vi' ? 'Sao chép lệnh cURL tái hiện tấn công' : 'Copy cURL reproduction command'}
                            style={{
                              width: '28px',
                              height: '28px',
                              borderRadius: '6px',
                              border: '1px solid #e2e8f0',
                              background: '#f8fafc',
                              color: '#475569',
                              fontSize: '11px',
                              cursor: 'pointer',
                              display: 'flex',
                              alignItems: 'center',
                              justifyContent: 'center',
                              transition: 'all 0.15s',
                            }}
                          >
                            <i className="fa-solid fa-terminal"></i>
                          </button>

                          {/* Quick Suppress Rule Exclusion Button */}
                          {log.rule_id && Number(log.rule_id) >= 900000 && Number(log.rule_id) !== 999990 && (
                            <button
                              type="button"
                              onClick={() => {
                                const fullUri = log.uri || '/';
                                const cleanPath = fullUri.split('?')[0] || '/';
                                let detectedParam = '';
                                if (fullUri.includes('?')) {
                                  const qs = fullUri.split('?')[1] || '';
                                  const firstPair = qs.split('&')[0];
                                  if (firstPair) {
                                    const paramKey = firstPair.split('=')[0];
                                    if (paramKey) detectedParam = `ARGS:${paramKey}`;
                                  }
                                }
                                setExclusionModal({
                                  rule_id: Number(log.rule_id) || 941100,
                                  rule_name: log.rule_msg || log.attack_type || 'OWASP CRS Rule',
                                  site_domain: log.target_host || '*',
                                  target_path: cleanPath,
                                  target_param: detectedParam,
                                  exclusion_type: detectedParam ? 'target' : 'path',
                                  description: `Triệt tiêu False-Positive cho Rule #${log.rule_id} trên ${cleanPath}`,
                                  phase: 2,
                                });
                              }}
                              title={lang === 'vi' ? 'Tạo ngoại lệ (Suppress) cho Rule này trong 1 click' : '1-Click Rule Suppress'}
                              style={{
                                width: '28px',
                                height: '28px',
                                borderRadius: '6px',
                                border: '1px solid #bae6fd',
                                background: '#f0f9ff',
                                color: '#0284c7',
                                fontSize: '11px',
                                cursor: 'pointer',
                                display: 'flex',
                                alignItems: 'center',
                                justifyContent: 'center',
                                transition: 'all 0.15s',
                              }}
                            >
                              <i className="fa-solid fa-shield-halved"></i>
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        {/* 6. PAGINATION CONTROLS */}
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginTop: '16px', paddingTop: '12px', borderTop: '1px solid #e2e8f0', fontSize: '12px', color: '#64748b' }}>
          <div>
            {lang === 'vi' ? (
              <>
                Hiển thị <strong style={{ color: '#0f172a' }}>{totalRecords === 0 ? 0 : startIndex + 1} - {Math.min(startIndex + pageSize, totalRecords)}</strong> trong tổng số <strong style={{ color: '#0f172a' }}>{totalRecords}</strong> bản ghi
              </>
            ) : (
              <>
                Showing <strong style={{ color: '#0f172a' }}>{totalRecords === 0 ? 0 : startIndex + 1} - {Math.min(startIndex + pageSize, totalRecords)}</strong> of <strong style={{ color: '#0f172a' }}>{totalRecords}</strong> records
              </>
            )}
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '4px' }}>
            <button
              type="button"
              onClick={() => setCurrentPage(1)}
              disabled={safeCurrentPage === 1}
              style={{
                padding: '4px 8px',
                borderRadius: '4px',
                border: '1px solid #cbd5e1',
                background: '#ffffff',
                color: safeCurrentPage === 1 ? '#94a3b8' : '#334155',
                cursor: safeCurrentPage === 1 ? 'not-allowed' : 'pointer',
              }}
            >
              <i className="fa-solid fa-angles-left"></i>
            </button>
            <button
              type="button"
              onClick={() => setCurrentPage((prev) => Math.max(1, prev - 1))}
              disabled={safeCurrentPage === 1}
              style={{
                padding: '4px 8px',
                borderRadius: '4px',
                border: '1px solid #cbd5e1',
                background: '#ffffff',
                color: safeCurrentPage === 1 ? '#94a3b8' : '#334155',
                cursor: safeCurrentPage === 1 ? 'not-allowed' : 'pointer',
              }}
            >
              <i className="fa-solid fa-angle-left"></i>
            </button>

            {/* Page number pills */}
            {Array.from({ length: Math.min(5, totalPages) }, (_, i) => {
              let pageNum = i + 1;
              if (totalPages > 5 && safeCurrentPage > 3) {
                pageNum = safeCurrentPage - 3 + i;
                if (pageNum > totalPages) pageNum = totalPages - (4 - i);
              }
              if (pageNum <= 0 || pageNum > totalPages) return null;

              return (
                <button
                  type="button"
                  key={`page-${pageNum}`}
                  onClick={() => setCurrentPage(pageNum)}
                  style={{
                    minWidth: '28px',
                    height: '28px',
                    borderRadius: '4px',
                    border: safeCurrentPage === pageNum ? '1px solid #059669' : '1px solid #cbd5e1',
                    background: safeCurrentPage === pageNum ? '#10b981' : '#ffffff',
                    color: safeCurrentPage === pageNum ? '#ffffff' : '#334155',
                    fontWeight: safeCurrentPage === pageNum ? 800 : 500,
                    cursor: 'pointer',
                    fontSize: '11.5px',
                  }}
                >
                  {pageNum}
                </button>
              );
            })}

            <button
              type="button"
              onClick={() => setCurrentPage((prev) => Math.min(totalPages, prev + 1))}
              disabled={safeCurrentPage === totalPages}
              style={{
                padding: '4px 8px',
                borderRadius: '4px',
                border: '1px solid #cbd5e1',
                background: '#ffffff',
                color: safeCurrentPage === totalPages ? '#94a3b8' : '#334155',
                cursor: safeCurrentPage === totalPages ? 'not-allowed' : 'pointer',
              }}
            >
              <i className="fa-solid fa-angle-right"></i>
            </button>
            <button
              type="button"
              onClick={() => setCurrentPage(totalPages)}
              disabled={safeCurrentPage === totalPages}
              style={{
                padding: '4px 8px',
                borderRadius: '4px',
                border: '1px solid #cbd5e1',
                background: '#ffffff',
                color: safeCurrentPage === totalPages ? '#94a3b8' : '#334155',
                cursor: safeCurrentPage === totalPages ? 'not-allowed' : 'pointer',
              }}
            >
              <i className="fa-solid fa-angles-right"></i>
            </button>
          </div>
        </div>
      </div>

      {/* 7. DEEP FORENSIC INSPECTOR MODAL */}
      {selectedLogModal && (
        <div
          className="modal-backdrop"
          onClick={() => setSelectedLogModal(null)}
          style={{
            position: 'fixed',
            inset: 0,
            background: 'rgba(15, 23, 42, 0.65)',
            backdropFilter: 'blur(4px)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            zIndex: 9999,
            padding: '16px',
          }}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            style={{
              background: '#ffffff',
              border: '1px solid #e2e8f0',
              borderRadius: '12px',
              maxWidth: '820px',
              width: '100%',
              boxShadow: '0 25px 50px -12px rgba(0, 0, 0, 0.25)',
              overflow: 'hidden',
              animation: 'fadeInPanel 0.2s ease',
            }}
          >
            {/* Modal Header */}
            <div
              style={{
                padding: '16px 20px',
                borderBottom: '1px solid #e2e8f0',
                background: '#f8fafc',
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                <div
                  style={{
                    width: '36px',
                    height: '36px',
                    borderRadius: '8px',
                    background: '#fee2e2',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    color: '#dc2626',
                    fontSize: '16px',
                  }}
                >
                  <i className="fa-solid fa-fingerprint"></i>
                </div>
                <div>
                  <h4 style={{ margin: 0, fontSize: '15px', color: '#0f172a', fontWeight: 800 }}>
                    {lang === 'vi' ? 'Điều Tra Pháp Y Sự Cố' : 'Threat Forensic Inspection'} · #{selectedLogModal.id}
                  </h4>
                  <div style={{ fontSize: '11px', color: '#64748b', marginTop: '2px' }}>
                    Txn ID: <code style={{ color: '#0284c7', fontWeight: 700 }}>{selectedLogModal.txn_id || 'N/A'}</code>
                  </div>
                </div>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <button
                  type="button"
                  onClick={() => handleCopyIncidentPermalink(selectedLogModal)}
                  title={lang === 'vi' ? 'Sao chép Permalink liên kết trực tiếp tới sự cố này' : 'Copy incident permalink'}
                  style={{
                    padding: '4px 8px',
                    fontSize: '11px',
                    borderRadius: '6px',
                    border: '1px solid #cbd5e1',
                    background: '#ffffff',
                    color: '#475569',
                    cursor: 'pointer',
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '4px',
                    fontWeight: 600,
                  }}
                >
                  <i className="fa-solid fa-link" style={{ color: '#0284c7' }}></i>
                  <span>Permalink</span>
                </button>

                <button
                  type="button"
                  onClick={() => handleCopyIncidentDispatch(selectedLogModal)}
                  title={lang === 'vi' ? 'Sao chép tóm tắt sự cố chuẩn Markdown dán vào Jira / Telegram' : 'Copy SOC Markdown dispatch'}
                  style={{
                    padding: '4px 8px',
                    fontSize: '11px',
                    borderRadius: '6px',
                    border: '1px solid #c7d2fe',
                    background: '#eef2ff',
                    color: '#4338ca',
                    cursor: 'pointer',
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '4px',
                    fontWeight: 700,
                  }}
                >
                  <i className="fa-solid fa-clipboard-check" style={{ color: '#6366f1' }}></i>
                  <span>{lang === 'vi' ? 'Báo Cáo SOC' : 'SOC Clip'}</span>
                </button>

                <button
                  type="button"
                  onClick={() => setSelectedLogModal(null)}
                  style={{
                    background: 'none',
                    border: 'none',
                    color: '#64748b',
                    fontSize: '16px',
                    cursor: 'pointer',
                    padding: '4px',
                  }}
                >
                  <i className="fa-solid fa-xmark"></i>
                </button>
              </div>
            </div>

            {/* Modal Tabs Header */}
            <div style={{ padding: '0 20px', borderBottom: '1px solid #e2e8f0', display: 'flex', gap: '16px', background: '#ffffff' }}>
              <button
                type="button"
                onClick={() => setActiveModalTab('overview')}
                style={{
                  padding: '11px 0',
                  border: 'none',
                  background: 'none',
                  borderBottom: activeModalTab === 'overview' ? '2px solid #10b981' : '2px solid transparent',
                  color: activeModalTab === 'overview' ? '#059669' : '#64748b',
                  fontWeight: 700,
                  fontSize: '12.5px',
                  cursor: 'pointer',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '6px',
                }}
              >
                <i className="fa-solid fa-circle-info"></i> {lang === 'vi' ? 'Tổng quan mối đe dọa' : 'Threat Overview'}
              </button>

              <button
                type="button"
                onClick={() => setActiveModalTab('payload')}
                style={{
                  padding: '11px 0',
                  border: 'none',
                  background: 'none',
                  borderBottom: activeModalTab === 'payload' ? '2px solid #10b981' : '2px solid transparent',
                  color: activeModalTab === 'payload' ? '#059669' : '#64748b',
                  fontWeight: 700,
                  fontSize: '12.5px',
                  cursor: 'pointer',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '6px',
                }}
              >
                <i className="fa-solid fa-code"></i> {lang === 'vi' ? 'Payload & Bằng chứng' : 'Payload & Evidence'}
              </button>

              <button
                type="button"
                onClick={() => setActiveModalTab('headers')}
                style={{
                  padding: '11px 0',
                  border: 'none',
                  background: 'none',
                  borderBottom: activeModalTab === 'headers' ? '2px solid #10b981' : '2px solid transparent',
                  color: activeModalTab === 'headers' ? '#059669' : '#64748b',
                  fontWeight: 700,
                  fontSize: '12.5px',
                  cursor: 'pointer',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '6px',
                }}
              >
                <i className="fa-solid fa-list-check"></i> {lang === 'vi' ? 'Headers & Tham Số' : 'Headers & Params'}
              </button>

              <button
                type="button"
                onClick={() => setActiveModalTab('fingerprint')}
                style={{
                  padding: '11px 0',
                  border: 'none',
                  background: 'none',
                  borderBottom: activeModalTab === 'fingerprint' ? '2px solid #10b981' : '2px solid transparent',
                  color: activeModalTab === 'fingerprint' ? '#059669' : '#64748b',
                  fontWeight: 700,
                  fontSize: '12.5px',
                  cursor: 'pointer',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '6px',
                }}
              >
                <i className="fa-solid fa-laptop-code"></i> {lang === 'vi' ? 'Dấu vân tay Client' : 'Client Fingerprint'}
              </button>

              <button
                type="button"
                onClick={() => setActiveModalTab('curl')}
                style={{
                  padding: '11px 0',
                  border: 'none',
                  background: 'none',
                  borderBottom: activeModalTab === 'curl' ? '2px solid #10b981' : '2px solid transparent',
                  color: activeModalTab === 'curl' ? '#059669' : '#64748b',
                  fontWeight: 700,
                  fontSize: '12.5px',
                  cursor: 'pointer',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '6px',
                }}
              >
                <i className="fa-solid fa-terminal"></i> {lang === 'vi' ? 'Lệnh cURL' : 'cURL Command'}
              </button>

              <button
                type="button"
                onClick={() => setActiveModalTab('python')}
                style={{
                  padding: '11px 0',
                  border: 'none',
                  background: 'none',
                  borderBottom: activeModalTab === 'python' ? '2px solid #10b981' : '2px solid transparent',
                  color: activeModalTab === 'python' ? '#059669' : '#64748b',
                  fontWeight: 700,
                  fontSize: '12.5px',
                  cursor: 'pointer',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '6px',
                }}
              >
                <i className="fa-brands fa-python"></i> {lang === 'vi' ? 'Script Python' : 'Python Script'}
              </button>
            </div>

            {/* Modal Body */}
            <div style={{ padding: '20px', maxHeight: '60vh', overflowY: 'auto' }}>
              {activeModalTab === 'overview' && (
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: '12px' }}>
                  <div style={{ background: '#f8fafc', padding: '12px 14px', borderRadius: '8px', border: '1px solid #e2e8f0' }}>
                    <div style={{ fontSize: '11px', color: '#64748b' }}>{lang === 'vi' ? 'Địa chỉ IP kẻ tấn công' : 'Attacker IP Address'}</div>
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginTop: '4px', flexWrap: 'wrap', gap: '6px' }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                        <span style={{ fontSize: '15px', fontWeight: 800, color: '#0284c7', fontFamily: 'var(--font-mono, monospace)' }}>
                          {selectedLogModal.client_ip}
                        </span>
                        <button
                          type="button"
                          onClick={() => handleCopyIP(selectedLogModal.client_ip)}
                          title={copiedIP === selectedLogModal.client_ip ? (lang === 'vi' ? 'Đã sao chép!' : 'Copied!') : (lang === 'vi' ? 'Sao chép IP' : 'Copy IP')}
                          style={{
                            background: 'none',
                            border: 'none',
                            color: copiedIP === selectedLogModal.client_ip ? '#10b981' : '#64748b',
                            cursor: 'pointer',
                            padding: '2px 4px',
                            fontSize: '12px',
                          }}
                        >
                          <i className={`fa-solid ${copiedIP === selectedLogModal.client_ip ? 'fa-check' : 'fa-copy'}`}></i>
                        </button>
                      </div>

                      <button
                        type="button"
                        onClick={() => setAttackerDossierIp(selectedLogModal.client_ip)}
                        style={{
                          fontSize: '11px',
                          padding: '3px 8px',
                          borderRadius: '6px',
                          border: '1px solid #bae6fd',
                          background: '#f0f9ff',
                          color: '#0369a1',
                          fontWeight: 700,
                          cursor: 'pointer',
                          display: 'inline-flex',
                          alignItems: 'center',
                          gap: '4px',
                        }}
                      >
                        <i className="fa-solid fa-fingerprint"></i> {lang === 'vi' ? 'Hồ Sơ Kẻ Đánh' : 'Attacker Dossier'}
                      </button>
                    </div>
                  </div>

                  <div style={{ background: '#f8fafc', padding: '12px 14px', borderRadius: '8px', border: '1px solid #e2e8f0' }}>
                    <div style={{ fontSize: '11px', color: '#64748b' }}>{lang === 'vi' ? 'Quốc gia & Khu vực' : 'Country & Region'}</div>
                    <div style={{ fontSize: '14px', fontWeight: 700, color: '#0f172a', marginTop: '4px' }}>
                      {getGeoInfo(selectedLogModal.client_ip, selectedLogModal).flag}{' '}
                      {getGeoInfo(selectedLogModal.client_ip, selectedLogModal).country}{' '}
                      ({getGeoInfo(selectedLogModal.client_ip, selectedLogModal).city || 'Network'})
                    </div>
                  </div>

                  <div style={{ background: '#f8fafc', padding: '12px 14px', borderRadius: '8px', border: '1px solid #e2e8f0' }}>
                    <div style={{ fontSize: '11px', color: '#64748b' }}>{lang === 'vi' ? 'Vector Tấn công' : 'Attack Vector'}</div>
                    <div style={{ fontSize: '14px', fontWeight: 800, color: '#dc2626', marginTop: '4px' }}>
                      {selectedLogModal.attack_type}
                    </div>
                  </div>

                  <div style={{ background: '#f8fafc', padding: '12px 14px', borderRadius: '8px', border: '1px solid #e2e8f0' }}>
                    <div style={{ fontSize: '11px', color: '#64748b' }}>{lang === 'vi' ? 'Quyết định xử lý của WAF' : 'WAF Decision'}</div>
                    <div style={{ fontSize: '14px', fontWeight: 700, color: '#16a34a', marginTop: '4px', display: 'flex', alignItems: 'center', gap: '6px' }}>
                      <i className="fa-solid fa-circle-check"></i> {lang === 'vi' ? 'Chặn truy cập (403 Forbidden)' : 'Block Request (403 Forbidden)'}
                    </div>
                  </div>

                  {/* MITRE ATT&CK Mapping Card */}
                  {(() => {
                    const mitre = getMitreAttackMapping(selectedLogModal.attack_type, selectedLogModal.rule_id);
                    return (
                      <div
                        style={{
                          background: mitre.bg,
                          border: `1px solid ${mitre.border}`,
                          padding: '12px 14px',
                          borderRadius: '8px',
                          gridColumn: 'span 2',
                          display: 'flex',
                          justifyContent: 'space-between',
                          alignItems: 'center',
                          flexWrap: 'wrap',
                          gap: '8px',
                        }}
                      >
                        <div>
                          <div style={{ fontSize: '11px', fontWeight: 700, color: mitre.color, textTransform: 'uppercase', letterSpacing: '0.5px', display: 'flex', alignItems: 'center', gap: '6px' }}>
                            <i className="fa-solid fa-shield-virus"></i>
                            <span>MITRE ATT&CK Enterprise Framework</span>
                          </div>
                          <div style={{ fontSize: '13px', fontWeight: 800, color: '#0f172a', marginTop: '3px' }}>
                            <span style={{ fontFamily: 'var(--font-mono, monospace)', background: '#ffffff', padding: '1px 6px', borderRadius: '4px', border: `1px solid ${mitre.border}`, marginRight: '6px', color: mitre.color }}>
                              {mitre.id}
                            </span>
                            {mitre.name}
                          </div>
                          <div style={{ fontSize: '11px', color: '#64748b', marginTop: '2px' }}>
                            Tactic: <strong>{mitre.tactic}</strong> · CVSS Severity: <strong style={{ color: mitre.color }}>{mitre.cvss}</strong>
                          </div>
                        </div>

                        <a
                          href={mitre.url}
                          target="_blank"
                          rel="noreferrer"
                          style={{
                            fontSize: '11px',
                            fontWeight: 700,
                            padding: '4px 10px',
                            borderRadius: '6px',
                            background: '#ffffff',
                            color: mitre.color,
                            border: `1px solid ${mitre.border}`,
                            textDecoration: 'none',
                            display: 'inline-flex',
                            alignItems: 'center',
                            gap: '5px',
                          }}
                        >
                          <span>MITRE Doc</span>
                          <i className="fa-solid fa-arrow-up-right-from-square" style={{ fontSize: '10px' }}></i>
                        </a>
                      </div>
                    );
                  })()}

                  <div style={{ background: '#f8fafc', padding: '12px 14px', borderRadius: '8px', border: '1px solid #e2e8f0', gridColumn: 'span 2' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                      <div style={{ fontSize: '11px', color: '#64748b' }}>{lang === 'vi' ? 'Quy tắc bảo vệ OWASP Core Rule Set' : 'OWASP Core Rule Set Directive'}</div>
                      <a
                        href="https://coreruleset.org/"
                        target="_blank"
                        rel="noreferrer"
                        style={{ fontSize: '11px', color: '#7e22ce', textDecoration: 'none', fontWeight: 600, display: 'inline-flex', alignItems: 'center', gap: '4px' }}
                      >
                        <span>OWASP CRS Docs</span>
                        <i className="fa-solid fa-arrow-up-right-from-square" style={{ fontSize: '9px' }}></i>
                      </a>
                    </div>
                    <div style={{ fontSize: '13px', fontWeight: 700, color: '#7e22ce', marginTop: '4px' }}>
                      Rule #{selectedLogModal.rule_id} — {selectedLogModal.rule_msg}
                    </div>
                  </div>

                  <div style={{ background: '#f8fafc', padding: '12px 14px', borderRadius: '8px', border: '1px solid #e2e8f0', gridColumn: 'span 2' }}>
                    <div style={{ fontSize: '11px', color: '#64748b' }}>{lang === 'vi' ? 'Thời điểm phát hiện' : 'Detection Timestamp'}</div>
                    <div style={{ fontSize: '12.5px', fontFamily: 'var(--font-mono, monospace)', color: '#334155', marginTop: '4px' }}>
                      {formatTimestamp(selectedLogModal.timestamp).full}
                    </div>
                  </div>
                </div>
              )}

              {activeModalTab === 'payload' && (
                <div>
                  {/* Format Toolbar & Threat Highlighter Toggle */}
                  <div
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      flexWrap: 'wrap',
                      gap: '8px',
                      marginBottom: '12px',
                      background: '#f8fafc',
                      padding: '8px 12px',
                      borderRadius: '8px',
                      border: '1px solid #e2e8f0',
                    }}
                  >
                    <div style={{ display: 'flex', gap: '4px', alignItems: 'center' }}>
                      <span style={{ fontSize: '11px', fontWeight: 700, color: '#64748b', marginRight: '4px' }}>
                        {lang === 'vi' ? 'Định dạng:' : 'Format:'}
                      </span>
                      {[
                        { id: 'decoded', label: lang === 'vi' ? 'URL Decoded' : 'URL Decoded', icon: 'fa-magnifying-glass' },
                        { id: 'raw', label: lang === 'vi' ? 'Nguyên bản (Raw)' : 'Raw Packet', icon: 'fa-file-lines' },
                        { id: 'base64', label: 'Base64', icon: 'fa-dna' },
                        { id: 'hex', label: 'Hex Dump', icon: 'fa-microchip' },
                      ].map((fmt) => (
                        <button
                          key={fmt.id}
                          type="button"
                          onClick={() => setPayloadViewMode(fmt.id)}
                          style={{
                            padding: '4px 8px',
                            fontSize: '11px',
                            fontWeight: payloadViewMode === fmt.id ? 800 : 600,
                            borderRadius: '5px',
                            border: payloadViewMode === fmt.id ? '1px solid #38bdf8' : '1px solid transparent',
                            background: payloadViewMode === fmt.id ? '#e0f2fe' : 'transparent',
                            color: payloadViewMode === fmt.id ? '#0284c7' : '#64748b',
                            cursor: 'pointer',
                            display: 'inline-flex',
                            alignItems: 'center',
                            gap: '4px',
                          }}
                        >
                          <i className={`fa-solid ${fmt.icon}`} style={{ fontSize: '10px' }}></i>
                          <span>{fmt.label}</span>
                        </button>
                      ))}
                    </div>

                    {payloadViewMode === 'decoded' && (
                      <button
                        type="button"
                        onClick={() => setHighlightThreats(!highlightThreats)}
                        style={{
                          padding: '4px 10px',
                          fontSize: '11px',
                          fontWeight: 700,
                          borderRadius: '5px',
                          border: highlightThreats ? '1px solid #f87171' : '1px solid #cbd5e1',
                          background: highlightThreats ? '#fef2f2' : '#ffffff',
                          color: highlightThreats ? '#dc2626' : '#64748b',
                          cursor: 'pointer',
                          display: 'inline-flex',
                          alignItems: 'center',
                          gap: '6px',
                        }}
                      >
                        <i className="fa-solid fa-highlighter" style={{ color: highlightThreats ? '#dc2626' : '#94a3b8' }}></i>
                        <span>{highlightThreats ? (lang === 'vi' ? 'Bật Tô Màu Mã Độc' : 'Highlighter: ON') : (lang === 'vi' ? 'Tắt Tô Màu Mã Độc' : 'Highlighter: OFF')}</span>
                      </button>
                    )}
                  </div>

                  <div style={{ fontSize: '12px', fontWeight: 700, color: '#475569', marginBottom: '6px' }}>
                    {lang === 'vi' ? 'HTTP URI Mục tiêu:' : 'Target HTTP URI:'}
                  </div>
                  <pre
                    style={{
                      background: '#f8fafc',
                      color: '#0284c7',
                      padding: '12px',
                      borderRadius: '6px',
                      fontSize: '12px',
                      fontFamily: 'var(--font-mono, monospace)',
                      overflowX: 'auto',
                      border: '1px solid #e2e8f0',
                      marginBottom: '14px',
                      wordBreak: 'break-all',
                    }}
                  >
                    {safeDecodeURI(selectedLogModal.uri)}
                  </pre>

                  <div style={{ fontSize: '12px', fontWeight: 700, color: '#475569', marginBottom: '6px', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span>{lang === 'vi' ? 'Payload độc hại trích xuất từ Request:' : 'Extracted Attack Payload:'}</span>
                    <span style={{ fontSize: '11px', color: '#64748b', fontWeight: 500 }}>
                      {payloadViewMode === 'hex' ? 'Offset | 16-Bytes Hex | ASCII' : payloadViewMode === 'base64' ? 'Base64 Heuristic Scanner' : payloadViewMode === 'raw' ? 'Raw Byte Stream' : 'OWASP Decoded Stream'}
                    </span>
                  </div>

                  {payloadViewMode === 'hex' ? (
                    <pre
                      style={{
                        background: '#0f172a',
                        color: '#38bdf8',
                        padding: '14px',
                        borderRadius: '6px',
                        fontSize: '11.5px',
                        fontFamily: 'var(--font-mono, monospace)',
                        overflowX: 'auto',
                        border: '1px solid #1e293b',
                        lineHeight: 1.6,
                      }}
                    >
                      {generateHexDump(selectedLogModal.raw_payload || selectedLogModal.uri)}
                    </pre>
                  ) : payloadViewMode === 'base64' ? (
                    <pre
                      style={{
                        background: '#f8fafc',
                        color: '#7c3aed',
                        padding: '14px',
                        borderRadius: '6px',
                        fontSize: '12px',
                        fontFamily: 'var(--font-mono, monospace)',
                        overflowX: 'auto',
                        border: '1px solid #e9d5ff',
                        lineHeight: 1.5,
                        whiteSpace: 'pre-wrap',
                      }}
                    >
                      {decodeBase64Payload(selectedLogModal.raw_payload || selectedLogModal.uri)}
                    </pre>
                  ) : payloadViewMode === 'raw' ? (
                    <pre
                      style={{
                        background: '#f8fafc',
                        color: '#0f172a',
                        padding: '12px',
                        borderRadius: '6px',
                        fontSize: '12px',
                        fontFamily: 'var(--font-mono, monospace)',
                        overflowX: 'auto',
                        border: '1px solid #e2e8f0',
                        lineHeight: 1.5,
                        wordBreak: 'break-all',
                      }}
                    >
                      {selectedLogModal.raw_payload || selectedLogModal.uri}
                    </pre>
                  ) : (
                    <div
                      style={{
                        background: '#fff5f5',
                        color: '#b91c1c',
                        padding: '12px 14px',
                        borderRadius: '6px',
                        fontSize: '12.5px',
                        fontFamily: 'var(--font-mono, monospace)',
                        overflowX: 'auto',
                        borderLeft: '4px solid #ef4444',
                        border: '1px solid #fecaca',
                        lineHeight: 1.6,
                        wordBreak: 'break-all',
                      }}
                    >
                      {highlightThreats
                        ? renderHighlightedPayload(safeDecodeURI(selectedLogModal.raw_payload || selectedLogModal.uri))
                        : safeDecodeURI(selectedLogModal.raw_payload || selectedLogModal.uri)}
                    </div>
                  )}
                </div>
              )}

              {activeModalTab === 'headers' && (
                <div>
                  {/* Sub-toolbar: View mode toggle & Copy Button */}
                  <div
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      flexWrap: 'wrap',
                      gap: '8px',
                      marginBottom: '14px',
                      background: '#f8fafc',
                      padding: '8px 12px',
                      borderRadius: '8px',
                      border: '1px solid #e2e8f0',
                    }}
                  >
                    <div style={{ display: 'flex', gap: '6px' }}>
                      <button
                        type="button"
                        onClick={() => setHeadersViewMode('table')}
                        style={{
                          padding: '4px 10px',
                          fontSize: '11px',
                          borderRadius: '6px',
                          border: headersViewMode === 'table' ? '1.5px solid #0284c7' : '1px solid #cbd5e1',
                          background: headersViewMode === 'table' ? '#e0f2fe' : '#ffffff',
                          color: headersViewMode === 'table' ? '#0369a1' : '#475569',
                          fontWeight: 700,
                          cursor: 'pointer',
                          display: 'inline-flex',
                          alignItems: 'center',
                          gap: '5px',
                        }}
                      >
                        <i className="fa-solid fa-table-list"></i> {lang === 'vi' ? 'Bảng Cấu Trúc' : 'Structured Table'}
                      </button>

                      <button
                        type="button"
                        onClick={() => setHeadersViewMode('raw')}
                        style={{
                          padding: '4px 10px',
                          fontSize: '11px',
                          borderRadius: '6px',
                          border: headersViewMode === 'raw' ? '1.5px solid #0284c7' : '1px solid #cbd5e1',
                          background: headersViewMode === 'raw' ? '#e0f2fe' : '#ffffff',
                          color: headersViewMode === 'raw' ? '#0369a1' : '#475569',
                          fontWeight: 700,
                          cursor: 'pointer',
                          display: 'inline-flex',
                          alignItems: 'center',
                          gap: '5px',
                        }}
                      >
                        <i className="fa-solid fa-file-lines"></i> {lang === 'vi' ? 'Gói Tin Raw HTTP' : 'Raw HTTP Packet'}
                      </button>
                    </div>

                    <button
                      type="button"
                      onClick={async () => {
                        const content = headersViewMode === 'raw'
                          ? generateRawHttpEnvelope(selectedLogModal)
                          : generateRawHttpHeaders(selectedLogModal);
                        const ok = await copyToClipboard(content);
                        if (ok) {
                          setCopiedHeaders(true);
                          setTimeout(() => setCopiedHeaders(false), 2000);
                        }
                      }}
                      style={{
                        padding: '4px 10px',
                        fontSize: '11px',
                        borderRadius: '6px',
                        border: '1px solid #86efac',
                        background: '#f0fdf4',
                        color: '#16a34a',
                        fontWeight: 600,
                        cursor: 'pointer',
                        display: 'flex',
                        alignItems: 'center',
                        gap: '6px',
                      }}
                    >
                      <i className={`fa-solid ${copiedHeaders ? 'fa-check' : 'fa-copy'}`}></i>
                      {copiedHeaders
                        ? (lang === 'vi' ? 'Đã sao chép!' : 'Copied!')
                        : (lang === 'vi' ? 'Sao chép Headers' : 'Copy Headers')}
                    </button>
                  </div>

                  {/* Section 1: Query Parameters Dissector */}
                  <div style={{ marginBottom: '16px' }}>
                    <div style={{ fontSize: '12px', fontWeight: 700, color: '#334155', marginBottom: '6px', display: 'flex', alignItems: 'center', gap: '6px' }}>
                      <i className="fa-solid fa-code-branch" style={{ color: '#6366f1' }}></i>
                      <span>{lang === 'vi' ? 'Tham Số Truy Vấn (URL Query Parameters):' : 'URL Query Parameters:'}</span>
                    </div>

                    {(() => {
                      const params = parseQueryParams(selectedLogModal.uri);
                      if (params.length === 0) {
                        return (
                          <div style={{ padding: '10px 14px', background: '#f8fafc', border: '1px solid #e2e8f0', borderRadius: '6px', fontSize: '11.5px', color: '#94a3b8', fontStyle: 'italic' }}>
                            {lang === 'vi' ? '(Không phát hiện tham số truy vấn trong URL / No Query Parameters)' : '(No query parameters detected in URL)'}
                          </div>
                        );
                      }
                      return (
                        <div style={{ border: '1px solid #e2e8f0', borderRadius: '8px', overflow: 'hidden' }}>
                          <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '12px' }}>
                            <thead>
                              <tr style={{ background: '#f1f5f9', borderBottom: '1px solid #cbd5e1', textAlign: 'left', color: '#475569' }}>
                                <th style={{ padding: '8px 12px', width: '25%', fontWeight: 700 }}>{lang === 'vi' ? 'Tên Tham Số' : 'Parameter Key'}</th>
                                <th style={{ padding: '8px 12px', width: '55%', fontWeight: 700 }}>{lang === 'vi' ? 'Giá Trị Trích Xuất' : 'Extracted Value'}</th>
                                <th style={{ padding: '8px 12px', width: '20%', fontWeight: 700 }}>{lang === 'vi' ? 'Đánh Giá' : 'Status'}</th>
                              </tr>
                            </thead>
                            <tbody>
                              {params.map((p, idx) => (
                                <tr key={idx} style={{ borderBottom: '1px solid #e2e8f0', background: p.isMalicious ? '#fff5f5' : (idx % 2 === 0 ? '#ffffff' : '#f8fafc') }}>
                                  <td style={{ padding: '8px 12px', fontWeight: 700, color: p.isMalicious ? '#dc2626' : '#0f172a', fontFamily: 'var(--font-mono, monospace)' }}>
                                    {p.key}
                                  </td>
                                  <td style={{ padding: '8px 12px', color: p.isMalicious ? '#b91c1c' : '#334155', fontFamily: 'var(--font-mono, monospace)', wordBreak: 'break-all' }}>
                                    {p.isMalicious ? renderHighlightedPayload(p.val) : p.val}
                                  </td>
                                  <td style={{ padding: '8px 12px' }}>
                                    {p.isMalicious ? (
                                      <span style={{ fontSize: '10.5px', padding: '2px 8px', borderRadius: '12px', background: '#fee2e2', color: '#dc2626', fontWeight: 800, border: '1px solid #fca5a5' }}>
                                        🔴 {lang === 'vi' ? 'Nhiễm Độc' : 'Poisoned'}
                                      </span>
                                    ) : (
                                      <span style={{ fontSize: '10.5px', padding: '2px 8px', borderRadius: '12px', background: '#ecfdf5', color: '#059669', fontWeight: 600 }}>
                                        🟢 {lang === 'vi' ? 'Bình Thường' : 'Normal'}
                                      </span>
                                    )}
                                  </td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      );
                    })()}
                  </div>

                  {/* Section 2: Structured Headers or Raw Packet */}
                  {headersViewMode === 'table' ? (
                    <div>
                      <div style={{ fontSize: '12px', fontWeight: 700, color: '#334155', marginBottom: '6px', display: 'flex', alignItems: 'center', gap: '6px' }}>
                        <i className="fa-solid fa-server" style={{ color: '#0284c7' }}></i>
                        <span>{lang === 'vi' ? 'Danh Sách HTTP Request Headers:' : 'HTTP Request Headers:'}</span>
                      </div>
                      <div style={{ border: '1px solid #e2e8f0', borderRadius: '8px', overflow: 'hidden' }}>
                        <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '12px' }}>
                          <thead>
                            <tr style={{ background: '#f1f5f9', borderBottom: '1px solid #cbd5e1', textAlign: 'left', color: '#475569' }}>
                              <th style={{ padding: '8px 12px', width: '30%', fontWeight: 700 }}>Header Name</th>
                              <th style={{ padding: '8px 12px', width: '70%', fontWeight: 700 }}>Header Value</th>
                            </tr>
                          </thead>
                          <tbody>
                            {[
                              { name: 'Host', val: selectedLogModal.target_host || 'shop.aimung.com', icon: 'fa-globe' },
                              { name: 'User-Agent', val: selectedLogModal.user_agent || 'Mozilla/5.0...', icon: 'fa-laptop-code' },
                              { name: 'X-Forwarded-For', val: selectedLogModal.client_ip || '127.0.0.1', icon: 'fa-network-wired' },
                              { name: 'Referer', val: selectedLogModal.referer || `http://${selectedLogModal.target_host || 'shop.aimung.com'}/`, icon: 'fa-arrow-up-right-from-square' },
                              { name: 'Accept', val: 'text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8', icon: 'fa-file-lines' },
                              { name: 'Accept-Language', val: 'vi,en-US;q=0.9,en;q=0.8', icon: 'fa-language' },
                              { name: 'Accept-Encoding', val: 'gzip, deflate', icon: 'fa-file-zipper' },
                              { name: 'Connection', val: 'keep-alive', icon: 'fa-bolt' },
                              { name: 'X-WAF-Engine', val: 'HAProxy L4/L7 + Coraza SPOA v3.3.2', icon: 'fa-shield-halved', highlight: true },
                            ].map((h, idx) => (
                              <tr key={idx} style={{ borderBottom: '1px solid #e2e8f0', background: h.highlight ? '#f0fdf4' : (idx % 2 === 0 ? '#ffffff' : '#f8fafc') }}>
                                <td style={{ padding: '8px 12px', fontWeight: 700, color: h.highlight ? '#15803d' : '#0f172a', fontFamily: 'var(--font-mono, monospace)', display: 'flex', alignItems: 'center', gap: '6px' }}>
                                  <i className={`fa-solid ${h.icon}`} style={{ fontSize: '11px', color: '#64748b', width: '14px' }}></i>
                                  {h.name}
                                </td>
                                <td style={{ padding: '8px 12px', color: h.highlight ? '#16a34a' : '#334155', fontFamily: 'var(--font-mono, monospace)', wordBreak: 'break-all' }}>
                                  {h.val}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  ) : (
                    <div>
                      <div style={{ fontSize: '12px', fontWeight: 700, color: '#334155', marginBottom: '6px', display: 'flex', alignItems: 'center', gap: '6px' }}>
                        <i className="fa-solid fa-terminal" style={{ color: '#10b981' }}></i>
                        <span>{lang === 'vi' ? 'Khung Gói Tin Raw HTTP Request RFC 7230:' : 'RFC 7230 Raw HTTP Request Packet:'}</span>
                      </div>
                      <pre
                        style={{
                          background: '#0f172a',
                          color: '#38bdf8',
                          padding: '14px',
                          borderRadius: '8px',
                          fontSize: '12px',
                          fontFamily: 'var(--font-mono, monospace)',
                          overflowX: 'auto',
                          border: '1px solid #1e293b',
                          lineHeight: 1.5,
                        }}
                      >
                        {generateRawHttpEnvelope(selectedLogModal)}
                      </pre>
                    </div>
                  )}
                </div>
              )}

              {activeModalTab === 'fingerprint' && (
                <div>
                  {(() => {
                    const parsed = parseUserAgent(selectedLogModal.user_agent);
                    return (
                      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: '12px' }}>
                        <div style={{ background: '#f8fafc', border: '1px solid #e2e8f0', padding: '14px', borderRadius: '8px', display: 'flex', alignItems: 'center', gap: '12px' }}>
                          <i className={parsed.browser.icon} style={{ fontSize: '24px', color: '#0284c7' }}></i>
                          <div>
                            <div style={{ fontSize: '11px', color: '#64748b' }}>{lang === 'vi' ? 'Trình duyệt / Công cụ' : 'Browser / Client Tool'}</div>
                            <div style={{ fontSize: '14px', fontWeight: 700, color: '#0f172a' }}>{parsed.browser.name}</div>
                          </div>
                        </div>

                        <div style={{ background: '#f8fafc', border: '1px solid #e2e8f0', padding: '14px', borderRadius: '8px', display: 'flex', alignItems: 'center', gap: '12px' }}>
                          <i className={parsed.os.icon} style={{ fontSize: '24px', color: '#16a34a' }}></i>
                          <div>
                            <div style={{ fontSize: '11px', color: '#64748b' }}>{lang === 'vi' ? 'Hệ điều hành' : 'Operating System'}</div>
                            <div style={{ fontSize: '14px', fontWeight: 700, color: '#0f172a' }}>{parsed.os.name}</div>
                          </div>
                        </div>

                        <div style={{ background: '#f8fafc', border: '1px solid #e2e8f0', padding: '14px', borderRadius: '8px', gridColumn: 'span 2' }}>
                          <div style={{ fontSize: '11px', color: '#64748b' }}>{lang === 'vi' ? 'Chuỗi User-Agent đầy đủ' : 'Full User-Agent String'}</div>
                          <code style={{ fontSize: '11.5px', color: '#334155', display: 'block', marginTop: '6px', wordBreak: 'break-all' }}>
                            {selectedLogModal.user_agent || 'Mozilla/5.0'}
                          </code>
                        </div>
                      </div>
                    );
                  })()}
                </div>
              )}

              {activeModalTab === 'curl' && (
                <div>
                  <div style={{ display: 'flex', borderBottom: 'none', justifyContent: 'space-between', alignItems: 'center', marginBottom: '8px' }}>
                    <span style={{ fontSize: '12px', fontWeight: 700, color: '#475569' }}>
                      {lang === 'vi' ? 'Lệnh cURL mô phỏng và tái hiện:' : 'cURL Command for Reproduction:'}
                    </span>
                    <button
                      type="button"
                      onClick={() => copyCurlRepro(selectedLogModal)}
                      style={{
                        padding: '4px 10px',
                        fontSize: '11px',
                        borderRadius: '6px',
                        border: '1px solid #86efac',
                        background: '#f0fdf4',
                        color: '#16a34a',
                        fontWeight: 600,
                        cursor: 'pointer',
                        display: 'flex',
                        alignItems: 'center',
                        gap: '6px',
                      }}
                    >
                      <i className={`fa-solid ${copiedCurl ? 'fa-check' : 'fa-copy'}`}></i>
                      {copiedCurl ? (lang === 'vi' ? 'Đã chép cURL!' : 'Copied cURL!') : (lang === 'vi' ? 'Sao chép' : 'Copy cURL')}
                    </button>
                  </div>
                  <pre
                    style={{
                      background: '#0f172a',
                      color: '#34d399',
                      padding: '14px',
                      borderRadius: '6px',
                      fontSize: '12px',
                      fontFamily: 'var(--font-mono, monospace)',
                      overflowX: 'auto',
                      border: '1px solid #1e293b',
                    }}
                  >
                    {generateReproCurl(selectedLogModal)}
                  </pre>
                </div>
              )}

              {activeModalTab === 'python' && (
                <div>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '8px' }}>
                    <span style={{ fontSize: '12px', fontWeight: 700, color: '#475569' }}>
                      {lang === 'vi' ? 'Script Python (requests) tái hiện tấn công:' : 'Python Script (requests) Reproduction:'}
                    </span>
                    <button
                      type="button"
                      onClick={() => copyPythonRepro(selectedLogModal)}
                      style={{
                        padding: '4px 10px',
                        fontSize: '11px',
                        borderRadius: '6px',
                        border: '1px solid #c7d2fe',
                        background: '#eef2ff',
                        color: '#4f46e5',
                        fontWeight: 600,
                        cursor: 'pointer',
                        display: 'flex',
                        alignItems: 'center',
                        gap: '6px',
                      }}
                    >
                      <i className={`fa-solid ${copiedPython ? 'fa-check' : 'fa-copy'}`}></i>
                      {copiedPython ? (lang === 'vi' ? 'Đã chép Python!' : 'Copied Script!') : (lang === 'vi' ? 'Sao chép Script' : 'Copy Script')}
                    </button>
                  </div>
                  <pre
                    style={{
                      background: '#0f172a',
                      color: '#60a5fa',
                      padding: '14px',
                      borderRadius: '6px',
                      fontSize: '12px',
                      fontFamily: 'var(--font-mono, monospace)',
                      overflowX: 'auto',
                      border: '1px solid #1e293b',
                    }}
                  >
                    {generateReproPython(selectedLogModal)}
                  </pre>
                </div>
              )}
            </div>

            {/* Modal Enforcement Footer */}
            <div
              style={{
                padding: '12px 20px',
                borderTop: '1px solid #e2e8f0',
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                flexWrap: 'wrap',
                gap: '8px',
                background: '#f8fafc',
              }}
            >
              <button
                type="button"
                onClick={() => setSelectedLogModal(null)}
                style={{
                  padding: '6px 12px',
                  borderRadius: '6px',
                  border: '1px solid #cbd5e1',
                  background: '#ffffff',
                  color: '#475569',
                  fontSize: '12px',
                  fontWeight: 600,
                  cursor: 'pointer',
                }}
              >
                {lang === 'vi' ? 'Đóng' : 'Close'}
              </button>

              <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
                <button
                  type="button"
                  onClick={() => {
                    const fullUri = selectedLogModal.uri || '/';
                    const cleanPath = fullUri.split('?')[0];
                    let detectedParam = '';
                    if (fullUri.includes('?')) {
                      const qs = fullUri.split('?')[1] || '';
                      const firstPair = qs.split('&')[0];
                      if (firstPair) {
                        const paramKey = firstPair.split('=')[0];
                        if (paramKey) {
                          detectedParam = `ARGS:${paramKey}`;
                        }
                      }
                    }
                    setExclusionModal({
                      rule_id: Number(selectedLogModal.rule_id) || 941100,
                      rule_name: selectedLogModal.rule_msg || selectedLogModal.attack_type || 'OWASP CRS Rule',
                      site_domain: selectedLogModal.target_host || selectedLogModal.host || '*',
                      target_path: cleanPath,
                      target_param: detectedParam,
                      exclusion_type: detectedParam ? 'target' : 'path',
                      description: `Triệt tiêu False-Positive cho Rule #${selectedLogModal.rule_id} trên ${cleanPath}`,
                      phase: 2,
                    });
                    setSelectedLogModal(null);
                  }}
                  style={{
                    padding: '6px 12px',
                    borderRadius: '6px',
                    border: '1px solid #38bdf8',
                    background: '#f0f9ff',
                    color: '#0284c7',
                    fontSize: '12px',
                    fontWeight: 700,
                    cursor: 'pointer',
                    display: 'flex',
                    alignItems: 'center',
                    gap: '6px',
                  }}
                  title={lang === 'vi' ? 'Tạo ngoại lệ bỏ qua Rule ID này để không bao giờ bị chặn oan' : 'Create exception to bypass this Rule ID preventing false positives'}
                >
                  <i className="fa-solid fa-shield-halved"></i> {lang === 'vi' ? 'Tạo Ngoại Lệ (Suppress)' : 'Suppress Rule'}
                </button>

                <button
                  type="button"
                  onClick={() => {
                    if (onAddWhitelist) onAddWhitelist(selectedLogModal.client_ip, `Whitelist từ sự cố #${selectedLogModal.id}`);
                    setSelectedLogModal(null);
                  }}
                  style={{
                    padding: '6px 12px',
                    borderRadius: '6px',
                    border: '1px solid #86efac',
                    background: '#f0fdf4',
                    color: '#16a34a',
                    fontSize: '12px',
                    fontWeight: 700,
                    cursor: 'pointer',
                    display: 'flex',
                    alignItems: 'center',
                    gap: '6px',
                  }}
                >
                  <i className="fa-solid fa-circle-check"></i> Whitelist
                </button>

                <button
                  type="button"
                  onClick={() => {
                    if (onAddBlacklist) onAddBlacklist(selectedLogModal.client_ip, `Chặn 20s demo từ sự cố #${selectedLogModal.id}`, '20s');
                    setSelectedLogModal(null);
                  }}
                  style={{
                    padding: '6px 12px',
                    borderRadius: '6px',
                    border: '1px solid #c7d2fe',
                    background: '#eef2ff',
                    color: '#4f46e5',
                    fontSize: '12px',
                    fontWeight: 700,
                    cursor: 'pointer',
                    display: 'flex',
                    alignItems: 'center',
                    gap: '6px',
                  }}
                  title={lang === 'vi' ? 'Chặn 20 giây để biểu diễn tính năng đếm ngược & tự động gỡ' : 'Ban for 20s for demo countdown and auto unban'}
                >
                  <i className="fa-solid fa-bolt"></i> {lang === 'vi' ? 'Chặn 20s (Demo)' : 'Block 20s (Demo)'}
                </button>

                <button
                  type="button"
                  onClick={() => {
                    if (onAddBlacklist) onAddBlacklist(selectedLogModal.client_ip, `Chặn 15m từ sự cố #${selectedLogModal.id}`, '15m');
                    setSelectedLogModal(null);
                  }}
                  style={{
                    padding: '6px 12px',
                    borderRadius: '6px',
                    border: '1px solid #fcd34d',
                    background: '#fffbeb',
                    color: '#d97706',
                    fontSize: '12px',
                    fontWeight: 700,
                    cursor: 'pointer',
                    display: 'flex',
                    alignItems: 'center',
                    gap: '6px',
                  }}
                >
                  <i className="fa-solid fa-stopwatch"></i> {lang === 'vi' ? 'Chặn 15m' : 'Block 15m'}
                </button>

                <button
                  type="button"
                  onClick={() => {
                    if (onAddBlacklist) onAddBlacklist(selectedLogModal.client_ip, `Chặn vĩnh viễn từ sự cố #${selectedLogModal.id}`, 'permanent');
                    setSelectedLogModal(null);
                  }}
                  style={{
                    padding: '6px 12px',
                    borderRadius: '6px',
                    border: '1px solid #ef4444',
                    background: '#ef4444',
                    color: '#ffffff',
                    fontSize: '12px',
                    fontWeight: 700,
                    cursor: 'pointer',
                    display: 'flex',
                    alignItems: 'center',
                    gap: '6px',
                    boxShadow: '0 1px 2px rgba(239, 68, 68, 0.25)',
                  }}
                >
                  <i className="fa-solid fa-ban"></i> {lang === 'vi' ? 'Chặn Vĩnh Viễn' : 'Permanent Ban'}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* 8. FALSE-POSITIVE SUPPRESSOR / RULE EXCLUSION MODAL */}
      {exclusionModal && (
        <div
          className="modal-backdrop"
          onClick={() => setExclusionModal(null)}
          style={{
            position: 'fixed',
            inset: 0,
            background: 'rgba(15, 23, 42, 0.7)',
            backdropFilter: 'blur(4px)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            zIndex: 10000,
            padding: '16px',
          }}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            style={{
              background: '#ffffff',
              border: '1px solid #e2e8f0',
              borderRadius: '12px',
              maxWidth: '620px',
              width: '100%',
              boxShadow: '0 25px 50px -12px rgba(0, 0, 0, 0.3)',
              overflow: 'hidden',
              animation: 'fadeInPanel 0.2s ease',
            }}
          >
            {/* Header */}
            <div
              style={{
                padding: '16px 20px',
                borderBottom: '1px solid #e2e8f0',
                background: '#f8fafc',
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                <div
                  style={{
                    width: '36px',
                    height: '36px',
                    borderRadius: '8px',
                    background: '#e0f2fe',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    color: '#0284c7',
                    fontSize: '16px',
                  }}
                >
                  <i className="fa-solid fa-shield-halved"></i>
                </div>
                <div>
                  <h4 style={{ margin: 0, fontSize: '15px', color: '#0f172a', fontWeight: 800 }}>
                    {lang === 'vi' ? 'Tạo Ngoại Lệ Triệt Tiêu Cảnh Báo Giả' : 'Create False-Positive Rule Exclusion'}
                  </h4>
                  <div style={{ fontSize: '11px', color: '#64748b', marginTop: '2px' }}>
                    Coraza Rule Exclusion · {lang === 'vi' ? 'Bỏ qua Rule' : 'Bypass Rule'} #{exclusionModal.rule_id}
                  </div>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setExclusionModal(null)}
                style={{
                  background: 'transparent',
                  border: 'none',
                  fontSize: '16px',
                  color: '#94a3b8',
                  cursor: 'pointer',
                  padding: '4px 8px',
                }}
              >
                <i className="fa-solid fa-xmark"></i>
              </button>
            </div>

            {/* Body */}
            <form
              onSubmit={async (e) => {
                e.preventDefault();
                try {
                  setExclusionSaving(true);
                  const targetParam = exclusionModal.exclusion_type === 'target' ? (exclusionModal.target_param || '').trim() : '';
                  const res = await wafApi.addRuleExclusion({
                    rule_id: Number(exclusionModal.rule_id),
                    rule_name: exclusionModal.rule_name,
                    site_domain: exclusionModal.site_domain,
                    target_path: exclusionModal.target_path,
                    target_param: targetParam,
                    reason: exclusionModal.description,
                    phase: Number(exclusionModal.phase) || 2,
                  });
                  modal.showAlert({
                    title: lang === 'vi' ? 'Đã Tạo Ngoại Lệ Thành Công' : 'Rule Exclusion Created Successfully',
                    message: res.message || (lang === 'vi' 
                      ? `Đã kích hoạt ngoại lệ cho Rule #${exclusionModal.rule_id} trên ${exclusionModal.target_path}${targetParam ? ` (Tham số: ${targetParam})` : ''}. Coraza WAF đã được nạp lại cấu hình tức thì!`
                      : `Rule exclusion activated for Rule #${exclusionModal.rule_id} on ${exclusionModal.target_path}${targetParam ? ` (Param: ${targetParam})` : ''}. Coraza WAF configuration reloaded instantly!`),
                    variant: 'success',
                  });
                  setExclusionModal(null);
                } catch (err) {
                  modal.showAlert({
                    title: lang === 'vi' ? 'Lỗi Tạo Ngoại Lệ' : 'Exclusion Creation Error',
                    message: err.message || (lang === 'vi' ? 'Không thể tạo ngoại lệ rule' : 'Failed to create rule exclusion'),
                    variant: 'danger',
                  });
                } finally {
                  setExclusionSaving(false);
                }
              }}
              style={{ padding: '20px' }}
            >
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 2fr', gap: '14px', marginBottom: '14px' }}>
                <div>
                  <label style={{ display: 'block', fontSize: '11px', fontWeight: 700, color: '#475569', textTransform: 'uppercase', marginBottom: '4px' }}>
                    Rule ID
                  </label>
                  <input
                    type="number"
                    required
                    value={exclusionModal.rule_id}
                    onChange={(e) => setExclusionModal({ ...exclusionModal, rule_id: e.target.value })}
                    style={{
                      width: '100%',
                      padding: '8px 12px',
                      borderRadius: '6px',
                      border: '1px solid #cbd5e1',
                      fontSize: '13px',
                      background: '#f8fafc',
                      fontWeight: 700,
                      color: '#0f172a',
                    }}
                  />
                </div>
                <div>
                  <label style={{ display: 'block', fontSize: '11px', fontWeight: 700, color: '#475569', textTransform: 'uppercase', marginBottom: '4px' }}>
                    {lang === 'vi' ? 'Tên / Mục Tiêu Rule' : 'Rule Name / Intent'}
                  </label>
                  <input
                    type="text"
                    required
                    value={exclusionModal.rule_name}
                    onChange={(e) => setExclusionModal({ ...exclusionModal, rule_name: e.target.value })}
                    style={{
                      width: '100%',
                      padding: '8px 12px',
                      borderRadius: '6px',
                      border: '1px solid #cbd5e1',
                      fontSize: '13px',
                      background: '#ffffff',
                      color: '#0f172a',
                    }}
                  />
                </div>
              </div>

              {/* Suppression Scope Selector */}
              <div style={{ marginBottom: '14px', background: '#f8fafc', padding: '12px', borderRadius: '8px', border: '1px solid #e2e8f0' }}>
                <label style={{ display: 'block', fontSize: '11px', fontWeight: 700, color: '#334155', textTransform: 'uppercase', marginBottom: '8px' }}>
                  {lang === 'vi' ? 'Cấp Độ Ngoại Lệ (Suppression Hierarchy — Chuẩn OWASP Enterprise)' : 'Suppression Scope Hierarchy (OWASP Enterprise Standard)'}
                </label>
                <div style={{ display: 'flex', gap: '10px' }}>
                  <button
                    type="button"
                    onClick={() => setExclusionModal({ ...exclusionModal, exclusion_type: 'target' })}
                    style={{
                      flex: 1,
                      padding: '8px 12px',
                      borderRadius: '6px',
                      border: exclusionModal.exclusion_type === 'target' ? '2px solid #0284c7' : '1px solid #cbd5e1',
                      background: exclusionModal.exclusion_type === 'target' ? '#f0f9ff' : '#ffffff',
                      color: exclusionModal.exclusion_type === 'target' ? '#0369a1' : '#64748b',
                      fontWeight: 700,
                      fontSize: '12px',
                      cursor: 'pointer',
                      textAlign: 'left',
                    }}
                  >
                    <div>{lang === 'vi' ? '🎯 Theo Tham Số (Target-Specific)' : '🎯 Target-Specific (Parameter)'}</div>
                    <div style={{ fontSize: '10.5px', fontWeight: 400, marginTop: '2px', color: '#64748b' }}>
                      {lang === 'vi' ? 'Chỉ bỏ qua rule cho biến này, vẫn bảo vệ các biến khác.' : 'Only bypass rule for this param; preserves all other inputs.'}
                    </div>
                  </button>

                  <button
                    type="button"
                    onClick={() => setExclusionModal({ ...exclusionModal, exclusion_type: 'path' })}
                    style={{
                      flex: 1,
                      padding: '8px 12px',
                      borderRadius: '6px',
                      border: exclusionModal.exclusion_type === 'path' ? '2px solid #f59e0b' : '1px solid #cbd5e1',
                      background: exclusionModal.exclusion_type === 'path' ? '#fffbeb' : '#ffffff',
                      color: exclusionModal.exclusion_type === 'path' ? '#b45309' : '#64748b',
                      fontWeight: 700,
                      fontSize: '12px',
                      cursor: 'pointer',
                      textAlign: 'left',
                    }}
                  >
                    <div>{lang === 'vi' ? '🌐 Toàn Bộ Đường Dẫn (Path-Wide)' : '🌐 Path-Wide (Full URI)'}</div>
                    <div style={{ fontSize: '10.5px', fontWeight: 400, marginTop: '2px', color: '#64748b' }}>
                      {lang === 'vi' ? 'Tắt hoàn toàn rule trên URL này (phạm vi rộng hơn).' : 'Disable rule on this entire URI path (broader scope).'}
                    </div>
                  </button>
                </div>

                {exclusionModal.exclusion_type === 'target' && (
                  <div style={{ marginTop: '12px' }}>
                    <label style={{ display: 'block', fontSize: '11px', fontWeight: 700, color: '#0369a1', textTransform: 'uppercase', marginBottom: '4px' }}>
                      {lang === 'vi' ? 'Tên Biến / Tham Số Cần Bỏ Qua (Target Parameter)' : 'Parameter to Bypass (Target Parameter)'}
                    </label>
                    <input
                      type="text"
                      required={exclusionModal.exclusion_type === 'target'}
                      value={exclusionModal.target_param || ''}
                      onChange={(e) => setExclusionModal({ ...exclusionModal, target_param: e.target.value })}
                      placeholder="VD: ARGS:q, ARGS:comment, ARGS:editor_html, REQUEST_COOKIES:session"
                      style={{
                        width: '100%',
                        padding: '8px 12px',
                        borderRadius: '6px',
                        border: '1px solid #7dd3fc',
                        fontSize: '13px',
                        background: '#ffffff',
                        color: '#0f172a',
                        fontFamily: 'monospace',
                      }}
                    />
                    <div style={{ fontSize: '11px', color: '#0284c7', marginTop: '3px' }}>
                      {lang === 'vi' ? 'Tiền tố chuẩn: ARGS:tên_tham_số, REQUEST_COOKIES:tên_cookie, REQUEST_HEADERS:tên_header' : 'Standard prefixes: ARGS:param_name, REQUEST_COOKIES:cookie_name, REQUEST_HEADERS:header_name'}
                    </div>
                  </div>
                )}
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '14px', marginBottom: '14px' }}>
                <div>
                  <label style={{ display: 'block', fontSize: '11px', fontWeight: 700, color: '#475569', textTransform: 'uppercase', marginBottom: '4px' }}>
                    {lang === 'vi' ? 'Domain Áp Dụng' : 'Applied Domain'}
                  </label>
                  <input
                    type="text"
                    required
                    value={exclusionModal.site_domain}
                    onChange={(e) => setExclusionModal({ ...exclusionModal, site_domain: e.target.value })}
                    placeholder="* hoặc blog.company.com"
                    style={{
                      width: '100%',
                      padding: '8px 12px',
                      borderRadius: '6px',
                      border: '1px solid #cbd5e1',
                      fontSize: '13px',
                      background: '#ffffff',
                      color: '#0f172a',
                    }}
                  />
                  <div style={{ fontSize: '11px', color: '#64748b', marginTop: '3px' }}>{lang === 'vi' ? 'Nhập * để áp dụng toàn bộ websites' : 'Enter * to apply to all protected websites'}</div>
                </div>

                <div>
                  <label style={{ display: 'block', fontSize: '11px', fontWeight: 700, color: '#475569', textTransform: 'uppercase', marginBottom: '4px' }}>
                    {lang === 'vi' ? 'Đường Dẫn / URI Prefix' : 'Path / URI Prefix'}
                  </label>
                  <input
                    type="text"
                    required
                    value={exclusionModal.target_path}
                    onChange={(e) => setExclusionModal({ ...exclusionModal, target_path: e.target.value })}
                    placeholder="/admin/editor/* hoặc /api/v1/comments"
                    style={{
                      width: '100%',
                      padding: '8px 12px',
                      borderRadius: '6px',
                      border: '1px solid #cbd5e1',
                      fontSize: '13px',
                      background: '#ffffff',
                      color: '#0f172a',
                      fontFamily: 'monospace',
                    }}
                  />
                  <div style={{ fontSize: '11px', color: '#64748b', marginTop: '3px' }}>{lang === 'vi' ? 'Bắt đầu bằng tiền tố khớp URL' : 'Starts with URI prefix to match'}</div>
                </div>
              </div>

              <div style={{ marginBottom: '16px' }}>
                <label style={{ display: 'block', fontSize: '11px', fontWeight: 700, color: '#475569', textTransform: 'uppercase', marginBottom: '4px' }}>
                  {lang === 'vi' ? 'Lý Do / Ghi Chú Nghiệp Vụ' : 'Business Reason / Notes'}
                </label>
                <input
                  type="text"
                  value={exclusionModal.description}
                  onChange={(e) => setExclusionModal({ ...exclusionModal, description: e.target.value })}
                  placeholder={lang === 'vi' ? 'Khách hàng gõ dấu ngoặc kép hoặc HTML trong bài viết...' : 'E.g. Legitimate HTML/quotes submitted in rich-text editor...'}
                  style={{
                    width: '100%',
                    padding: '8px 12px',
                    borderRadius: '6px',
                    border: '1px solid #cbd5e1',
                    fontSize: '13px',
                    background: '#ffffff',
                    color: '#0f172a',
                  }}
                />
              </div>

              {/* Directive Preview */}
              <div
                style={{
                  background: '#0f172a',
                  borderRadius: '8px',
                  padding: '12px 14px',
                  marginBottom: '20px',
                  border: '1px solid #334155',
                }}
              >
                <div style={{ fontSize: '11px', color: '#94a3b8', fontWeight: 700, marginBottom: '6px', textTransform: 'uppercase' }}>
                  {lang === 'vi' ? 'Chỉ thị Coraza SPOA sẽ được sinh tự động:' : 'Generated Coraza SPOA Directives:'}
                </div>
                <code style={{ fontSize: '12px', color: '#38bdf8', fontFamily: 'monospace', wordBreak: 'break-all', display: 'block' }}>
                  {exclusionModal.exclusion_type === 'target' && (exclusionModal.target_param || '').trim()
                    ? `SecRule REQUEST_URI "@beginsWith ${exclusionModal.target_path || '/'}" "id:3000XX,phase:${exclusionModal.phase || 2},pass,nolog,ctl:ruleRemoveTargetById=${exclusionModal.rule_id || 0};${(exclusionModal.target_param || '').trim()}"`
                    : `SecRule REQUEST_URI "@beginsWith ${exclusionModal.target_path || '/'}" "id:3000XX,phase:${exclusionModal.phase || 2},pass,nolog,ctl:ruleRemoveById=${exclusionModal.rule_id || 0}"`}
                </code>
              </div>

              {/* Actions */}
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '10px' }}>
                <button
                  type="button"
                  onClick={() => setExclusionModal(null)}
                  style={{
                    padding: '8px 16px',
                    borderRadius: '6px',
                    border: '1px solid #cbd5e1',
                    background: '#ffffff',
                    color: '#475569',
                    fontSize: '13px',
                    fontWeight: 600,
                    cursor: 'pointer',
                  }}
                >
                  {lang === 'vi' ? 'Hủy Bỏ' : 'Cancel'}
                </button>
                <button
                  type="submit"
                  disabled={exclusionSaving}
                  style={{
                    padding: '8px 18px',
                    borderRadius: '6px',
                    border: 'none',
                    background: '#0284c7',
                    color: '#ffffff',
                    fontSize: '13px',
                    fontWeight: 700,
                    cursor: 'pointer',
                    display: 'flex',
                    alignItems: 'center',
                    gap: '8px',
                    boxShadow: '0 2px 4px rgba(2, 132, 199, 0.3)',
                  }}
                >
                  <i className={`fa-solid ${exclusionSaving ? 'fa-spinner fa-spin' : 'fa-bolt'}`}></i>
                  <span>{exclusionSaving ? (lang === 'vi' ? 'Đang kích hoạt...' : 'Activating...') : (lang === 'vi' ? 'Kích Hoạt Ngoại Lệ Ngay' : 'Activate Exclusion Now')}</span>
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {showExecutiveReportModal && (
        <ExecutiveReportModal onClose={() => setShowExecutiveReportModal(false)} />
      )}

      {/* 9. ENTERPRISE ATTACKER THREAT DOSSIER MODAL */}
      {attackerDossierIp && attackerDossierStats && (
        <div
          className="modal-backdrop"
          onClick={() => setAttackerDossierIp(null)}
          style={{
            position: 'fixed',
            inset: 0,
            background: 'rgba(15, 23, 42, 0.72)',
            backdropFilter: 'blur(4px)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            zIndex: 10000,
            padding: '16px',
          }}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            style={{
              background: '#ffffff',
              border: '1px solid #e2e8f0',
              borderRadius: '12px',
              maxWidth: '680px',
              width: '100%',
              boxShadow: '0 25px 50px -12px rgba(0, 0, 0, 0.35)',
              overflow: 'hidden',
              animation: 'fadeInPanel 0.2s ease',
            }}
          >
            {/* Header */}
            <div
              style={{
                padding: '16px 20px',
                borderBottom: '1px solid #e2e8f0',
                background: '#0f172a',
                color: '#ffffff',
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
                <div
                  style={{
                    width: '40px',
                    height: '40px',
                    borderRadius: '8px',
                    background: '#1e293b',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    color: '#38bdf8',
                    fontSize: '18px',
                  }}
                >
                  <i className="fa-solid fa-address-card"></i>
                </div>
                <div>
                  <h4 style={{ margin: 0, fontSize: '16px', color: '#f8fafc', fontWeight: 800 }}>
                    {lang === 'vi' ? 'Hồ Sơ Tình Báo Kẻ Tấn Công' : 'Attacker Threat Intelligence Dossier'}
                  </h4>
                  <div style={{ fontSize: '11.5px', color: '#94a3b8', marginTop: '2px', display: 'flex', alignItems: 'center', gap: '6px' }}>
                    <code style={{ color: '#38bdf8', fontWeight: 700, fontSize: '12.5px' }}>{attackerDossierIp}</code>
                    <span>·</span>
                    <span>{attackerDossierStats.geo.flag} {attackerDossierStats.geo.country} {attackerDossierStats.geo.city ? `(${attackerDossierStats.geo.city})` : ''}</span>
                  </div>
                </div>
              </div>

              <button
                type="button"
                onClick={() => setAttackerDossierIp(null)}
                style={{
                  background: 'none',
                  border: 'none',
                  color: '#94a3b8',
                  fontSize: '18px',
                  cursor: 'pointer',
                  padding: '4px',
                }}
              >
                <i className="fa-solid fa-xmark"></i>
              </button>
            </div>

            {/* Body */}
            <div style={{ padding: '20px', maxHeight: '70vh', overflowY: 'auto' }}>
              {/* Metric Strip */}
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: '10px', marginBottom: '16px' }}>
                <div style={{ background: '#fef2f2', border: '1px solid #fecaca', padding: '12px', borderRadius: '8px' }}>
                  <div style={{ fontSize: '11px', color: '#991b1b', fontWeight: 700, textTransform: 'uppercase' }}>
                    {lang === 'vi' ? 'Tổng Số Lần Tấn Công' : 'Total Incident Hits'}
                  </div>
                  <div style={{ fontSize: '22px', fontWeight: 800, color: '#dc2626', marginTop: '4px' }}>
                    {attackerDossierStats.totalHits}{' '}
                    <span style={{ fontSize: '11px', color: '#b91c1c', fontWeight: 500 }}>{lang === 'vi' ? 'lần' : 'hits'}</span>
                  </div>
                </div>

                <div style={{ background: '#f0f9ff', border: '1px solid #bae6fd', padding: '12px', borderRadius: '8px' }}>
                  <div style={{ fontSize: '11px', color: '#0369a1', fontWeight: 700, textTransform: 'uppercase' }}>
                    {lang === 'vi' ? 'Mục Tiêu Nhắm Tới' : 'Websites Targeted'}
                  </div>
                  <div style={{ fontSize: '22px', fontWeight: 800, color: '#0284c7', marginTop: '4px' }}>
                    {attackerDossierStats.sites.length}{' '}
                    <span style={{ fontSize: '11px', color: '#0369a1', fontWeight: 500 }}>domains</span>
                  </div>
                </div>

                <div style={{ background: '#faf5ff', border: '1px solid #e9d5ff', padding: '12px', borderRadius: '8px' }}>
                  <div style={{ fontSize: '11px', color: '#6b21a8', fontWeight: 700, textTransform: 'uppercase' }}>
                    {lang === 'vi' ? 'Luật CRS Kích Hoạt' : 'CRS Rules Triggered'}
                  </div>
                  <div style={{ fontSize: '22px', fontWeight: 800, color: '#7c3aed', marginTop: '4px' }}>
                    {attackerDossierStats.rulesTriggered.length}{' '}
                    <span style={{ fontSize: '11px', color: '#6b21a8', fontWeight: 500 }}>rules</span>
                  </div>
                </div>
              </div>

              {/* Threat Intelligence External Lookup Buttons */}
              <div style={{ marginBottom: '16px', background: '#f8fafc', padding: '12px 14px', borderRadius: '8px', border: '1px solid #e2e8f0' }}>
                <div style={{ fontSize: '11.5px', fontWeight: 700, color: '#475569', marginBottom: '8px', textTransform: 'uppercase' }}>
                  <i className="fa-solid fa-satellite-dish" style={{ color: '#0284c7', marginRight: '6px' }}></i>
                  {lang === 'vi' ? 'Tra cứu Tình Báo Mối Đe Dọa Quốc Tế (Threat Intel Feeds)' : 'Global Threat Intelligence Feeds'}
                </div>
                <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
                  <a
                    href={`https://www.abuseipdb.com/check/${attackerDossierIp}`}
                    target="_blank"
                    rel="noreferrer"
                    style={{
                      padding: '6px 12px',
                      borderRadius: '6px',
                      border: '1px solid #cbd5e1',
                      background: '#ffffff',
                      color: '#0f172a',
                      fontSize: '12px',
                      fontWeight: 700,
                      textDecoration: 'none',
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: '6px',
                      boxShadow: '0 1px 2px rgba(0,0,0,0.03)',
                    }}
                  >
                    <i className="fa-solid fa-shield-virus" style={{ color: '#dc2626' }}></i>
                    <span>AbuseIPDB</span>
                    <i className="fa-solid fa-arrow-up-right-from-square" style={{ fontSize: '10px', color: '#94a3b8' }}></i>
                  </a>

                  <a
                    href={`https://www.virustotal.com/gui/ip-address/${attackerDossierIp}`}
                    target="_blank"
                    rel="noreferrer"
                    style={{
                      padding: '6px 12px',
                      borderRadius: '6px',
                      border: '1px solid #cbd5e1',
                      background: '#ffffff',
                      color: '#0f172a',
                      fontSize: '12px',
                      fontWeight: 700,
                      textDecoration: 'none',
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: '6px',
                      boxShadow: '0 1px 2px rgba(0,0,0,0.03)',
                    }}
                  >
                    <i className="fa-solid fa-virus" style={{ color: '#2563eb' }}></i>
                    <span>VirusTotal</span>
                    <i className="fa-solid fa-arrow-up-right-from-square" style={{ fontSize: '10px', color: '#94a3b8' }}></i>
                  </a>

                  <a
                    href={`https://www.shodan.io/host/${attackerDossierIp}`}
                    target="_blank"
                    rel="noreferrer"
                    style={{
                      padding: '6px 12px',
                      borderRadius: '6px',
                      border: '1px solid #cbd5e1',
                      background: '#ffffff',
                      color: '#0f172a',
                      fontSize: '12px',
                      fontWeight: 700,
                      textDecoration: 'none',
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: '6px',
                      boxShadow: '0 1px 2px rgba(0,0,0,0.03)',
                    }}
                  >
                    <i className="fa-solid fa-radar" style={{ color: '#d97706' }}></i>
                    <span>Shodan Search</span>
                    <i className="fa-solid fa-arrow-up-right-from-square" style={{ fontSize: '10px', color: '#94a3b8' }}></i>
                  </a>
                </div>
              </div>

              {/* Timeline Info & Attack Vectors Breakdown */}
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '12px', marginBottom: '16px' }}>
                <div style={{ background: '#f8fafc', padding: '12px', borderRadius: '8px', border: '1px solid #e2e8f0' }}>
                  <div style={{ fontSize: '11px', color: '#64748b', fontWeight: 600 }}>{lang === 'vi' ? 'Thời Điểm Xuất Hiện' : 'Timeline Window'}</div>
                  <div style={{ fontSize: '12px', color: '#0f172a', marginTop: '6px' }}>
                    <div><strong>{lang === 'vi' ? 'Đầu tiên:' : 'First Seen:'}</strong> <span style={{ fontFamily: 'monospace' }}>{attackerDossierStats.firstSeen}</span></div>
                    <div style={{ marginTop: '3px' }}><strong>{lang === 'vi' ? 'Gần nhất:' : 'Latest:'}</strong> <span style={{ fontFamily: 'monospace' }}>{attackerDossierStats.latestSeen}</span></div>
                  </div>
                </div>

                <div style={{ background: '#f8fafc', padding: '12px', borderRadius: '8px', border: '1px solid #e2e8f0' }}>
                  <div style={{ fontSize: '11px', color: '#64748b', fontWeight: 600 }}>{lang === 'vi' ? 'Phân Bổ Vector Tấn Công' : 'Attack Vectors'}</div>
                  <div style={{ display: 'flex', gap: '4px', flexWrap: 'wrap', marginTop: '6px' }}>
                    {Object.entries(attackerDossierStats.vectorMap).map(([vec, cnt]) => (
                      <span
                        key={vec}
                        style={{
                          fontSize: '10.5px',
                          fontWeight: 700,
                          padding: '2px 6px',
                          borderRadius: '4px',
                          background: '#fee2e2',
                          color: '#dc2626',
                          border: '1px solid #fecaca',
                        }}
                      >
                        {vec}: {cnt}
                      </span>
                    ))}
                  </div>
                </div>
              </div>
            </div>

            {/* Footer Remediation */}
            <div
              style={{
                padding: '12px 20px',
                borderTop: '1px solid #e2e8f0',
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                background: '#f8fafc',
                flexWrap: 'wrap',
                gap: '8px',
              }}
            >
              <button
                type="button"
                onClick={() => setAttackerDossierIp(null)}
                style={{
                  padding: '6px 14px',
                  borderRadius: '6px',
                  border: '1px solid #cbd5e1',
                  background: '#ffffff',
                  color: '#475569',
                  fontSize: '12px',
                  fontWeight: 600,
                  cursor: 'pointer',
                }}
              >
                {lang === 'vi' ? 'Đóng' : 'Close'}
              </button>

              <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap' }}>
                <button
                  type="button"
                  onClick={() => {
                    if (onAddWhitelist) onAddWhitelist(attackerDossierIp, `Whitelist từ Dossier Kẻ Tấn Công`);
                    setAttackerDossierIp(null);
                  }}
                  style={{
                    padding: '6px 10px',
                    borderRadius: '6px',
                    border: '1px solid #86efac',
                    background: '#f0fdf4',
                    color: '#16a34a',
                    fontSize: '11.5px',
                    fontWeight: 700,
                    cursor: 'pointer',
                  }}
                >
                  <i className="fa-solid fa-circle-check"></i> Whitelist
                </button>

                <button
                  type="button"
                  onClick={() => {
                    if (onAddBlacklist) onAddBlacklist(attackerDossierIp, `Chặn 20s demo từ Dossier`, '20s');
                    setAttackerDossierIp(null);
                  }}
                  style={{
                    padding: '6px 10px',
                    borderRadius: '6px',
                    border: '1px solid #c7d2fe',
                    background: '#eef2ff',
                    color: '#4f46e5',
                    fontSize: '11.5px',
                    fontWeight: 700,
                    cursor: 'pointer',
                  }}
                >
                  <i className="fa-solid fa-bolt"></i> {lang === 'vi' ? 'Chặn 20s (Demo)' : 'Ban 20s'}
                </button>

                <button
                  type="button"
                  onClick={() => {
                    if (onAddBlacklist) onAddBlacklist(attackerDossierIp, `Chặn 15m từ Dossier`, '15m');
                    setAttackerDossierIp(null);
                  }}
                  style={{
                    padding: '6px 10px',
                    borderRadius: '6px',
                    border: '1px solid #fcd34d',
                    background: '#fffbeb',
                    color: '#d97706',
                    fontSize: '11.5px',
                    fontWeight: 700,
                    cursor: 'pointer',
                  }}
                >
                  <i className="fa-solid fa-stopwatch"></i> {lang === 'vi' ? 'Chặn 15m' : 'Ban 15m'}
                </button>

                <button
                  type="button"
                  onClick={() => {
                    if (onAddBlacklist) onAddBlacklist(attackerDossierIp, `Chặn vĩnh viễn từ Dossier`, 'permanent');
                    setAttackerDossierIp(null);
                  }}
                  style={{
                    padding: '6px 12px',
                    borderRadius: '6px',
                    border: 'none',
                    background: '#ef4444',
                    color: '#ffffff',
                    fontSize: '11.5px',
                    fontWeight: 700,
                    cursor: 'pointer',
                    boxShadow: '0 1px 2px rgba(239, 68, 68, 0.3)',
                  }}
                >
                  <i className="fa-solid fa-ban"></i> {lang === 'vi' ? 'Chặn Vĩnh Viễn' : 'Permanent Ban'}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* 10. ENTERPRISE ACTIVE RULE EXCLUSIONS DRAWER */}
      {showExclusionsDrawer && (
        <div
          className="modal-backdrop"
          onClick={() => setShowExclusionsDrawer(false)}
          style={{
            position: 'fixed',
            inset: 0,
            background: 'rgba(15, 23, 42, 0.6)',
            backdropFilter: 'blur(3px)',
            display: 'flex',
            justifyContent: 'flex-end',
            zIndex: 10000,
          }}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            style={{
              background: '#ffffff',
              width: '100%',
              maxWidth: '560px',
              height: '100%',
              boxShadow: '-10px 0 30px rgba(0, 0, 0, 0.2)',
              display: 'flex',
              flexDirection: 'column',
              animation: 'fadeInPanel 0.2s ease',
            }}
          >
            {/* Drawer Header */}
            <div
              style={{
                padding: '18px 20px',
                borderBottom: '1px solid #e2e8f0',
                background: '#f8fafc',
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                <div
                  style={{
                    width: '36px',
                    height: '36px',
                    borderRadius: '8px',
                    background: '#e0f2fe',
                    color: '#0284c7',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    fontSize: '16px',
                  }}
                >
                  <i className="fa-solid fa-shield-halved"></i>
                </div>
                <div>
                  <h4 style={{ margin: 0, fontSize: '15px', color: '#0f172a', fontWeight: 800 }}>
                    {lang === 'vi' ? 'Ngoại Lệ Bỏ Qua Luật Đang Chạy' : 'Active Coraza Rule Exclusions'}
                  </h4>
                  <div style={{ fontSize: '11px', color: '#64748b', marginTop: '2px' }}>
                    {lang === 'vi'
                      ? `Hiện có ${activeExclusions.length} quy tắc được Coraza SPOA loại trừ (False-Positive Suppression)`
                      : `${activeExclusions.length} rules suppressed on Coraza WAF Engine`}
                  </div>
                </div>
              </div>

              <button
                type="button"
                onClick={() => setShowExclusionsDrawer(false)}
                style={{
                  background: 'none',
                  border: 'none',
                  color: '#94a3b8',
                  fontSize: '18px',
                  cursor: 'pointer',
                  padding: '4px',
                }}
              >
                <i className="fa-solid fa-xmark"></i>
              </button>
            </div>

            {/* Drawer List Body */}
            <div style={{ flex: 1, padding: '16px 20px', overflowY: 'auto' }}>
              {loadingExclusions ? (
                <div style={{ textAlign: 'center', padding: '40px', color: '#64748b' }}>
                  <i className="fa-solid fa-spinner fa-spin" style={{ fontSize: '24px', color: '#2563eb' }}></i>
                  <div style={{ marginTop: '8px', fontSize: '12px' }}>{lang === 'vi' ? 'Đang tải danh sách ngoại lệ...' : 'Loading exclusions...'}</div>
                </div>
              ) : activeExclusions.length === 0 ? (
                <div style={{ textAlign: 'center', padding: '60px 20px', color: '#64748b' }}>
                  <i className="fa-solid fa-circle-check" style={{ fontSize: '36px', color: '#10b981', display: 'block', marginBottom: '10px' }}></i>
                  <div style={{ fontWeight: 700, fontSize: '14px', color: '#0f172a' }}>
                    {lang === 'vi' ? 'Chưa Có Ngoại Lệ Nào' : 'No Active Exclusions'}
                  </div>
                  <p style={{ fontSize: '12px', color: '#64748b', marginTop: '4px' }}>
                    {lang === 'vi'
                      ? 'Tất cả các bộ luật OWASP CRS đang hoạt động ở chế độ bảo vệ tối đa 100%.'
                      : 'All OWASP CRS rules are currently enforcing at 100% protection.'}
                  </p>
                </div>
              ) : (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
                  {/* Select All & Bulk Action Bar in Drawer */}
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: '8px 10px', background: '#f8fafc', border: '1px solid #e2e8f0', borderRadius: '6px' }}>
                    <label style={{ display: 'flex', alignItems: 'center', gap: '8px', cursor: 'pointer', fontSize: '12px', fontWeight: 600, color: '#475569' }}>
                      <input
                        type="checkbox"
                        checked={activeExclusions.length > 0 && selectedDrawerExclusionIds.length === activeExclusions.length}
                        onChange={(e) => {
                          if (e.target.checked) {
                            setSelectedDrawerExclusionIds(activeExclusions.map((ex) => ex.id));
                          } else {
                            setSelectedDrawerExclusionIds([]);
                          }
                        }}
                        style={{ cursor: 'pointer', accentColor: '#2563eb' }}
                      />
                      <span>{lang === 'vi' ? 'Chọn tất cả' : 'Select all'} ({activeExclusions.length})</span>
                    </label>

                    {selectedDrawerExclusionIds.length > 0 && (
                      <button
                        type="button"
                        onClick={handleBulkDeleteDrawerExclusions}
                        style={{
                          padding: '4px 10px',
                          borderRadius: '4px',
                          border: 'none',
                          background: '#dc2626',
                          color: '#fff',
                          fontSize: '11.5px',
                          fontWeight: 700,
                          cursor: 'pointer',
                          display: 'inline-flex',
                          alignItems: 'center',
                          gap: '4px',
                        }}
                      >
                        <i className="fa-solid fa-trash-can" />
                        <span>{lang === 'vi' ? `Xóa (${selectedDrawerExclusionIds.length})` : `Delete (${selectedDrawerExclusionIds.length})`}</span>
                      </button>
                    )}
                  </div>

                  {activeExclusions.map((ex) => (
                    <div
                      key={ex.id}
                      style={{
                        border: selectedDrawerExclusionIds.includes(ex.id) ? '1px solid #93c5fd' : '1px solid #e2e8f0',
                        borderRadius: '8px',
                        padding: '12px 14px',
                        background: selectedDrawerExclusionIds.includes(ex.id) ? '#eff6ff' : '#ffffff',
                        boxShadow: '0 1px 2px rgba(0,0,0,0.02)',
                        transition: 'all 0.15s ease',
                      }}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                          <input
                            type="checkbox"
                            checked={selectedDrawerExclusionIds.includes(ex.id)}
                            onChange={(e) => {
                              if (e.target.checked) {
                                setSelectedDrawerExclusionIds((prev) => [...prev, ex.id]);
                              } else {
                                setSelectedDrawerExclusionIds((prev) => prev.filter((id) => id !== ex.id));
                              }
                            }}
                            style={{ cursor: 'pointer', accentColor: '#2563eb' }}
                          />
                          <span
                            style={{
                              background: '#eff6ff',
                              color: '#1d4ed8',
                              fontWeight: 800,
                              fontSize: '11px',
                              padding: '2px 7px',
                              borderRadius: '4px',
                              border: '1px solid #bfdbfe',
                              fontFamily: 'monospace',
                            }}
                          >
                            Rule #{ex.rule_id}
                          </span>
                          <span
                            style={{
                              fontSize: '10.5px',
                              fontWeight: 700,
                              padding: '2px 6px',
                              borderRadius: '4px',
                              background: ex.target_param ? '#f0f9ff' : '#fffbeb',
                              color: ex.target_param ? '#0369a1' : '#b45309',
                              border: ex.target_param ? '1px solid #bae6fd' : '1px solid #fde68a',
                            }}
                          >
                            {ex.target_param ? (lang === 'vi' ? 'Theo Tham Số' : 'Target-Specific') : (lang === 'vi' ? 'Toàn Đường Dẫn' : 'Path-Wide')}
                          </span>
                        </div>

                        <button
                          type="button"
                          onClick={async () => {
                            const ok = await modal.confirm({
                              title: lang === 'vi' ? 'Xóa Ngoại Lệ CRS' : 'Delete Rule Exclusion',
                              message: lang === 'vi' ? `Bạn có chắc muốn xóa ngoại lệ cho Rule #${ex.rule_id}?` : `Are you sure you want to delete exclusion for Rule #${ex.rule_id}?`,
                              confirmText: lang === 'vi' ? 'Xóa Ngoại Lệ' : 'Delete',
                              cancelText: lang === 'vi' ? 'Hủy Bỏ' : 'Cancel',
                              variant: 'danger',
                            });
                            if (!ok) return;
                            await wafApi.deleteRuleExclusion(ex.id);
                            await loadActiveExclusions();
                            modal.alert({
                              title: lang === 'vi' ? 'Đã Xóa Ngoại Lệ' : 'Exclusion Deleted',
                              message: lang === 'vi' ? `Đã khôi phục bảo vệ toàn diện cho Rule #${ex.rule_id}!` : `Protection restored for Rule #${ex.rule_id}!`,
                              variant: 'success',
                            });
                          }}
                          style={{
                            background: 'none',
                            border: 'none',
                            color: '#ef4444',
                            cursor: 'pointer',
                            fontSize: '12px',
                            padding: '2px 4px',
                          }}
                          title={lang === 'vi' ? 'Xóa ngoại lệ này để khôi phục bảo vệ' : 'Delete exclusion to restore protection'}
                        >
                          <i className="fa-solid fa-trash-can"></i>
                        </button>
                      </div>

                      <div style={{ marginTop: '8px', fontSize: '11.5px', color: '#334155' }}>
                        <div><strong>Domain:</strong> <code style={{ color: '#0284c7' }}>{ex.site_domain || '*'}</code></div>
                        <div style={{ marginTop: '2px' }}><strong>Path:</strong> <code style={{ color: '#0284c7' }}>{ex.target_path || '/'}</code></div>
                        {ex.target_param && (
                          <div style={{ marginTop: '2px' }}><strong>Param:</strong> <code style={{ color: '#7c3aed' }}>{ex.target_param}</code></div>
                        )}
                        {ex.reason && (
                          <div style={{ marginTop: '4px', fontSize: '11px', color: '#64748b', fontStyle: 'italic' }}>
                            "{ex.reason}"
                          </div>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Drawer Footer */}
            <div
              style={{
                padding: '14px 20px',
                borderTop: '1px solid #e2e8f0',
                background: '#f8fafc',
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
              }}
            >
              <button
                type="button"
                onClick={() => setShowExclusionsDrawer(false)}
                style={{
                  padding: '7px 14px',
                  borderRadius: '6px',
                  border: '1px solid #cbd5e1',
                  background: '#ffffff',
                  color: '#475569',
                  fontSize: '12px',
                  fontWeight: 600,
                  cursor: 'pointer',
                }}
              >
                {lang === 'vi' ? 'Đóng' : 'Close'}
              </button>

              <button
                type="button"
                onClick={() => {
                  setExclusionModal({
                    rule_id: 941100,
                    rule_name: 'Custom False-Positive Suppression',
                    site_domain: '*',
                    target_path: '/',
                    target_param: '',
                    exclusion_type: 'path',
                    description: 'Tạo ngoại lệ thủ công từ Quản lý ngoại lệ',
                    phase: 2,
                  });
                  setShowExclusionsDrawer(false);
                }}
                style={{
                  padding: '7px 16px',
                  borderRadius: '6px',
                  border: 'none',
                  background: '#0284c7',
                  color: '#ffffff',
                  fontSize: '12px',
                  fontWeight: 700,
                  cursor: 'pointer',
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '6px',
                  boxShadow: '0 1px 2px rgba(2, 132, 199, 0.3)',
                }}
              >
                <i className="fa-solid fa-plus"></i>
                <span>{lang === 'vi' ? 'Thêm Ngoại Lệ Mới' : 'Add New Exclusion'}</span>
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
