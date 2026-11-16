import React, { useState, useEffect, useMemo } from 'react';
import { wafApi } from '../api/client';
import { useLanguage } from '../i18n/LanguageContext';
import { useModal } from '../context/ModalContext';

export const COUNTRY_OPTIONS = [
  { code: 'CN', name: 'Trung Quốc (China)', flag: '🇨🇳' },
  { code: 'RU', name: 'Nga (Russia)', flag: '🇷🇺' },
  { code: 'KP', name: 'Triều Tiên (North Korea)', flag: '🇰🇵' },
  { code: 'IR', name: 'Iran', flag: '🇮🇷' },
  { code: 'US', name: 'Hoa Kỳ (United States)', flag: '🇺🇸' },
  { code: 'VN', name: 'Việt Nam', flag: '🇻🇳' },
  { code: 'BR', name: 'Brazil', flag: '🇧🇷' },
  { code: 'IN', name: 'Ấn Độ (India)', flag: '🇮🇳' },
  { code: 'ID', name: 'Indonesia', flag: '🇮🇩' },
  { code: 'UA', name: 'Ukraine', flag: '🇺🇦' },
  { code: 'SY', name: 'Syria', flag: '🇸🇾' },
  { code: 'DE', name: 'Đức (Germany)', flag: '🇩🇪' },
  { code: 'FR', name: 'Pháp (France)', flag: '🇫🇷' },
  { code: 'GB', name: 'Vương Quốc Anh (United Kingdom)', flag: '🇬🇧' },
  { code: 'NL', name: 'Hà Lan (Netherlands)', flag: '🇳🇱' },
  { code: 'SG', name: 'Singapore', flag: '🇸🇬' },
  { code: 'JP', name: 'Nhật Bản (Japan)', flag: '🇯🇵' },
  { code: 'KR', name: 'Hàn Quốc (South Korea)', flag: '🇰🇷' },
];

// Validation helper for IPv4, IPv6, and CIDR
const isValidIPOrCIDR = (val) => {
  if (!val || typeof val !== 'string') return false;
  const s = val.trim();
  const ipv4Regex = /^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)(?:\/(?:[0-9]|[1-2][0-9]|3[0-2]))?$/;
  const ipv6Regex = /^([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}(\/(12[0-8]|1[0-1][0-9]|[1-9]?[0-9]))?$/;
  return ipv4Regex.test(s) || ipv6Regex.test(s) || s === '::1';
};

// Check if an IPv4 address is contained in a CIDR subnet
const isIpInCidr = (ip = '', cidr = '') => {
  if (!ip || !cidr) return false;
  const cleanIp = ip.trim();
  const cleanCidr = cidr.trim();
  if (cleanIp === cleanCidr) return true;
  if (!cleanCidr.includes('/')) return false;

  try {
    const [range, bitsStr] = cleanCidr.split('/');
    const bits = parseInt(bitsStr, 10);
    if (isNaN(bits) || bits < 0 || bits > 32) return false;
    const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
    const ip2long = (addr) =>
      addr.split('.').reduce((acc, oct) => ((acc << 8) + parseInt(oct, 10)) >>> 0, 0);

    return (ip2long(cleanIp) & mask) === (ip2long(range) & mask);
  } catch {
    return false;
  }
};

// Calculate number of usable hosts in CIDR
const getCidrHostCount = (cidr = '') => {
  if (!cidr || !cidr.includes('/')) return 1;
  const bits = parseInt(cidr.split('/')[1], 10);
  if (isNaN(bits) || bits < 0 || bits > 32) return 1;
  return Math.pow(2, 32 - bits);
};

// GeoIP Resolver Helper
const getGeoInfo = (ip = '') => {
  if (!ip) return { flag: '🌐', country: 'Unknown', city: '', code: 'UNKNOWN' };
  if (ip === '127.0.0.1' || ip === '::1' || ip === 'localhost') return { flag: '🏠', country: 'Localhost', city: 'Loopback', code: 'VN' };
  if (ip.startsWith('192.168.') || ip.startsWith('10.') || ip.startsWith('172.16.') || ip.startsWith('172.18.')) return { flag: '🇻🇳', country: 'Vietnam (LAN)', city: 'Local Network', code: 'VN' };
  if (ip.startsWith('203.')) return { flag: '🇮🇩', country: 'Indonesia', city: 'Jakarta', code: 'ID' };
  if (ip.startsWith('5.') || ip.startsWith('34.') || ip.startsWith('45.') || ip.startsWith('8.8.') || ip.startsWith('1.1.')) return { flag: '🇺🇸', country: 'United States', city: 'San Jose', code: 'US' };
  if (ip.startsWith('144.')) return { flag: '🇨🇷', country: 'Costa Rica', city: 'San Jose', code: 'CR' };
  if (ip.startsWith('114.')) return { flag: '🇸🇬', country: 'Singapore', city: 'Singapore', code: 'SG' };
  if (ip.startsWith('79.')) return { flag: '🇮🇷', country: 'Iran', city: 'Tehran', code: 'IR' };
  if (ip.startsWith('13.')) return { flag: '🇯🇵', country: 'Japan', city: 'Tokyo', code: 'JP' };
  if (ip.startsWith('220.181.') || ip.startsWith('202.108.')) return { flag: '🇨🇳', country: 'China', city: 'Beijing', code: 'CN' };
  if (ip.startsWith('185.178.')) return { flag: '🇷🇺', country: 'Russia', city: 'Moscow', code: 'RU' };
  if (ip.startsWith('175.45.')) return { flag: '🇰🇵', country: 'North Korea', city: 'Pyongyang', code: 'KP' };
  return { flag: '🇻🇳', country: 'Vietnam', city: 'Ho Chi Minh City', code: 'VN' };
};

// Clean timestamp formatter: HH:mm:ss · DD/MM/YYYY (GMT+7 Hà Nội)
const formatTimestamp = (isoStr) => {
  if (!isoStr) return '—';
  try {
    let clean = isoStr;
    if (!clean.includes('T') && !clean.includes('Z') && !clean.includes('+')) {
      clean = clean.replace(' ', 'T') + '+07:00';
    }
    const d = new Date(clean);
    if (isNaN(d.getTime())) return isoStr;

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
    return `${getPart('hour')}:${getPart('minute')}:${getPart('second')} · ${getPart('day')}/${getPart('month')}/${getPart('year')}`;
  } catch {
    return isoStr;
  }
};

const parseToTime = (str) => {
  if (!str) return 0;
  let clean = str;
  if (!clean.includes('T') && !clean.includes('Z') && !clean.includes('+')) {
    clean = clean.replace(' ', 'T') + '+07:00';
  }
  return new Date(clean).getTime();
};

export default function BlackWhiteList({
  ipRules = [],
  onOpenAddModal,
  onDeleteRule,
  onQuickExtend,
  onAddBlacklist,
  onAddWhitelist,
}) {
  const { lang, t } = useLanguage();
  const modal = useModal();
  const [activeSubTab, setActiveSubTab] = useState('blacklist'); // 'blacklist' | 'whitelist'
  const [searchTerm, setSearchTerm] = useState('');
  const [filterDuration, setFilterDuration] = useState('all'); // 'all' | 'temporary' | 'permanent'
  const [copiedIP, setCopiedIP] = useState(null);
  const [now, setNow] = useState(Date.now());
  const [showArchModal, setShowArchModal] = useState(false);

  // Batch Multi-select State
  const [selectedRuleIds, setSelectedRuleIds] = useState(new Set());
  const [batchBusy, setBatchBusy] = useState(false);
  const [showExportMenu, setShowExportMenu] = useState(false);

  // Extend Ban Modal State
  const [extendModalRule, setExtendModalRule] = useState(null);
  const [extendSelectedDuration, setExtendSelectedDuration] = useState('15m');
  const [extendCustomNumber, setExtendCustomNumber] = useState(10);
  const [extendCustomUnit, setExtendCustomUnit] = useState('m'); // 's', 'm', 'h', 'd'
  const [extendMode, setExtendMode] = useState('cumulative'); // 'cumulative' | 'reset'

  // Live IP Inspector state
  const [inspectorIP, setInspectorIP] = useState('');
  const [inspectorResult, setInspectorResult] = useState(null);

  // Geo-Fencing States
  const [geoRules, setGeoRules] = useState([]);
  const [loadingGeo, setLoadingGeo] = useState(false);
  const [showAddGeoModal, setShowAddGeoModal] = useState(false);
  const [newGeoCountry, setNewGeoCountry] = useState('CN');
  const [newGeoAction, setNewGeoAction] = useState('block');
  const [newGeoDomain, setNewGeoDomain] = useState('*');
  const [savingGeo, setSavingGeo] = useState(false);

  // Geo Filter & Batch selection
  const [geoStatusFilter, setGeoStatusFilter] = useState('all'); // 'all' | 'active' | 'paused'
  const [selectedGeoRuleIds, setSelectedGeoRuleIds] = useState(new Set());
  const [batchGeoBusy, setBatchGeoBusy] = useState(false);

  const fetchGeoRules = async () => {
    try {
      setLoadingGeo(true);
      const res = await wafApi.getGeoRules();
      setGeoRules(res || []);
    } catch (err) {
      console.error('Failed to load geo rules:', err);
    } finally {
      setLoadingGeo(false);
    }
  };

  useEffect(() => {
    fetchGeoRules();
  }, []);

  const handleAddGeoRuleSubmit = async (e) => {
    if (e) e.preventDefault();
    const opt = COUNTRY_OPTIONS.find((c) => c.code === newGeoCountry);
    const countryName = opt ? opt.name : newGeoCountry;
    setSavingGeo(true);
    try {
      await wafApi.addGeoRule({
        country_code: newGeoCountry,
        country_name: countryName,
        action: newGeoAction,
        site_domain: newGeoDomain,
      });
      setShowAddGeoModal(false);
      fetchGeoRules();
    } catch (err) {
      modal.alert({
        title: lang === 'vi' ? 'Lỗi Thêm Quy Tắc' : 'Add Geo Rule Error',
        message: String(err.message || err),
        variant: 'danger',
      });
    } finally {
      setSavingGeo(false);
    }
  };

  const handleDeleteGeoRule = async (id) => {
    const ok = await modal.confirm({
      title: lang === 'vi' ? 'Xóa Quy Tắc Quốc Gia' : 'Delete Geo Rule',
      message: lang === 'vi'
        ? 'Bạn có chắc chắn muốn xóa quy tắc chặn quốc gia này? HAProxy sẽ giải phóng lưu lượng từ quốc gia này ngay lập tức.'
        : 'Are you sure you want to delete this geo-fencing rule? HAProxy will release traffic from this country immediately.',
      confirmText: lang === 'vi' ? 'Xóa Quy Tắc' : 'Delete Rule',
      cancelText: lang === 'vi' ? 'Hủy Bỏ' : 'Cancel',
      variant: 'danger',
    });
    if (!ok) return;
    try {
      await wafApi.deleteGeoRule(id);
      fetchGeoRules();
    } catch (err) {
      modal.alert({
        title: lang === 'vi' ? 'Lỗi Xóa Quy Tắc' : 'Error Deleting Rule',
        message: String(err.message || err),
        variant: 'danger',
      });
    }
  };

  const handleToggleGeoRule = async (id) => {
    try {
      await wafApi.toggleGeoRule(id);
      fetchGeoRules();
    } catch (err) {
      modal.alert({
        title: lang === 'vi' ? 'Lỗi Đổi Trạng Thái' : 'Status Toggle Error',
        message: String(err.message || err),
        variant: 'danger',
      });
    }
  };

  // Filtered Geo Rules by Search and Status
  const filteredGeoRules = useMemo(() => {
    return (geoRules || []).filter((r) => {
      const s = searchTerm.toLowerCase().trim();
      const matchSearch =
        !s ||
        (r.country_code && r.country_code.toLowerCase().includes(s)) ||
        (r.country_name && r.country_name.toLowerCase().includes(s)) ||
        (r.site_domain && r.site_domain.toLowerCase().includes(s));
      if (!matchSearch) return false;
      if (geoStatusFilter === 'active') return !!r.enabled;
      if (geoStatusFilter === 'paused') return !r.enabled;
      return true;
    });
  }, [geoRules, searchTerm, geoStatusFilter]);

  const activeGeoCount = useMemo(() => (geoRules || []).filter((r) => r.enabled).length, [geoRules]);
  const pausedGeoCount = useMemo(() => (geoRules || []).filter((r) => !r.enabled).length, [geoRules]);

  // Batch Geo Selection Handlers
  const handleToggleSelectGeoRule = (id) => {
    setSelectedGeoRuleIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const handleToggleSelectAllGeo = () => {
    if (selectedGeoRuleIds.size === filteredGeoRules.length && filteredGeoRules.length > 0) {
      setSelectedGeoRuleIds(new Set());
    } else {
      setSelectedGeoRuleIds(new Set(filteredGeoRules.map((r) => r.id)));
    }
  };

  const handleBatchToggleGeo = async () => {
    if (selectedGeoRuleIds.size === 0) return;
    setBatchGeoBusy(true);
    try {
      for (const id of Array.from(selectedGeoRuleIds)) {
        await wafApi.toggleGeoRule(id);
      }
      setSelectedGeoRuleIds(new Set());
      fetchGeoRules();
    } catch (err) {
      modal.alert({
        title: lang === 'vi' ? 'Lỗi Thao Tác Hàng Loạt' : 'Batch Toggle Error',
        message: String(err.message || err),
        variant: 'danger',
      });
    } finally {
      setBatchGeoBusy(false);
    }
  };

  const handleBatchDeleteGeo = async () => {
    if (selectedGeoRuleIds.size === 0) return;
    const ok = await modal.confirm({
      title: lang === 'vi' ? 'Xóa Đồng Loạt Quy Tắc Địa Lý' : 'Batch Delete Geo Rules',
      message: lang === 'vi'
        ? `Bạn có chắc muốn xóa đồng loạt ${selectedGeoRuleIds.size} quy tắc quốc gia đã chọn?`
        : `Are you sure you want to delete ${selectedGeoRuleIds.size} selected geo rules?`,
      confirmText: lang === 'vi' ? 'Xóa Hàng Loạt' : 'Delete All',
      cancelText: lang === 'vi' ? 'Hủy Bỏ' : 'Cancel',
      variant: 'danger',
    });
    if (!ok) return;

    setBatchGeoBusy(true);
    try {
      for (const id of Array.from(selectedGeoRuleIds)) {
        await wafApi.deleteGeoRule(id);
      }
      setSelectedGeoRuleIds(new Set());
      fetchGeoRules();
    } catch (err) {
      modal.alert({
        title: lang === 'vi' ? 'Lỗi Xóa Hàng Loạt' : 'Batch Delete Error',
        message: String(err.message || err),
        variant: 'danger',
      });
    } finally {
      setBatchGeoBusy(false);
    }
  };

  // Add Cluster Presets (High Risk, Europe, Americas, etc.)
  const handleAddCluster = async (clusterCountries) => {
    setBatchGeoBusy(true);
    try {
      for (const c of clusterCountries) {
        const isExisting = (geoRules || []).some((r) => r.country_code === c.code);
        if (!isExisting) {
          await wafApi.addGeoRule({
            country_code: c.code,
            country_name: c.name,
            action: 'block',
            site_domain: '*',
          });
        }
      }
      fetchGeoRules();
    } catch (err) {
      modal.alert({
        title: lang === 'vi' ? 'Lỗi Thêm Nhóm Quốc Gia' : 'Add Cluster Error',
        message: String(err.message || err),
        variant: 'danger',
      });
    } finally {
      setBatchGeoBusy(false);
    }
  };

  // Real-time tick every second for live countdown
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, []);

  const rulesList = Array.isArray(ipRules) ? ipRules : [];

  // Metrics with automatic removal of expired bans
  const blacklistRules = useMemo(() => {
    return rulesList.filter((r) => {
      if (r.rule_type !== 'blacklist') return false;
      if (r.expires_at && parseToTime(r.expires_at) <= now) return false;
      return true;
    });
  }, [rulesList, now]);

  const whitelistRules = useMemo(() => rulesList.filter((r) => r.rule_type === 'whitelist'), [rulesList]);

  // Autonomous trigger: ensure expired rules are purged from backend as soon as timer expires
  useEffect(() => {
    rulesList.forEach((r) => {
      if (r.rule_type === 'blacklist' && r.expires_at) {
        const diff = parseToTime(r.expires_at) - now;
        if (diff <= 0 && onDeleteRule) {
          onDeleteRule(r.id, r.ip, true); // true = silent autonomous purge without modal confirmation
        }
      }
    });
  }, [rulesList, now, onDeleteRule]);

  const expiringSoonCount = useMemo(() => {
    return blacklistRules.filter((r) => {
      if (!r.expires_at) return false;
      const diff = parseToTime(r.expires_at) - now;
      return diff > 0 && diff < 3600000; // < 1 hour
    }).length;
  }, [blacklistRules, now]);

  const permanentCount = useMemo(() => {
    return blacklistRules.filter((r) => !r.expires_at).length;
  }, [blacklistRules]);

  // Current active list based on selected sub-tab
  const currentTabList = activeSubTab === 'blacklist' ? blacklistRules : whitelistRules;

  // Filtered list
  const filteredList = useMemo(() => {
    return currentTabList.filter((r) => {
      const searchLower = searchTerm.toLowerCase().trim();
      const matchSearch =
        !searchLower ||
        (r.ip && r.ip.toLowerCase().includes(searchLower)) ||
        (r.reason && r.reason.toLowerCase().includes(searchLower)) ||
        (r.country && r.country.toLowerCase().includes(searchLower)) ||
        (r.created_at && r.created_at.includes(searchLower));

      if (!matchSearch) return false;

      if (activeSubTab === 'blacklist') {
        if (filterDuration === 'temporary') return !!r.expires_at;
        if (filterDuration === 'permanent') return !r.expires_at;
      }

      return true;
    });
  }, [currentTabList, searchTerm, filterDuration, activeSubTab]);

  const handleCopy = (ip) => {
    navigator.clipboard.writeText(ip);
    setCopiedIP(ip);
    setTimeout(() => setCopiedIP(null), 2000);
  };

  // Multi-format Export Handlers
  const handleExportTXT = () => {
    const ips = filteredList.map((r) => r.ip).join('\n');
    const blob = new Blob([ips], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `waf_${activeSubTab}_ips.txt`;
    link.click();
    URL.revokeObjectURL(url);
    setShowExportMenu(false);
  };

  const handleExportCSV = () => {
    const headers = ['ID', 'IP_OR_CIDR', 'Type', 'Expires_At', 'Reason', 'Country', 'Created_At'];
    const rows = filteredList.map((r) => [
      r.id || '',
      `"${r.ip || ''}"`,
      r.rule_type || '',
      `"${r.expires_at || 'Permanent'}"`,
      `"${(r.reason || '').replace(/"/g, '""')}"`,
      `"${r.country || ''}"`,
      `"${r.created_at || ''}"`,
    ]);
    const csvContent = '\uFEFF' + [headers.join(','), ...rows.map((row) => row.join(','))].join('\n');
    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `waf_${activeSubTab}_export.csv`;
    link.click();
    URL.revokeObjectURL(url);
    setShowExportMenu(false);
  };

  const handleExportJSON = () => {
    const jsonStr = JSON.stringify(filteredList, null, 2);
    const blob = new Blob([jsonStr], { type: 'application/json;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `waf_${activeSubTab}_export.json`;
    link.click();
    URL.revokeObjectURL(url);
    setShowExportMenu(false);
  };

  // VN-Only Master Shield: check if VN-only policy is active
  const isVnOnlyActive = useMemo(() => {
    const foreignCodes = ['US', 'CN', 'RU', 'KP', 'IR', 'DE', 'FR', 'GB'];
    const blockedCount = foreignCodes.filter((code) =>
      (geoRules || []).some((r) => r.country_code === code && r.enabled && r.action === 'block')
    ).length;
    return blockedCount >= 5;
  }, [geoRules]);

  const handleToggleVnOnly = async () => {
    if (!isVnOnlyActive) {
      const ok = await modal.confirm({
        title: lang === 'vi' ? 'Kích Hoạt Chế Độ VN-Only' : 'Activate Vietnam-Only Defense',
        message: lang === 'vi'
          ? 'Toàn bộ các yêu cầu từ ngoài lãnh thổ Việt Nam sẽ bị chặn đứng tại HAProxy (403 Forbidden). Bạn có chắc chắn muốn kích hoạt?'
          : 'All foreign origin requests will be blocked at HAProxy (403 Forbidden). Are you sure you want to proceed?',
        confirmText: lang === 'vi' ? 'Bật VN-Only' : 'Enable VN-Only',
        cancelText: lang === 'vi' ? 'Hủy Bỏ' : 'Cancel',
        variant: 'warning',
      });
      if (!ok) return;
      const allForeign = [
        { code: 'CN', name: 'Trung Quốc' },
        { code: 'RU', name: 'Nga' },
        { code: 'KP', name: 'Triều Tiên' },
        { code: 'IR', name: 'Iran' },
        { code: 'US', name: 'Hoa Kỳ' },
        { code: 'DE', name: 'Đức' },
        { code: 'FR', name: 'Pháp' },
        { code: 'GB', name: 'Vương Quốc Anh' },
        { code: 'NL', name: 'Hà Lan' },
        { code: 'BR', name: 'Brazil' },
        { code: 'IN', name: 'Ấn Độ' },
      ];
      await handleAddCluster(allForeign);
    } else {
      const ok = await modal.confirm({
        title: lang === 'vi' ? 'Tắt Chế Độ VN-Only' : 'Disable Vietnam-Only Defense',
        message: lang === 'vi'
          ? 'Hệ thống sẽ gỡ bỏ các rào chắn ngoại quốc và khôi phục lưu lượng truy cập quốc tế. Bạn có chắc chắn muốn tắt?'
          : 'Disable Vietnam-only defense mode and restore global international access?',
        confirmText: lang === 'vi' ? 'Tắt & Mở Toàn Cầu' : 'Disable & Restore Global',
        cancelText: lang === 'vi' ? 'Hủy Bỏ' : 'Cancel',
        variant: 'warning',
      });
      if (!ok) return;
      for (const r of geoRules) {
        if (r.country_code !== 'VN') {
          await wafApi.deleteGeoRule(r.id);
        }
      }
      fetchGeoRules();
    }
  };

  // Batch Selection Handlers
  const handleToggleSelectRule = (id) => {
    setSelectedRuleIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const handleToggleSelectAll = () => {
    if (selectedRuleIds.size === filteredList.length && filteredList.length > 0) {
      setSelectedRuleIds(new Set());
    } else {
      setSelectedRuleIds(new Set(filteredList.map((r) => r.id)));
    }
  };

  const handleBatchUnban = async () => {
    if (selectedRuleIds.size === 0) return;
    const count = selectedRuleIds.size;
    const ok = await modal.confirm({
      title: lang === 'vi' ? 'Gỡ Bỏ Đồng Loạt IP' : 'Batch Release IPs',
      message: lang === 'vi'
        ? `Bạn có chắc chắn muốn gỡ bỏ đồng thời ${count} địa chỉ IP đã chọn khỏi danh sách kiểm soát? HAProxy sẽ tự động giải phóng các kết nối này.`
        : `Are you sure you want to unban/release ${count} selected IPs? HAProxy will release these immediately.`,
      confirmText: lang === 'vi' ? 'Gỡ Bỏ Tất Cả' : 'Release All',
      cancelText: lang === 'vi' ? 'Hủy Bỏ' : 'Cancel',
      variant: 'danger',
    });
    if (!ok) return;

    setBatchBusy(true);
    try {
      for (const id of Array.from(selectedRuleIds)) {
        const r = rulesList.find((item) => item.id === id);
        if (r && onDeleteRule) {
          await onDeleteRule(r.id, r.ip, true);
        }
      }
      setSelectedRuleIds(new Set());
    } catch (err) {
      console.error('Batch unban error:', err);
    } finally {
      setBatchBusy(false);
    }
  };

  const handleBatchExtend = async (extraDuration = '15m') => {
    if (selectedRuleIds.size === 0) return;
    setBatchBusy(true);
    try {
      for (const id of Array.from(selectedRuleIds)) {
        const r = rulesList.find((item) => item.id === id);
        if (r && r.rule_type === 'blacklist' && onQuickExtend) {
          await onQuickExtend(r.ip, extraDuration, true);
        }
      }
      setSelectedRuleIds(new Set());
    } catch (err) {
      console.error('Batch extend error:', err);
    } finally {
      setBatchBusy(false);
    }
  };

  const handleBatchCopy = () => {
    const selectedIps = rulesList
      .filter((r) => selectedRuleIds.has(r.id))
      .map((r) => r.ip)
      .join('\n');
    if (!selectedIps) return;
    navigator.clipboard.writeText(selectedIps);
    setCopiedIP('batch');
    setTimeout(() => setCopiedIP(null), 2000);
  };

  const handleBatchExportTxt = () => {
    const selectedIps = rulesList
      .filter((r) => selectedRuleIds.has(r.id))
      .map((r) => r.ip)
      .join('\n');
    if (!selectedIps) return;
    const blob = new Blob([selectedIps], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `waf_batch_selected_ips.txt`;
    link.click();
    URL.revokeObjectURL(url);
  };

  // Upgraded Live IP & CIDR Threat Inspector
  const handleInspectIP = (e) => {
    if (e) e.preventDefault();
    const target = inspectorIP.trim();
    if (!target) return;

    if (!isValidIPOrCIDR(target)) {
      setInspectorResult({
        ip: target,
        verdict: 'invalid',
        title: lang === 'vi' ? 'Địa chỉ IP không hợp lệ' : 'Invalid IP Address',
        badge: lang === 'vi' ? '⚠️ SAI ĐỊNH DẠNG' : '⚠️ INVALID FORMAT',
        badgeColor: '#b45309',
        badgeBg: '#fef3c7',
        message: lang === 'vi'
          ? 'Chuỗi nhập vào không phải là IPv4, IPv6 hoặc CIDR hợp lệ (Ví dụ: 192.168.1.1 hoặc 192.168.1.0/24).'
          : 'Input is not a valid IPv4, IPv6 or CIDR (e.g. 192.168.1.1 or 192.168.1.0/24).',
        rule: null,
      });
      return;
    }

    const geo = getGeoInfo(target);
    const hostCount = getCidrHostCount(target);

    // 1. Check in whitelist (Exact IP or CIDR enclosure)
    const foundWhite = rulesList.find((r) => r.rule_type === 'whitelist' && (r.ip.trim() === target || isIpInCidr(target, r.ip)));
    if (foundWhite) {
      setInspectorResult({
        ip: target,
        verdict: 'whitelist',
        title: lang === 'vi' ? 'Miễn Trừ Kiểm Tra (Whitelist Bypass)' : 'Trusted Whitelist (WAF Bypass)',
        badge: lang === 'vi' ? '🟢 ĐƯỢC PHÉP TRUY CẬP' : '🟢 ALLOWED ACCESS',
        badgeColor: '#15803d',
        badgeBg: '#dcfce7',
        message: lang === 'vi'
          ? `Nằm trong Whitelist tin cậy (${foundWhite.ip === target ? 'Quy tắc trực tiếp' : `Khớp dải CIDR: ${foundWhite.ip}`}). HAProxy chuyển thẳng vào Web App, BỎ QUA TOÀN BỘ phân tích Coraza WAF.`
          : `Matched trusted Whitelist (${foundWhite.ip === target ? 'Direct rule' : `CIDR match: ${foundWhite.ip}`}). HAProxy passes directly, bypassing Coraza WAF.`,
        rule: foundWhite,
        geo,
        hostCount,
      });
      return;
    }

    // 2. Check in blacklist (Exact IP or CIDR enclosure)
    const foundBlack = rulesList.find((r) => r.rule_type === 'blacklist' && (r.ip.trim() === target || isIpInCidr(target, r.ip)));
    if (foundBlack) {
      const isExpired = foundBlack.expires_at && new Date(foundBlack.expires_at).getTime() <= now;
      if (isExpired) {
        setInspectorResult({
          ip: target,
          verdict: 'expired',
          title: lang === 'vi' ? 'Hết Hạn Cấm (Đang Tự Động Gỡ)' : 'Ban Expired (Pending Auto-Purge)',
          badge: lang === 'vi' ? '🟡 HẾT HẠN' : '🟡 EXPIRED',
          badgeColor: '#b45309',
          badgeBg: '#fef3c7',
          message: lang === 'vi'
            ? 'Thời hạn cấm đã kết thúc. Daemon nền đang tự động giải phóng địa chỉ khỏi bộ lọc HAProxy.'
            : 'Ban duration has ended. Background daemon is purging rule from HAProxy.',
          rule: foundBlack,
          geo,
          hostCount,
        });
      } else {
        setInspectorResult({
          ip: target,
          verdict: 'blacklist',
          title: lang === 'vi' ? 'Bị Chặn Đứng Tức Thì (Fast-Path 403 Forbidden)' : 'Blocked Instantly (Fast-Path 403)',
          badge: lang === 'vi' ? '🔴 BỊ CHẶN (403)' : '🔴 BLOCKED (403)',
          badgeColor: '#b91c1c',
          badgeBg: '#fee2e2',
          message: lang === 'vi'
            ? `Nằm trong Blacklist (${foundBlack.ip === target ? 'Quy tắc IP đơn' : `Khớp dải mạng CIDR: ${foundBlack.ip}`}). HAProxy từ chối kết nối ngay tại tầng L4/L7 trong < 0.1ms với mã HTTP 403 mà KHÔNG tốn CPU gọi SPOE WAF.`
            : `Enforced by Blacklist (${foundBlack.ip === target ? 'Direct IP' : `CIDR match: ${foundBlack.ip}`}). HAProxy drops connection in <0.1ms without calling WAF.`,
          rule: foundBlack,
          geo,
          hostCount,
        });
      }
      return;
    }

    // 3. Check Geo-Fencing Rule
    const matchedGeo = geoRules.find((g) => g.enabled && g.country_code === geo.code);
    if (matchedGeo) {
      setInspectorResult({
        ip: target,
        verdict: 'geoblock',
        title: lang === 'vi' ? `Bị Chặn Theo Vùng Địa Lý (${geo.country})` : `Geo-Fenced (${geo.country})`,
        badge: lang === 'vi' ? '🌐 CHẶN GEO-FENCE' : '🌐 GEO-BLOCKED',
        badgeColor: '#c2410c',
        badgeBg: '#ffedd5',
        message: lang === 'vi'
          ? `Địa chỉ IP xuất phát từ ${geo.country} (${geo.code}) đang thuộc chính sách Geo-Fencing bị chặn trên toàn bộ cụm máy chủ.`
          : `IP originates from ${geo.country} (${geo.code}) which is blocked by active Geo-Fencing policy.`,
        rule: matchedGeo,
        geo,
        hostCount,
      });
      return;
    }

    // 4. Clean / Standard WAF Deep Inspection
    setInspectorResult({
      ip: target,
      verdict: 'standard',
      title: lang === 'vi' ? 'Lưu Lượng Tiêu Chuẩn (Coraza L7 Deep Inspection)' : 'Standard Traffic (Coraza L7 Deep Inspection)',
      badge: lang === 'vi' ? '🔵 PHÂN TÍCH L7 WAF' : '🔵 L7 WAF INSPECTION',
      badgeColor: '#0369a1',
      badgeBg: '#e0f2fe',
      message: lang === 'vi'
        ? `Không nằm trong danh sách cấm hay miễn trừ. Yêu cầu HTTP sẽ đi qua HAProxy và được Coraza SPOA phân tích sâu bộ luật OWASP CRS v4.9.`
        : 'Not in blacklist or whitelist. Request is forwarded through HAProxy to Coraza SPOA for full OWASP CRS v4.9 inspection.',
      rule: null,
      geo,
      hostCount,
    });
  };

  const formatCountdown = (expiresAt, ruleType) => {
    if (ruleType === 'whitelist') {
      return (
        <span
          style={{
            display: 'inline-flex',
            alignItems: 'center',
            gap: '5px',
            color: '#15803d',
            fontSize: '11px',
            fontWeight: 700,
            background: '#dcfce7',
            padding: '2px 8px',
            borderRadius: '6px',
            border: '1px solid #bbf7d0',
          }}
        >
          <i className="fa-solid fa-circle-check"></i> Bypass WAF
        </span>
      );
    }

    if (!expiresAt) {
      return (
        <span
          style={{
            display: 'inline-flex',
            alignItems: 'center',
            gap: '5px',
            color: '#334155',
            fontSize: '11px',
            fontWeight: 700,
            background: '#f1f5f9',
            padding: '2px 8px',
            borderRadius: '6px',
            border: '1px solid #cbd5e1',
          }}
        >
          <i className="fa-solid fa-infinity"></i> {lang === 'vi' ? 'Vĩnh viễn' : 'Permanent'}
        </span>
      );
    }

    const expTime = parseToTime(expiresAt);
    const diff = expTime - now;

    if (diff <= 0) {
      return (
        <span
          style={{
            display: 'inline-flex',
            alignItems: 'center',
            gap: '5px',
            color: '#b91c1c',
            fontSize: '11px',
            fontWeight: 700,
            background: '#fee2e2',
            padding: '2px 8px',
            borderRadius: '6px',
            border: '1px solid #fecaca',
          }}
        >
          <i className="fa-solid fa-hourglass-end"></i> Đang gỡ...
        </span>
      );
    }

    const days = Math.floor(diff / (1000 * 60 * 60 * 24));
    const hours = Math.floor((diff % (1000 * 60 * 60 * 24)) / (1000 * 60 * 60));
    const mins = Math.floor((diff % (1000 * 60 * 60)) / (1000 * 60));
    const secs = Math.floor((diff % (1000 * 60)) / 1000);

    let displayStr = '';
    if (days > 0) displayStr += `${days}d `;
    if (hours > 0 || days > 0) displayStr += `${hours}h `;
    if (mins > 0 || hours > 0 || days > 0) {
      displayStr += `${mins}m ${secs}s`;
    } else {
      displayStr += `${secs}s (Demo)`;
    }

    const isUrgent = diff <= 25000;

    return (
      <span
        style={{
          fontFamily: 'monospace',
          fontSize: '11.5px',
          fontWeight: 700,
          color: isUrgent ? '#4338ca' : '#0369a1',
          background: isUrgent ? '#eef2ff' : '#e0f2fe',
          padding: '2px 8px',
          borderRadius: '6px',
          border: isUrgent ? '1px solid #c7d2fe' : '1px solid #bae6fd',
          display: 'inline-flex',
          alignItems: 'center',
          gap: '5px',
          whiteSpace: 'nowrap',
          animation: isUrgent ? 'pulse 1.5s infinite' : 'none',
        }}
      >
        <i
          className={isUrgent ? 'fa-solid fa-bolt' : 'fa-regular fa-clock'}
          style={{ fontSize: '11px', color: isUrgent ? '#4f46e5' : '#0284c7' }}
        ></i>
        {displayStr}
      </span>
    );
  };

  // Submit Extend Ban
  const handleSubmitExtend = () => {
    if (!extendModalRule || !onQuickExtend) return;
    let finalDuration = extendSelectedDuration;

    if (extendSelectedDuration === 'custom') {
      const num = parseInt(extendCustomNumber, 10);
      if (isNaN(num) || num <= 0) {
        modal.alert({
          title: lang === 'vi' ? 'Thời Gian Không Hợp Lệ' : 'Invalid Duration',
          message: lang === 'vi' ? 'Vui lòng nhập số lượng thời gian hợp lệ lớn hơn 0' : 'Please enter a valid duration greater than 0',
          variant: 'warning',
        });
        return;
      }
      finalDuration = `${num}${extendCustomUnit}`;
    }

    const isCumulative = extendMode === 'cumulative';
    onQuickExtend(extendModalRule.ip, finalDuration, isCumulative);
    setExtendModalRule(null);
  };

  return (
    <div style={{ animation: 'fadeInPanel 0.2s ease', color: '#0f172a' }}>
      {/* 1. Sleek Enterprise KPI Metrics Strip */}
      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))',
          gap: '12px',
          marginBottom: '14px',
        }}
      >
        <div
          style={{
            background: '#ffffff',
            border: '1px solid #e2e8f0',
            borderRadius: '10px',
            padding: '14px 18px',
            display: 'flex',
            alignItems: 'center',
            gap: '14px',
            boxShadow: '0 1px 3px rgba(0,0,0,0.03)',
          }}
        >
          <div
            style={{
              width: '40px',
              height: '40px',
              borderRadius: '10px',
              background: '#fee2e2',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              color: '#dc2626',
              fontSize: '18px',
            }}
          >
            <i className="fa-solid fa-ban"></i>
          </div>
          <div>
            <div style={{ fontSize: '11px', textTransform: 'uppercase', color: '#64748b', fontWeight: 700, letterSpacing: '0.4px' }}>
              {lang === 'vi' ? 'Blacklist Đang Cấm' : 'Active Blacklist'}
            </div>
            <div style={{ fontSize: '20px', fontWeight: 800, color: '#dc2626', marginTop: '2px' }}>
              {blacklistRules.length} <span style={{ fontSize: '12px', color: '#94a3b8', fontWeight: 400 }}>IP</span>
            </div>
          </div>
        </div>

        <div
          style={{
            background: '#ffffff',
            border: '1px solid #e2e8f0',
            borderRadius: '10px',
            padding: '14px 18px',
            display: 'flex',
            alignItems: 'center',
            gap: '14px',
            boxShadow: '0 1px 3px rgba(0,0,0,0.03)',
          }}
        >
          <div
            style={{
              width: '40px',
              height: '40px',
              borderRadius: '10px',
              background: '#fef3c7',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              color: '#d97706',
              fontSize: '18px',
            }}
          >
            <i className="fa-solid fa-hourglass-half"></i>
          </div>
          <div>
            <div style={{ fontSize: '11px', textTransform: 'uppercase', color: '#64748b', fontWeight: 700, letterSpacing: '0.4px' }}>
              {lang === 'vi' ? 'Sắp Hết Hạn (<1h)' : 'Expiring Soon'}
            </div>
            <div style={{ fontSize: '20px', fontWeight: 800, color: '#d97706', marginTop: '2px' }}>
              {expiringSoonCount} <span style={{ fontSize: '12px', color: '#94a3b8', fontWeight: 400 }}>IP</span>
            </div>
          </div>
        </div>

        <div
          style={{
            background: '#ffffff',
            border: '1px solid #e2e8f0',
            borderRadius: '10px',
            padding: '14px 18px',
            display: 'flex',
            alignItems: 'center',
            gap: '14px',
            boxShadow: '0 1px 3px rgba(0,0,0,0.03)',
          }}
        >
          <div
            style={{
              width: '40px',
              height: '40px',
              borderRadius: '10px',
              background: '#f1f5f9',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              color: '#475569',
              fontSize: '18px',
            }}
          >
            <i className="fa-solid fa-lock"></i>
          </div>
          <div>
            <div style={{ fontSize: '11px', textTransform: 'uppercase', color: '#64748b', fontWeight: 700, letterSpacing: '0.4px' }}>
              {lang === 'vi' ? 'Cấm Vĩnh Viễn' : 'Permanent Bans'}
            </div>
            <div style={{ fontSize: '20px', fontWeight: 800, color: '#0f172a', marginTop: '2px' }}>
              {permanentCount} <span style={{ fontSize: '12px', color: '#94a3b8', fontWeight: 400 }}>IP</span>
            </div>
          </div>
        </div>

        <div
          style={{
            background: '#ffffff',
            border: '1px solid #e2e8f0',
            borderRadius: '10px',
            padding: '14px 18px',
            display: 'flex',
            alignItems: 'center',
            gap: '14px',
            boxShadow: '0 1px 3px rgba(0,0,0,0.03)',
          }}
        >
          <div
            style={{
              width: '40px',
              height: '40px',
              borderRadius: '10px',
              background: '#dcfce7',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              color: '#16a34a',
              fontSize: '18px',
            }}
          >
            <i className="fa-solid fa-circle-check"></i>
          </div>
          <div>
            <div style={{ fontSize: '11px', textTransform: 'uppercase', color: '#64748b', fontWeight: 700, letterSpacing: '0.4px' }}>
              {lang === 'vi' ? 'Whitelist Tin Cậy' : 'Trusted Whitelist'}
            </div>
            <div style={{ fontSize: '20px', fontWeight: 800, color: '#16a34a', marginTop: '2px' }}>
              {whitelistRules.length} <span style={{ fontSize: '12px', color: '#94a3b8', fontWeight: 400 }}>IP</span>
            </div>
          </div>
        </div>

        <div
          style={{
            background: '#ffffff',
            border: '1px solid #e2e8f0',
            borderRadius: '10px',
            padding: '14px 18px',
            display: 'flex',
            alignItems: 'center',
            gap: '14px',
            boxShadow: '0 1px 3px rgba(0,0,0,0.03)',
          }}
        >
          <div
            style={{
              width: '40px',
              height: '40px',
              borderRadius: '10px',
              background: '#e0f2fe',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              color: '#0284c7',
              fontSize: '18px',
            }}
          >
            <i className="fa-solid fa-earth-americas"></i>
          </div>
          <div>
            <div style={{ fontSize: '11px', textTransform: 'uppercase', color: '#64748b', fontWeight: 700, letterSpacing: '0.4px' }}>
              {lang === 'vi' ? 'Lá Chắn Geo-Fencing' : 'Geo-Fencing Shield'}
            </div>
            <div style={{ fontSize: '20px', fontWeight: 800, color: '#0284c7', marginTop: '2px' }}>
              {activeGeoCount} <span style={{ fontSize: '12px', color: '#94a3b8', fontWeight: 400 }}>{lang === 'vi' ? 'quốc gia' : 'countries'}</span>
            </div>
          </div>
        </div>
      </div>

      {/* 2. Main Enterprise Container */}
      <div
        style={{
          background: '#ffffff',
          border: '1px solid #e2e8f0',
          borderRadius: '10px',
          padding: '18px 22px',
          boxShadow: '0 1px 3px rgba(0,0,0,0.02)',
        }}
      >
        {/* Head Bar: Clean title & primary actions */}
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            flexWrap: 'wrap',
            gap: '12px',
            borderBottom: '1px solid #f1f5f9',
            paddingBottom: '14px',
            marginBottom: '16px',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
            <div
              style={{
                width: '36px',
                height: '36px',
                borderRadius: '8px',
                background: '#ecfdf5',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                color: '#10b981',
                fontSize: '16px',
              }}
            >
              <i className="fa-solid fa-sliders"></i>
            </div>
            <div>
              <h4 style={{ margin: 0, fontSize: '15px', color: '#0f172a', fontWeight: 800 }}>
                Kiểm Soát Truy Cập IP (IP Access Control)
              </h4>
              <p style={{ fontSize: '12px', margin: '2px 0 0', color: '#64748b' }}>
                Đồng bộ hóa 2 tầng: HAProxy L4/L7 Fast-Path & Coraza SPOA WAF Engine.
              </p>
            </div>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <button
              type="button"
              onClick={() => setShowArchModal(true)}
              title="Xem quy chuẩn kiến trúc phòng thủ 2 tầng"
              style={{
                fontSize: '12px',
                padding: '6px 12px',
                borderRadius: '6px',
                border: '1px solid #cbd5e1',
                background: '#ffffff',
                color: '#334155',
                cursor: 'pointer',
                fontWeight: 600,
                display: 'inline-flex',
                alignItems: 'center',
                gap: '6px',
                transition: 'all 0.15s',
              }}
            >
              <i className="fa-solid fa-layer-group" style={{ color: '#0284c7' }}></i>
              Kiến Trúc 2 Tầng
            </button>

            <div style={{ position: 'relative', display: 'inline-block' }}>
              <button
                type="button"
                onClick={() => setShowExportMenu(!showExportMenu)}
                title={lang === 'vi' ? 'Xuất danh sách cấu hình' : 'Export configuration rules'}
                style={{
                  fontSize: '12px',
                  padding: '6px 12px',
                  borderRadius: '6px',
                  border: '1px solid #cbd5e1',
                  background: '#ffffff',
                  color: '#475569',
                  cursor: 'pointer',
                  fontWeight: 600,
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '6px',
                }}
              >
                <i className="fa-solid fa-file-arrow-down" style={{ color: '#0284c7' }}></i>
                <span>{lang === 'vi' ? 'Xuất Dữ Liệu' : 'Export Rules'}</span>
                <i className="fa-solid fa-chevron-down" style={{ fontSize: '10px', marginLeft: '2px' }}></i>
              </button>
              {showExportMenu && (
                <div
                  style={{
                    position: 'absolute',
                    top: '100%',
                    right: 0,
                    marginTop: '4px',
                    background: '#ffffff',
                    border: '1px solid #cbd5e1',
                    borderRadius: '8px',
                    boxShadow: '0 4px 12px rgba(0,0,0,0.1)',
                    padding: '4px',
                    zIndex: 50,
                    minWidth: '170px',
                  }}
                >
                  <button
                    type="button"
                    onClick={() => { handleExportTXT(); setShowExportMenu(false); }}
                    style={{
                      width: '100%',
                      padding: '8px 12px',
                      fontSize: '12px',
                      background: 'none',
                      border: 'none',
                      textAlign: 'left',
                      cursor: 'pointer',
                      borderRadius: '4px',
                      display: 'flex',
                      alignItems: 'center',
                      gap: '8px',
                      color: '#334155',
                      fontWeight: 500,
                    }}
                    onMouseEnter={(e) => (e.currentTarget.style.background = '#f1f5f9')}
                    onMouseLeave={(e) => (e.currentTarget.style.background = 'none')}
                  >
                    <i className="fa-solid fa-file-lines" style={{ color: '#64748b' }}></i>
                    <span>Xuất Text (.TXT)</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => { handleExportCSV(); setShowExportMenu(false); }}
                    style={{
                      width: '100%',
                      padding: '8px 12px',
                      fontSize: '12px',
                      background: 'none',
                      border: 'none',
                      textAlign: 'left',
                      cursor: 'pointer',
                      borderRadius: '4px',
                      display: 'flex',
                      alignItems: 'center',
                      gap: '8px',
                      color: '#15803d',
                      fontWeight: 600,
                    }}
                    onMouseEnter={(e) => (e.currentTarget.style.background = '#f0fdf4')}
                    onMouseLeave={(e) => (e.currentTarget.style.background = 'none')}
                  >
                    <i className="fa-solid fa-file-excel" style={{ color: '#16a34a' }}></i>
                    <span>Xuất CSV / Excel (UTF-8)</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => { handleExportJSON(); setShowExportMenu(false); }}
                    style={{
                      width: '100%',
                      padding: '8px 12px',
                      fontSize: '12px',
                      background: 'none',
                      border: 'none',
                      textAlign: 'left',
                      cursor: 'pointer',
                      borderRadius: '4px',
                      display: 'flex',
                      alignItems: 'center',
                      gap: '8px',
                      color: '#0369a1',
                      fontWeight: 600,
                    }}
                    onMouseEnter={(e) => (e.currentTarget.style.background = '#f0f9ff')}
                    onMouseLeave={(e) => (e.currentTarget.style.background = 'none')}
                  >
                    <i className="fa-solid fa-code" style={{ color: '#0284c7' }}></i>
                    <span>Xuất JSON Cấu Trúc</span>
                  </button>
                </div>
              )}
            </div>

            {activeSubTab === 'geofence' ? (
              <button
                type="button"
                onClick={() => setShowAddGeoModal(true)}
                style={{
                  fontSize: '12px',
                  padding: '6px 14px',
                  borderRadius: '6px',
                  border: 'none',
                  background: '#4f46e5',
                  color: '#fff',
                  cursor: 'pointer',
                  fontWeight: 600,
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '6px',
                  boxShadow: '0 1px 2px rgba(79,70,229,0.2)',
                }}
              >
                <i className="fa-solid fa-plus"></i> Thêm Quy Tắc Quốc Gia
              </button>
            ) : (
              <button
                type="button"
                onClick={onOpenAddModal}
                style={{
                  fontSize: '12px',
                  padding: '6px 14px',
                  borderRadius: '6px',
                  border: 'none',
                  background: '#2563eb',
                  color: '#fff',
                  cursor: 'pointer',
                  fontWeight: 600,
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '6px',
                  boxShadow: '0 1px 2px rgba(37,99,235,0.2)',
                }}
              >
                <i className="fa-solid fa-plus"></i> Thêm Quy Tắc IP
              </button>
            )}
          </div>
        </div>

        {/* 3. Compact Live IP Diagnostic Inspector Bar */}
        <div
          style={{
            background: '#f8fafc',
            border: '1px solid #e2e8f0',
            borderRadius: '8px',
            padding: '12px 16px',
            marginBottom: '16px',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '10px' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '10px', flex: '1', minWidth: '300px' }}>
              <span style={{ fontSize: '12px', fontWeight: 700, color: '#334155', whiteSpace: 'nowrap', display: 'flex', alignItems: 'center', gap: '6px' }}>
                <i className="fa-solid fa-magnifying-glass-location" style={{ color: '#0284c7' }}></i>
                Tra cứu quyền IP:
              </span>
              <form onSubmit={handleInspectIP} style={{ display: 'flex', alignItems: 'center', gap: '6px', flex: 1 }}>
                <input
                  type="text"
                  placeholder="Nhập IP cần kiểm tra (VD: 192.168.246.1 hoặc 10.0.0.1)..."
                  value={inspectorIP}
                  onChange={(e) => {
                    setInspectorIP(e.target.value);
                    if (!e.target.value) setInspectorResult(null);
                  }}
                  style={{
                    flex: 1,
                    maxWidth: '320px',
                    height: '32px',
                    fontSize: '12px',
                    padding: '0 10px',
                    background: '#ffffff',
                    border: '1px solid #cbd5e1',
                    borderRadius: '6px',
                    outline: 'none',
                  }}
                />
                <button
                  type="submit"
                  style={{
                    height: '32px',
                    fontSize: '12px',
                    padding: '0 12px',
                    borderRadius: '6px',
                    border: 'none',
                    background: '#0284c7',
                    color: '#fff',
                    cursor: 'pointer',
                    fontWeight: 600,
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '5px',
                  }}
                >
                  <i className="fa-solid fa-check"></i> Kiểm Tra
                </button>
              </form>
            </div>

            <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '11.5px', color: '#64748b' }}>
              <span>Thử nhanh:</span>
              <button
                type="button"
                onClick={() => {
                  setInspectorIP('127.0.0.1');
                  setTimeout(() => handleInspectIP(), 20);
                }}
                style={{ background: '#e2e8f0', border: 'none', borderRadius: '4px', padding: '2px 8px', cursor: 'pointer', fontSize: '11px', color: '#334155', fontWeight: 600 }}
              >
                127.0.0.1
              </button>
              <button
                type="button"
                onClick={() => {
                  setInspectorIP('192.168.246.1');
                  setTimeout(() => handleInspectIP(), 20);
                }}
                style={{ background: '#e2e8f0', border: 'none', borderRadius: '4px', padding: '2px 8px', cursor: 'pointer', fontSize: '11px', color: '#334155', fontWeight: 600 }}
              >
                192.168.246.1
              </button>
            </div>
          </div>

          {/* Inline verdict banner if inspected */}
          {inspectorResult && (
            <div
              style={{
                marginTop: '10px',
                background: '#ffffff',
                border: `1px solid ${
                  inspectorResult.verdict === 'blacklist'
                    ? '#fecaca'
                    : inspectorResult.verdict === 'whitelist'
                    ? '#bbf7d0'
                    : inspectorResult.verdict === 'invalid'
                    ? '#fde68a'
                    : '#bae6fd'
                }`,
                borderRadius: '8px',
                padding: '10px 14px',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                flexWrap: 'wrap',
                gap: '10px',
                animation: 'fadeInPanel 0.15s ease',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px', flex: 1, minWidth: '280px' }}>
                <span
                  style={{
                    fontSize: '11px',
                    fontWeight: 800,
                    padding: '2px 9px',
                    borderRadius: '10px',
                    background: inspectorResult.badgeBg,
                    color: inspectorResult.badgeColor,
                    whiteSpace: 'nowrap',
                  }}
                >
                  {inspectorResult.badge}
                </span>
                <span style={{ fontSize: '12.5px', color: '#0f172a' }}>
                  <strong>{inspectorResult.ip}:</strong> {inspectorResult.message}
                </span>
              </div>

              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                {inspectorResult.verdict === 'standard' && (
                  <>
                    <button
                      type="button"
                      onClick={() => {
                        if (onAddBlacklist) {
                          onAddBlacklist(inspectorResult.ip, 'Chặn thử nghiệm 20 giây (Demo)', '20s');
                          setTimeout(() => handleInspectIP(), 250);
                        }
                      }}
                      style={{
                        fontSize: '11.5px',
                        padding: '4px 9px',
                        borderRadius: '5px',
                        border: 'none',
                        background: '#6366f1',
                        color: '#fff',
                        cursor: 'pointer',
                        fontWeight: 700,
                        display: 'inline-flex',
                        alignItems: 'center',
                        gap: '5px',
                      }}
                      title="Chặn IP trong 20 giây để biểu diễn tính năng đếm ngược & tự động gỡ"
                    >
                      <i className="fa-solid fa-bolt"></i> Chặn 20s (Demo)
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setExtendModalRule({ ip: inspectorResult.ip, expires_at: null, isNew: true });
                        setExtendSelectedDuration('15m');
                      }}
                      style={{
                        fontSize: '11.5px',
                        padding: '4px 9px',
                        borderRadius: '5px',
                        border: 'none',
                        background: '#dc2626',
                        color: '#fff',
                        cursor: 'pointer',
                        fontWeight: 600,
                        display: 'inline-flex',
                        alignItems: 'center',
                        gap: '4px',
                      }}
                    >
                      <i className="fa-solid fa-ban"></i> Cấm Tùy Chọn...
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        if (onAddWhitelist) {
                          onAddWhitelist(inspectorResult.ip, 'Thêm từ công cụ tra cứu');
                          setTimeout(() => handleInspectIP(), 250);
                        }
                      }}
                      style={{
                        fontSize: '11.5px',
                        padding: '4px 9px',
                        borderRadius: '5px',
                        border: 'none',
                        background: '#16a34a',
                        color: '#fff',
                        cursor: 'pointer',
                        fontWeight: 600,
                        display: 'inline-flex',
                        alignItems: 'center',
                        gap: '4px',
                      }}
                    >
                      <i className="fa-solid fa-circle-check"></i> Whitelist
                    </button>
                  </>
                )}

                {inspectorResult.rule && (
                  <button
                    type="button"
                    onClick={() => {
                      if (onDeleteRule) {
                        onDeleteRule(inspectorResult.rule.id);
                        setTimeout(() => handleInspectIP(), 250);
                      }
                    }}
                    style={{
                      fontSize: '11.5px',
                      padding: '4px 10px',
                      borderRadius: '5px',
                      border: '1px solid #cbd5e1',
                      background: '#ffffff',
                      color: '#dc2626',
                      cursor: 'pointer',
                      fontWeight: 600,
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: '5px',
                    }}
                  >
                    <i className="fa-solid fa-trash-can"></i> Gỡ Quy Tắc
                  </button>
                )}

                <button
                  type="button"
                  onClick={() => {
                    setInspectorIP('');
                    setInspectorResult(null);
                  }}
                  title="Đóng kết quả"
                  style={{
                    background: 'none',
                    border: 'none',
                    color: '#94a3b8',
                    cursor: 'pointer',
                    padding: '2px 4px',
                  }}
                >
                  <i className="fa-solid fa-xmark"></i>
                </button>
              </div>
            </div>
          )}
        </div>

        {/* 4. Segmented Tabs & Filters Bar */}
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '10px', marginBottom: '14px' }}>
          {/* Sub-tabs */}
          <div style={{ display: 'flex', gap: '4px', background: '#f1f5f9', padding: '3px', borderRadius: '8px' }}>
            <button
              type="button"
              onClick={() => {
                setActiveSubTab('blacklist');
                setSearchTerm('');
              }}
              style={{
                padding: '6px 14px',
                fontSize: '12px',
                fontWeight: 700,
                cursor: 'pointer',
                background: activeSubTab === 'blacklist' ? '#ffffff' : 'transparent',
                color: activeSubTab === 'blacklist' ? '#b91c1c' : '#64748b',
                border: 'none',
                borderRadius: '6px',
                boxShadow: activeSubTab === 'blacklist' ? '0 1px 2px rgba(0,0,0,0.06)' : 'none',
                display: 'flex',
                alignItems: 'center',
                gap: '6px',
                transition: 'all 0.15s',
              }}
            >
              <i className="fa-solid fa-shield-xmark"></i>
              <span>Blacklist</span>
              <span
                style={{
                  fontSize: '10px',
                  padding: '1px 6px',
                  borderRadius: '10px',
                  background: activeSubTab === 'blacklist' ? '#fee2e2' : '#e2e8f0',
                  color: activeSubTab === 'blacklist' ? '#b91c1c' : '#64748b',
                  fontWeight: 800,
                }}
              >
                {blacklistRules.length}
              </span>
            </button>

            <button
              type="button"
              onClick={() => {
                setActiveSubTab('whitelist');
                setSearchTerm('');
              }}
              style={{
                padding: '6px 14px',
                fontSize: '12px',
                fontWeight: 700,
                cursor: 'pointer',
                background: activeSubTab === 'whitelist' ? '#ffffff' : 'transparent',
                color: activeSubTab === 'whitelist' ? '#15803d' : '#64748b',
                border: 'none',
                borderRadius: '6px',
                boxShadow: activeSubTab === 'whitelist' ? '0 1px 2px rgba(0,0,0,0.06)' : 'none',
                display: 'flex',
                alignItems: 'center',
                gap: '6px',
                transition: 'all 0.15s',
              }}
            >
              <i className="fa-solid fa-circle-check"></i>
              <span>Whitelist</span>
              <span
                style={{
                  fontSize: '10px',
                  padding: '1px 6px',
                  borderRadius: '10px',
                  background: activeSubTab === 'whitelist' ? '#dcfce7' : '#e2e8f0',
                  color: activeSubTab === 'whitelist' ? '#15803d' : '#64748b',
                  fontWeight: 800,
                }}
              >
                {whitelistRules.length}
              </span>
            </button>

            <button
              type="button"
              onClick={() => {
                setActiveSubTab('geofence');
                setSearchTerm('');
              }}
              style={{
                padding: '6px 14px',
                fontSize: '12px',
                fontWeight: 700,
                cursor: 'pointer',
                background: activeSubTab === 'geofence' ? '#ffffff' : 'transparent',
                color: activeSubTab === 'geofence' ? '#4f46e5' : '#64748b',
                border: 'none',
                borderRadius: '6px',
                boxShadow: activeSubTab === 'geofence' ? '0 1px 2px rgba(0,0,0,0.06)' : 'none',
                display: 'flex',
                alignItems: 'center',
                gap: '6px',
                transition: 'all 0.15s',
              }}
            >
              <i className="fa-solid fa-earth-americas" style={{ color: activeSubTab === 'geofence' ? '#4f46e5' : '#94a3b8' }}></i>
              <span>Geo-Fencing</span>
              <span
                style={{
                  fontSize: '10px',
                  padding: '1px 6px',
                  borderRadius: '10px',
                  background: activeSubTab === 'geofence' ? '#e0e7ff' : '#e2e8f0',
                  color: activeSubTab === 'geofence' ? '#4f46e5' : '#64748b',
                  fontWeight: 800,
                }}
              >
                {geoRules.length}
              </span>
            </button>
          </div>

          {/* Search & Sub-filters (Enabled across all tabs) */}
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
            {activeSubTab === 'blacklist' && (
              <div style={{ display: 'flex', gap: '4px' }}>
                <button
                  type="button"
                  onClick={() => setFilterDuration('all')}
                  style={{
                    fontSize: '11px',
                    padding: '5px 9px',
                    borderRadius: '6px',
                    border: '1px solid #cbd5e1',
                    background: filterDuration === 'all' ? '#0f172a' : '#ffffff',
                    color: filterDuration === 'all' ? '#ffffff' : '#475569',
                    cursor: 'pointer',
                    fontWeight: 600,
                  }}
                >
                  {lang === 'vi' ? 'Tất cả' : 'All'} ({blacklistRules.length})
                </button>
                <button
                  type="button"
                  onClick={() => setFilterDuration('temporary')}
                  style={{
                    fontSize: '11px',
                    padding: '5px 9px',
                    borderRadius: '6px',
                    border: '1px solid #cbd5e1',
                    background: filterDuration === 'temporary' ? '#0f172a' : '#ffffff',
                    color: filterDuration === 'temporary' ? '#ffffff' : '#475569',
                    cursor: 'pointer',
                    fontWeight: 600,
                  }}
                >
                  {lang === 'vi' ? 'Đếm ngược' : 'TTL'} ({blacklistRules.filter((r) => r.expires_at).length})
                </button>
                <button
                  type="button"
                  onClick={() => setFilterDuration('permanent')}
                  style={{
                    fontSize: '11px',
                    padding: '5px 9px',
                    borderRadius: '6px',
                    border: '1px solid #cbd5e1',
                    background: filterDuration === 'permanent' ? '#0f172a' : '#ffffff',
                    color: filterDuration === 'permanent' ? '#ffffff' : '#475569',
                    cursor: 'pointer',
                    fontWeight: 600,
                  }}
                >
                  {lang === 'vi' ? 'Vĩnh viễn' : 'Permanent'} ({blacklistRules.filter((r) => !r.expires_at).length})
                </button>
              </div>
            )}

            {activeSubTab === 'geofence' && (
              <div style={{ display: 'flex', gap: '4px' }}>
                <button
                  type="button"
                  onClick={() => setGeoStatusFilter('all')}
                  style={{
                    fontSize: '11px',
                    padding: '5px 9px',
                    borderRadius: '6px',
                    border: '1px solid #cbd5e1',
                    background: geoStatusFilter === 'all' ? '#4f46e5' : '#ffffff',
                    color: geoStatusFilter === 'all' ? '#ffffff' : '#475569',
                    cursor: 'pointer',
                    fontWeight: 600,
                  }}
                >
                  {lang === 'vi' ? 'Tất cả' : 'All'} ({geoRules.length})
                </button>
                <button
                  type="button"
                  onClick={() => setGeoStatusFilter('active')}
                  style={{
                    fontSize: '11px',
                    padding: '5px 9px',
                    borderRadius: '6px',
                    border: '1px solid #cbd5e1',
                    background: geoStatusFilter === 'active' ? '#16a34a' : '#ffffff',
                    color: geoStatusFilter === 'active' ? '#ffffff' : '#475569',
                    cursor: 'pointer',
                    fontWeight: 600,
                  }}
                >
                  {lang === 'vi' ? 'Đang Bật' : 'Active'} ({activeGeoCount})
                </button>
                <button
                  type="button"
                  onClick={() => setGeoStatusFilter('paused')}
                  style={{
                    fontSize: '11px',
                    padding: '5px 9px',
                    borderRadius: '6px',
                    border: '1px solid #cbd5e1',
                    background: geoStatusFilter === 'paused' ? '#eab308' : '#ffffff',
                    color: geoStatusFilter === 'paused' ? '#0f172a' : '#475569',
                    cursor: 'pointer',
                    fontWeight: 600,
                  }}
                >
                  {lang === 'vi' ? 'Tạm Dừng' : 'Paused'} ({pausedGeoCount})
                </button>
              </div>
            )}

            <div style={{ position: 'relative', width: '230px' }}>
              <i
                className="fa-solid fa-magnifying-glass"
                style={{ position: 'absolute', left: '10px', top: '50%', transform: 'translateY(-50%)', color: '#94a3b8', fontSize: '11px' }}
              ></i>
              <input
                type="text"
                placeholder={
                  activeSubTab === 'geofence'
                    ? (lang === 'vi' ? 'Tìm quốc gia, mã ISO, domain...' : 'Search country, ISO code...')
                    : activeSubTab === 'blacklist'
                    ? (lang === 'vi' ? 'Tìm IP, lý do...' : 'Search IP, reason...')
                    : (lang === 'vi' ? 'Tìm IP Whitelist...' : 'Search Whitelist...')
                }
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                style={{
                  width: '100%',
                  paddingLeft: '28px',
                  paddingRight: '26px',
                  height: '32px',
                  fontSize: '12px',
                  background: '#f8fafc',
                  border: '1px solid #cbd5e1',
                  borderRadius: '6px',
                  outline: 'none',
                }}
              />
              {searchTerm && (
                <button
                  type="button"
                  onClick={() => setSearchTerm('')}
                  style={{
                    position: 'absolute',
                    right: '6px',
                    top: '50%',
                    transform: 'translateY(-50%)',
                    background: 'none',
                    border: 'none',
                    color: '#94a3b8',
                    cursor: 'pointer',
                  }}
                >
                  <i className="fa-solid fa-xmark"></i>
                </button>
              )}
            </div>
          </div>
        </div>

        {/* 5. Clean, Professional Data Table */}
        {activeSubTab === 'geofence' ? (
          <div>
            {/* Vietnam-Only Master Shield Banner */}
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                padding: '12px 18px',
                borderRadius: '8px',
                border: isVnOnlyActive ? '1.5px solid #dc2626' : '1px solid #cbd5e1',
                background: isVnOnlyActive ? 'linear-gradient(135deg, #fef2f2 0%, #fff1f2 100%)' : '#f8fafc',
                marginBottom: '12px',
                boxShadow: isVnOnlyActive ? '0 2px 8px rgba(220, 38, 38, 0.12)' : 'none',
                transition: 'all 0.2s ease',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
                <div
                  style={{
                    width: '38px',
                    height: '38px',
                    borderRadius: '8px',
                    background: isVnOnlyActive ? '#fee2e2' : '#e2e8f0',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    fontSize: '18px',
                  }}
                >
                  🇻🇳
                </div>
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                    <span style={{ fontSize: '13px', fontWeight: 800, color: isVnOnlyActive ? '#b91c1c' : '#0f172a' }}>
                      {lang === 'vi' ? 'Lá Chắn Độc Tôn Việt Nam (Vietnam-Only Defense Mode)' : 'Vietnam-Only Sovereign Shield'}
                    </span>
                    <span
                      style={{
                        fontSize: '10.5px',
                        padding: '2px 8px',
                        borderRadius: '12px',
                        background: isVnOnlyActive ? '#dc2626' : '#64748b',
                        color: '#ffffff',
                        fontWeight: 800,
                      }}
                    >
                      {isVnOnlyActive ? 'ENABLED (STRICT)' : 'OFF (GLOBAL ACCESS)'}
                    </span>
                  </div>
                  <div style={{ fontSize: '11.5px', color: '#64748b', marginTop: '2px' }}>
                    {lang === 'vi'
                      ? 'Tự động cấm tất cả các quốc gia trên thế giới, chỉ cho phép địa chỉ IP có nguồn gốc từ lãnh thổ Việt Nam.'
                      : 'Default-Deny all foreign countries, strictly allowing only Vietnam IP traffic.'}
                  </div>
                </div>
              </div>

              <button
                type="button"
                disabled={batchGeoBusy}
                onClick={handleToggleVnOnly}
                style={{
                  padding: '7px 16px',
                  borderRadius: '6px',
                  border: isVnOnlyActive ? '1px solid #b91c1c' : '1px solid #cbd5e1',
                  background: isVnOnlyActive ? '#dc2626' : '#ffffff',
                  color: isVnOnlyActive ? '#ffffff' : '#0f172a',
                  fontWeight: 700,
                  fontSize: '12px',
                  cursor: batchGeoBusy ? 'not-allowed' : 'pointer',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '6px',
                  boxShadow: isVnOnlyActive ? '0 1px 3px rgba(220, 38, 38, 0.3)' : '0 1px 2px rgba(0,0,0,0.05)',
                  transition: 'all 0.15s ease',
                }}
              >
                <i className={`fa-solid ${isVnOnlyActive ? 'fa-shield-halved' : 'fa-power-off'}`}></i>
                <span>
                  {isVnOnlyActive
                    ? (lang === 'vi' ? 'Hủy Bỏ (Mở Toàn Cầu)' : 'Disable (Global Access)')
                    : (lang === 'vi' ? 'Kích Hoạt (Chỉ Cho Phép VN)' : 'Enable VN-Only Shield')}
                </span>
              </button>
            </div>

            {/* Quick Country Ban Chips & Regional Clusters Bar */}
            <div style={{ display: 'flex', flexDirection: 'column', gap: '10px', marginBottom: '14px', background: '#f8fafc', padding: '12px 16px', borderRadius: '8px', border: '1px solid #e2e8f0' }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '8px' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                  <span style={{ fontSize: '12px', fontWeight: 700, color: '#475569', display: 'flex', alignItems: 'center', gap: '5px' }}>
                    <i className="fa-solid fa-bolt" style={{ color: '#f59e0b' }}></i>
                    {lang === 'vi' ? 'Chặn nhanh quốc gia:' : 'Quick Ban Country:'}
                  </span>
                  {[
                    { code: 'CN', name: 'Trung Quốc', flag: '🇨🇳' },
                    { code: 'RU', name: 'Nga', flag: '🇷🇺' },
                    { code: 'KP', name: 'Triều Tiên', flag: '🇰🇵' },
                    { code: 'IR', name: 'Iran', flag: '🇮🇷' },
                    { code: 'US', name: 'Hoa Kỳ', flag: '🇺🇸' },
                  ].map((c) => {
                    const isExisting = (geoRules || []).some((r) => r.country_code === c.code);
                    return (
                      <button
                        key={c.code}
                        type="button"
                        disabled={isExisting || batchGeoBusy}
                        onClick={async () => {
                          try {
                            await wafApi.addGeoRule({
                              country_code: c.code,
                              country_name: c.name,
                              action: 'block',
                              site_domain: '*',
                            });
                            fetchGeoRules();
                          } catch (err) {
                            modal.alert({
                              title: lang === 'vi' ? 'Lỗi Thêm Quốc Gia' : 'Add Country Error',
                              message: String(err.message || (lang === 'vi' ? 'Lỗi thêm quốc gia' : 'Failed to add country rule')),
                              variant: 'danger',
                            });
                          }
                        }}
                        style={{
                          padding: '4px 10px',
                          borderRadius: '6px',
                          border: isExisting ? '1px solid #e2e8f0' : '1px solid #cbd5e1',
                          background: isExisting ? '#f1f5f9' : '#ffffff',
                          color: isExisting ? '#94a3b8' : '#0f172a',
                          fontSize: '11.5px',
                          fontWeight: 600,
                          cursor: isExisting ? 'not-allowed' : 'pointer',
                          display: 'inline-flex',
                          alignItems: 'center',
                          gap: '4px',
                        }}
                      >
                        <span>{c.flag}</span> + {c.name} ({c.code})
                        {isExisting && <i className="fa-solid fa-check" style={{ color: '#16a34a', fontSize: '10px' }}></i>}
                      </button>
                    );
                  })}
                </div>

                <button
                  type="button"
                  onClick={() => setShowAddGeoModal(true)}
                  style={{
                    padding: '6px 14px',
                    borderRadius: '6px',
                    border: 'none',
                    background: '#4f46e5',
                    color: '#ffffff',
                    fontSize: '11.5px',
                    fontWeight: 700,
                    cursor: 'pointer',
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '6px',
                    boxShadow: '0 1px 2px rgba(79,70,229,0.2)',
                  }}
                >
                  <i className="fa-solid fa-plus"></i> {lang === 'vi' ? 'Thêm Quốc Gia Khác' : 'Add Another Country'}
                </button>
              </div>

              {/* Regional Clusters 1-Touch Presets */}
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap', borderTop: '1px dashed #e2e8f0', paddingTop: '8px' }}>
                <span style={{ fontSize: '11.5px', fontWeight: 700, color: '#64748b' }}>
                  <i className="fa-solid fa-layer-group" style={{ color: '#6366f1', marginRight: '4px' }}></i>
                  {lang === 'vi' ? 'Presets Khối Khu Vực:' : 'Regional Threat Clusters:'}
                </span>

                <button
                  type="button"
                  disabled={batchGeoBusy}
                  onClick={() =>
                    handleAddCluster([
                      { code: 'CN', name: 'Trung Quốc' },
                      { code: 'RU', name: 'Nga' },
                      { code: 'KP', name: 'Triều Tiên' },
                      { code: 'IR', name: 'Iran' },
                      { code: 'SY', name: 'Syria' },
                    ])
                  }
                  style={{
                    padding: '3px 9px',
                    borderRadius: '5px',
                    border: '1px solid #fecaca',
                    background: '#fff1f2',
                    color: '#dc2626',
                    fontSize: '11px',
                    fontWeight: 700,
                    cursor: 'pointer',
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '4px',
                  }}
                  title="Chặn đồng thời: Trung Quốc, Nga, Triều Tiên, Iran, Syria"
                >
                  <i className="fa-solid fa-shield-virus"></i>
                  {lang === 'vi' ? '🚨 +Khối Nguy Cơ Cao (CN, RU, KP, IR, SY)' : '🚨 +High Cyber-Threat Cluster'}
                </button>

                <button
                  type="button"
                  disabled={batchGeoBusy}
                  onClick={() =>
                    handleAddCluster([
                      { code: 'DE', name: 'Đức' },
                      { code: 'FR', name: 'Pháp' },
                      { code: 'GB', name: 'Vương Quốc Anh' },
                      { code: 'NL', name: 'Hà Lan' },
                      { code: 'UA', name: 'Ukraine' },
                    ])
                  }
                  style={{
                    padding: '3px 9px',
                    borderRadius: '5px',
                    border: '1px solid #c7d2fe',
                    background: '#eef2ff',
                    color: '#4338ca',
                    fontSize: '11px',
                    fontWeight: 700,
                    cursor: 'pointer',
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '4px',
                  }}
                  title="Chặn đồng thời: Đức, Pháp, Anh, Hà Lan, Ukraine"
                >
                  <i className="fa-solid fa-earth-europe"></i>
                  {lang === 'vi' ? '🇪🇺 +Khối Châu Âu (DE, FR, GB, NL, UA)' : '🇪🇺 +European Cluster'}
                </button>

                <button
                  type="button"
                  disabled={batchGeoBusy}
                  onClick={() =>
                    handleAddCluster([
                      { code: 'US', name: 'Hoa Kỳ' },
                      { code: 'BR', name: 'Brazil' },
                    ])
                  }
                  style={{
                    padding: '3px 9px',
                    borderRadius: '5px',
                    border: '1px solid #fed7aa',
                    background: '#fff7ed',
                    color: '#c2410c',
                    fontSize: '11px',
                    fontWeight: 700,
                    cursor: 'pointer',
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '4px',
                  }}
                  title="Chặn đồng thời: Hoa Kỳ, Brazil"
                >
                  <i className="fa-solid fa-earth-americas"></i>
                  {lang === 'vi' ? '🌎 +Khối Châu Mỹ (US, BR)' : '🌎 +Americas Cluster'}
                </button>
              </div>
            </div>

            {/* Geo Table */}
            <div style={{ overflowX: 'auto', border: '1px solid #e2e8f0', borderRadius: '8px' }}>
              <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '12.5px', textAlign: 'left' }}>
                <thead>
                  <tr style={{ background: '#f8fafc', borderBottom: '1px solid #e2e8f0' }}>
                    <th style={{ width: '42px', padding: '11px 12px', textAlign: 'center' }}>
                      <input
                        type="checkbox"
                        checked={filteredGeoRules.length > 0 && selectedGeoRuleIds.size === filteredGeoRules.length}
                        onChange={handleToggleSelectAllGeo}
                        title={lang === 'vi' ? 'Chọn tất cả quy tắc quốc gia' : 'Select all geo rules'}
                        style={{ cursor: 'pointer', width: '15px', height: '15px' }}
                      />
                    </th>
                    <th style={{ width: '240px', padding: '11px 14px', color: '#64748b', fontSize: '11px', fontWeight: 700, textTransform: 'uppercase' }}>
                      {lang === 'vi' ? 'Quốc Gia / Lãnh Thổ' : 'Country / Territory'}
                    </th>
                    <th style={{ width: '130px', padding: '11px 14px', color: '#64748b', fontSize: '11px', fontWeight: 700, textTransform: 'uppercase' }}>
                      {lang === 'vi' ? 'Hành Động WAF' : 'WAF Action'}
                    </th>
                    <th style={{ width: '180px', padding: '11px 14px', color: '#64748b', fontSize: '11px', fontWeight: 700, textTransform: 'uppercase' }}>
                      {lang === 'vi' ? 'Phạm Vi Áp Dụng' : 'Target Host'}
                    </th>
                    <th style={{ width: '130px', padding: '11px 14px', color: '#64748b', fontSize: '11px', fontWeight: 700, textTransform: 'uppercase' }}>
                      {lang === 'vi' ? 'Trạng Thái' : 'Status'}
                    </th>
                    <th style={{ width: '180px', padding: '11px 14px', color: '#64748b', fontSize: '11px', fontWeight: 700, textTransform: 'uppercase' }}>
                      {lang === 'vi' ? 'Thời Điểm Thiết Lập' : 'Created At'}
                    </th>
                    <th style={{ width: '120px', padding: '11px 14px', color: '#64748b', fontSize: '11px', fontWeight: 700, textTransform: 'uppercase', textAlign: 'center' }}>
                      {lang === 'vi' ? 'Thao Tác' : 'Actions'}
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {filteredGeoRules.length === 0 ? (
                    <tr>
                      <td colSpan={7} style={{ padding: '40px', textAlign: 'center', color: '#94a3b8' }}>
                        <i className="fa-solid fa-earth-americas" style={{ fontSize: '26px', marginBottom: '8px', display: 'block', color: '#cbd5e1' }}></i>
                        {lang === 'vi' ? 'Không tìm thấy quy tắc Geo-Fencing nào phù hợp với bộ lọc.' : 'No Geo-Fencing rules match active filters.'}
                      </td>
                    </tr>
                  ) : (
                    filteredGeoRules.map((rule) => {
                      const opt = COUNTRY_OPTIONS.find((c) => c.code === rule.country_code);
                      const flag = opt ? opt.flag : '🌐';
                      const isBlock = rule.action === 'block';

                      return (
                        <tr
                          key={rule.id}
                          style={{
                            borderBottom: '1px solid #f1f5f9',
                            background: selectedGeoRuleIds.has(rule.id) ? '#eef2ff' : '#ffffff',
                            opacity: rule.enabled ? 1 : 0.65,
                            transition: 'background 0.1s',
                          }}
                          onMouseEnter={(e) => {
                            if (!selectedGeoRuleIds.has(rule.id)) e.currentTarget.style.background = '#f8fafc';
                          }}
                          onMouseLeave={(e) => {
                            if (!selectedGeoRuleIds.has(rule.id)) e.currentTarget.style.background = '#ffffff';
                          }}
                        >
                          <td style={{ padding: '12px 12px', textAlign: 'center' }}>
                            <input
                              type="checkbox"
                              checked={selectedGeoRuleIds.has(rule.id)}
                              onChange={() => handleToggleSelectGeoRule(rule.id)}
                              style={{ cursor: 'pointer', width: '15px', height: '15px' }}
                            />
                          </td>
                          <td style={{ padding: '12px 14px' }}>
                            <div style={{ display: 'flex', alignItems: 'center', gap: '9px' }}>
                              <span style={{ fontSize: '22px' }}>{flag}</span>
                              <div>
                                <div style={{ fontWeight: 700, color: '#0f172a', fontSize: '13px' }}>
                                  {rule.country_name || rule.country_code}
                                </div>
                                <span style={{ fontFamily: 'monospace', fontSize: '11px', color: '#64748b', background: '#f1f5f9', padding: '1px 6px', borderRadius: '4px' }}>
                                  ISO: {rule.country_code}
                                </span>
                              </div>
                            </div>
                          </td>
                          <td style={{ padding: '12px 14px' }}>
                            <span
                              style={{
                                fontSize: '10.5px',
                                fontWeight: 700,
                                padding: '3px 8px',
                                borderRadius: '5px',
                                background: isBlock ? '#fee2e2' : '#fef3c7',
                                color: isBlock ? '#b91c1c' : '#b45309',
                                border: `1px solid ${isBlock ? '#fecaca' : '#fde68a'}`,
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: '4px',
                              }}
                            >
                              <i className={`fa-solid ${isBlock ? 'fa-ban' : 'fa-shield-halved'}`}></i>
                              {isBlock ? (lang === 'vi' ? 'CẤM (403)' : 'BLOCK (403)') : (lang === 'vi' ? 'THỬ THÁCH' : 'CHALLENGE')}
                            </span>
                          </td>
                          <td style={{ padding: '12px 14px' }}>
                            <span
                              style={{
                                fontSize: '11px',
                                fontWeight: 600,
                                padding: '2px 8px',
                                borderRadius: '4px',
                                background: rule.site_domain === '*' ? '#e0f2fe' : '#f1f5f9',
                                color: rule.site_domain === '*' ? '#0369a1' : '#334155',
                                fontFamily: 'monospace',
                              }}
                            >
                              {rule.site_domain === '*' ? (lang === 'vi' ? '🌐 Tất cả website' : '🌐 All Hosts') : rule.site_domain}
                            </span>
                          </td>
                          <td style={{ padding: '12px 14px' }}>
                            <span
                              style={{
                                fontSize: '11px',
                                fontWeight: 700,
                                color: rule.enabled ? '#16a34a' : '#94a3b8',
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: '5px',
                              }}
                            >
                              <i className={`fa-solid ${rule.enabled ? 'fa-circle-check' : 'fa-circle-pause'}`}></i>
                              {rule.enabled ? (lang === 'vi' ? 'Đang Bật' : 'Active') : (lang === 'vi' ? 'Tạm Dừng' : 'Paused')}
                            </span>
                          </td>
                          <td style={{ padding: '12px 14px', color: '#64748b', fontSize: '11.5px', whiteSpace: 'nowrap' }}>
                            <i className="fa-regular fa-clock" style={{ marginRight: '5px', color: '#94a3b8' }}></i>
                            {formatTimestamp(rule.created_at)}
                          </td>
                          <td style={{ padding: '12px 14px', textAlign: 'center' }}>
                            <div style={{ display: 'inline-flex', gap: '6px', alignItems: 'center' }}>
                              <button
                                type="button"
                                onClick={() => handleToggleGeoRule(rule.id)}
                                title={rule.enabled ? 'Tạm dừng quy tắc' : 'Kích hoạt quy tắc'}
                                style={{
                                  padding: '4px 8px',
                                  borderRadius: '5px',
                                  border: '1px solid #cbd5e1',
                                  background: '#ffffff',
                                  color: rule.enabled ? '#d97706' : '#16a34a',
                                  fontSize: '11px',
                                  fontWeight: 600,
                                  cursor: 'pointer',
                                }}
                              >
                                <i className={`fa-solid ${rule.enabled ? 'fa-pause' : 'fa-play'}`}></i>
                              </button>
                              <button
                                type="button"
                                onClick={() => handleDeleteGeoRule(rule.id)}
                                title="Xóa quy tắc chặn này"
                                style={{
                                  padding: '4px 8px',
                                  borderRadius: '5px',
                                  border: '1px solid #fecaca',
                                  background: '#fff1f2',
                                  color: '#dc2626',
                                  fontSize: '11px',
                                  cursor: 'pointer',
                                }}
                              >
                                <i className="fa-solid fa-trash-can"></i>
                              </button>
                            </div>
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>

            {/* Floating Batch Action Bar for Geo-Fencing */}
            {selectedGeoRuleIds.size > 0 && (
              <div
                style={{
                  position: 'sticky',
                  bottom: '16px',
                  marginTop: '14px',
                  background: '#1e1b4b',
                  color: '#ffffff',
                  borderRadius: '10px',
                  padding: '12px 20px',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  boxShadow: '0 20px 25px -5px rgba(0, 0, 0, 0.4)',
                  zIndex: 50,
                  animation: 'fadeInPanel 0.2s ease',
                  border: '1px solid #4338ca',
                  flexWrap: 'wrap',
                  gap: '12px',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
                  <span
                    style={{
                      background: '#4f46e5',
                      color: '#ffffff',
                      fontSize: '11px',
                      fontWeight: 800,
                      padding: '3px 9px',
                      borderRadius: '20px',
                    }}
                  >
                    {selectedGeoRuleIds.size}
                  </span>
                  <span style={{ fontSize: '13px', fontWeight: 600 }}>
                    {lang === 'vi'
                      ? `Đang chọn ${selectedGeoRuleIds.size} quy tắc Geo-Fencing quốc gia`
                      : `${selectedGeoRuleIds.size} Geo-Fencing rules selected`}
                  </span>
                </div>

                <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                  <button
                    type="button"
                    disabled={batchGeoBusy}
                    onClick={handleBatchToggleGeo}
                    style={{
                      background: '#3730a3',
                      color: '#ffffff',
                      border: 'none',
                      borderRadius: '6px',
                      padding: '6px 12px',
                      fontSize: '12px',
                      fontWeight: 600,
                      cursor: 'pointer',
                      display: 'flex',
                      alignItems: 'center',
                      gap: '6px',
                    }}
                  >
                    <i className="fa-solid fa-power-off"></i>
                    {lang === 'vi' ? 'Bật / Tắt Hàng Loạt' : 'Batch Toggle'}
                  </button>

                  <button
                    type="button"
                    disabled={batchGeoBusy}
                    onClick={handleBatchDeleteGeo}
                    style={{
                      background: '#dc2626',
                      color: '#ffffff',
                      border: 'none',
                      borderRadius: '6px',
                      padding: '6px 14px',
                      fontSize: '12px',
                      fontWeight: 700,
                      cursor: 'pointer',
                      display: 'flex',
                      alignItems: 'center',
                      gap: '6px',
                    }}
                  >
                    <i className="fa-solid fa-trash-can"></i>
                    {batchGeoBusy
                      ? (lang === 'vi' ? 'Đang xử lý...' : 'Processing...')
                      : (lang === 'vi' ? `Xóa Hàng Loạt (${selectedGeoRuleIds.size})` : `Batch Delete (${selectedGeoRuleIds.size})`)}
                  </button>

                  <button
                    type="button"
                    onClick={() => setSelectedGeoRuleIds(new Set())}
                    style={{
                      background: 'transparent',
                      color: '#c7d2fe',
                      border: '1px solid #6366f1',
                      borderRadius: '6px',
                      padding: '6px 10px',
                      fontSize: '12px',
                      fontWeight: 600,
                      cursor: 'pointer',
                    }}
                  >
                    {lang === 'vi' ? 'Hủy chọn' : 'Deselect'}
                  </button>
                </div>
              </div>
            )}
          </div>
        ) : (
          <div style={{ overflowX: 'auto', border: '1px solid #e2e8f0', borderRadius: '8px' }}>
            <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '12.5px', textAlign: 'left' }}>
              <thead>
                <tr style={{ background: '#f8fafc', borderBottom: '1px solid #e2e8f0' }}>
                  <th style={{ width: '42px', padding: '11px 12px', textAlign: 'center' }}>
                    <input
                      type="checkbox"
                      checked={filteredList.length > 0 && selectedRuleIds.size === filteredList.length}
                      onChange={handleToggleSelectAll}
                      title={lang === 'vi' ? 'Chọn tất cả IP trên trang' : 'Select all IPs'}
                      style={{ cursor: 'pointer', width: '15px', height: '15px' }}
                    />
                  </th>
                  <th style={{ width: '220px', padding: '11px 14px', color: '#64748b', fontSize: '11px', fontWeight: 700, textTransform: 'uppercase' }}>
                    {lang === 'vi' ? 'Địa Chỉ IP / CIDR' : 'IP Address / CIDR'}
                  </th>
                  <th style={{ width: '110px', padding: '11px 14px', color: '#64748b', fontSize: '11px', fontWeight: 700, textTransform: 'uppercase' }}>
                    {lang === 'vi' ? 'Chính Sách' : 'Policy'}
                  </th>
                  {activeSubTab === 'blacklist' && (
                    <th style={{ width: '170px', padding: '11px 14px', color: '#64748b', fontSize: '11px', fontWeight: 700, textTransform: 'uppercase' }}>
                      {lang === 'vi' ? 'Thời Hạn (TTL)' : 'Ban TTL'}
                    </th>
                  )}
                  <th style={{ padding: '11px 14px', color: '#64748b', fontSize: '11px', fontWeight: 700, textTransform: 'uppercase' }}>
                    {lang === 'vi' ? 'Lý Do / Nguồn Phát Hiện' : 'Reason / Detection Source'}
                  </th>
                  <th style={{ width: '180px', padding: '11px 14px', color: '#64748b', fontSize: '11px', fontWeight: 700, textTransform: 'uppercase' }}>
                    {lang === 'vi' ? 'Thời Điểm Tạo' : 'Created At'}
                  </th>
                  <th style={{ width: '140px', padding: '11px 14px', color: '#64748b', fontSize: '11px', fontWeight: 700, textTransform: 'uppercase', textAlign: 'center' }}>
                    {lang === 'vi' ? 'Thao Tác' : 'Actions'}
                  </th>
                </tr>
              </thead>
              <tbody>
                {filteredList.length === 0 ? (
                  <tr>
                    <td colSpan={activeSubTab === 'blacklist' ? 7 : 6} style={{ padding: '40px', textAlign: 'center', color: '#94a3b8' }}>
                      <i className="fa-solid fa-inbox" style={{ fontSize: '26px', marginBottom: '8px', display: 'block' }}></i>
                      {lang === 'vi' ? `Chưa có địa chỉ IP nào trong ${activeSubTab === 'blacklist' ? 'Blacklist' : 'Whitelist'}` : `No IPs in ${activeSubTab === 'blacklist' ? 'Blacklist' : 'Whitelist'}`}
                    </td>
                  </tr>
                ) : (
                  filteredList.map((rule) => {
                    const isBlacklist = rule.rule_type === 'blacklist';

                    return (
                      <tr
                        key={rule.id}
                        style={{
                          borderBottom: '1px solid #f1f5f9',
                          background: selectedRuleIds.has(rule.id) ? '#eff6ff' : '#ffffff',
                          transition: 'background 0.1s',
                        }}
                        onMouseEnter={(e) => {
                          if (!selectedRuleIds.has(rule.id)) e.currentTarget.style.background = '#f8fafc';
                        }}
                        onMouseLeave={(e) => {
                          if (!selectedRuleIds.has(rule.id)) e.currentTarget.style.background = '#ffffff';
                        }}
                      >
                        <td style={{ padding: '10px 12px', textAlign: 'center' }}>
                          <input
                            type="checkbox"
                            checked={selectedRuleIds.has(rule.id)}
                            onChange={() => handleToggleSelectRule(rule.id)}
                            style={{ cursor: 'pointer', width: '15px', height: '15px' }}
                          />
                        </td>
                        <td style={{ padding: '10px 14px' }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                            <span style={{ fontFamily: 'monospace', fontWeight: 700, fontSize: '13px', color: '#0f172a' }}>
                              {rule.ip}
                            </span>
                            <button
                              type="button"
                              onClick={() => handleCopy(rule.ip)}
                              title="Sao chép IP"
                              style={{
                                background: 'none',
                                border: 'none',
                                color: copiedIP === rule.ip ? '#16a34a' : '#94a3b8',
                                cursor: 'pointer',
                                fontSize: '11px',
                                padding: '2px',
                              }}
                            >
                              <i className={copiedIP === rule.ip ? 'fa-solid fa-check' : 'fa-regular fa-copy'}></i>
                            </button>
                          </div>
                          {rule.country && (
                            <div style={{ fontSize: '11px', color: '#64748b', marginTop: '1px' }}>
                              {rule.flag || '🌐'} {rule.country}
                            </div>
                          )}
                        </td>
                        <td style={{ padding: '10px 14px' }}>
                          <span
                            style={{
                              fontSize: '10.5px',
                              fontWeight: 700,
                              padding: '2px 7px',
                              borderRadius: '5px',
                              background: isBlacklist ? '#fee2e2' : '#dcfce7',
                              color: isBlacklist ? '#b91c1c' : '#15803d',
                              border: `1px solid ${isBlacklist ? '#fecaca' : '#bbf7d0'}`,
                              display: 'inline-flex',
                              alignItems: 'center',
                              gap: '4px',
                              whiteSpace: 'nowrap',
                            }}
                          >
                            <i className={`fa-solid ${isBlacklist ? 'fa-ban' : 'fa-circle-check'}`}></i>
                            {isBlacklist ? 'CẤM' : 'CHO PHÉP'}
                          </span>
                        </td>
                        {activeSubTab === 'blacklist' && (
                          <td style={{ padding: '10px 14px' }}>
                            {formatCountdown(rule.expires_at, rule.rule_type)}
                          </td>
                        )}
                        <td style={{ padding: '10px 14px', color: '#334155', fontSize: '12px' }}>
                          {rule.reason || <span style={{ color: '#94a3b8', fontStyle: 'italic' }}>Không có ghi chú</span>}
                        </td>
                        <td style={{ padding: '10px 14px', color: '#64748b', fontSize: '11.5px', whiteSpace: 'nowrap' }}>
                          <i className="fa-regular fa-clock" style={{ marginRight: '5px', color: '#94a3b8' }}></i>
                          {formatTimestamp(rule.created_at)}
                        </td>
                        <td style={{ padding: '10px 14px', textAlign: 'center' }}>
                          <div style={{ display: 'inline-flex', gap: '6px', alignItems: 'center' }}>
                            {isBlacklist && onQuickExtend && (
                              <button
                                type="button"
                                onClick={() => {
                                  setExtendModalRule(rule);
                                  setExtendSelectedDuration('15m');
                                  setExtendMode('cumulative');
                                }}
                                title="Tùy chỉnh hoặc gia hạn thêm thời gian cấm"
                                style={{
                                  padding: '4px 8px',
                                  borderRadius: '5px',
                                  border: '1px solid #cbd5e1',
                                  background: '#f8fafc',
                                  color: '#0369a1',
                                  fontSize: '11px',
                                  fontWeight: 700,
                                  cursor: 'pointer',
                                  display: 'inline-flex',
                                  alignItems: 'center',
                                  gap: '4px',
                                }}
                              >
                                <i className="fa-solid fa-stopwatch"></i>
                                Gia hạn
                              </button>
                            )}
                            <button
                              type="button"
                              onClick={() => onDeleteRule && onDeleteRule(rule.id, rule.ip, false)}
                              title="Gỡ bỏ IP khỏi danh sách"
                              style={{
                                padding: '4px 8px',
                                borderRadius: '5px',
                                border: '1px solid #fee2e2',
                                background: '#fff',
                                color: '#dc2626',
                                fontSize: '11px',
                                cursor: 'pointer',
                              }}
                            >
                              <i className="fa-solid fa-trash-can"></i>
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        )}

        {/* Floating Batch Action Bar for Rapid SOC IP Management */}
        {selectedRuleIds.size > 0 && (
          <div
            style={{
              position: 'sticky',
              bottom: '16px',
              marginTop: '14px',
              background: '#0f172a',
              color: '#ffffff',
              borderRadius: '10px',
              padding: '12px 20px',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              boxShadow: '0 20px 25px -5px rgba(0, 0, 0, 0.4), 0 8px 10px -6px rgba(0, 0, 0, 0.4)',
              zIndex: 50,
              animation: 'fadeInPanel 0.2s ease',
              border: '1px solid #334155',
              flexWrap: 'wrap',
              gap: '12px',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
              <span
                style={{
                  background: '#2563eb',
                  color: '#ffffff',
                  fontSize: '11px',
                  fontWeight: 800,
                  padding: '3px 9px',
                  borderRadius: '20px',
                }}
              >
                {selectedRuleIds.size}
              </span>
              <span style={{ fontSize: '13px', fontWeight: 600 }}>
                {lang === 'vi'
                  ? `Đang chọn ${selectedRuleIds.size} địa chỉ IP trong ${activeSubTab === 'blacklist' ? 'Blacklist' : 'Whitelist'}`
                  : `${selectedRuleIds.size} IPs selected in ${activeSubTab === 'blacklist' ? 'Blacklist' : 'Whitelist'}`}
              </span>
            </div>

            <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
              <button
                type="button"
                onClick={handleBatchCopy}
                style={{
                  background: '#334155',
                  color: '#f8fafc',
                  border: 'none',
                  borderRadius: '6px',
                  padding: '6px 12px',
                  fontSize: '12px',
                  fontWeight: 600,
                  cursor: 'pointer',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '6px',
                }}
              >
                <i className={copiedIP === 'batch' ? 'fa-solid fa-check' : 'fa-regular fa-copy'}></i>
                {copiedIP === 'batch' ? (lang === 'vi' ? 'Đã sao chép!' : 'Copied!') : (lang === 'vi' ? 'Sao chép IP' : 'Copy IPs')}
              </button>

              <button
                type="button"
                onClick={handleBatchExportTxt}
                style={{
                  background: '#334155',
                  color: '#f8fafc',
                  border: 'none',
                  borderRadius: '6px',
                  padding: '6px 12px',
                  fontSize: '12px',
                  fontWeight: 600,
                  cursor: 'pointer',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '6px',
                }}
              >
                <i className="fa-solid fa-file-arrow-down"></i>
                {lang === 'vi' ? 'Xuất Text' : 'Export TXT'}
              </button>

              {activeSubTab === 'blacklist' && (
                <button
                  type="button"
                  disabled={batchBusy}
                  onClick={() => handleBatchExtend('15m')}
                  style={{
                    background: '#eab308',
                    color: '#0f172a',
                    border: 'none',
                    borderRadius: '6px',
                    padding: '6px 12px',
                    fontSize: '12px',
                    fontWeight: 700,
                    cursor: 'pointer',
                    display: 'flex',
                    alignItems: 'center',
                    gap: '6px',
                  }}
                  title="Gia hạn thêm 15 phút cho toàn bộ IP đang chọn"
                >
                  <i className="fa-solid fa-clock-rotate-left"></i>
                  {lang === 'vi' ? 'Gia Hạn +15m' : 'Extend +15m'}
                </button>
              )}

              <button
                type="button"
                disabled={batchBusy}
                onClick={handleBatchUnban}
                style={{
                  background: '#dc2626',
                  color: '#ffffff',
                  border: 'none',
                  borderRadius: '6px',
                  padding: '6px 14px',
                  fontSize: '12px',
                  fontWeight: 700,
                  cursor: 'pointer',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '6px',
                }}
              >
                <i className="fa-solid fa-trash-can"></i>
                {batchBusy
                  ? (lang === 'vi' ? 'Đang xử lý...' : 'Processing...')
                  : (lang === 'vi' ? `Gỡ Bỏ Hàng Loạt (${selectedRuleIds.size})` : `Batch Remove (${selectedRuleIds.size})`)}
              </button>

              <button
                type="button"
                onClick={() => setSelectedRuleIds(new Set())}
                style={{
                  background: 'transparent',
                  color: '#94a3b8',
                  border: '1px solid #475569',
                  borderRadius: '6px',
                  padding: '6px 10px',
                  fontSize: '12px',
                  fontWeight: 600,
                  cursor: 'pointer',
                }}
              >
                {lang === 'vi' ? 'Hủy chọn' : 'Deselect'}
              </button>
            </div>
          </div>
        )}
      </div>

      {/* 6. Professional Extend Ban Modal (Gia Hạn Lệnh Cấm Linh Hoạt) */}
      {extendModalRule && (
        <div
          style={{
            position: 'fixed',
            top: 0,
            left: 0,
            right: 0,
            bottom: 0,
            background: 'rgba(15, 23, 42, 0.65)',
            backdropFilter: 'blur(4px)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            zIndex: 9999,
            animation: 'fadeInPanel 0.15s ease',
          }}
          onClick={() => setExtendModalRule(null)}
        >
          <div
            style={{
              background: '#ffffff',
              borderRadius: '12px',
              padding: '22px 26px',
              width: '100%',
              maxWidth: '520px',
              boxShadow: '0 20px 25px -5px rgba(0, 0, 0, 0.1), 0 10px 10px -5px rgba(0, 0, 0, 0.04)',
              border: '1px solid #e2e8f0',
              textAlign: 'left',
            }}
            onClick={(e) => e.stopPropagation()}
          >
            {/* Header */}
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', borderBottom: '1px solid #f1f5f9', paddingBottom: '12px', marginBottom: '16px' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <div style={{ width: '32px', height: '32px', borderRadius: '8px', background: '#e0f2fe', display: 'flex', alignItems: 'center', justifyContent: 'center', color: '#0284c7' }}>
                  <i className="fa-solid fa-clock-rotate-left"></i>
                </div>
                <div>
                  <h4 style={{ margin: 0, fontSize: '15px', color: '#0f172a', fontWeight: 800 }}>
                    {extendModalRule.isNew ? 'Thiết Lập Thời Hạn Cấm IP' : 'Gia Hạn Lệnh Cấm IP'}
                  </h4>
                  <span style={{ fontSize: '11.5px', color: '#64748b' }}>
                    Địa chỉ mục tiêu: <strong style={{ color: '#dc2626', fontFamily: 'monospace' }}>{extendModalRule.ip}</strong>
                  </span>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setExtendModalRule(null)}
                style={{ background: 'none', border: 'none', cursor: 'pointer', color: '#94a3b8', fontSize: '16px' }}
              >
                <i className="fa-solid fa-xmark"></i>
              </button>
            </div>

            {/* Current status if extending */}
            {!extendModalRule.isNew && (
              <div style={{ background: '#f8fafc', border: '1px solid #e2e8f0', borderRadius: '8px', padding: '10px 14px', marginBottom: '16px', display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                <span style={{ fontSize: '12px', color: '#475569' }}>
                  Thời hạn hiện tại:
                </span>
                <div>
                  {formatCountdown(extendModalRule.expires_at, 'blacklist')}
                </div>
              </div>
            )}

            {/* Quick Presets Options */}
            <div style={{ marginBottom: '16px' }}>
              <label style={{ display: 'block', fontSize: '11px', textTransform: 'uppercase', color: '#64748b', fontWeight: 700, letterSpacing: '0.4px', marginBottom: '8px' }}>
                Chọn khoảng thời gian cấm
              </label>

              {/* Council Demo Preset */}
              <div style={{ marginBottom: '8px' }}>
                <button
                  type="button"
                  onClick={() => setExtendSelectedDuration('20s')}
                  style={{
                    width: '100%',
                    padding: '8px 12px',
                    borderRadius: '8px',
                    border: extendSelectedDuration === '20s' ? '2px solid #6366f1' : '1px solid #c7d2fe',
                    background: extendSelectedDuration === '20s' ? '#eef2ff' : '#f8fafc',
                    color: '#4338ca',
                    fontWeight: 700,
                    fontSize: '12px',
                    cursor: 'pointer',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                  }}
                >
                  <span style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                    <i className="fa-solid fa-bolt" style={{ color: '#4f46e5' }}></i>
                    ⚡ 20 Giây (Kịch bản Demo Hội Đồng)
                  </span>
                  <span style={{ fontSize: '11px', background: '#4f46e5', color: '#fff', padding: '2px 6px', borderRadius: '4px' }}>
                    Tự động mở khóa
                  </span>
                </button>
              </div>

              {/* Standard Options Grid */}
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: '6px', marginBottom: '8px' }}>
                {[
                  { id: '5m', label: '+5 Phút' },
                  { id: '15m', label: '+15 Phút' },
                  { id: '30m', label: '+30 Phút' },
                  { id: '1h', label: '+1 Giờ' },
                  { id: '6h', label: '+6 Giờ' },
                  { id: '24h', label: '+24 Giờ (1d)' },
                  { id: '7d', label: '+7 Ngày' },
                  { id: 'permanent', label: '🔒 Vĩnh Viễn' },
                ].map((preset) => (
                  <button
                    key={preset.id}
                    type="button"
                    onClick={() => setExtendSelectedDuration(preset.id)}
                    style={{
                      padding: '7px 4px',
                      borderRadius: '6px',
                      border: extendSelectedDuration === preset.id ? '2px solid #0284c7' : '1px solid #cbd5e1',
                      background: extendSelectedDuration === preset.id ? '#e0f2fe' : '#ffffff',
                      color: extendSelectedDuration === preset.id ? '#0369a1' : '#334155',
                      fontWeight: extendSelectedDuration === preset.id ? 700 : 500,
                      fontSize: '11.5px',
                      cursor: 'pointer',
                      textAlign: 'center',
                      transition: 'all 0.1s',
                    }}
                  >
                    {preset.label}
                  </button>
                ))}
              </div>

              {/* Custom Duration Toggle & Inputs */}
              <div style={{ marginTop: '10px' }}>
                <button
                  type="button"
                  onClick={() => setExtendSelectedDuration('custom')}
                  style={{
                    width: '100%',
                    padding: '6px 10px',
                    borderRadius: '6px',
                    border: extendSelectedDuration === 'custom' ? '2px solid #0284c7' : '1px dashed #cbd5e1',
                    background: extendSelectedDuration === 'custom' ? '#f0f9ff' : '#ffffff',
                    color: extendSelectedDuration === 'custom' ? '#0369a1' : '#475569',
                    fontSize: '11.5px',
                    fontWeight: 600,
                    cursor: 'pointer',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    gap: '6px',
                  }}
                >
                  <i className="fa-solid fa-sliders"></i> Tùy chỉnh tự do (Custom minutes / hours / days)
                </button>

                {extendSelectedDuration === 'custom' && (
                  <div style={{ display: 'flex', gap: '8px', marginTop: '8px', alignItems: 'center' }}>
                    <span style={{ fontSize: '12px', color: '#475569', whiteSpace: 'nowrap' }}>Thêm:</span>
                    <input
                      type="number"
                      min="1"
                      max="999"
                      value={extendCustomNumber}
                      onChange={(e) => setExtendCustomNumber(e.target.value)}
                      style={{
                        width: '80px',
                        height: '32px',
                        fontSize: '12px',
                        padding: '0 8px',
                        border: '1px solid #cbd5e1',
                        borderRadius: '6px',
                      }}
                    />
                    <select
                      value={extendCustomUnit}
                      onChange={(e) => setExtendCustomUnit(e.target.value)}
                      style={{
                        height: '32px',
                        fontSize: '12px',
                        padding: '0 10px',
                        border: '1px solid #cbd5e1',
                        borderRadius: '6px',
                        background: '#ffffff',
                      }}
                    >
                      <option value="s">Giây (s)</option>
                      <option value="m">Phút (m)</option>
                      <option value="h">Giờ (h)</option>
                      <option value="d">Ngày (d)</option>
                    </select>
                  </div>
                )}
              </div>
            </div>

            {/* Mode selection if extending an existing ban */}
            {!extendModalRule.isNew && extendSelectedDuration !== 'permanent' && (
              <div style={{ marginBottom: '18px', borderTop: '1px solid #f1f5f9', paddingTop: '12px' }}>
                <label style={{ display: 'block', fontSize: '11px', textTransform: 'uppercase', color: '#64748b', fontWeight: 700, letterSpacing: '0.4px', marginBottom: '6px' }}>
                  Cơ chế áp dụng
                </label>
                <div style={{ display: 'flex', gap: '12px' }}>
                  <label style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '12px', cursor: 'pointer', color: '#334155' }}>
                    <input
                      type="radio"
                      name="extendMode"
                      value="cumulative"
                      checked={extendMode === 'cumulative'}
                      onChange={() => setExtendMode('cumulative')}
                    />
                    Cộng dồn vào thời gian còn lại (+)
                  </label>
                  <label style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '12px', cursor: 'pointer', color: '#334155' }}>
                    <input
                      type="radio"
                      name="extendMode"
                      value="reset"
                      checked={extendMode === 'reset'}
                      onChange={() => setExtendMode('reset')}
                    />
                    Tính lại từ thời điểm này
                  </label>
                </div>
              </div>
            )}

            {/* Actions */}
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '8px', borderTop: '1px solid #f1f5f9', paddingTop: '14px' }}>
              <button
                type="button"
                onClick={() => setExtendModalRule(null)}
                style={{
                  padding: '7px 14px',
                  borderRadius: '6px',
                  border: '1px solid #cbd5e1',
                  background: '#ffffff',
                  color: '#475569',
                  fontSize: '12px',
                  cursor: 'pointer',
                  fontWeight: 600,
                }}
              >
                Hủy bỏ
              </button>
              <button
                type="button"
                onClick={handleSubmitExtend}
                style={{
                  padding: '7px 16px',
                  borderRadius: '6px',
                  border: 'none',
                  background: '#0284c7',
                  color: '#ffffff',
                  fontSize: '12px',
                  cursor: 'pointer',
                  fontWeight: 600,
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '6px',
                }}
              >
                <i className="fa-solid fa-check"></i> Xác Nhận Gia Hạn
              </button>
            </div>
          </div>
        </div>
      )}

      {/* 7. Clean Architecture Modal */}
      {showArchModal && (
        <div
          style={{
            position: 'fixed',
            top: 0,
            left: 0,
            right: 0,
            bottom: 0,
            background: 'rgba(15, 23, 42, 0.65)',
            backdropFilter: 'blur(4px)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            zIndex: 9999,
            animation: 'fadeInPanel 0.15s ease',
          }}
          onClick={() => setShowArchModal(false)}
        >
          <div
            style={{
              maxWidth: '640px',
              width: '100%',
              background: '#ffffff',
              borderRadius: '12px',
              padding: '0',
              overflow: 'hidden',
              boxShadow: '0 25px 50px -12px rgba(0, 0, 0, 0.25)',
              border: '1px solid #e2e8f0',
            }}
            onClick={(e) => e.stopPropagation()}
          >
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                padding: '16px 20px',
                borderBottom: '1px solid #e2e8f0',
                background: '#f8fafc',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <i className="fa-solid fa-layer-group" style={{ color: '#0284c7', fontSize: '16px' }}></i>
                <span style={{ fontWeight: 800, fontSize: '15px', color: '#0f172a' }}>
                  Kiến Trúc Phòng Thủ 2 Tầng (HAProxy Fast-Path & Coraza WAF)
                </span>
              </div>
              <button
                type="button"
                onClick={() => setShowArchModal(false)}
                style={{ background: 'none', border: 'none', cursor: 'pointer', color: '#94a3b8', fontSize: '16px' }}
              >
                <i className="fa-solid fa-xmark"></i>
              </button>
            </div>

            <div style={{ padding: '20px', color: '#334155', fontSize: '13px', lineHeight: 1.6 }}>
              <div style={{ marginBottom: '16px', background: '#f8fafc', border: '1px solid #e2e8f0', borderRadius: '8px', padding: '14px' }}>
                <strong style={{ color: '#dc2626', fontSize: '13.5px', display: 'flex', alignItems: 'center', gap: '6px', marginBottom: '6px' }}>
                  <i className="fa-solid fa-bolt"></i> Tầng 1: HAProxy L4/L7 Fast-Path Enforcement
                </strong>
                <p style={{ margin: 0, fontSize: '12.5px', color: '#475569' }}>
                  Kiểm tra danh sách IP ngay tại thời điểm bắt tay TCP (Layer 4/7). Nếu thuộc <strong>Blacklist</strong>, HAProxy lập tức ngắt kết nối với mã <code>403 Forbidden</code> (kèm header <code>X-Blocked-By: HAProxy-IP-Blacklist</code>) mà không tốn bất kỳ chu kỳ CPU nào của WAF Engine.
                </p>
              </div>

              <div style={{ marginBottom: '16px', background: '#f8fafc', border: '1px solid #e2e8f0', borderRadius: '8px', padding: '14px' }}>
                <strong style={{ color: '#16a34a', fontSize: '13.5px', display: 'flex', alignItems: 'center', gap: '6px', marginBottom: '6px' }}>
                  <i className="fa-solid fa-circle-check"></i> Whitelist Bypass Acceleration
                </strong>
                <p style={{ margin: 0, fontSize: '12.5px', color: '#475569' }}>
                  Nếu IP thuộc <strong>Whitelist</strong>, HAProxy cho phép lưu lượng đi thẳng tới Backend Web Server và <strong>bỏ qua toàn bộ bước kiểm tra Coraza SPOA</strong>. Rất phù hợp cho luồng giám sát nội bộ, API đối tác tin cậy hoặc máy chủ quản trị.
                </p>
              </div>

              <div style={{ background: '#f0f9ff', border: '1px solid #bae6fd', borderRadius: '8px', padding: '14px' }}>
                <strong style={{ color: '#0284c7', fontSize: '13.5px', display: 'flex', alignItems: 'center', gap: '6px', marginBottom: '6px' }}>
                  <i className="fa-solid fa-microchip"></i> Tầng 2: Coraza SPOA Deep Inspection
                </strong>
                <p style={{ margin: 0, fontSize: '12.5px', color: '#475569' }}>
                  Các IP thông thường không nằm trong danh sách cấm hoặc miễn trừ sẽ được kiểm tra sâu toàn bộ Header, Query, Cookies, Body qua bộ quy tắc bảo mật chuẩn quốc tế <strong>OWASP CRS v4.9</strong>.
                </p>
              </div>

              <div style={{ marginTop: '20px', display: 'flex', justifyContent: 'flex-end' }}>
                <button
                  type="button"
                  onClick={() => setShowArchModal(false)}
                  style={{
                    padding: '8px 18px',
                    borderRadius: '6px',
                    border: 'none',
                    background: '#0f172a',
                    color: '#fff',
                    fontWeight: 600,
                    fontSize: '12px',
                    cursor: 'pointer',
                  }}
                >
                  Đã Hiểu
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* 8. Add Geo Rule Modal */}
      {showAddGeoModal && (
        <div
          style={{
            position: 'fixed',
            top: 0,
            left: 0,
            right: 0,
            bottom: 0,
            background: 'rgba(15, 23, 42, 0.65)',
            backdropFilter: 'blur(4px)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            zIndex: 9999,
            animation: 'fadeInPanel 0.15s ease',
          }}
          onClick={() => setShowAddGeoModal(false)}
        >
          <div
            style={{
              background: '#ffffff',
              borderRadius: '12px',
              padding: '24px',
              width: '100%',
              maxWidth: '480px',
              boxShadow: '0 20px 25px -5px rgba(0, 0, 0, 0.1), 0 10px 10px -5px rgba(0, 0, 0, 0.04)',
              border: '1px solid #e2e8f0',
              textAlign: 'left',
            }}
            onClick={(e) => e.stopPropagation()}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', borderBottom: '1px solid #f1f5f9', paddingBottom: '12px', marginBottom: '16px' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <div style={{ width: '32px', height: '32px', borderRadius: '8px', background: '#e0e7ff', display: 'flex', alignItems: 'center', justifyContent: 'center', color: '#4f46e5' }}>
                  <i className="fa-solid fa-earth-americas"></i>
                </div>
                <div>
                  <h4 style={{ margin: 0, fontSize: '15px', color: '#0f172a', fontWeight: 800 }}>
                    Thêm Quy Tắc Geo-Fencing
                  </h4>
                  <span style={{ fontSize: '11.5px', color: '#64748b' }}>
                    Chặn hoặc điều hướng lưu lượng theo vị trí địa lý
                  </span>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setShowAddGeoModal(false)}
                style={{ background: 'none', border: 'none', cursor: 'pointer', color: '#94a3b8', fontSize: '16px' }}
              >
                <i className="fa-solid fa-xmark"></i>
              </button>
            </div>

            <form onSubmit={handleAddGeoRuleSubmit}>
              <div style={{ marginBottom: '14px' }}>
                <label style={{ display: 'block', fontSize: '12px', fontWeight: 700, color: '#334155', marginBottom: '6px' }}>
                  Chọn Quốc Gia / Vùng Lãnh Thổ:
                </label>
                <select
                  value={newGeoCountry}
                  onChange={(e) => setNewGeoCountry(e.target.value)}
                  style={{
                    width: '100%',
                    padding: '8px 10px',
                    fontSize: '13px',
                    border: '1px solid #cbd5e1',
                    borderRadius: '6px',
                    background: '#ffffff',
                    outline: 'none',
                  }}
                >
                  {COUNTRY_OPTIONS.map((c) => (
                    <option key={c.code} value={c.code}>
                      {c.flag} {c.name} ({c.code})
                    </option>
                  ))}
                </select>
              </div>

              <div style={{ marginBottom: '14px' }}>
                <label style={{ display: 'block', fontSize: '12px', fontWeight: 700, color: '#334155', marginBottom: '6px' }}>
                  Hành Động Phản Ứng:
                </label>
                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '8px' }}>
                  <button
                    type="button"
                    onClick={() => setNewGeoAction('block')}
                    style={{
                      padding: '8px 12px',
                      borderRadius: '6px',
                      border: newGeoAction === 'block' ? '2px solid #dc2626' : '1px solid #cbd5e1',
                      background: newGeoAction === 'block' ? '#fef2f2' : '#ffffff',
                      color: newGeoAction === 'block' ? '#b91c1c' : '#475569',
                      fontWeight: 700,
                      fontSize: '12px',
                      cursor: 'pointer',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                      gap: '6px',
                    }}
                  >
                    <i className="fa-solid fa-ban"></i> CẤM (Block 403)
                  </button>
                  <button
                    type="button"
                    onClick={() => setNewGeoAction('challenge')}
                    style={{
                      padding: '8px 12px',
                      borderRadius: '6px',
                      border: newGeoAction === 'challenge' ? '2px solid #d97706' : '1px solid #cbd5e1',
                      background: newGeoAction === 'challenge' ? '#fffbeb' : '#ffffff',
                      color: newGeoAction === 'challenge' ? '#b45309' : '#475569',
                      fontWeight: 700,
                      fontSize: '12px',
                      cursor: 'pointer',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                      gap: '6px',
                    }}
                  >
                    <i className="fa-solid fa-shield-halved"></i> THỬ THÁCH
                  </button>
                </div>
              </div>

              <div style={{ marginBottom: '18px' }}>
                <label style={{ display: 'block', fontSize: '12px', fontWeight: 700, color: '#334155', marginBottom: '6px' }}>
                  Phạm Vi Áp Dụng (Tên Miền / Wildcard):
                </label>
                <input
                  type="text"
                  value={newGeoDomain}
                  onChange={(e) => setNewGeoDomain(e.target.value)}
                  placeholder="* (Tất cả website) hoặc demo.waf-vn.local"
                  style={{
                    width: '100%',
                    padding: '8px 10px',
                    fontSize: '12px',
                    border: '1px solid #cbd5e1',
                    borderRadius: '6px',
                    background: '#ffffff',
                    boxSizing: 'border-box',
                    outline: 'none',
                    fontFamily: 'monospace',
                  }}
                />
                <span style={{ fontSize: '11px', color: '#64748b', display: 'block', marginTop: '4px' }}>
                  Nhập <code>*</code> để áp dụng cho toàn bộ các website được WAF bảo vệ.
                </span>
              </div>

              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '8px' }}>
                <button
                  type="button"
                  onClick={() => setShowAddGeoModal(false)}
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
                  Hủy
                </button>
                <button
                  type="submit"
                  disabled={savingGeo}
                  style={{
                    padding: '7px 18px',
                    borderRadius: '6px',
                    border: 'none',
                    background: '#4f46e5',
                    color: '#ffffff',
                    fontSize: '12px',
                    fontWeight: 700,
                    cursor: 'pointer',
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '6px',
                  }}
                >
                  {savingGeo ? <i className="fa-solid fa-circle-notch fa-spin"></i> : <i className="fa-solid fa-plus"></i>}
                  Lưu Quy Tắc
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
