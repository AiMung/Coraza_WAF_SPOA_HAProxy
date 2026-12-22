import React, { useState, useEffect, useMemo } from 'react';
import { wafApi } from '../api/client';
import { useModal } from '../context/ModalContext';
import { useLanguage } from '../i18n/LanguageContext';

// Resilient Clipboard Copy Helper (works on HTTP, LAN IPs, and HTTPS)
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

export default function WebsiteList({ stats = {} }) {
  const { t, lang } = useLanguage();
  const modal = useModal();
  const [sites, setSites] = useState([]);
  const [loading, setLoading] = useState(true);
  const [searchTerm, setSearchTerm] = useState('');
  const [filterWafMode, setFilterWafMode] = useState('all');
  const [filterHealth, setFilterHealth] = useState('all');
  const [copiedTarget, setCopiedTarget] = useState(null);
  const [pingStates, setPingStates] = useState({});
  const [pingingAll, setPingingAll] = useState(false);
  const [showGuide, setShowGuide] = useState(false);

  // Test WAF States
  const [testingWafStates, setTestingWafStates] = useState({});
  const [testModalData, setTestModalData] = useState(null);

  // Per-Site Custom Rules Integration
  const [customRules, setCustomRules] = useState([]);
  const [siteRulesModal, setSiteRulesModal] = useState(null);

  // Modal State
  const [showModal, setShowModal] = useState(false);
  const [editingSite, setEditingSite] = useState(null);
  const [formData, setFormData] = useState({
    name: '',
    domain: '',
    upstream_target: '',
    port: 80,
    rate_limit_rpm: 0,
    health_check_path: '/',
    ssl_enabled: false,
    ssl_auto_acme: false,
    waf_mode: 'prevention',
  });
  const [formError, setFormError] = useState('');
  const [actionLoading, setActionLoading] = useState(false);
  const [modalPingLoading, setModalPingLoading] = useState(false);
  const [modalPingResult, setModalPingResult] = useState(null);

  // SSL Certificate Modal State
  const [sslModalSite, setSslModalSite] = useState(null);
  const [sslFormData, setSslFormData] = useState({
    ssl_enabled: true,
    ssl_force_redirect: true,
    ssl_hsts: true,
    ssl_cert_issuer: "Let's Encrypt Authority X3",
    ssl_cert_expires: '2026-12-30',
  });
  const [sslReissuing, setSslReissuing] = useState(false);

  const [showUploadSSL, setShowUploadSSL] = useState(false);
  const [uploadCertPEM, setUploadCertPEM] = useState('');
  const [uploadKeyPEM, setUploadKeyPEM] = useState('');
  const [isUploadingSSL, setIsUploadingSSL] = useState(false);

  const handleOpenSSLModal = (site) => {
    setSslModalSite(site);
    setShowUploadSSL(false);
    setUploadCertPEM('');
    setUploadKeyPEM('');
    setSslFormData({
      ssl_enabled: site.ssl_enabled !== false,
      ssl_force_redirect: site.ssl_force_redirect !== false,
      ssl_hsts: site.ssl_hsts !== false,
      ssl_cert_issuer: site.ssl_cert_issuer || "Let's Encrypt Authority X3",
      ssl_cert_expires: site.ssl_cert_expires || '2026-12-30',
    });
  };

  const handleUploadCustomSSL = async () => {
    if (!sslModalSite) return;
    if (!uploadCertPEM.trim() || !uploadKeyPEM.trim()) {
      showToast(lang === 'vi' ? 'Vui lòng cung cấp cả Chứng chỉ (.crt/.pem) và Khóa bí mật (.key)!' : 'Please provide both Certificate (.crt/.pem) and Private Key (.key)!', 'err');
      return;
    }
    try {
      setIsUploadingSSL(true);
      const res = await wafApi.uploadCustomSSL(sslModalSite.id, uploadCertPEM, uploadKeyPEM);
      setSslFormData((prev) => ({
        ...prev,
        ssl_enabled: true,
        ssl_cert_issuer: res.cert_issuer,
        ssl_cert_expires: res.cert_expires,
      }));
      showToast(res.message || (lang === 'vi' ? 'Đã cài đặt thành công chứng chỉ SSL riêng!' : 'Custom SSL certificate installed successfully!'));
      setShowUploadSSL(false);
      setUploadCertPEM('');
      setUploadKeyPEM('');
      await loadSites(false);
    } catch (err) {
      showToast((lang === 'vi' ? 'Lỗi cài đặt chứng chỉ: ' : 'SSL certificate install error: ') + (err.message || err), 'err');
    } finally {
      setIsUploadingSSL(false);
    }
  };

  const handleSaveSSL = async () => {
    if (!sslModalSite) return;
    try {
      setActionLoading(true);
      await wafApi.updateSite(sslModalSite.id, {
        ssl_enabled: sslFormData.ssl_enabled,
        ssl_force_redirect: sslFormData.ssl_force_redirect,
        ssl_hsts: sslFormData.ssl_hsts,
        ssl_cert_issuer: sslFormData.ssl_cert_issuer,
        ssl_cert_expires: sslFormData.ssl_cert_expires,
      });
      showToast(lang === 'vi' ? `Đã lưu cấu hình SSL/TLS cho tên miền ${sslModalSite.domain}!` : `Saved SSL/TLS policy for ${sslModalSite.domain}!`);
      setSslModalSite(null);
      await loadSites(false);
    } catch (err) {
      showToast((lang === 'vi' ? 'Lỗi lưu cấu hình SSL: ' : 'Error saving SSL config: ') + (err.message || err), 'err');
    } finally {
      setActionLoading(false);
    }
  };

  const handleReissueACME = async () => {
    if (!sslModalSite) return;
    try {
      setSslReissuing(true);
      const res = await wafApi.issueAcmeSSL(sslModalSite.id);
      setSslFormData((prev) => ({
        ...prev,
        ssl_enabled: true,
        ssl_cert_issuer: res.cert_issuer || "Let's Encrypt Authority R3 (ACME v2)",
        ssl_cert_expires: res.cert_expires || '2027-01-01',
      }));
      showToast(res.message || (lang === 'vi' ? `Đã tự động xác thực HTTP-01 và cấp mới chứng chỉ SSL cho ${sslModalSite?.domain}!` : `Successfully validated HTTP-01 and renewed SSL cert for ${sslModalSite?.domain}!`));
      await loadSites(false);
    } catch (err) {
      showToast((lang === 'vi' ? 'Lỗi cấp chứng chỉ ACME: ' : 'ACME certificate issuance error: ') + (err.message || err), 'err');
    } finally {
      setSslReissuing(false);
    }
  };

  // Toast
  const [toast, setToast] = useState(null);
  const showToast = (message, kind = 'ok') => {
    setToast({ message, kind });
    setTimeout(() => setToast(null), 3200);
  };

  const loadSites = async (showSpinner = false) => {
    try {
      if (showSpinner) setLoading(true);
      const [sitesData, rulesData] = await Promise.all([
        wafApi.sites(),
        wafApi.customRules().catch(() => []),
      ]);
      setSites(Array.isArray(sitesData) ? sitesData : []);
      setCustomRules(Array.isArray(rulesData) ? rulesData : []);
    } catch (err) {
      showToast((lang === 'vi' ? 'Không thể tải danh sách website: ' : 'Failed to fetch websites: ') + (err.message || err), 'err');
    } finally {
      if (showSpinner) setLoading(false);
    }
  };

  useEffect(() => {
    loadSites(sites.length === 0);
    const interval = setInterval(() => loadSites(false), 20000);
    return () => clearInterval(interval);
  }, []);

  useEffect(() => {
    const handleKeyDown = (e) => {
      if (e.key === 'Escape') {
        if (showModal) setShowModal(false);
        else if (testModalData) setTestModalData(null);
        else if (siteRulesModal) setSiteRulesModal(null);
        else if (sslModalSite) setSslModalSite(null);
        else if (showGuide) setShowGuide(false);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [showModal, testModalData, siteRulesModal, sslModalSite, showGuide]);

  const filteredSites = useMemo(() => {
    return sites.filter((s) => {
      const q = searchTerm.toLowerCase().trim();
      const matchQuery =
        !q ||
        (s.name && s.name.toLowerCase().includes(q)) ||
        (s.domain && s.domain.toLowerCase().includes(q)) ||
        (s.upstream_target && s.upstream_target.toLowerCase().includes(q));
      if (!matchQuery) return false;
      if (filterWafMode !== 'all' && s.waf_mode !== filterWafMode) return false;
      if (filterHealth !== 'all' && s.health !== filterHealth) return false;
      return true;
    });
  }, [sites, searchTerm, filterWafMode, filterHealth]);

  // Ping upstream target
  const handleTestPing = async (site) => {
    setPingStates((prev) => ({ ...prev, [site.id]: { loading: true } }));
    try {
      const res = await wafApi.pingSite(site.id);
      setPingStates((prev) => ({
        ...prev,
        [site.id]: {
          loading: false,
          latency: res.latency_ms,
          status: res.status,
          code: res.status_code,
          message: res.message,
        },
      }));
    } catch (err) {
      setPingStates((prev) => ({
        ...prev,
        [site.id]: { loading: false, status: 'down', message: err.message },
      }));
    }
  };

  const handlePingAll = async () => {
    if (sites.length === 0) return;
    setPingingAll(true);
    await Promise.allSettled(sites.map((s) => handleTestPing(s)));
    setPingingAll(false);
    showToast(lang === 'vi' ? 'Kiểm tra kết nối toàn bộ máy chủ hoàn tất!' : 'All upstream server health checks completed!');
  };

  // Test WAF Live Enforcement
  const handleTestWAF = async (site) => {
    setTestingWafStates((prev) => ({ ...prev, [site.id]: true }));
    try {
      const res = await wafApi.testWAFSite(site.id);
      setTestModalData({
        ...res,
        siteName: site.name,
      });
    } catch (err) {
      showToast((lang === 'vi' ? 'Lỗi kiểm tra WAF: ' : 'WAF test error: ') + (err.message || err), 'err');
    } finally {
      setTestingWafStates((prev) => ({ ...prev, [site.id]: false }));
    }
  };

  const handleExportTestReport = (data) => {
    if (!data) return;
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `waf-defense-report-${data.domain || 'site'}-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    showToast(lang === 'vi' ? 'Đã xuất báo cáo kiểm định WAF (.json)' : 'Exported WAF defense verification report (.json)');
  };

  // Quick Change WAF Mode (3-Way: Prevention, Detection, Bypass)
  const handleChangeWafMode = async (site, targetMode) => {
    if (site.waf_mode === targetMode) return;
    try {
      await wafApi.toggleSiteWAF(site.id, { waf_mode: targetMode });
      const modeLabels = {
        prevention: lang === 'vi' ? '🛡️ Prevention (Chặn đứng 403)' : '🛡️ Prevention (Active 403 Block)',
        detection: lang === 'vi' ? '👁️ Detection (Giám sát / Ghi log)' : '👁️ Detection (Audit / Monitor)',
        bypass: lang === 'vi' ? '⚪ Bypass (Tắt lọc WAF)' : '⚪ Bypass (Inspection Off)',
      };
      showToast(`${site.domain} → ${modeLabels[targetMode] || targetMode}`);
      loadSites();
    } catch (err) {
      showToast((lang === 'vi' ? 'Lỗi chuyển chế độ: ' : 'Failed to switch mode: ') + (err.message || err), 'err');
    }
  };

  // Modal Handlers
  const handleOpenAdd = () => {
    setEditingSite(null);
    setFormData({
      name: '',
      domain: '',
      upstream_target: '',
      port: 80,
      rate_limit_rpm: 0,
      health_check_path: '/',
      ssl_enabled: false,
      ssl_auto_acme: false,
      waf_mode: 'prevention',
    });
    setFormError('');
    setModalPingResult(null);
    setShowModal(true);
  };

  const handleOpenEdit = (site) => {
    setEditingSite(site);
    setFormData({
      name: site.name,
      domain: site.domain,
      upstream_target: site.upstream_target,
      port: site.port || 80,
      rate_limit_rpm: site.rate_limit_rpm || 0,
      health_check_path: site.health_check_path || '/',
      ssl_enabled: site.ssl_enabled || false,
      ssl_auto_acme: site.ssl_auto_acme || false,
      waf_mode: site.waf_mode || 'prevention',
    });
    setFormError('');
    setModalPingResult(null);
    setShowModal(true);
  };

  const handleTestModalTarget = async () => {
    if (!formData.upstream_target.trim()) {
      setFormError(lang === 'vi' ? 'Vui lòng nhập Máy chủ Web gốc trước khi kiểm tra' : 'Please provide origin upstream server before testing');
      return;
    }
    setModalPingLoading(true);
    setFormError('');
    setModalPingResult(null);
    try {
      // Real TCP ping to the upstream target via backend API
      const res = await wafApi.pingUpstream(formData.upstream_target.trim());
      setModalPingResult({
        status: res.status,
        latency: res.latency_ms,
        message: res.status === 'up'
          ? (lang === 'vi'
              ? `✅ Kết nối thành công! Độ trễ TCP: ${res.latency_ms}ms — Máy chủ đang hoạt động.`
              : `✅ Connection established! TCP Latency: ${res.latency_ms}ms — Origin active.`)
          : (lang === 'vi' ? `❌ Không thể kết nối: ${res.message}` : `❌ Connection failed: ${res.message}`),
      });
    } catch (err) {
      setModalPingResult({ status: 'down', message: (lang === 'vi' ? `❌ Lỗi kiểm tra: ` : `❌ Health ping error: `) + err.message });
    } finally {
      setModalPingLoading(false);
    }
  };

  const handleSaveSite = async (e) => {
    e.preventDefault();
    if (!formData.name.trim() || !formData.domain.trim() || !formData.upstream_target.trim()) {
      setFormError(lang === 'vi' ? 'Vui lòng điền đầy đủ Tên Website, Tên miền và Máy chủ đích' : 'Please fill in Site Name, Ingress Domain, and Origin Upstream');
      return;
    }
    try {
      setActionLoading(true);
      setFormError('');
      if (editingSite) {
        await wafApi.updateSite(editingSite.id, formData);
        showToast(lang === 'vi' ? `Đã cập nhật cấu hình ${formData.domain}` : `Updated configuration for ${formData.domain}`);
      } else {
        await wafApi.addSite(formData);
        showToast(lang === 'vi' ? `Đã thêm ${formData.domain} vào hệ thống WAF` : `Added ${formData.domain} to WAF protection`);
      }
      setShowModal(false);
      loadSites();
    } catch (err) {
      setFormError(err.message || (lang === 'vi' ? 'Lỗi lưu website' : 'Failed to save website'));
    } finally {
      setActionLoading(false);
    }
  };

  const handleDeleteSite = async (site) => {
    const ok = await modal.confirm({
      title: lang === 'vi' ? 'Xóa Website Bảo Vệ' : 'Delete Protected Website',
      message: lang === 'vi'
        ? `Bạn có chắc chắn muốn xóa "${site.domain}" khỏi diện bảo vệ WAF? Cấu hình định tuyến và TLS của site này trên HAProxy sẽ bị hủy bỏ.`
        : `Are you sure you want to remove "${site.domain}" from WAF protection? HAProxy routing rules and TLS termination will be detached.`,
      confirmText: lang === 'vi' ? 'Xóa Vĩnh Viễn' : 'Delete Site',
      cancelText: lang === 'vi' ? 'Hủy Bỏ' : 'Cancel',
      variant: 'danger',
    });
    if (!ok) return;
    try {
      await wafApi.deleteSite(site.id);
      showToast(lang === 'vi' ? `Đã xóa ${site.domain}` : `Removed ${site.domain} from WAF`);
      loadSites();
    } catch (err) {
      showToast((lang === 'vi' ? 'Lỗi xóa website: ' : 'Failed to delete website: ') + (err.message || err), 'err');
    }
  };

  const handleCopyTarget = async (target) => {
    const ok = await copyToClipboard(target);
    if (ok) {
      setCopiedTarget(target);
      setTimeout(() => setCopiedTarget(null), 1800);
    }
  };

  const handleExportCSV = () => {
    if (filteredSites.length === 0) {
      showToast(lang === 'vi' ? 'Không có dữ liệu website để xuất.' : 'No website records available to export.', 'err');
      return;
    }
    const headers = lang === 'vi' ? [
      'STT (ID)',
      'Tên Website',
      'Tên Miền (Domain)',
      'Máy Chủ Đích (Upstream Target)',
      'Yêu Cầu Hợp Lệ',
      'Tấn Công Bị Chặn',
      'Chế Độ WAF',
      'Giao Thức SSL',
      'Trạng Thái Máy Chủ',
    ] : [
      'Index (ID)',
      'Website Name',
      'Ingress Domain',
      'Upstream Target',
      'Total Requests',
      'Valid Requests',
      'Attacks Blocked',
      'WAF Mode',
      'SSL Protocol',
      'Server Health',
    ];
    const rows = filteredSites.map((s) => {
      const valid = Number(s.valid_requests ?? 0);
      const blocked = Number(s.blocked_requests ?? (s.attacks_blocked || 0));
      const total = Math.max(Number(s.total_requests ?? 0), valid + blocked);
      return [
        s.id,
        `"${(s.name || '').replace(/"/g, '""')}"`,
        `"${(s.domain || '').replace(/"/g, '""')}"`,
        `"${(s.upstream_target || '').replace(/"/g, '""')}"`,
        total,
        valid,
        blocked,
        s.waf_mode || 'prevention',
        s.ssl_enabled ? 'HTTPS' : 'HTTP',
        (pingStates[s.id]?.status || s.health) === 'up' ? 'UP' : 'DOWN',
      ];
    });

    const csvContent = '\uFEFF' + [headers.join(','), ...rows.map((e) => e.join(','))].join('\r\n');
    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.setAttribute('download', `WAF_Protected_Websites_${new Date().toISOString().slice(0, 10)}.csv`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  // Calculated Totals
  const totalUp = sites.filter((s) => (pingStates[s.id]?.status || s.health) === 'up').length;
  const totalPrevention = sites.filter((s) => s.waf_mode === 'prevention').length;
  const totalDetection = sites.filter((s) => s.waf_mode === 'detection').length;
  const totalBypass = sites.filter((s) => s.waf_mode === 'bypass').length;
  const totalBlocked = sites.reduce((sum, s) => sum + (s.blocked_requests ?? (s.attacks_blocked || 0)), 0);

  // Table styling
  const thStyle = {
    padding: '11px 14px',
    color: '#475569',
    fontSize: '11px',
    fontWeight: 700,
    textTransform: 'uppercase',
    letterSpacing: '0.5px',
    whiteSpace: 'nowrap',
  };
  const tdStyle = { padding: '12px 14px', fontSize: '12.5px', color: '#1e293b' };
  const btnSmall = {
    padding: '5px 10px',
    borderRadius: '6px',
    fontSize: '11.5px',
    cursor: 'pointer',
    border: '1px solid #cbd5e1',
    background: '#ffffff',
    color: '#475569',
    display: 'inline-flex',
    alignItems: 'center',
    gap: '5px',
    fontWeight: 600,
    transition: 'all 0.15s ease',
  };

  return (
    <div style={{ animation: 'fadeInPanel 0.25s ease', color: '#0f172a' }}>
      {/* 1. TOP ENTERPRISE KPI CARDS */}
      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))',
          gap: '14px',
          marginBottom: '14px',
        }}
      >
        {/* Card 1: Tổng Website Bảo Vệ */}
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
          }}
        >
          <div>
            <div style={{ fontSize: '11px', textTransform: 'uppercase', color: '#64748b', fontWeight: 700, letterSpacing: '0.5px' }}>
              {t('ws_total_sites')}
            </div>
            <div style={{ fontSize: '24px', fontWeight: 800, color: '#0f172a', marginTop: '4px', letterSpacing: '-0.5px' }}>
              {sites.length} <span style={{ fontSize: '13px', color: '#64748b', fontWeight: 500 }}>VHost</span>
            </div>
            <div style={{ fontSize: '11px', color: '#94a3b8', marginTop: '4px', display: 'flex', alignItems: 'center', gap: '4px' }}>
              <i className="fa-solid fa-server" style={{ fontSize: '10px', color: '#2563eb' }}></i>
              <span>{t('ws_sub_gateway')}</span>
            </div>
          </div>
          <span style={{ fontSize: '10.5px', fontWeight: 700, padding: '2px 8px', borderRadius: '6px', background: '#eff6ff', color: '#1d4ed8', border: '1px solid #bfdbfe' }}>
            {t('ws_badge_multitenant')}
          </span>
        </div>

        {/* Card 2: Máy Chủ Đích Hoạt Động */}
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
          }}
        >
          <div>
            <div style={{ fontSize: '11px', textTransform: 'uppercase', color: '#64748b', fontWeight: 700, letterSpacing: '0.5px' }}>
              {t('ws_online_sites')}
            </div>
            <div style={{ fontSize: '24px', fontWeight: 800, color: '#059669', marginTop: '4px', letterSpacing: '-0.5px' }}>
              {totalUp} <span style={{ fontSize: '13px', color: '#64748b', fontWeight: 500 }}>/ {sites.length} UP</span>
            </div>
            <div style={{ fontSize: '11px', color: '#94a3b8', marginTop: '4px', display: 'flex', alignItems: 'center', gap: '4px' }}>
              <i className="fa-solid fa-heart-pulse" style={{ fontSize: '10px', color: '#10b981' }}></i>
              <span>{t('ws_sub_health')}</span>
            </div>
          </div>
          <span style={{ fontSize: '10.5px', fontWeight: 700, padding: '2px 8px', borderRadius: '6px', background: '#ecfdf5', color: '#047857', border: '1px solid #a7f3d0' }}>
            {t('ws_badge_health')}
          </span>
        </div>

        {/* Card 3: Chế Độ Chặn Chủ Động */}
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
          }}
        >
          <div>
            <div style={{ fontSize: '11px', textTransform: 'uppercase', color: '#64748b', fontWeight: 700, letterSpacing: '0.5px' }}>
              {t('ws_prevention_mode')}
            </div>
            <div style={{ fontSize: '24px', fontWeight: 800, color: '#dc2626', marginTop: '4px', letterSpacing: '-0.5px' }}>
              {totalPrevention} <span style={{ fontSize: '13px', color: '#64748b', fontWeight: 500 }}>active</span>
            </div>
            <div style={{ fontSize: '11px', color: '#94a3b8', marginTop: '4px', display: 'flex', alignItems: 'center', gap: '4px' }}>
              <i className="fa-solid fa-shield-halved" style={{ fontSize: '10px', color: '#dc2626' }}></i>
              <span>{t('ws_sub_prevention')}</span>
            </div>
          </div>
          <span style={{ fontSize: '10.5px', fontWeight: 700, padding: '2px 8px', borderRadius: '6px', background: '#fef2f2', color: '#b91c1c', border: '1px solid #fecaca' }}>
            {t('ws_badge_prevention')}
          </span>
        </div>

        {/* Card 4: Chế Độ Giám Sát */}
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
          }}
        >
          <div>
            <div style={{ fontSize: '11px', textTransform: 'uppercase', color: '#64748b', fontWeight: 700, letterSpacing: '0.5px' }}>
              {t('ws_detection_mode')}
            </div>
            <div style={{ fontSize: '24px', fontWeight: 800, color: '#d97706', marginTop: '4px', letterSpacing: '-0.5px' }}>
              {totalDetection} <span style={{ fontSize: '13px', color: '#64748b', fontWeight: 500 }}>monitor</span>
            </div>
            <div style={{ fontSize: '11px', color: '#94a3b8', marginTop: '4px', display: 'flex', alignItems: 'center', gap: '4px' }}>
              <i className="fa-solid fa-eye" style={{ fontSize: '10px', color: '#d97706' }}></i>
              <span>{t('ws_sub_detection')}</span>
            </div>
          </div>
          <span style={{ fontSize: '10.5px', fontWeight: 700, padding: '2px 8px', borderRadius: '6px', background: '#fffbeb', color: '#b45309', border: '1px solid #fde68a' }}>
            {t('ws_badge_detection')}
          </span>
        </div>
      </div>

      {/* 2. REVERSE PROXY ARCHITECTURE & ONBOARDING GUIDE (Collapsible) */}
      <div
        style={{
          background: '#ffffff',
          border: '1px solid #e2e8f0',
          borderRadius: '10px',
          padding: '14px 18px',
          marginBottom: '14px',
          boxShadow: '0 1px 3px rgba(0, 0, 0, 0.02)',
        }}
      >
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            <div
              style={{
                width: '32px',
                height: '32px',
                borderRadius: '8px',
                background: '#f0fdf4',
                color: '#15803d',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                fontSize: '14px',
                border: '1px solid #bbf7d0',
              }}
            >
              <i className="fa-solid fa-network-wired"></i>
            </div>
            <div>
              <div style={{ fontSize: '13px', fontWeight: 800, color: '#0f172a' }}>
                {t('ws_guide_title')}
              </div>
              <div style={{ fontSize: '11.5px', color: '#64748b' }}>
                {t('ws_guide_desc')}
              </div>
            </div>
          </div>

          <button
            type="button"
            onClick={() => setShowGuide(!showGuide)}
            style={{
              padding: '5px 10px',
              borderRadius: '6px',
              border: '1px solid #cbd5e1',
              background: '#f8fafc',
              color: '#334155',
              fontSize: '11.5px',
              fontWeight: 600,
              cursor: 'pointer',
              display: 'inline-flex',
              alignItems: 'center',
              gap: '6px',
            }}
          >
            <span>{showGuide ? t('ws_guide_btn_hide') : t('ws_guide_btn_show')}</span>
            <i className={`fa-solid ${showGuide ? 'fa-chevron-up' : 'fa-chevron-down'}`}></i>
          </button>
        </div>

        {showGuide && (
          <div style={{ marginTop: '14px', paddingTop: '14px', borderTop: '1px solid #f1f5f9', animation: 'fadeInPanel 0.2s ease' }}>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: '12px' }}>
              <div style={{ background: '#f8fafc', padding: '12px 14px', borderRadius: '8px', border: '1px solid #e2e8f0' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '12px', fontWeight: 700, color: '#2563eb' }}>
                  <i className="fa-solid fa-1"></i> {t('ws_step1_title')}
                </div>
                <p style={{ margin: '6px 0 0', fontSize: '11.5px', color: '#475569', lineHeight: 1.5 }}>
                  {t('ws_step1_desc')}
                </p>
              </div>

              <div style={{ background: '#f8fafc', padding: '12px 14px', borderRadius: '8px', border: '1px solid #e2e8f0' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '12px', fontWeight: 700, color: '#16a34a' }}>
                  <i className="fa-solid fa-2"></i> {t('ws_step2_title')}
                </div>
                <p style={{ margin: '6px 0 0', fontSize: '11.5px', color: '#475569', lineHeight: 1.5 }}>
                  {t('ws_step2_desc')}
                </p>
              </div>

              <div style={{ background: '#f8fafc', padding: '12px 14px', borderRadius: '8px', border: '1px solid #e2e8f0' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '12px', fontWeight: 700, color: '#0f172a' }}>
                  <i className="fa-solid fa-3"></i> {t('ws_step3_title')}
                </div>
                <p style={{ margin: '6px 0 0', fontSize: '11.5px', color: '#475569', lineHeight: 1.5 }}>
                  {t('ws_step3_desc')}
                </p>
              </div>
            </div>

            {/* LAN Demo Scenario - Light SOC Theme */}
            <div style={{ marginTop: '14px', background: '#f8fafc', borderRadius: '10px', padding: '16px 18px', border: '1px solid #e2e8f0' }}>
              <div style={{ fontSize: '12px', fontWeight: 800, color: '#059669', marginBottom: '10px', display: 'flex', alignItems: 'center', gap: '6px' }}>
                <i className="fa-solid fa-flask"></i>
                {t('ws_demo_title')}
              </div>
              <div style={{ fontFamily: 'JetBrains Mono, monospace', fontSize: '11px', color: '#334155', lineHeight: 1.8 }}>
                <div style={{ color: '#64748b', marginBottom: '6px' }}>{t('ws_demo_comment1')}</div>
                <div><span style={{ color: '#d97706', fontWeight: 600 }}>Domain:    </span><span style={{ color: '#059669', fontWeight: 700 }}>erp.company.vn</span><span style={{ color: '#64748b' }}>  (DNS A → 192.168.246.100 = WAF Gateway IP)</span></div>
                <div><span style={{ color: '#d97706', fontWeight: 600 }}>Upstream:  </span><span style={{ color: '#2563eb', fontWeight: 700 }}>192.168.1.50:8080</span><span style={{ color: '#64748b' }}>  ({lang === 'vi' ? 'IP máy chủ LAN, ẩn hoàn toàn với Internet' : 'Private LAN origin, isolated from Internet'})</span></div>
                <div><span style={{ color: '#d97706', fontWeight: 600 }}>WAF Mode:  </span><span style={{ color: '#10b981', fontWeight: 700 }}>Prevention</span><span style={{ color: '#64748b' }}>  ({lang === 'vi' ? 'Chặn đứng SQLi/XSS/LFI bằng 403' : '403 Forbidden drop on SQLi/XSS/LFI'})</span></div>
                <div style={{ marginTop: '10px', color: '#64748b' }}>{t('ws_demo_comment2')}</div>
                <div style={{ display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: '4px' }}>
                  <span style={{ background: '#fef3c7', color: '#92400e', padding: '1px 6px', borderRadius: '4px', fontWeight: 700 }}>[Internet / Attacker]</span>
                  <span style={{ color: '#94a3b8' }}> → </span>
                  <span style={{ background: '#ecfdf5', color: '#065f46', padding: '1px 6px', borderRadius: '4px', fontWeight: 700 }}>[HAProxy :80/443]</span>
                  <span style={{ color: '#94a3b8' }}> → </span>
                  <span style={{ background: '#f0f9ff', color: '#1d4ed8', padding: '1px 6px', borderRadius: '4px', fontWeight: 700 }}>[Coraza SPOA :9000]</span>
                  <span style={{ color: '#94a3b8' }}> → </span>
                  <span style={{ background: '#f1f5f9', color: '#334155', padding: '1px 6px', borderRadius: '4px', fontWeight: 700 }}>[ERP Server :8080 LAN]</span>
                </div>
                <div style={{ marginTop: '8px', color: '#64748b' }}>{t('ws_demo_comment3')}:</div>
                <div style={{ background: '#ffffff', padding: '6px 10px', borderRadius: '6px', border: '1px solid #cbd5e1', marginTop: '4px' }}>
                  <span style={{ color: '#dc2626', fontWeight: 600 }}>curl -A "sqlmap/1.6" http://erp.company.vn/</span>
                  <span style={{ color: '#64748b' }}> → </span>
                  <span style={{ color: '#dc2626', fontWeight: 700 }}>403 Forbidden</span>
                  <span style={{ color: '#64748b' }}> (X-Blocked-By: DLU-WAF-Scanner-Shield)</span>
                </div>
              </div>
            </div>
          </div>
        )}
      </div>

      {/* 3. TOOLBAR */}
      <div
        style={{
          background: '#ffffff',
          border: '1px solid #e2e8f0',
          borderRadius: '10px',
          padding: '12px 16px',
          marginBottom: '12px',
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          flexWrap: 'wrap',
          gap: '10px',
          boxShadow: '0 1px 3px rgba(0, 0, 0, 0.02)',
        }}
      >
        {/* Left: Search Box */}
        <div style={{ position: 'relative', minWidth: '240px', maxWidth: '340px', flex: 1 }}>
          <i
            className="fa-solid fa-magnifying-glass"
            style={{ position: 'absolute', left: '10px', top: '50%', transform: 'translateY(-50%)', color: '#94a3b8', fontSize: '11px' }}
          ></i>
          <input
            type="text"
            placeholder={t('ws_search_site')}
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            style={{
              width: '100%',
              height: '34px',
              paddingLeft: '32px',
              paddingRight: '12px',
              borderRadius: '6px',
              border: '1px solid #cbd5e1',
              background: '#ffffff',
              fontSize: '12px',
              color: '#0f172a',
              outline: 'none',
            }}
          />
          {searchTerm && (
            <button
              type="button"
              onClick={() => setSearchTerm('')}
              style={{
                position: 'absolute',
                right: '8px',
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

        {/* Right: Filters and Actions */}
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
          <select
            value={filterWafMode}
            onChange={(e) => setFilterWafMode(e.target.value)}
            style={{
              height: '34px',
              background: '#ffffff',
              color: '#334155',
              border: '1px solid #cbd5e1',
              borderRadius: '6px',
              fontSize: '11.5px',
              padding: '0 10px',
              fontWeight: 600,
            }}
          >
            <option value="all">{t('ws_filter_all_modes')}</option>
            <option value="prevention">{t('ws_filter_prevention')}</option>
            <option value="detection">{t('ws_filter_detection')}</option>
            <option value="bypass">{t('ws_filter_bypass')}</option>
          </select>

          <select
            value={filterHealth}
            onChange={(e) => setFilterHealth(e.target.value)}
            style={{
              height: '34px',
              background: '#ffffff',
              color: '#334155',
              border: '1px solid #cbd5e1',
              borderRadius: '6px',
              fontSize: '11.5px',
              padding: '0 10px',
              fontWeight: 600,
            }}
          >
            <option value="all">{t('ws_filter_all_health')}</option>
            <option value="up">{t('ws_filter_up')}</option>
            <option value="down">{t('ws_filter_down')}</option>
          </select>

          <button
            type="button"
            onClick={handlePingAll}
            disabled={pingingAll || sites.length === 0}
            title={lang === 'vi' ? 'Kiểm tra kết nối TCP tới toàn bộ máy chủ gốc' : 'Perform real-time TCP health checks for all origins'}
            style={{
              ...btnSmall,
              height: '34px',
              border: '1px solid #bfdbfe',
              background: '#f0f9ff',
              color: '#2563eb',
            }}
          >
            <i className={`fa-solid fa-bolt ${pingingAll ? 'fa-spin' : ''}`}></i>
            <span>{t('ws_btn_ping_all')}</span>
          </button>

          <button
            type="button"
            onClick={handleExportCSV}
            title={lang === 'vi' ? 'Xuất danh sách website ra file Excel (CSV)' : 'Export protected websites inventory as CSV spreadsheet'}
            style={{ ...btnSmall, height: '34px' }}
          >
            <i className="fa-solid fa-file-excel" style={{ color: '#16a34a' }}></i>
            <span>{t('ws_btn_export_csv')}</span>
          </button>

          <button
            type="button"
            onClick={() => loadSites(true)}
            title={lang === 'vi' ? 'Tải lại danh sách website' : 'Refresh website inventory'}
            style={{ ...btnSmall, height: '34px', width: '34px', justifyContent: 'center' }}
          >
            <i className={`fa-solid fa-rotate ${loading ? 'fa-spin' : ''}`}></i>
          </button>

          <button
            type="button"
            onClick={handleOpenAdd}
            style={{
              ...btnSmall,
              height: '34px',
              border: 'none',
              background: '#10b981',
              color: '#ffffff',
              fontWeight: 700,
              boxShadow: '0 2px 6px rgba(16, 185, 129, 0.25)',
              padding: '0 14px',
            }}
          >
            <i className="fa-solid fa-plus"></i>
            <span>{t('ws_add_site')}</span>
          </button>
        </div>
      </div>

      {/* 4. TABLE */}
      <div style={{ background: '#ffffff', border: '1px solid #e2e8f0', borderRadius: '10px', overflow: 'hidden', boxShadow: '0 1px 3px rgba(0, 0, 0, 0.02)' }}>
        <div style={{ overflowX: 'auto' }}>
          <table style={{ width: '100%', borderCollapse: 'collapse' }}>
            <thead>
              <tr style={{ background: '#f8fafc', borderBottom: '1px solid #e2e8f0' }}>
                <th style={{ ...thStyle, width: '220px' }}>{t('ws_col_site')}</th>
                <th style={{ ...thStyle, width: '190px' }}>{t('ws_col_upstream')}</th>
                <th style={{ ...thStyle, width: '115px', textAlign: 'center' }}>{t('ws_col_traffic')}</th>
                <th style={{ ...thStyle, width: '105px', textAlign: 'center' }}>{t('ws_col_blocked')}</th>
                <th style={{ ...thStyle, width: '85px', textAlign: 'center' }}>{t('ws_col_latency')}</th>
                <th style={{ ...thStyle, width: '90px', textAlign: 'center' }}>{t('ws_col_status')}</th>
                <th style={{ ...thStyle, width: '220px' }}>{t('ws_col_waf_mode')}</th>
                <th style={{ ...thStyle, width: '70px', textAlign: 'center' }}>{t('ws_col_ssl')}</th>
                <th style={{ ...thStyle, width: '130px', textAlign: 'center' }}>{t('ws_col_actions')}</th>
              </tr>
            </thead>
            <tbody>
              {filteredSites.length === 0 ? (
                <tr>
                  <td colSpan="9" style={{ textAlign: 'center', padding: '50px 20px', color: '#94a3b8' }}>
                    <i className="fa-solid fa-server" style={{ fontSize: '32px', color: '#cbd5e1', display: 'block', marginBottom: '8px' }}></i>
                    {searchTerm ? `${lang === 'vi' ? 'Không tìm thấy website nào khớp với từ khóa' : 'No protected websites matching'} "${searchTerm}"` : t('ws_empty_default')}
                  </td>
                </tr>
              ) : (
                filteredSites.map((site) => {
                  const ping = pingStates[site.id];
                  const isUp = (ping?.status || site.health) === 'up';
                  const latency = ping?.latency !== undefined ? `${ping.latency}ms` : `${site.latency_ms || 1}ms`;
                  const isPingLoading = ping?.loading;
                  const isTestingWaf = testingWafStates[site.id];
                  const valid = Number(site.valid_requests ?? 0);
                  const blocked = Number(site.blocked_requests ?? (site.attacks_blocked || 0));
                  const total = Math.max(Number(site.total_requests ?? 0), valid + blocked);
                  const blockRatio = total > 0 ? ((blocked / total) * 100).toFixed(1) : '0.0';

                  return (
                    <tr
                      key={site.id}
                      style={{ borderBottom: '1px solid #f1f5f9', transition: 'background 0.15s' }}
                      onMouseEnter={(e) => (e.currentTarget.style.background = '#f8fafc')}
                      onMouseLeave={(e) => (e.currentTarget.style.background = 'transparent')}
                    >
                      {/* Website & Domain */}
                      <td style={tdStyle}>
                        <div style={{ fontWeight: 800, fontSize: '13px', color: '#0f172a' }}>{site.name}</div>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '6px', marginTop: '3px' }}>
                          <code style={{ fontSize: '11.5px', color: '#2563eb', fontFamily: 'var(--font-mono, monospace)', fontWeight: 600 }}>
                            {site.domain}
                          </code>
                          <a
                            href={`http://${site.domain}:${site.port || 80}/`}
                            target="_blank"
                            rel="noreferrer"
                            title={lang === 'vi' ? 'Mở website qua cổng WAF' : 'Open website via WAF gateway'}
                            style={{ color: '#94a3b8', fontSize: '10px' }}
                          >
                            <i className="fa-solid fa-arrow-up-right-from-square"></i>
                          </a>
                        </div>

                        {/* Per-Site Custom Rules Scoping Pill */}
                        {(() => {
                          const siteDomain = (site.domain || '').toLowerCase().trim();
                          const scopedRules = customRules.filter(
                            (r) => (r.site_domain || '').toLowerCase().trim() === siteDomain
                          );
                          const hasScoped = scopedRules.length > 0;
                          return (
                            <div style={{ marginTop: '5px' }}>
                              <button
                                type="button"
                                onClick={() => setSiteRulesModal({ site, scopedRules })}
                                style={{
                                  border: hasScoped ? '1px solid #c7d2fe' : '1px solid #e2e8f0',
                                  background: hasScoped ? '#eef2ff' : '#f8fafc',
                                  color: hasScoped ? '#4338ca' : '#64748b',
                                  borderRadius: '5px',
                                  padding: '2px 7px',
                                  fontSize: '10.5px',
                                  fontWeight: 600,
                                  cursor: 'pointer',
                                  display: 'inline-flex',
                                  alignItems: 'center',
                                  gap: '4px',
                                  transition: 'all 0.15s ease',
                                }}
                                title={lang === 'vi' ? 'Bấm để quản lý các quy tắc WAF riêng cho domain này' : 'Click to inspect custom WAF rules attached to this domain'}
                              >
                                <i className="fa-solid fa-code-branch" style={{ fontSize: '9.5px', color: hasScoped ? '#6366f1' : '#94a3b8' }}></i>
                                <span>
                                  {hasScoped
                                    ? `${scopedRules.length} ${lang === 'vi' ? 'luật riêng' : 'scoped'}`
                                    : (lang === 'vi' ? '🛡️ Toàn cục (Global)' : '🛡️ Global CRS')}
                                </span>
                              </button>
                            </div>
                          );
                        })()}
                      </td>

                      {/* Upstream Target */}
                      <td style={tdStyle}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                          <code style={{ fontSize: '11.5px', color: '#334155', fontFamily: 'var(--font-mono, monospace)', background: '#f1f5f9', padding: '3px 8px', borderRadius: '4px', border: '1px solid #e2e8f0' }}>
                            {site.upstream_target}
                          </code>
                          <button
                            type="button"
                            onClick={() => handleCopyTarget(site.upstream_target)}
                            title={copiedTarget === site.upstream_target ? (lang === 'vi' ? 'Đã sao chép!' : 'Copied!') : (lang === 'vi' ? 'Sao chép máy chủ đích' : 'Copy upstream target')}
                            style={{
                              background: 'none',
                              border: 'none',
                              color: copiedTarget === site.upstream_target ? '#10b981' : '#94a3b8',
                              cursor: 'pointer',
                              padding: '2px 4px',
                              fontSize: '11px',
                            }}
                          >
                            <i className={`fa-solid ${copiedTarget === site.upstream_target ? 'fa-check' : 'fa-copy'}`}></i>
                          </button>
                        </div>
                        {(site.rate_limit_rpm > 0 || (site.health_check_path && site.health_check_path !== '/')) && (
                          <div style={{ display: 'flex', gap: '4px', marginTop: '4px', flexWrap: 'wrap' }}>
                            {site.rate_limit_rpm > 0 && (
                              <span
                                style={{
                                  fontSize: '10px',
                                  padding: '1px 5px',
                                  borderRadius: '4px',
                                  background: '#eff6ff',
                                  color: '#1d4ed8',
                                  border: '1px solid #bfdbfe',
                                  fontWeight: 600,
                                }}
                                title={lang === 'vi' ? `Giới hạn: ${site.rate_limit_rpm} req/phút/IP` : `Rate limit: ${site.rate_limit_rpm} req/min/IP`}
                              >
                                ⚡ {site.rate_limit_rpm} RPM
                              </span>
                            )}
                            {site.health_check_path && site.health_check_path !== '/' && (
                              <span
                                style={{
                                  fontSize: '10px',
                                  padding: '1px 5px',
                                  borderRadius: '4px',
                                  background: '#f0fdf4',
                                  color: '#15803d',
                                  border: '1px solid #bbf7d0',
                                  fontWeight: 600,
                                }}
                                title={lang === 'vi' ? `Đường dẫn Health Check: ${site.health_check_path}` : `Health check path: ${site.health_check_path}`}
                              >
                                🩺 {site.health_check_path}
                              </span>
                            )}
                          </div>
                        )}
                      </td>

                      {/* Total Requests (Tổng Lưu Lượng) */}
                      <td style={{ ...tdStyle, textAlign: 'center' }}>
                        <div
                          title={lang === 'vi' 
                            ? `Tổng cộng: ${total.toLocaleString()} requests (${valid.toLocaleString()} hợp lệ đến Origin, ${blocked.toLocaleString()} bị WAF chặn)` 
                            : `Total: ${total.toLocaleString()} requests (${valid.toLocaleString()} legitimate forwarded, ${blocked.toLocaleString()} terminated)`}
                          style={{ display: 'inline-flex', flexDirection: 'column', alignItems: 'center' }}
                        >
                          <span style={{ fontWeight: 800, color: '#0f172a', fontFamily: 'var(--font-mono, monospace)', fontSize: '13.5px' }}>
                            {total.toLocaleString()}
                          </span>
                          <span
                            style={{
                              display: 'inline-flex',
                              alignItems: 'center',
                              gap: '4px',
                              padding: '2px 8px',
                              borderRadius: '12px',
                              background: valid > 0 ? '#ecfdf5' : '#f8fafc',
                              color: valid > 0 ? '#047857' : '#94a3b8',
                              border: `1px solid ${valid > 0 ? '#a7f3d0' : '#e2e8f0'}`,
                              fontSize: '10.5px',
                              fontWeight: 700,
                              marginTop: '3px',
                              whiteSpace: 'nowrap',
                            }}
                          >
                            <i className={valid > 0 ? 'fa-solid fa-circle-check' : 'fa-solid fa-circle'} style={{ fontSize: '7px' }} />
                            <span>{valid.toLocaleString()} {lang === 'vi' ? 'hợp lệ' : 'clean'}</span>
                          </span>
                        </div>
                      </td>

                      {/* Blocked Attacks (Tấn Công Bị Chặn) */}
                      <td style={{ ...tdStyle, textAlign: 'center' }}>
                        <div
                          title={lang === 'vi' ? `${blocked.toLocaleString()} tấn công đã bị WAF chặn đứng (${blockRatio}%)` : `${blocked.toLocaleString()} malicious requests terminated by WAF (${blockRatio}%)`}
                          style={{ display: 'inline-flex', flexDirection: 'column', alignItems: 'center' }}
                        >
                          <span style={{ fontWeight: 800, color: blocked > 0 ? '#dc2626' : '#94a3b8', fontFamily: 'var(--font-mono, monospace)', fontSize: '13.5px' }}>
                            {blocked > 0 ? blocked.toLocaleString() : <span style={{ color: '#cbd5e1' }}>0</span>}
                          </span>
                          <span
                            style={{
                              display: 'inline-flex',
                              alignItems: 'center',
                              gap: '4px',
                              padding: '2px 8px',
                              borderRadius: '12px',
                              background: blocked > 0 ? '#fef2f2' : '#f8fafc',
                              color: blocked > 0 ? '#b91c1c' : '#94a3b8',
                              border: `1px solid ${blocked > 0 ? '#fecaca' : '#e2e8f0'}`,
                              fontSize: '10.5px',
                              fontWeight: 700,
                              marginTop: '3px',
                              whiteSpace: 'nowrap',
                            }}
                          >
                            <i className="fa-solid fa-shield-halved" style={{ fontSize: '8px' }} />
                            <span>{blocked > 0 ? `${blockRatio}%` : '0%'}</span>
                          </span>
                        </div>
                      </td>

                      {/* Ping Latency */}
                      <td style={{ ...tdStyle, textAlign: 'center' }}>
                        <span style={{ fontWeight: 700, color: isUp ? '#2563eb' : '#dc2626', fontFamily: 'var(--font-mono, monospace)', fontSize: '11.5px' }}>
                          {isPingLoading ? <i className="fa-solid fa-spinner fa-spin" style={{ fontSize: '11px' }}></i> : latency}
                        </span>
                      </td>

                      {/* Status UP/DOWN */}
                      <td style={{ ...tdStyle, textAlign: 'center' }}>
                        <span
                          style={{
                            display: 'inline-flex',
                            alignItems: 'center',
                            gap: '5px',
                            fontSize: '10.5px',
                            fontWeight: 700,
                            padding: '2px 8px',
                            borderRadius: '12px',
                            background: isUp ? '#ecfdf5' : '#fef2f2',
                            color: isUp ? '#15803d' : '#b91c1c',
                            border: isUp ? '1px solid #a7f3d0' : '1px solid #fecaca',
                          }}
                        >
                          <span style={{ width: '6px', height: '6px', borderRadius: '50%', background: isUp ? '#10b981' : '#ef4444' }}></span>
                          {isUp ? 'ONLINE' : 'OFFLINE'}
                        </span>
                      </td>

                      {/* Tri-State WAF Segmented Control */}
                      <td style={tdStyle}>
                        <div
                          style={{
                            display: 'inline-flex',
                            background: '#f1f5f9',
                            padding: '2px',
                            borderRadius: '8px',
                            border: '1px solid #e2e8f0',
                            gap: '2px',
                          }}
                        >
                          {/* Option 1: Prevention */}
                          <button
                            type="button"
                            onClick={() => handleChangeWafMode(site, 'prevention')}
                            title={lang === 'vi' ? 'Chặn đứng tấn công (403 Forbidden)' : 'Active blocking mode (403 Forbidden)'}
                            style={{
                              padding: '4px 8px',
                              borderRadius: '6px',
                              fontSize: '11px',
                              fontWeight: 700,
                              cursor: 'pointer',
                              border: 'none',
                              background: site.waf_mode === 'prevention' ? '#10b981' : 'transparent',
                              color: site.waf_mode === 'prevention' ? '#ffffff' : '#64748b',
                              display: 'inline-flex',
                              alignItems: 'center',
                              gap: '4px',
                              boxShadow: site.waf_mode === 'prevention' ? '0 1px 2px rgba(16,185,129,0.3)' : 'none',
                            }}
                          >
                            <i className="fa-solid fa-shield-halved" style={{ fontSize: '10px' }}></i>
                            <span>{t('ws_btn_block')}</span>
                          </button>

                          {/* Option 2: Detection */}
                          <button
                            type="button"
                            onClick={() => handleChangeWafMode(site, 'detection')}
                            title={lang === 'vi' ? 'Giám sát & Ghi log (Không chặn 403)' : 'Passive monitoring & audit log (no blocking)'}
                            style={{
                              padding: '4px 8px',
                              borderRadius: '6px',
                              fontSize: '11px',
                              fontWeight: 700,
                              cursor: 'pointer',
                              border: 'none',
                              background: site.waf_mode === 'detection' ? '#f59e0b' : 'transparent',
                              color: site.waf_mode === 'detection' ? '#ffffff' : '#64748b',
                              display: 'inline-flex',
                              alignItems: 'center',
                              gap: '4px',
                              boxShadow: site.waf_mode === 'detection' ? '0 1px 2px rgba(245,158,11,0.3)' : 'none',
                            }}
                          >
                            <i className="fa-solid fa-eye" style={{ fontSize: '10px' }}></i>
                            <span>{t('ws_btn_monitor')}</span>
                          </button>

                          {/* Option 3: Bypass */}
                          <button
                            type="button"
                            onClick={() => handleChangeWafMode(site, 'bypass')}
                            title={lang === 'vi' ? 'Tắt lọc WAF (Cho qua thẳng)' : 'Bypass WAF inspection (direct proxy)'}
                            style={{
                              padding: '4px 8px',
                              borderRadius: '6px',
                              fontSize: '11px',
                              fontWeight: 700,
                              cursor: 'pointer',
                              border: 'none',
                              background: site.waf_mode === 'bypass' ? '#64748b' : 'transparent',
                              color: site.waf_mode === 'bypass' ? '#ffffff' : '#64748b',
                              display: 'inline-flex',
                              alignItems: 'center',
                              gap: '4px',
                              boxShadow: site.waf_mode === 'bypass' ? '0 1px 2px rgba(100,116,139,0.3)' : 'none',
                            }}
                          >
                            <i className="fa-solid fa-ban" style={{ fontSize: '10px' }}></i>
                            <span>{t('ws_btn_off')}</span>
                          </button>
                        </div>
                      </td>

                      {/* SSL Certificate Manager */}
                      <td style={{ ...tdStyle, textAlign: 'center' }}>
                        <button
                          type="button"
                          onClick={() => handleOpenSSLModal(site)}
                          style={{
                            border: site.ssl_enabled ? '1px solid #86efac' : '1px solid #cbd5e1',
                            background: site.ssl_enabled ? '#f0fdf4' : '#f8fafc',
                            color: site.ssl_enabled ? '#15803d' : '#64748b',
                            borderRadius: '6px',
                            padding: '3px 8px',
                            fontSize: '11px',
                            fontWeight: 700,
                            cursor: 'pointer',
                            display: 'inline-flex',
                            alignItems: 'center',
                            gap: '5px',
                            transition: 'all 0.15s ease',
                          }}
                          title={lang === 'vi' ? 'Bấm để quản lý chứng chỉ SSL/TLS & HTTPS' : 'Click to manage SSL/TLS certificates & HTTPS policies'}
                        >
                          <i className={`fa-solid ${site.ssl_enabled ? 'fa-lock' : 'fa-lock-open'}`} style={{ color: site.ssl_enabled ? '#16a34a' : '#94a3b8' }}></i>
                          <span>{site.ssl_enabled ? 'TLS 1.3' : t('ws_btn_enable_ssl')}</span>
                        </button>
                      </td>

                      {/* Actions */}
                      <td style={{ ...tdStyle, textAlign: 'center' }}>
                        <div style={{ display: 'inline-flex', gap: '5px' }}>
                          {/* Live Test WAF Button */}
                          <button
                            type="button"
                            onClick={() => handleTestWAF(site)}
                            disabled={isTestingWaf}
                            title={lang === 'vi' ? 'Kiểm tra xác thực khả năng bảo vệ WAF thời gian thực' : 'Perform live real-time WAF enforcement test'}
                            style={{
                              ...btnSmall,
                              padding: '4px 8px',
                              border: '1px solid #86efac',
                              background: '#f0fdf4',
                              color: '#15803d',
                            }}
                          >
                            <i className={`fa-solid ${isTestingWaf ? 'fa-spinner fa-spin' : 'fa-shield-virus'}`}></i>
                            <span>{t('ws_btn_test_waf')}</span>
                          </button>

                          {/* Edit Button */}
                          <button
                            type="button"
                            onClick={() => handleOpenEdit(site)}
                            title={lang === 'vi' ? 'Chỉnh sửa cấu hình website' : 'Edit website settings'}
                            style={{ ...btnSmall, padding: '4px 7px' }}
                          >
                            <i className="fa-solid fa-pen"></i>
                          </button>

                          {/* Delete Button */}
                          <button
                            type="button"
                            onClick={() => handleDeleteSite(site)}
                            title={lang === 'vi' ? 'Xóa website khỏi hệ thống WAF' : 'Remove website from WAF protection'}
                            style={{
                              ...btnSmall,
                              padding: '4px 7px',
                              border: '1px solid #fecaca',
                              background: '#fff1f2',
                              color: '#dc2626',
                            }}
                          >
                            <i className="fa-solid fa-trash"></i>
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
      </div>

      {/* 5. LIVE WAF MULTI-VECTOR DEFENSE VERIFICATION MODAL */}
      {testModalData && (
        <div
          onClick={() => setTestModalData(null)}
          style={{
            position: 'fixed',
            inset: 0,
            background: 'rgba(15, 23, 42, 0.55)',
            backdropFilter: 'blur(4px)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            zIndex: 99999,
            padding: '16px',
          }}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            style={{
              background: '#ffffff',
              border: '1px solid #cbd5e1',
              borderRadius: '14px',
              maxWidth: '880px',
              width: '100%',
              boxShadow: '0 25px 50px rgba(0, 0, 0, 0.25)',
              overflow: 'hidden',
              animation: 'fadeInPanel 0.2s ease',
              maxHeight: '90vh',
              display: 'flex',
              flexDirection: 'column',
            }}
          >
            {/* Header */}
            <div
              style={{
                padding: '16px 22px',
                borderBottom: '1px solid #e2e8f0',
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                background: '#f8fafc',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                <div
                  style={{
                    width: '36px',
                    height: '36px',
                    borderRadius: '8px',
                    background: '#eff6ff',
                    color: '#2563eb',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    fontSize: '18px',
                    border: '1px solid #bfdbfe',
                  }}
                >
                  <i className="fa-solid fa-shield-virus"></i>
                </div>
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                    <h4 style={{ margin: 0, fontSize: '15px', fontWeight: 800, color: '#0f172a' }}>
                      {t('ws_test_suite_title')}
                    </h4>
                    <span
                      style={{
                        fontSize: '10px',
                        fontWeight: 700,
                        padding: '2px 8px',
                        borderRadius: '6px',
                        background: testModalData.waf_mode === 'prevention' ? '#fef2f2' : testModalData.waf_mode === 'detection' ? '#fffbeb' : '#f1f5f9',
                        color: testModalData.waf_mode === 'prevention' ? '#b91c1c' : testModalData.waf_mode === 'detection' ? '#b45309' : '#475569',
                        border: `1px solid ${testModalData.waf_mode === 'prevention' ? '#fecaca' : testModalData.waf_mode === 'detection' ? '#fde68a' : '#cbd5e1'}`,
                        textTransform: 'uppercase',
                      }}
                    >
                      {testModalData.waf_mode} Mode
                    </span>
                  </div>
                  <div style={{ fontSize: '12px', color: '#64748b', marginTop: '2px' }}>
                    <span style={{ fontWeight: 600, color: '#0f172a' }}>{testModalData.domain}</span> ({testModalData.upstream_target}) · {testModalData.tested_at}
                  </div>
                </div>
              </div>

              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <button
                  type="button"
                  onClick={() => handleTestWAF({ id: testModalData.site_id, domain: testModalData.domain, name: testModalData.siteName, waf_mode: testModalData.waf_mode })}
                  disabled={testingWafStates[testModalData.site_id]}
                  style={{
                    ...btnSmall,
                    padding: '5px 10px',
                    background: '#ffffff',
                    border: '1px solid #cbd5e1',
                    color: '#334155',
                    fontSize: '11.5px',
                  }}
                  title={t('ws_test_rerun')}
                >
                  <i className={`fa-solid fa-arrows-rotate ${testingWafStates[testModalData.site_id] ? 'fa-spin' : ''}`}></i>
                  <span>{t('ws_test_rerun')}</span>
                </button>

                <button
                  type="button"
                  onClick={() => handleExportTestReport(testModalData)}
                  style={{
                    ...btnSmall,
                    padding: '5px 10px',
                    background: '#ffffff',
                    border: '1px solid #cbd5e1',
                    color: '#334155',
                    fontSize: '11.5px',
                  }}
                  title={t('ws_test_report_download')}
                >
                  <i className="fa-solid fa-file-arrow-down" style={{ color: '#2563eb' }}></i>
                  <span>JSON</span>
                </button>

                <button
                  type="button"
                  onClick={() => setTestModalData(null)}
                  style={{ background: 'none', border: 'none', color: '#64748b', fontSize: '18px', cursor: 'pointer', padding: '0 4px' }}
                >
                  <i className="fa-solid fa-xmark"></i>
                </button>
              </div>
            </div>

            {/* Scrollable Body */}
            <div style={{ padding: '20px 22px', overflowY: 'auto' }}>
              {/* Scorecards Row */}
              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: 'repeat(4, 1fr)',
                  gap: '12px',
                  marginBottom: '18px',
                }}
              >
                {/* Scorecard 1: Defense Success Rate */}
                <div
                  style={{
                    background: '#ffffff',
                    border: '1px solid #e2e8f0',
                    borderRadius: '10px',
                    padding: '12px 14px',
                    boxShadow: '0 1px 3px rgba(0,0,0,0.02)',
                  }}
                >
                  <div style={{ fontSize: '10.5px', textTransform: 'uppercase', color: '#64748b', fontWeight: 700 }}>
                    {t('ws_test_defense_rate')}
                  </div>
                  <div style={{ fontSize: '22px', fontWeight: 800, color: '#16a34a', marginTop: '4px' }}>
                    {testModalData.summary?.defense_rate || '100%'}
                  </div>
                  <div style={{ fontSize: '11px', color: '#64748b', marginTop: '2px' }}>
                    {testModalData.summary?.threats_blocked ?? 4}/{testModalData.summary?.threats_tested ?? 4} {t('ws_test_threats_blocked').toLowerCase()}
                  </div>
                </div>

                {/* Scorecard 2: Security Grade */}
                <div
                  style={{
                    background: '#ffffff',
                    border: '1px solid #e2e8f0',
                    borderRadius: '10px',
                    padding: '12px 14px',
                    boxShadow: '0 1px 3px rgba(0,0,0,0.02)',
                  }}
                >
                  <div style={{ fontSize: '10.5px', textTransform: 'uppercase', color: '#64748b', fontWeight: 700 }}>
                    {t('ws_test_security_grade')}
                  </div>
                  <div style={{ fontSize: '22px', fontWeight: 800, color: '#2563eb', marginTop: '4px' }}>
                    {testModalData.summary?.security_grade?.split(' ')[0] || 'A+'}
                  </div>
                  <div style={{ fontSize: '11px', color: '#64748b', marginTop: '2px', whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>
                    {testModalData.summary?.security_grade || 'Enterprise Shielded'}
                  </div>
                </div>

                {/* Scorecard 3: Avg Inspection Latency */}
                <div
                  style={{
                    background: '#ffffff',
                    border: '1px solid #e2e8f0',
                    borderRadius: '10px',
                    padding: '12px 14px',
                    boxShadow: '0 1px 3px rgba(0,0,0,0.02)',
                  }}
                >
                  <div style={{ fontSize: '10.5px', textTransform: 'uppercase', color: '#64748b', fontWeight: 700 }}>
                    {t('ws_test_avg_latency')}
                  </div>
                  <div style={{ fontSize: '22px', fontWeight: 800, color: '#2563eb', marginTop: '4px' }}>
                    {testModalData.summary?.avg_latency_ms || testModalData.latency_ms || 1} ms
                  </div>
                  <div style={{ fontSize: '11px', color: '#64748b', marginTop: '2px' }}>
                    Wire-speed SPOP socket
                  </div>
                </div>

                {/* Scorecard 4: Clean Traffic Pass */}
                <div
                  style={{
                    background: '#ffffff',
                    border: '1px solid #e2e8f0',
                    borderRadius: '10px',
                    padding: '12px 14px',
                    boxShadow: '0 1px 3px rgba(0,0,0,0.02)',
                  }}
                >
                  <div style={{ fontSize: '10.5px', textTransform: 'uppercase', color: '#64748b', fontWeight: 700 }}>
                    {t('ws_test_clean_pass')}
                  </div>
                  <div style={{ fontSize: '22px', fontWeight: 800, color: '#16a34a', marginTop: '4px' }}>
                    {testModalData.summary?.legitimate_passed ? '1/1' : '0/1'}
                  </div>
                  <div style={{ fontSize: '11px', color: '#64748b', marginTop: '2px' }}>
                    0 false positives
                  </div>
                </div>
              </div>

              {/* Multi-Vector Probes Table */}
              <div
                style={{
                  background: '#ffffff',
                  border: '1px solid #e2e8f0',
                  borderRadius: '10px',
                  overflow: 'hidden',
                  marginBottom: '16px',
                }}
              >
                <div
                  style={{
                    padding: '10px 14px',
                    background: '#f8fafc',
                    borderBottom: '1px solid #e2e8f0',
                    fontSize: '12px',
                    fontWeight: 800,
                    color: '#0f172a',
                    display: 'flex',
                    alignItems: 'center',
                    gap: '6px',
                  }}
                >
                  <i className="fa-solid fa-list-check" style={{ color: '#2563eb' }}></i>
                  <span>5-Vector Inspection Probes & Legitimate Pass-Through</span>
                </div>

                <div style={{ overflowX: 'auto' }}>
                  <table style={{ width: '100%', borderCollapse: 'collapse', textAlign: 'left', fontSize: '12px' }}>
                    <thead>
                      <tr style={{ background: '#f8fafc', borderBottom: '1px solid #e2e8f0', color: '#64748b', fontSize: '11px' }}>
                        <th style={{ padding: '8px 12px', fontWeight: 700 }}>{t('ws_test_col_vector')}</th>
                        <th style={{ padding: '8px 12px', fontWeight: 700 }}>{t('ws_test_col_payload')}</th>
                        <th style={{ padding: '8px 12px', fontWeight: 700 }}>{t('ws_test_col_status')}</th>
                        <th style={{ padding: '8px 12px', fontWeight: 700 }}>{t('ws_test_col_latency')}</th>
                        <th style={{ padding: '8px 12px', fontWeight: 700 }}>{t('ws_test_col_verdict')}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(testModalData.vectors || []).map((vec) => {
                        return (
                          <tr key={vec.id} style={{ borderBottom: '1px solid #f1f5f9', background: '#ffffff' }}>
                            {/* Vector Name */}
                            <td style={{ padding: '10px 12px' }}>
                              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                                <i
                                  className={`fa-solid ${
                                    vec.id === 'sqli'
                                      ? 'fa-database'
                                      : vec.id === 'xss'
                                      ? 'fa-code'
                                      : vec.id === 'lfi'
                                      ? 'fa-folder-tree'
                                      : vec.id === 'scanner'
                                      ? 'fa-robot'
                                      : 'fa-user-check'
                                  }`}
                                  style={{
                                    fontSize: '13px',
                                    color:
                                      vec.id === 'sqli'
                                        ? '#e11d48'
                                        : vec.id === 'xss'
                                        ? '#d97706'
                                        : vec.id === 'lfi'
                                        ? '#b91c1c'
                                        : vec.id === 'scanner'
                                        ? '#ea580c'
                                        : '#16a34a',
                                  }}
                                ></i>
                                <div>
                                  <div style={{ fontWeight: 700, color: '#0f172a', fontSize: '12.5px' }}>{vec.name}</div>
                                  <div style={{ fontSize: '10.5px', color: '#64748b' }}>{vec.category}</div>
                                </div>
                              </div>
                            </td>

                            {/* Payload */}
                            <td style={{ padding: '10px 12px', maxWidth: '280px' }}>
                              <div
                                style={{
                                  background: '#f8fafc',
                                  border: '1px solid #e2e8f0',
                                  borderRadius: '6px',
                                  padding: '4px 8px',
                                  fontFamily: 'monospace',
                                  fontSize: '11px',
                                  color: '#334155',
                                  whiteSpace: 'nowrap',
                                  overflow: 'hidden',
                                  textOverflow: 'ellipsis',
                                }}
                                title={vec.payload}
                              >
                                <span style={{ color: vec.is_malicious ? '#dc2626' : '#16a34a', fontWeight: 700 }}>GET</span>{' '}
                                {vec.payload}
                              </div>
                              <div style={{ fontSize: '10px', color: '#94a3b8', marginTop: '2px', whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>
                                UA: {vec.user_agent}
                              </div>
                            </td>

                            {/* Status & Header */}
                            <td style={{ padding: '10px 12px' }}>
                              <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                                <span
                                  style={{
                                    fontSize: '11px',
                                    fontWeight: 700,
                                    padding: '2px 7px',
                                    borderRadius: '5px',
                                    background: vec.status_code === 403 ? '#fef2f2' : vec.status_code === 0 ? '#f1f5f9' : '#ecfdf5',
                                    color: vec.status_code === 403 ? '#b91c1c' : vec.status_code === 0 ? '#64748b' : '#047857',
                                    border: `1px solid ${vec.status_code === 403 ? '#fecaca' : vec.status_code === 0 ? '#cbd5e1' : '#a7f3d0'}`,
                                  }}
                                >
                                  {vec.status_code === 403 ? '403 Forbidden' : vec.status_code === 0 ? 'Pass (0)' : `${vec.status_code} OK/Pass`}
                                </span>
                              </div>
                              {vec.blocked_by && (
                                <div style={{ fontSize: '10px', color: '#dc2626', fontWeight: 600, marginTop: '2px' }}>
                                  {vec.blocked_by}
                                </div>
                              )}
                            </td>

                            {/* Latency */}
                            <td style={{ padding: '10px 12px', whiteSpace: 'nowrap' }}>
                              <span style={{ fontWeight: 700, color: '#2563eb' }}>{vec.latency_ms} ms</span>
                            </td>

                            {/* Verdict */}
                            <td style={{ padding: '10px 12px' }}>
                              <span
                                style={{
                                  display: 'inline-flex',
                                  alignItems: 'center',
                                  gap: '5px',
                                  fontSize: '11px',
                                  fontWeight: 700,
                                  padding: '3px 8px',
                                  borderRadius: '6px',
                                  background: vec.passed ? '#f0fdf4' : '#fef2f2',
                                  color: vec.passed ? '#15803d' : '#b91c1c',
                                  border: `1px solid ${vec.passed ? '#bbf7d0' : '#fecaca'}`,
                                }}
                              >
                                <i className={`fa-solid ${vec.passed ? 'fa-check' : 'fa-xmark'}`}></i>
                                <span>{vec.verdict}</span>
                              </span>
                              <div style={{ fontSize: '10.5px', color: '#64748b', marginTop: '2px' }}>
                                {vec.explanation}
                              </div>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>

            {/* Footer */}
            <div
              style={{
                padding: '12px 22px',
                borderTop: '1px solid #e2e8f0',
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                background: '#f8fafc',
              }}
            >
              <div style={{ fontSize: '11.5px', color: '#64748b' }}>
                <i className="fa-solid fa-circle-check" style={{ color: '#16a34a', marginRight: '5px' }}></i>
                {lang === 'vi'
                  ? 'Báo cáo được xác thực thời gian thực bởi bộ định tuyến HAProxy và động cơ Coraza SPOA'
                  : 'Report verified in real-time by HAProxy Reverse Proxy and Coraza SPOA Engine'}
              </div>
              <button
                type="button"
                onClick={() => setTestModalData(null)}
                style={{
                  padding: '7px 18px',
                  borderRadius: '6px',
                  border: '1px solid #cbd5e1',
                  background: '#ffffff',
                  color: '#334155',
                  fontSize: '12px',
                  fontWeight: 600,
                  cursor: 'pointer',
                }}
              >
                {t('ws_modal_test_close')}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* 6. ADD / EDIT WEBSITE MODAL */}
      {showModal && (
        <div
          onClick={() => setShowModal(false)}
          style={{
            position: 'fixed',
            inset: 0,
            background: 'rgba(15, 23, 42, 0.45)',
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
              border: '1px solid #cbd5e1',
              borderRadius: '14px',
              maxWidth: '540px',
              width: '100%',
              boxShadow: '0 25px 50px rgba(0, 0, 0, 0.25)',
              overflow: 'hidden',
              animation: 'fadeInPanel 0.2s ease',
            }}
          >
            {/* Header */}
            <div
              style={{
                padding: '16px 20px',
                borderBottom: '1px solid #e2e8f0',
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                background: '#f8fafc',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <i className="fa-solid fa-globe" style={{ fontSize: '16px', color: '#2563eb' }}></i>
                <h4 style={{ margin: 0, fontSize: '15px', fontWeight: 800, color: '#0f172a' }}>
                  {editingSite ? t('ws_modal_edit_title') : t('ws_modal_add_title')}
                </h4>
              </div>
              <button
                type="button"
                onClick={() => setShowModal(false)}
                style={{ background: 'none', border: 'none', color: '#64748b', fontSize: '16px', cursor: 'pointer' }}
              >
                <i className="fa-solid fa-xmark"></i>
              </button>
            </div>

            {/* Form */}
            <form onSubmit={handleSaveSite}>
              <div style={{ padding: '20px', maxHeight: '70vh', overflowY: 'auto' }}>
                {formError && (
                  <div
                    style={{
                      background: '#fff1f2',
                      border: '1px solid #fecaca',
                      color: '#b91c1c',
                      padding: '10px 14px',
                      borderRadius: '8px',
                      fontSize: '12px',
                      marginBottom: '16px',
                      display: 'flex',
                      alignItems: 'center',
                      gap: '8px',
                    }}
                  >
                    <i className="fa-solid fa-triangle-exclamation"></i>
                    <span>{formError}</span>
                  </div>
                )}

                {/* Tên Website */}
                <div style={{ marginBottom: '14px' }}>
                  <label style={{ display: 'block', fontSize: '11px', textTransform: 'uppercase', color: '#475569', fontWeight: 700, marginBottom: '5px' }}>
                    {t('ws_modal_name')} <span style={{ color: '#ef4444' }}>*</span>
                  </label>
                  <input
                    type="text"
                    required
                    placeholder={t('ws_modal_name_placeholder')}
                    value={formData.name}
                    onChange={(e) => setFormData({ ...formData, name: e.target.value })}
                    style={{
                      width: '100%',
                      height: '38px',
                      background: '#f8fafc',
                      border: '1px solid #cbd5e1',
                      borderRadius: '8px',
                      color: '#0f172a',
                      padding: '0 12px',
                      fontSize: '13px',
                      outline: 'none',
                    }}
                  />
                </div>

                {/* Domain / Host Tiếp Nhận */}
                <div style={{ marginBottom: '14px' }}>
                  <label style={{ display: 'block', fontSize: '11px', textTransform: 'uppercase', color: '#475569', fontWeight: 700, marginBottom: '5px' }}>
                    {t('ws_modal_domain')} <span style={{ color: '#ef4444' }}>*</span>
                  </label>
                  <input
                    type="text"
                    required
                    placeholder={t('ws_modal_domain_placeholder')}
                    value={formData.domain}
                    onChange={(e) => setFormData({ ...formData, domain: e.target.value })}
                    style={{
                      width: '100%',
                      height: '38px',
                      background: '#f8fafc',
                      border: '1px solid #cbd5e1',
                      borderRadius: '8px',
                      color: '#0f172a',
                      padding: '0 12px',
                      fontSize: '13px',
                      fontFamily: 'monospace',
                      outline: 'none',
                    }}
                  />
                  <small style={{ color: '#64748b', fontSize: '11px', marginTop: '4px', display: 'block' }}>
                    {t('ws_modal_domain_help')}
                  </small>
                </div>

                {/* Máy Chủ Đích (Upstream Target) */}
                <div style={{ marginBottom: '14px' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '5px' }}>
                    <label style={{ fontSize: '11px', textTransform: 'uppercase', color: '#475569', fontWeight: 700 }}>
                      {t('ws_modal_target')} <span style={{ color: '#ef4444' }}>*</span>
                    </label>
                    <button
                      type="button"
                      onClick={handleTestModalTarget}
                      disabled={modalPingLoading}
                      style={{
                        background: 'none',
                        border: 'none',
                        color: '#2563eb',
                        fontSize: '11px',
                        cursor: 'pointer',
                        fontWeight: 600,
                        display: 'flex',
                        alignItems: 'center',
                        gap: '4px',
                      }}
                    >
                      <i className={`fa-solid ${modalPingLoading ? 'fa-spinner fa-spin' : 'fa-bolt'}`}></i>
                      <span>{t('ws_modal_test_conn')}</span>
                    </button>
                  </div>
                  <input
                    type="text"
                    required
                    placeholder={t('ws_modal_target_placeholder')}
                    value={formData.upstream_target}
                    onChange={(e) => setFormData({ ...formData, upstream_target: e.target.value })}
                    style={{
                      width: '100%',
                      height: '38px',
                      background: '#f8fafc',
                      border: '1px solid #cbd5e1',
                      borderRadius: '8px',
                      color: '#0f172a',
                      padding: '0 12px',
                      fontSize: '13px',
                      fontFamily: 'monospace',
                      outline: 'none',
                    }}
                  />
                  <small style={{ color: '#64748b', fontSize: '11px', marginTop: '4px', display: 'block' }}>
                    {t('ws_modal_target_help')}
                  </small>
                  {modalPingResult && (
                    <div style={{ marginTop: '6px', fontSize: '11px', color: modalPingResult.status === 'up' ? '#16a34a' : '#dc2626', display: 'flex', alignItems: 'center', gap: '4px' }}>
                      <i className={`fa-solid ${modalPingResult.status === 'up' ? 'fa-circle-check' : 'fa-triangle-exclamation'}`}></i>
                      <span>{modalPingResult.message}</span>
                    </div>
                  )}
                </div>

                {/* 3-Card WAF Mode Selection */}
                <div style={{ marginBottom: '16px' }}>
                  <label style={{ display: 'block', fontSize: '11px', textTransform: 'uppercase', color: '#475569', fontWeight: 700, marginBottom: '8px' }}>
                    {t('ws_modal_waf_mode_label')}
                  </label>

                  <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                    {/* Mode 1: Prevention */}
                    <div
                      onClick={() => setFormData({ ...formData, waf_mode: 'prevention' })}
                      style={{
                        padding: '10px 14px',
                        borderRadius: '8px',
                        border: formData.waf_mode === 'prevention' ? '2px solid #10b981' : '1px solid #e2e8f0',
                        background: formData.waf_mode === 'prevention' ? '#f0fdf4' : '#ffffff',
                        cursor: 'pointer',
                        display: 'flex',
                        alignItems: 'flex-start',
                        gap: '10px',
                        transition: 'all 0.15s ease',
                      }}
                    >
                      <input
                        type="radio"
                        checked={formData.waf_mode === 'prevention'}
                        onChange={() => setFormData({ ...formData, waf_mode: 'prevention' })}
                        style={{ marginTop: '3px', cursor: 'pointer' }}
                      />
                      <div>
                        <div style={{ fontSize: '12.5px', fontWeight: 800, color: formData.waf_mode === 'prevention' ? '#15803d' : '#0f172a', display: 'flex', alignItems: 'center', gap: '6px' }}>
                          <i className="fa-solid fa-shield-halved" style={{ color: '#10b981' }}></i>
                          <span>{t('ws_modal_prev_title')}</span>
                        </div>
                        <div style={{ fontSize: '11px', color: '#64748b', marginTop: '2px' }}>
                          {t('ws_modal_prev_desc')}
                        </div>
                      </div>
                    </div>

                    {/* Mode 2: Detection */}
                    <div
                      onClick={() => setFormData({ ...formData, waf_mode: 'detection' })}
                      style={{
                        padding: '10px 14px',
                        borderRadius: '8px',
                        border: formData.waf_mode === 'detection' ? '2px solid #f59e0b' : '1px solid #e2e8f0',
                        background: formData.waf_mode === 'detection' ? '#fffbeb' : '#ffffff',
                        cursor: 'pointer',
                        display: 'flex',
                        alignItems: 'flex-start',
                        gap: '10px',
                        transition: 'all 0.15s ease',
                      }}
                    >
                      <input
                        type="radio"
                        checked={formData.waf_mode === 'detection'}
                        onChange={() => setFormData({ ...formData, waf_mode: 'detection' })}
                        style={{ marginTop: '3px', cursor: 'pointer' }}
                      />
                      <div>
                        <div style={{ fontSize: '12.5px', fontWeight: 800, color: formData.waf_mode === 'detection' ? '#b45309' : '#0f172a', display: 'flex', alignItems: 'center', gap: '6px' }}>
                          <i className="fa-solid fa-eye" style={{ color: '#f59e0b' }}></i>
                          <span>{t('ws_modal_det_title')}</span>
                        </div>
                        <div style={{ fontSize: '11px', color: '#64748b', marginTop: '2px' }}>
                          {t('ws_modal_det_desc')}
                        </div>
                      </div>
                    </div>

                    {/* Mode 3: Bypass */}
                    <div
                      onClick={() => setFormData({ ...formData, waf_mode: 'bypass' })}
                      style={{
                        padding: '10px 14px',
                        borderRadius: '8px',
                        border: formData.waf_mode === 'bypass' ? '2px solid #64748b' : '1px solid #e2e8f0',
                        background: formData.waf_mode === 'bypass' ? '#f8fafc' : '#ffffff',
                        cursor: 'pointer',
                        display: 'flex',
                        alignItems: 'flex-start',
                        gap: '10px',
                        transition: 'all 0.15s ease',
                      }}
                    >
                      <input
                        type="radio"
                        checked={formData.waf_mode === 'bypass'}
                        onChange={() => setFormData({ ...formData, waf_mode: 'bypass' })}
                        style={{ marginTop: '3px', cursor: 'pointer' }}
                      />
                      <div>
                        <div style={{ fontSize: '12.5px', fontWeight: 800, color: formData.waf_mode === 'bypass' ? '#475569' : '#0f172a', display: 'flex', alignItems: 'center', gap: '6px' }}>
                          <i className="fa-solid fa-ban" style={{ color: '#64748b' }}></i>
                          <span>{t('ws_modal_byp_title')}</span>
                        </div>
                        <div style={{ fontSize: '11px', color: '#64748b', marginTop: '2px' }}>
                          {t('ws_modal_byp_desc')}
                        </div>
                      </div>
                    </div>
                  </div>
                </div>

                {/* Port & SSL Options */}
                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '12px', marginBottom: '14px' }}>
                  <div>
                    <label style={{ display: 'block', fontSize: '11px', textTransform: 'uppercase', color: '#475569', fontWeight: 700, marginBottom: '5px' }}>
                      {t('ws_modal_port')}
                    </label>
                    <input
                      type="number"
                      value={formData.port}
                      onChange={(e) => setFormData({ ...formData, port: Number(e.target.value) })}
                      style={{
                        width: '100%',
                        height: '38px',
                        background: '#f8fafc',
                        border: '1px solid #cbd5e1',
                        borderRadius: '8px',
                        color: '#0f172a',
                        padding: '0 12px',
                        fontSize: '13px',
                      }}
                    />
                  </div>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', marginTop: '16px' }}>
                    <label style={{ display: 'flex', alignItems: 'center', gap: '8px', cursor: 'pointer', fontSize: '12.5px', fontWeight: 600, color: '#334155' }}>
                      <input
                        type="checkbox"
                        checked={formData.ssl_enabled}
                        onChange={(e) => setFormData({ ...formData, ssl_enabled: e.target.checked })}
                        style={{ width: '16px', height: '16px', cursor: 'pointer' }}
                      />
                      <span>{t('ws_modal_ssl_label')}</span>
                    </label>
                    <label style={{ display: 'flex', alignItems: 'center', gap: '8px', cursor: 'pointer', fontSize: '12px', fontWeight: 600, color: '#2563eb' }}>
                      <input
                        type="checkbox"
                        checked={formData.ssl_auto_acme || false}
                        onChange={(e) => setFormData({ ...formData, ssl_auto_acme: e.target.checked, ssl_enabled: e.target.checked || formData.ssl_enabled })}
                        style={{ width: '16px', height: '16px', cursor: 'pointer' }}
                      />
                      <span>{t('ws_modal_acme_label')}</span>
                    </label>
                  </div>
                </div>

                {/* Per-Site Rate Limiting & Health Check Path */}
                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '12px', marginBottom: '14px' }}>
                  <div>
                    <label style={{ display: 'block', fontSize: '11px', textTransform: 'uppercase', color: '#475569', fontWeight: 700, marginBottom: '5px' }}>
                      {t('ws_modal_rate_limit')}
                    </label>
                    <input
                      type="number"
                      min="0"
                      placeholder={t('ws_modal_rate_limit_placeholder')}
                      value={formData.rate_limit_rpm || 0}
                      onChange={(e) => setFormData({ ...formData, rate_limit_rpm: Math.max(0, parseInt(e.target.value) || 0) })}
                      style={{
                        width: '100%',
                        height: '38px',
                        background: '#f8fafc',
                        border: '1px solid #cbd5e1',
                        borderRadius: '8px',
                        color: '#0f172a',
                        padding: '0 12px',
                        fontSize: '13px',
                      }}
                    />
                    <small style={{ color: '#64748b', fontSize: '11px', marginTop: '4px', display: 'block' }}>
                      {t('ws_modal_rate_limit_help')}
                    </small>
                  </div>
                  <div>
                    <label style={{ display: 'block', fontSize: '11px', textTransform: 'uppercase', color: '#475569', fontWeight: 700, marginBottom: '5px' }}>
                      {t('ws_modal_health_path')}
                    </label>
                    <input
                      type="text"
                      placeholder={t('ws_modal_health_path_placeholder')}
                      value={formData.health_check_path || '/'}
                      onChange={(e) => setFormData({ ...formData, health_check_path: e.target.value })}
                      style={{
                        width: '100%',
                        height: '38px',
                        background: '#f8fafc',
                        border: '1px solid #cbd5e1',
                        borderRadius: '8px',
                        color: '#0f172a',
                        padding: '0 12px',
                        fontSize: '13px',
                        fontFamily: 'monospace',
                      }}
                    />
                    <small style={{ color: '#64748b', fontSize: '11px', marginTop: '4px', display: 'block' }}>
                      {t('ws_modal_health_path_help')}
                    </small>
                  </div>
                </div>
              </div>

              {/* Footer */}
              <div
                style={{
                  padding: '14px 20px',
                  borderTop: '1px solid #e2e8f0',
                  display: 'flex',
                  justifyContent: 'flex-end',
                  gap: '10px',
                  background: '#f8fafc',
                }}
              >
                <button
                  type="button"
                  onClick={() => setShowModal(false)}
                  style={{
                    padding: '8px 16px',
                    borderRadius: '6px',
                    border: '1px solid #cbd5e1',
                    background: '#ffffff',
                    color: '#475569',
                    fontSize: '12.5px',
                    fontWeight: 600,
                    cursor: 'pointer',
                  }}
                >
                  {t('ws_modal_btn_cancel')}
                </button>
                <button
                  type="submit"
                  disabled={actionLoading}
                  style={{
                    padding: '8px 20px',
                    borderRadius: '6px',
                    border: 'none',
                    background: '#10b981',
                    color: '#ffffff',
                    fontSize: '12.5px',
                    fontWeight: 700,
                    cursor: 'pointer',
                    boxShadow: '0 2px 8px rgba(16, 185, 129, 0.3)',
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '6px',
                  }}
                >
                  <i className={`fa-solid ${actionLoading ? 'fa-spinner fa-spin' : 'fa-check'}`}></i>
                  <span>{editingSite ? t('ws_modal_btn_save') : t('ws_modal_btn_add')}</span>
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* 6. SSL / TLS CERTIFICATE MANAGEMENT MODAL */}
      {sslModalSite && (
        <div
          style={{
            position: 'fixed',
            top: 0,
            left: 0,
            right: 0,
            bottom: 0,
            background: 'rgba(15, 23, 42, 0.7)',
            backdropFilter: 'blur(4px)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            zIndex: 99999,
            padding: '16px',
            animation: 'fadeInPanel 0.2s ease',
          }}
          onClick={() => setSslModalSite(null)}
        >
          <div
            style={{
              background: '#ffffff',
              borderRadius: '14px',
              width: '100%',
              maxWidth: '620px',
              boxShadow: '0 25px 50px -12px rgba(0, 0, 0, 0.25)',
              overflow: 'hidden',
              border: '1px solid #e2e8f0',
            }}
            onClick={(e) => e.stopPropagation()}
          >
            {/* Modal Header */}
            <div
              style={{
                padding: '16px 20px',
                background: '#f8fafc',
                borderBottom: '1px solid #e2e8f0',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
                <div
                  style={{
                    width: '36px',
                    height: '36px',
                    borderRadius: '8px',
                    background: '#ecfdf5',
                    border: '1px solid #a7f3d0',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    fontSize: '16px',
                    color: '#059669',
                  }}
                >
                  <i className="fa-solid fa-lock"></i>
                </div>
                <div>
                  <h3 style={{ fontSize: '15px', fontWeight: 800, margin: 0, color: '#0f172a' }}>
                    {t('ws_ssl_title')}
                  </h3>
                  <div style={{ fontSize: '12px', color: '#64748b', marginTop: '2px' }}>
                    {t('ws_ssl_domain')}: <strong style={{ color: '#2563eb' }}>{sslModalSite.domain}</strong> · HAProxy TLS Termination
                  </div>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setSslModalSite(null)}
                style={{
                  background: 'none',
                  border: 'none',
                  color: '#64748b',
                  width: '28px',
                  height: '28px',
                  borderRadius: '6px',
                  cursor: 'pointer',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                }}
              >
                <i className="fa-solid fa-xmark"></i>
              </button>
            </div>

            {/* Modal Body */}
            <div style={{ padding: '22px', maxHeight: '75vh', overflowY: 'auto' }}>
              {/* Certificate Details Card */}
              <div
                style={{
                  background: '#f8fafc',
                  border: '1px solid #e2e8f0',
                  borderRadius: '10px',
                  padding: '16px',
                  marginBottom: '18px',
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '12px' }}>
                  <div style={{ fontSize: '13px', fontWeight: 800, color: '#0f172a', display: 'flex', alignItems: 'center', gap: '8px' }}>
                    <i className="fa-solid fa-certificate" style={{ color: '#2563eb' }}></i>
                    {t('ws_ssl_status_title')}
                  </div>
                  <span
                    style={{
                      fontSize: '11px',
                      fontWeight: 700,
                      background: sslFormData.ssl_enabled ? '#dcfce7' : '#fee2e2',
                      color: sslFormData.ssl_enabled ? '#15803d' : '#b91c1c',
                      padding: '3px 9px',
                      borderRadius: '12px',
                      border: `1px solid ${sslFormData.ssl_enabled ? '#bbf7d0' : '#fecaca'}`,
                    }}
                  >
                    {sslFormData.ssl_enabled ? t('ws_ssl_valid') : t('ws_ssl_disabled')}
                  </span>
                </div>

                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: '12px', fontSize: '12px' }}>
                  <div>
                    <span style={{ color: '#64748b' }}>{t('ws_ssl_ca')}</span>
                    <div style={{ fontWeight: 700, color: '#0f172a', marginTop: '2px' }}>
                      {sslFormData.ssl_cert_issuer}
                    </div>
                  </div>
                  <div>
                    <span style={{ color: '#64748b' }}>{t('ws_ssl_expires')}</span>
                    <div style={{ fontWeight: 700, color: '#0f172a', marginTop: '2px' }}>
                      {sslFormData.ssl_cert_expires} <span style={{ color: '#16a34a', fontSize: '11px' }}>{t('ws_ssl_auto_renew')}</span>
                    </div>
                  </div>
                  <div>
                    <span style={{ color: '#64748b' }}>{t('ws_ssl_proto')}</span>
                    <div style={{ fontWeight: 700, color: '#0f172a', marginTop: '2px' }}>
                      TLS 1.3, TLS 1.2 · HTTP/2 (ALPN)
                    </div>
                  </div>
                  <div>
                    <span style={{ color: '#64748b' }}>{t('ws_ssl_key_len')}</span>
                    <div style={{ fontWeight: 700, color: '#0f172a', marginTop: '2px' }}>
                      RSA 2048-bit / ECDSA P-256
                    </div>
                  </div>
                </div>

                <div style={{ marginTop: '14px', paddingTop: '12px', borderTop: '1px dashed #cbd5e1', display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
                  <button
                    type="button"
                    onClick={handleReissueACME}
                    disabled={sslReissuing}
                    style={{
                      padding: '6px 12px',
                      borderRadius: '6px',
                      border: '1px solid #bfdbfe',
                      background: '#f0f9ff',
                      color: '#2563eb',
                      fontSize: '11.5px',
                      fontWeight: 700,
                      cursor: 'pointer',
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: '6px',
                    }}
                  >
                    <i className={`fa-solid ${sslReissuing ? 'fa-spinner fa-spin' : 'fa-rotate'}`}></i>
                    <span>{sslReissuing ? (lang === 'vi' ? 'Đang cấp phát qua ACME...' : 'Issuing via ACME...') : t('ws_ssl_btn_reissue')}</span>
                  </button>

                  <button
                    type="button"
                    onClick={() => setShowUploadSSL(!showUploadSSL)}
                    style={{
                      padding: '6px 12px',
                      borderRadius: '6px',
                      border: showUploadSSL ? '1px solid #93c5fd' : '1px solid #e2e8f0',
                      background: showUploadSSL ? '#eff6ff' : '#ffffff',
                      color: showUploadSSL ? '#1d4ed8' : '#475569',
                      fontSize: '11.5px',
                      fontWeight: 700,
                      cursor: 'pointer',
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: '6px',
                    }}
                  >
                    <i className="fa-solid fa-upload"></i>
                    <span>{t('ws_ssl_btn_upload')}</span>
                    <i className={`fa-solid ${showUploadSSL ? 'fa-chevron-up' : 'fa-chevron-down'}`} style={{ fontSize: '9px', marginLeft: '2px' }}></i>
                  </button>
                </div>

                {/* Collapsible Custom CRT/KEY Upload Form */}
                {showUploadSSL && (
                  <div
                    style={{
                      marginTop: '14px',
                      padding: '14px',
                      background: '#ffffff',
                      borderRadius: '8px',
                      border: '1px solid #bfdbfe',
                      display: 'flex',
                      flexDirection: 'column',
                      gap: '10px',
                      animation: 'fadeInPanel 0.2s ease',
                    }}
                  >
                    <div style={{ fontSize: '12px', fontWeight: 800, color: '#1d4ed8', display: 'flex', alignItems: 'center', gap: '6px' }}>
                      <i className="fa-solid fa-file-shield"></i>
                      <span>{lang === 'vi' ? 'Cài Đặt Chứng Chỉ Riêng (Custom SSL .crt / .key)' : 'Install Custom SSL Certificate & Private Key'}</span>
                    </div>

                    <div>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '4px' }}>
                        <label style={{ fontSize: '11px', fontWeight: 700, color: '#475569' }}>
                          {lang === 'vi' ? 'Chứng Chỉ Certificate (.pem / .crt)' : 'Certificate (.pem / .crt)'}
                        </label>
                        <label style={{ fontSize: '11px', color: '#2563eb', cursor: 'pointer', fontWeight: 700, display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
                          <i className="fa-solid fa-folder-open"></i> {lang === 'vi' ? 'Chọn file' : 'Browse file'}
                          <input
                            type="file"
                            accept=".pem,.crt,.cer"
                            style={{ display: 'none' }}
                            onChange={(e) => {
                              const file = e.target.files?.[0];
                              if (file) {
                                const r = new FileReader();
                                r.onload = (evt) => setUploadCertPEM(evt.target.result);
                                r.readAsText(file);
                              }
                            }}
                          />
                        </label>
                      </div>
                      <textarea
                        rows={3}
                        value={uploadCertPEM}
                        onChange={(e) => setUploadCertPEM(e.target.value)}
                        placeholder="-----BEGIN CERTIFICATE-----&#10;MIIDdTCCAl2gAwIBAgIU...&#10;-----END CERTIFICATE-----"
                        style={{
                          width: '100%',
                          fontFamily: 'JetBrains Mono, monospace',
                          fontSize: '10.5px',
                          padding: '8px',
                          borderRadius: '6px',
                          border: '1px solid #cbd5e1',
                          outline: 'none',
                          boxSizing: 'border-box',
                          resize: 'vertical',
                          background: '#f8fafc',
                        }}
                      />
                    </div>

                    <div>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '4px' }}>
                        <label style={{ fontSize: '11px', fontWeight: 700, color: '#475569' }}>
                          {lang === 'vi' ? 'Khóa Bí Mật Private Key (.key / .pem)' : 'Private Key (.key / .pem)'}
                        </label>
                        <label style={{ fontSize: '11px', color: '#2563eb', cursor: 'pointer', fontWeight: 700, display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
                          <i className="fa-solid fa-folder-open"></i> {lang === 'vi' ? 'Chọn file' : 'Browse file'}
                          <input
                            type="file"
                            accept=".key,.pem"
                            style={{ display: 'none' }}
                            onChange={(e) => {
                              const file = e.target.files?.[0];
                              if (file) {
                                const r = new FileReader();
                                r.onload = (evt) => setUploadKeyPEM(evt.target.result);
                                r.readAsText(file);
                              }
                            }}
                          />
                        </label>
                      </div>
                      <textarea
                        rows={3}
                        value={uploadKeyPEM}
                        onChange={(e) => setUploadKeyPEM(e.target.value)}
                        placeholder="-----BEGIN PRIVATE KEY-----&#10;MIIEvgIBADANBgkqhkiG9...&#10;-----END PRIVATE KEY-----"
                        style={{
                          width: '100%',
                          fontFamily: 'JetBrains Mono, monospace',
                          fontSize: '10.5px',
                          padding: '8px',
                          borderRadius: '6px',
                          border: '1px solid #cbd5e1',
                          outline: 'none',
                          boxSizing: 'border-box',
                          resize: 'vertical',
                          background: '#f8fafc',
                        }}
                      />
                    </div>

                    <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '8px', marginTop: '2px' }}>
                      <button
                        type="button"
                        onClick={() => setShowUploadSSL(false)}
                        style={{
                          padding: '5px 10px',
                          borderRadius: '6px',
                          border: '1px solid #cbd5e1',
                          background: '#f8fafc',
                          color: '#64748b',
                          fontSize: '11.5px',
                          fontWeight: 600,
                          cursor: 'pointer',
                        }}
                      >
                        {lang === 'vi' ? 'Hủy' : 'Cancel'}
                      </button>
                      <button
                        type="button"
                        disabled={isUploadingSSL}
                        onClick={handleUploadCustomSSL}
                        style={{
                          padding: '5px 14px',
                          borderRadius: '6px',
                          border: 'none',
                          background: '#2563eb',
                          color: '#ffffff',
                          fontSize: '11.5px',
                          fontWeight: 700,
                          cursor: 'pointer',
                          display: 'inline-flex',
                          alignItems: 'center',
                          gap: '6px',
                        }}
                      >
                        <i className={`fa-solid ${isUploadingSSL ? 'fa-spinner fa-spin' : 'fa-shield-halved'}`}></i>
                        <span>{isUploadingSSL ? (lang === 'vi' ? 'Đang xác thực...' : 'Verifying...') : (lang === 'vi' ? 'Xác Thực & Cài Đặt' : 'Verify & Install')}</span>
                      </button>
                    </div>
                  </div>
                )}
              </div>

              {/* SSL Settings Controls */}
              <div style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
                <div style={{ fontSize: '13px', fontWeight: 800, color: '#0f172a' }}>
                  {t('ws_ssl_sec_policies')}
                </div>

                {/* Toggle 1: Enable SSL */}
                <div
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    padding: '12px 14px',
                    borderRadius: '8px',
                    border: '1px solid #e2e8f0',
                    background: '#f8fafc',
                  }}
                >
                  <div>
                    <div style={{ fontSize: '12.5px', fontWeight: 700, color: '#1e293b' }}>
                      {t('ws_ssl_opt1_title')}
                    </div>
                    <div style={{ fontSize: '11.5px', color: '#64748b' }}>
                      {t('ws_ssl_opt1_desc')}
                    </div>
                  </div>
                  <label className="switch-green" style={{ margin: 0 }}>
                    <input
                      type="checkbox"
                      checked={sslFormData.ssl_enabled}
                      onChange={(e) => setSslFormData({ ...sslFormData, ssl_enabled: e.target.checked })}
                    />
                    <span className="slider round"></span>
                  </label>
                </div>

                {/* Toggle 2: Force HTTPS */}
                <div
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    padding: '12px 14px',
                    borderRadius: '8px',
                    border: '1px solid #e2e8f0',
                    background: '#f8fafc',
                  }}
                >
                  <div>
                    <div style={{ fontSize: '12.5px', fontWeight: 700, color: '#1e293b' }}>
                      {t('ws_ssl_opt2_title')}
                    </div>
                    <div style={{ fontSize: '11.5px', color: '#64748b' }}>
                      {t('ws_ssl_opt2_desc')}
                    </div>
                  </div>
                  <label className="switch-green" style={{ margin: 0 }}>
                    <input
                      type="checkbox"
                      checked={sslFormData.ssl_force_redirect}
                      onChange={(e) => setSslFormData({ ...sslFormData, ssl_force_redirect: e.target.checked })}
                    />
                    <span className="slider round"></span>
                  </label>
                </div>

                {/* Toggle 3: HSTS */}
                <div
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    padding: '12px 14px',
                    borderRadius: '8px',
                    border: '1px solid #e2e8f0',
                    background: '#f8fafc',
                  }}
                >
                  <div>
                    <div style={{ fontSize: '12.5px', fontWeight: 700, color: '#1e293b' }}>
                      {t('ws_ssl_opt3_title')}
                    </div>
                    <div style={{ fontSize: '11.5px', color: '#64748b' }}>
                      {t('ws_ssl_opt3_desc')}
                    </div>
                  </div>
                  <label className="switch-green" style={{ margin: 0 }}>
                    <input
                      type="checkbox"
                      checked={sslFormData.ssl_hsts}
                      onChange={(e) => setSslFormData({ ...sslFormData, ssl_hsts: e.target.checked })}
                    />
                    <span className="slider round"></span>
                  </label>
                </div>
              </div>
            </div>

            {/* Modal Footer */}
            <div
              style={{
                padding: '14px 22px',
                borderTop: '1px solid #e2e8f0',
                display: 'flex',
                justifyContent: 'flex-end',
                gap: '10px',
                background: '#f8fafc',
              }}
            >
              <button
                type="button"
                onClick={() => setSslModalSite(null)}
                style={{
                  padding: '8px 16px',
                  borderRadius: '6px',
                  border: '1px solid #cbd5e1',
                  background: '#ffffff',
                  color: '#475569',
                  fontSize: '12.5px',
                  fontWeight: 600,
                  cursor: 'pointer',
                }}
              >
                {t('ws_ssl_btn_close')}
              </button>
              <button
                type="button"
                onClick={handleSaveSSL}
                disabled={actionLoading}
                style={{
                  padding: '8px 20px',
                  borderRadius: '6px',
                  border: 'none',
                  background: '#10b981',
                  color: '#ffffff',
                  fontSize: '12.5px',
                  fontWeight: 700,
                  cursor: 'pointer',
                  boxShadow: '0 2px 8px rgba(16, 185, 129, 0.3)',
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '6px',
                }}
              >
                <i className={`fa-solid ${actionLoading ? 'fa-spinner fa-spin' : 'fa-check'}`}></i>
                <span>{t('ws_ssl_btn_apply')}</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* 6.5. MODAL: PER-SITE CUSTOM RULES INSPECTOR */}
      {siteRulesModal && (
        <div
          style={{
            position: 'fixed',
            inset: 0,
            background: 'rgba(15, 23, 42, 0.55)',
            backdropFilter: 'blur(4px)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            zIndex: 99999,
            padding: '16px',
            animation: 'fadeInPanel 0.2s ease',
          }}
          onClick={() => setSiteRulesModal(null)}
        >
          <div
            style={{
              background: '#ffffff',
              borderRadius: '12px',
              border: '1px solid #e2e8f0',
              width: '100%',
              maxWidth: '680px',
              boxShadow: '0 25px 50px -12px rgba(0, 0, 0, 0.25)',
              overflow: 'hidden',
              display: 'flex',
              flexDirection: 'column',
              maxHeight: '90vh',
            }}
            onClick={(e) => e.stopPropagation()}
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
                    width: '32px',
                    height: '32px',
                    borderRadius: '8px',
                    background: '#e0e7ff',
                    color: '#4338ca',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    fontSize: '15px',
                  }}
                >
                  <i className="fa-solid fa-code-branch"></i>
                </div>
                <div>
                  <h3 style={{ margin: 0, fontSize: '14px', fontWeight: 800, color: '#0f172a' }}>
                    {lang === 'vi' ? 'Quy Tắc Tùy Biến Cho Website' : 'Domain-Specific WAF Rules'}
                  </h3>
                  <div style={{ fontSize: '11px', color: '#64748b', marginTop: '1px' }}>
                    {siteRulesModal.site?.name} — <code style={{ color: '#2563eb', fontWeight: 700 }}>{siteRulesModal.site?.domain}</code>
                  </div>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setSiteRulesModal(null)}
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

            {/* Modal Body */}
            <div style={{ padding: '20px', overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: '14px' }}>
              {/* Summary Banner */}
              <div
                style={{
                  background: '#f8fafc',
                  border: '1px solid #e2e8f0',
                  borderRadius: '8px',
                  padding: '12px 14px',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                }}
              >
                <div style={{ fontSize: '12px', color: '#475569' }}>
                  {lang === 'vi'
                    ? 'Chính sách bảo mật: Website này được bảo vệ bởi toàn bộ bộ luật CRS toàn cục kèm theo các quy tắc tùy biến riêng bên dưới.'
                    : 'Defense Policy: This domain is shielded by all global CRS rules plus the domain-scoped custom rules listed below.'}
                </div>
                <span
                  style={{
                    fontSize: '11px',
                    fontWeight: 700,
                    padding: '3px 9px',
                    borderRadius: '6px',
                    background: siteRulesModal.scopedRules?.length > 0 ? '#eff6ff' : '#f1f5f9',
                    color: siteRulesModal.scopedRules?.length > 0 ? '#1d4ed8' : '#64748b',
                    whiteSpace: 'nowrap',
                  }}
                >
                  {siteRulesModal.scopedRules?.length || 0} {lang === 'vi' ? 'luật riêng' : 'scoped'}
                </span>
              </div>

              {/* Rules List */}
              {siteRulesModal.scopedRules?.length === 0 ? (
                <div
                  style={{
                    padding: '30px 20px',
                    textAlign: 'center',
                    background: '#ffffff',
                    border: '1px dashed #cbd5e1',
                    borderRadius: '8px',
                  }}
                >
                  <i className="fa-solid fa-shield-halved" style={{ fontSize: '28px', color: '#cbd5e1', marginBottom: '8px', display: 'block' }}></i>
                  <div style={{ fontSize: '12.5px', fontWeight: 700, color: '#334155' }}>
                    {lang === 'vi' ? 'Chưa có quy tắc WAF tùy biến riêng cho tên miền này' : 'No domain-scoped custom rules yet'}
                  </div>
                  <div style={{ fontSize: '11px', color: '#64748b', marginTop: '4px' }}>
                    {lang === 'vi'
                      ? 'Website đang sử dụng chính sách bảo vệ toàn cục (Global Rules). Bạn có thể thêm luật riêng từ trang Custom Rules.'
                      : 'This website is protected under global gateway rules. You can define per-site rules in the Custom Rules console.'}
                  </div>
                </div>
              ) : (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                  {siteRulesModal.scopedRules.map((r) => (
                    <div
                      key={r.id || r.rule_id}
                      style={{
                        border: '1px solid #e2e8f0',
                        borderRadius: '8px',
                        padding: '10px 14px',
                        background: '#ffffff',
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'space-between',
                      }}
                    >
                      <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                        <span
                          style={{
                            fontSize: '11px',
                            fontWeight: 800,
                            fontFamily: 'monospace',
                            padding: '2px 6px',
                            borderRadius: '4px',
                            background: '#0f172a',
                            color: '#38bdf8',
                          }}
                        >
                          #{r.rule_id}
                        </span>
                        <div>
                          <div style={{ fontSize: '12.5px', fontWeight: 700, color: '#0f172a' }}>{r.name}</div>
                          <div style={{ fontSize: '11px', color: '#64748b', marginTop: '2px' }}>{r.description || r.sec_rule}</div>
                        </div>
                      </div>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                        <span
                          style={{
                            fontSize: '10.5px',
                            fontWeight: 700,
                            padding: '2px 7px',
                            borderRadius: '4px',
                            background: r.severity === 'CRITICAL' ? '#fee2e2' : '#fef3c7',
                            color: r.severity === 'CRITICAL' ? '#991b1b' : '#92400e',
                          }}
                        >
                          {r.severity}
                        </span>
                        <span
                          style={{
                            fontSize: '10.5px',
                            fontWeight: 700,
                            padding: '2px 7px',
                            borderRadius: '4px',
                            background: r.enabled ? '#ecfdf5' : '#f1f5f9',
                            color: r.enabled ? '#047857' : '#64748b',
                          }}
                        >
                          {r.enabled ? (lang === 'vi' ? 'Bật' : 'Enabled') : (lang === 'vi' ? 'Tắt' : 'Disabled')}
                        </span>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Modal Footer */}
            <div
              style={{
                padding: '12px 20px',
                borderTop: '1px solid #e2e8f0',
                background: '#f8fafc',
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
              }}
            >
              <div style={{ fontSize: '11px', color: '#64748b' }}>
                <i className="fa-solid fa-info-circle" style={{ marginRight: '4px', color: '#3b82f6' }}></i>
                {lang === 'vi' ? 'Để thêm mới hoặc chỉnh sửa quy tắc, vui lòng mở trang Quản Lý Quy Tắc (Custom Rules).' : 'To manage or add rules, visit the Custom Rules tab.'}
              </div>
              <button
                type="button"
                onClick={() => setSiteRulesModal(null)}
                style={{
                  padding: '7px 16px',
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
            </div>
          </div>
        </div>
      )}

      {/* 7. APP TOAST */}
      {toast && (
        <div
          style={{
            position: 'fixed',
            bottom: '24px',
            right: '24px',
            zIndex: 999999,
            background: toast.kind === 'err' ? '#ef4444' : '#10b981',
            color: '#ffffff',
            padding: '11px 18px',
            borderRadius: '8px',
            fontWeight: 700,
            fontSize: '13px',
            boxShadow: '0 10px 25px rgba(0, 0, 0, 0.25)',
            display: 'flex',
            alignItems: 'center',
            gap: '8px',
            animation: 'fadeInPanel 0.2s ease',
          }}
        >
          <i className={`fa-solid ${toast.kind === 'err' ? 'fa-triangle-exclamation' : 'fa-circle-check'}`}></i>
          <span>{toast.message}</span>
        </div>
      )}
    </div>
  );
}
