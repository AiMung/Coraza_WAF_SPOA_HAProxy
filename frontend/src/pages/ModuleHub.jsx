import React, { useState, useEffect, useCallback } from 'react';
import { wafApi } from '../api/client';
import { useLanguage } from '../i18n/LanguageContext';
import { useAuth } from '../context/AuthContext';

const SLOT_META = {
  waf_engine: { icon: 'fa-solid fa-shield-virus', color: '#4f46e5', bg: '#eef2ff', border: '#c7d2fe', descVi: 'Nhân kiểm tra L7 qua giao thức nhị phân SPOP v2.0 (Coraza, ModSecurity hoặc Engine AI tự viết).', descEn: 'L7 inspection engine over SPOP v2.0 binary protocol (Coraza, ModSecurity, or custom AI engine).' },
  edge_proxy: { icon: 'fa-solid fa-network-wired', color: '#0284c7', bg: '#e0f2fe', border: '#bae6fd', descVi: 'Tầng Reverse Proxy biên L4/L7 và xuất cấu hình tương thích cho Nginx/OpenResty hoặc Envoy.', descEn: 'L4/L7 edge reverse proxy & dynamic config adapter generator for Nginx/OpenResty or Envoy.' },
  ruleset_pack: { icon: 'fa-solid fa-scroll', color: '#059669', bg: '#ecfdf5', border: '#a7f3d0', descVi: 'Bộ luật phòng thủ áp dụng nóng vào Coraza SPOA qua SIGHUP (CRS PL1, Strict PL2, hoặc Lite Virtual Patch).', descEn: 'Hot-swappable rule pack injected into Coraza SPOA via SIGHUP.' },
  bot_challenge: { icon: 'fa-solid fa-robot', color: '#d97706', bg: '#fffbeb', border: '#fde68a', descVi: 'Nhà cung cấp thử thách trình duyệt chống HTTP Flood / CC và xác thực người dùng thật.', descEn: 'Browser challenge & human verification provider against L7 CC floods.' },
  threat_intel: { icon: 'fa-solid fa-earth-asia', color: '#7c3aed', bg: '#f5f3ff', border: '#ddd6fe', descVi: 'Nguồn dữ liệu GeoIP & Threat Intelligence tra cứu quốc gia, tọa độ và danh sách đen.', descEn: 'GeoIP database & threat intelligence resolver.' },
  siem_exporter: { icon: 'fa-solid fa-tower-broadcast', color: '#dc2626', bg: '#fef2f2', border: '#fecaca', descVi: 'Driver xuất nhật ký tấn công ra hệ thống SIEM / SOC doanh nghiệp (CEF, ELK NDJSON).', descEn: 'Telemetry sink driver for enterprise SIEM / ELK pipelines.' },
};

export default function ModuleHub({ showToast }) {
  const { lang } = useLanguage();
  const { isAuditor } = useAuth();

  const [modules, setModules] = useState([]);
  const [slots, setSlots] = useState([]);
  const [loading, setLoading] = useState(true);
  const [selectedSlot, setSelectedSlot] = useState('all');
  const [editingEndpoints, setEditingEndpoints] = useState({});
  const [busyId, setBusyId] = useState('');
  const [testResults, setTestResults] = useState({});

  const [showRegisterModal, setShowRegisterModal] = useState(false);
  const [regForm, setRegForm] = useState({
    id: '',
    slot: 'waf_engine',
    name: '',
    version: 'v1.0.0',
    author: 'Community OSS',
    driver: 'spop-v2',
    endpoint: '',
    repo_url: 'https://github.com/AiMung/Coraza_WAF_SPOA_HAProxy',
    description: '',
  });
  const [regSubmitting, setRegSubmitting] = useState(false);

  const [adapterModal, setAdapterModal] = useState({ open: false, provider: '', config: '', loading: false });
  const [showContractModal, setShowContractModal] = useState(false);

  // OWASP CRS Lifecycle Updater State
  const [crsStatus, setCrsStatus] = useState(null);
  const [crsLatest, setCrsLatest] = useState(null);
  const [crsHasUpdate, setCrsHasUpdate] = useState(false);
  const [crsChecking, setCrsChecking] = useState(false);
  const [crsUpdating, setCrsUpdating] = useState(false);
  const [crsRollingBack, setCrsRollingBack] = useState('');
  const [crsTargetTag, setCrsTargetTag] = useState('');

  // Dry-Run HAProxy Validator & Git-style Rule Versioning / Diff State
  const [dryRunResult, setDryRunResult] = useState(null);
  const [dryRunLoading, setDryRunLoading] = useState(false);
  const [ruleVersions, setRuleVersions] = useState([]);
  const [diffModal, setDiffModal] = useState({ open: false, version: null, previousId: 0, diff: [], loading: false });

  const notify = (msg, kind = 'ok') => {
    if (typeof showToast === 'function') showToast(msg, kind);
  };

  const fetchCRSStatus = useCallback(async () => {
    try {
      const data = await wafApi.getCRSStatus();
      setCrsStatus(data);
    } catch {
      /* ignore */
    }
  }, []);

  const fetchRuleVersions = useCallback(async () => {
    try {
      const res = await wafApi.getRuleVersions();
      setRuleVersions(res?.versions || []);
    } catch {
      /* ignore */
    }
  }, []);

  const handleDryRunHAProxy = async () => {
    try {
      setDryRunLoading(true);
      const res = await wafApi.validateHAProxyConfig();
      setDryRunResult({ ok: true, message: res?.message || 'Configuration file is valid' });
      notify('HAProxy Dry-Run PASS: Cấu hình hợp lệ 100%!');
    } catch (e) {
      setDryRunResult({ ok: false, message: e.message || String(e) });
      notify('HAProxy Dry-Run FAIL: ' + (e.message || e), 'err');
    } finally {
      setDryRunLoading(false);
    }
  };

  const handleOpenDiff = async (versionId) => {
    setDiffModal({ open: true, version: null, previousId: 0, diff: [], loading: true });
    try {
      const res = await wafApi.getRuleVersionDiff(versionId);
      setDiffModal({
        open: true,
        version: res?.version || null,
        previousId: res?.previous_id || 0,
        diff: res?.diff || [],
        loading: false,
      });
    } catch (e) {
      setDiffModal({ open: false, version: null, previousId: 0, diff: [], loading: false });
      notify('Không tải được diff: ' + (e.message || e), 'err');
    }
  };

  const handleRestoreVersion = async (versionId) => {
    if (isAuditor) return;
    try {
      const res = await wafApi.restoreRuleVersion(versionId);
      notify(res?.message || 'Đã khôi phục phiên bản rule!');
      setDiffModal({ open: false, version: null, previousId: 0, diff: [], loading: false });
      await fetchRuleVersions();
    } catch (e) {
      notify('Lỗi khôi phục rule: ' + (e.message || e), 'err');
    }
  };

  const handleCheckCRSUpdate = async () => {
    try {
      setCrsChecking(true);
      const res = await wafApi.checkCRSUpdate();
      setCrsLatest(res?.latest || null);
      setCrsHasUpdate(Boolean(res?.has_update));
      if (res?.latest?.tag_name) {
        setCrsTargetTag(res.latest.tag_name);
      }
      if (res?.has_update) {
        notify(`Có bản OWASP CRS mới: ${res.latest.tag_name} (đang dùng ${res.current_version})!`);
      } else {
        notify(`OWASP CRS đang ở phiên bản mới nhất (${res?.current_version || 'v4.9.0'}).`);
      }
    } catch (e) {
      notify('Không kiểm tra được bản cập nhật CRS: ' + (e.message || e), 'err');
    } finally {
      setCrsChecking(false);
    }
  };

  const handleUpdateCRS = async (tag = '') => {
    if (isAuditor) {
      notify('Tài khoản Auditor chỉ có quyền xem.', 'err');
      return;
    }
    try {
      setCrsUpdating(true);
      const res = await wafApi.updateCRS(tag || crsTargetTag);
      notify(res?.message || 'Đã cập nhật OWASP CRS thành công!');
      setCrsHasUpdate(false);
      await fetchCRSStatus();
    } catch (e) {
      notify('Lỗi cập nhật CRS: ' + (e.message || e), 'err');
    } finally {
      setCrsUpdating(false);
    }
  };

  const handleRollbackCRS = async (filename) => {
    if (isAuditor) return;
    try {
      setCrsRollingBack(filename);
      const res = await wafApi.rollbackCRS(filename);
      notify(res?.message || 'Đã rollback OWASP CRS thành công!');
      await fetchCRSStatus();
    } catch (e) {
      notify('Lỗi rollback CRS: ' + (e.message || e), 'err');
    } finally {
      setCrsRollingBack('');
    }
  };

  const fetchModules = useCallback(async () => {
    try {
      setLoading(true);
      const res = await wafApi.getModules();
      const list = res?.modules || [];
      setModules(list);
      setSlots(res?.slots || []);
      const epMap = {};
      list.forEach((m) => { epMap[m.id] = m.endpoint || ''; });
      setEditingEndpoints(epMap);
    } catch (e) {
      notify((lang === 'vi' ? 'Lỗi tải Module Hub: ' : 'Failed to load modules: ') + (e.message || e), 'err');
    } finally {
      setLoading(false);
    }
  }, [lang]);

  useEffect(() => {
    fetchModules();
    fetchCRSStatus();
    fetchRuleVersions();
  }, [fetchModules, fetchCRSStatus, fetchRuleVersions]);

  const handleSwitch = async (mod) => {
    if (isAuditor) {
      notify('Tài khoản Auditor chỉ có quyền xem, không thể thay đổi module.', 'err');
      return;
    }
    try {
      setBusyId(mod.id);
      const ep = editingEndpoints[mod.id] ?? mod.endpoint;
      const res = await wafApi.switchModule(mod.id, ep);
      notify(res.message || `Đã chuyển sang module ${mod.name}`);
      await fetchModules();
    } catch (e) {
      notify('Lỗi chuyển module: ' + (e.message || e), 'err');
    } finally {
      setBusyId('');
    }
  };

  const handleTest = async (mod) => {
    try {
      setBusyId('test-' + mod.id);
      const ep = editingEndpoints[mod.id] ?? mod.endpoint;
      const res = await wafApi.testModule(mod.id, ep);
      setTestResults((prev) => ({ ...prev, [mod.id]: res }));
      notify(res.message, res.ok ? 'ok' : 'err');
    } catch (e) {
      notify('Lỗi kiểm tra module: ' + (e.message || e), 'err');
    } finally {
      setBusyId('');
    }
  };

  const handleDeleteCustom = async (mod) => {
    if (isAuditor) return;
    try {
      setBusyId('del-' + mod.id);
      const res = await wafApi.deleteModule(mod.id);
      notify(res.message || 'Đã gỡ module');
      await fetchModules();
    } catch (e) {
      notify(e.message || String(e), 'err');
    } finally {
      setBusyId('');
    }
  };

  const handleOpenAdapterConfig = async (providerId) => {
    setAdapterModal({ open: true, provider: providerId, config: '', loading: true });
    try {
      const res = await wafApi.getAdapterConfig(providerId);
      setAdapterModal({ open: true, provider: providerId, config: res?.config || '', loading: false });
    } catch (e) {
      setAdapterModal({ open: true, provider: providerId, config: '# Error: ' + (e.message || e), loading: false });
    }
  };

  const handleRegisterSubmit = async (e) => {
    e.preventDefault();
    if (!regForm.id.trim() || !regForm.name.trim()) {
      notify('Vui lòng nhập Mã ID và Tên module', 'err');
      return;
    }
    try {
      setRegSubmitting(true);
      const res = await wafApi.registerModule(regForm);
      notify(res.message || 'Đăng ký module thành công!');
      setShowRegisterModal(false);
      setRegForm({
        id: '',
        slot: 'waf_engine',
        name: '',
        version: 'v1.0.0',
        author: 'Community OSS',
        driver: 'spop-v2',
        endpoint: '',
        repo_url: 'https://github.com/AiMung/Coraza_WAF_SPOA_HAProxy',
        description: '',
      });
      await fetchModules();
    } catch (e2) {
      notify('Lỗi đăng ký module: ' + (e2.message || e2), 'err');
    } finally {
      setRegSubmitting(false);
    }
  };

  const activeCount = modules.filter((m) => m.is_active).length;
  const customCount = modules.filter((m) => !m.is_builtin).length;
  const visibleSlots = selectedSlot === 'all' ? slots : slots.filter((s) => s.id === selectedSlot);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '18px', animation: 'fadeInPanel 0.2s ease' }}>
      {/* Hero Banner */}
      <div
        style={{
          background: 'linear-gradient(135deg, #0f172a 0%, #1e1b4b 55%, #0f172a 100%)',
          borderRadius: '14px',
          padding: '22px 24px',
          color: '#f8fafc',
          border: '1px solid rgba(99, 102, 241, 0.35)',
          boxShadow: '0 10px 25px -5px rgba(15, 23, 42, 0.25)',
          display: 'flex',
          flexWrap: 'wrap',
          justifyContent: 'space-between',
          alignItems: 'center',
          gap: '16px',
        }}
      >
        <div style={{ maxWidth: '720px' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px', marginBottom: '6px' }}>
            <span
              style={{
                background: 'rgba(16, 185, 129, 0.2)',
                color: '#34d399',
                border: '1px solid rgba(16, 185, 129, 0.45)',
                padding: '3px 10px',
                borderRadius: '20px',
                fontSize: '11px',
                fontWeight: 800,
                letterSpacing: '0.4px',
              }}
            >
              OPEN-SOURCE PLUGGABLE ARCHITECTURE
            </span>
            <span style={{ fontSize: '12px', color: '#a5b4fc', fontWeight: 700 }}>
              {activeCount}/{slots.length || 6} Slots Active · {customCount} Community Plugins
            </span>
          </div>
          <h2 style={{ margin: 0, fontSize: '20px', fontWeight: 800, letterSpacing: '-0.01em' }}>
            DLU WAF Module Hub — Thay Thế & Mở Rộng Engine Linh Hoạt
          </h2>
          <p style={{ margin: '6px 0 0', fontSize: '13px', color: '#cbd5e1', lineHeight: 1.55 }}>
            Kiến trúc tách lớp theo giao diện chuẩn hóa (SPOP v2.0, SecRulePack, EdgeProxyAdapter, GeoIPResolver, ChallengeProvider). Cho phép cộng đồng hoặc đội ngũ SecOps thay thế nóng Coraza bằng ModSecurity/AI Engine, đổi bộ luật CRS, hoặc cắm thêm plugin mới mà không sửa nhân lõi.
          </p>
        </div>

        <div style={{ display: 'flex', gap: '10px', flexWrap: 'wrap' }}>
          <button
            type="button"
            onClick={() => window.open(`${window.location.protocol}//${window.location.hostname}:3000`, '_blank', 'noopener,noreferrer')}
            style={{
              padding: '9px 14px',
              borderRadius: '8px',
              border: '1px solid rgba(251, 146, 60, 0.45)',
              background: 'rgba(234, 88, 12, 0.18)',
              color: '#fdba74',
              fontSize: '12.5px',
              fontWeight: 700,
              cursor: 'pointer',
              display: 'inline-flex',
              alignItems: 'center',
              gap: '7px',
            }}
          >
            <i className="fa-solid fa-chart-line"></i>
            <span>Mở Grafana</span>
          </button>

          <button
            type="button"
            onClick={() => window.open(`${window.location.protocol}//${window.location.hostname}:9090`, '_blank', 'noopener,noreferrer')}
            style={{
              padding: '9px 14px',
              borderRadius: '8px',
              border: '1px solid rgba(56, 189, 248, 0.4)',
              background: 'rgba(14, 165, 233, 0.16)',
              color: '#7dd3fc',
              fontSize: '12.5px',
              fontWeight: 700,
              cursor: 'pointer',
              display: 'inline-flex',
              alignItems: 'center',
              gap: '7px',
            }}
          >
            <i className="fa-solid fa-fire"></i>
            <span>Prometheus</span>
          </button>

          <button
            type="button"
            onClick={() => setShowContractModal(true)}
            style={{
              padding: '9px 16px',
              borderRadius: '8px',
              border: '1px solid rgba(148, 163, 184, 0.35)',
              background: 'rgba(30, 41, 59, 0.85)',
              color: '#e2e8f0',
              fontSize: '12.5px',
              fontWeight: 700,
              cursor: 'pointer',
              display: 'inline-flex',
              alignItems: 'center',
              gap: '7px',
            }}
          >
            <i className="fa-solid fa-code" style={{ color: '#38bdf8' }}></i>
            <span>Interface Contract</span>
          </button>

          {!isAuditor && (
            <button
              type="button"
              onClick={() => setShowRegisterModal(true)}
              style={{
                padding: '9px 18px',
                borderRadius: '8px',
                border: 'none',
                background: 'linear-gradient(135deg, #4f46e5 0%, #2563eb 100%)',
                color: '#ffffff',
                fontSize: '12.5px',
                fontWeight: 800,
                cursor: 'pointer',
                display: 'inline-flex',
                alignItems: 'center',
                gap: '7px',
                boxShadow: '0 4px 14px rgba(79, 70, 229, 0.45)',
              }}
            >
              <i className="fa-solid fa-plug-circle-plus"></i>
              <span>+ Cắm Module Mới</span>
            </button>
          )}
        </div>
      </div>

      {/* OWASP CRS Lifecycle Updater (Backup + Hot Swap + 1-Click Rollback) */}
      <div
        style={{
          background: '#ffffff',
          borderRadius: '14px',
          border: crsHasUpdate ? '2px solid #f59e0b' : '1px solid #cbd5e1',
          boxShadow: '0 4px 12px rgba(15, 23, 42, 0.05)',
          overflow: 'hidden',
        }}
      >
        <div
          style={{
            padding: '16px 20px',
            background: crsHasUpdate ? '#fffbeb' : '#f8fafc',
            borderBottom: '1px solid #e2e8f0',
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            flexWrap: 'wrap',
            gap: '12px',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
            <div
              style={{
                width: '42px',
                height: '42px',
                borderRadius: '10px',
                background: crsHasUpdate ? '#fef3c7' : '#dcfce7',
                color: crsHasUpdate ? '#b45309' : '#15803d',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                fontSize: '18px',
              }}
            >
              <i className="fa-solid fa-rotate"></i>
            </div>
            <div>
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                <span style={{ fontSize: '15px', fontWeight: 800, color: '#0f172a' }}>
                  OWASP CRS Lifecycle Updater (Cập Nhật &amp; Rollback Bộ Luật Gốc)
                </span>
                <span style={{ background: '#e0e7ff', color: '#4338ca', padding: '2px 10px', borderRadius: '20px', fontSize: '11px', fontWeight: 800 }}>
                  Đang chạy: {crsStatus?.current_version || 'v4.9.0'} ({crsStatus?.rules_count ?? 0} file luật)
                </span>
                {crsHasUpdate && crsLatest && (
                  <span style={{ background: '#fef3c7', color: '#b45309', border: '1px solid #fcd34d', padding: '2px 10px', borderRadius: '20px', fontSize: '11px', fontWeight: 800 }}>
                    Có bản mới: {crsLatest.tag_name}
                  </span>
                )}
              </div>
              <div style={{ fontSize: '12px', color: '#475569', marginTop: '3px' }}>
                Tải bản phát hành mới từ GitHub <code>coreruleset/coreruleset</code>, tự động sao lưu bản cũ trước khi nạp nóng — giữ nguyên 100% <code>custom_rules.conf</code> &amp; <code>exclusions.conf</code>.
              </div>
            </div>
          </div>

          <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap', alignItems: 'center' }}>
            <button
              type="button"
              onClick={handleCheckCRSUpdate}
              disabled={crsChecking || crsUpdating}
              style={{
                padding: '8px 14px',
                borderRadius: '8px',
                border: '1px solid #cbd5e1',
                background: '#ffffff',
                color: '#0f172a',
                fontSize: '12px',
                fontWeight: 700,
                cursor: 'pointer',
                display: 'inline-flex',
                alignItems: 'center',
                gap: '6px',
              }}
            >
              <i className={`fa-solid ${crsChecking ? 'fa-spinner fa-spin' : 'fa-cloud-arrow-down'}`} style={{ color: '#2563eb' }}></i>
              <span>{crsChecking ? 'Đang kiểm tra...' : 'Kiểm Tra Bản Mới'}</span>
            </button>

            {!isAuditor && (
              <>
                <input
                  type="text"
                  value={crsTargetTag}
                  onChange={(e) => setCrsTargetTag(e.target.value)}
                  placeholder="Tag (vd: v4.11.0)"
                  style={{
                    width: '130px',
                    padding: '7px 10px',
                    borderRadius: '8px',
                    border: '1px solid #cbd5e1',
                    fontSize: '12px',
                    fontFamily: 'monospace',
                    background: '#ffffff',
                  }}
                />
                <button
                  type="button"
                  onClick={() => handleUpdateCRS(crsTargetTag)}
                  disabled={crsUpdating}
                  style={{
                    padding: '8px 16px',
                    borderRadius: '8px',
                    border: 'none',
                    background: crsHasUpdate ? '#d97706' : '#059669',
                    color: '#ffffff',
                    fontSize: '12px',
                    fontWeight: 800,
                    cursor: 'pointer',
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '6px',
                  }}
                >
                  <i className={`fa-solid ${crsUpdating ? 'fa-spinner fa-spin' : 'fa-arrow-up-from-bracket'}`}></i>
                  <span>{crsUpdating ? 'Đang cập nhật...' : 'Cập Nhật & Backup'}</span>
                </button>
              </>
            )}
          </div>
        </div>

        {(crsLatest?.body || (crsStatus?.backups && crsStatus.backups.length > 0)) && (
          <div style={{ padding: '14px 20px', display: 'flex', flexDirection: 'column', gap: '12px' }}>
            {crsLatest && (
              <div style={{ background: '#f8fafc', border: '1px solid #e2e8f0', borderRadius: '8px', padding: '10px 14px', fontSize: '12px', color: '#334155' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '4px', flexWrap: 'wrap', gap: '6px' }}>
                  <strong>Release mới nhất trên GitHub: {crsLatest.name || crsLatest.tag_name}</strong>
                  <a href={crsLatest.html_url} target="_blank" rel="noopener noreferrer" style={{ color: '#2563eb', fontWeight: 700, textDecoration: 'none' }}>
                    Xem Changelog ↗
                  </a>
                </div>
                <div style={{ fontSize: '11.5px', color: '#64748b', whiteSpace: 'pre-line', maxHeight: '80px', overflow: 'auto' }}>
                  {crsLatest.body || 'Không có mô tả.'}
                </div>
              </div>
            )}

            {crsStatus?.backups && crsStatus.backups.length > 0 && (
              <div>
                <div style={{ fontSize: '11.5px', fontWeight: 800, color: '#475569', textTransform: 'uppercase', marginBottom: '6px' }}>
                  Bản Sao Lưu CRS (Rollback 1-Chạm)
                </div>
                <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                  {crsStatus.backups.slice(0, 5).map((bk) => (
                    <div
                      key={bk.filename}
                      style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        alignItems: 'center',
                        flexWrap: 'wrap',
                        gap: '8px',
                        padding: '8px 12px',
                        borderRadius: '8px',
                        border: '1px solid #e2e8f0',
                        background: '#ffffff',
                        fontSize: '12px',
                      }}
                    >
                      <div>
                        <code style={{ fontWeight: 700, color: '#0f172a' }}>{bk.filename}</code>
                        <span style={{ marginLeft: '8px', color: '#64748b' }}>
                          ({bk.version} · {Math.max(1, Math.round(bk.size_bytes / 1024))} KB)
                        </span>
                      </div>
                      {!isAuditor && (
                        <button
                          type="button"
                          onClick={() => handleRollbackCRS(bk.filename)}
                          disabled={crsRollingBack === bk.filename}
                          style={{
                            padding: '5px 12px',
                            borderRadius: '6px',
                            border: '1px solid #fecaca',
                            background: '#fef2f2',
                            color: '#b91c1c',
                            fontSize: '11.5px',
                            fontWeight: 700,
                            cursor: 'pointer',
                            display: 'inline-flex',
                            alignItems: 'center',
                            gap: '5px',
                          }}
                        >
                          <i className={`fa-solid ${crsRollingBack === bk.filename ? 'fa-spinner fa-spin' : 'fa-clock-rotate-left'}`}></i>
                          <span>Rollback</span>
                        </button>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </div>

      {/* Dry-Run HAProxy Validator & Git-style Rule Versioning / Diff */}
      <div
        style={{
          background: '#ffffff',
          borderRadius: '14px',
          border: '1px solid #cbd5e1',
          boxShadow: '0 4px 12px rgba(15, 23, 42, 0.05)',
          overflow: 'hidden',
        }}
      >
        <div
          style={{
            padding: '14px 20px',
            background: '#f8fafc',
            borderBottom: '1px solid #e2e8f0',
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            flexWrap: 'wrap',
            gap: '12px',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
            <div
              style={{
                width: '40px',
                height: '40px',
                borderRadius: '10px',
                background: '#ede9fe',
                color: '#6d28d9',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                fontSize: '17px',
              }}
            >
              <i className="fa-solid fa-code-compare"></i>
            </div>
            <div>
              <div style={{ fontSize: '14.5px', fontWeight: 800, color: '#0f172a' }}>
                Dry-Run HAProxy Validator &amp; Lịch Sử Phiên Bản Rule (Git-style Diff)
              </div>
              <div style={{ fontSize: '12px', color: '#475569', marginTop: '2px' }}>
                Kiểm tra cú pháp <code>haproxy -c -f</code> an toàn trước khi <code>SIGHUP</code> · Xem diff xanh/đỏ &amp; khôi phục snapshot <code>custom_rules.conf</code> / <code>exclusions.conf</code>.
              </div>
            </div>
          </div>

          <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
            <button
              type="button"
              onClick={handleDryRunHAProxy}
              disabled={dryRunLoading}
              style={{
                padding: '7px 14px',
                borderRadius: '8px',
                border: '1px solid #86efac',
                background: '#ecfdf5',
                color: '#047857',
                fontSize: '12px',
                fontWeight: 800,
                cursor: 'pointer',
                display: 'inline-flex',
                alignItems: 'center',
                gap: '6px',
              }}
            >
              <i className={`fa-solid ${dryRunLoading ? 'fa-spinner fa-spin' : 'fa-circle-check'}`}></i>
              <span>{dryRunLoading ? 'Đang kiểm tra...' : 'Kiểm Tra Cú Pháp (Dry-Run)'}</span>
            </button>
            <button
              type="button"
              onClick={fetchRuleVersions}
              style={{
                padding: '7px 12px',
                borderRadius: '8px',
                border: '1px solid #cbd5e1',
                background: '#ffffff',
                color: '#334155',
                fontSize: '12px',
                fontWeight: 700,
                cursor: 'pointer',
              }}
            >
              <i className="fa-solid fa-rotate"></i>
            </button>
          </div>
        </div>

        <div style={{ padding: '14px 20px', display: 'flex', flexDirection: 'column', gap: '10px' }}>
          {dryRunResult && (
            <div
              style={{
                padding: '8px 12px',
                borderRadius: '8px',
                fontSize: '12px',
                fontFamily: 'monospace',
                background: dryRunResult.ok ? '#ecfdf5' : '#fef2f2',
                color: dryRunResult.ok ? '#065f46' : '#991b1b',
                border: `1px solid ${dryRunResult.ok ? '#a7f3d0' : '#fecaca'}`,
              }}
            >
              <b>{dryRunResult.ok ? 'PASS' : 'FAIL'}:</b> {dryRunResult.message}
            </div>
          )}

          {ruleVersions.length === 0 ? (
            <div style={{ fontSize: '12.5px', color: '#64748b' }}>
              Chưa có snapshot nào. Snapshot sẽ tự động được lưu mỗi khi bạn thêm/sửa <code>Custom Rules</code> hoặc <code>Rule Exclusions</code>.
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
              {ruleVersions.slice(0, 8).map((v) => (
                <div
                  key={v.id}
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    flexWrap: 'wrap',
                    gap: '8px',
                    padding: '8px 12px',
                    borderRadius: '8px',
                    border: '1px solid #e2e8f0',
                    fontSize: '12px',
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                    <code style={{ background: '#f1f5f9', padding: '2px 6px', borderRadius: '4px', fontWeight: 800, color: '#4f46e5' }}>
                      #{v.id} · {v.checksum}
                    </code>
                    <span style={{ fontWeight: 700, color: '#0f172a' }}>{v.target_file}</span>
                    <span style={{ color: '#475569' }}>{v.summary}</span>
                  </div>
                  <div style={{ display: 'flex', gap: '6px' }}>
                    <button
                      type="button"
                      onClick={() => handleOpenDiff(v.id)}
                      style={{
                        padding: '4px 10px',
                        borderRadius: '6px',
                        border: '1px solid #c7d2fe',
                        background: '#eef2ff',
                        color: '#4338ca',
                        fontSize: '11.5px',
                        fontWeight: 700,
                        cursor: 'pointer',
                      }}
                    >
                      <i className="fa-solid fa-code-compare" style={{ marginRight: '4px' }}></i>Xem Diff
                    </button>
                    {!isAuditor && (
                      <button
                        type="button"
                        onClick={() => handleRestoreVersion(v.id)}
                        style={{
                          padding: '4px 10px',
                          borderRadius: '6px',
                          border: '1px solid #fecaca',
                          background: '#fef2f2',
                          color: '#b91c1c',
                          fontSize: '11.5px',
                          fontWeight: 700,
                          cursor: 'pointer',
                        }}
                      >
                        Khôi Phục
                      </button>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Slot Filter Bar */}
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          flexWrap: 'wrap',
          gap: '10px',
          background: '#ffffff',
          padding: '12px 16px',
          borderRadius: '10px',
          border: '1px solid #e2e8f0',
        }}
      >
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px' }}>
          <button
            type="button"
            onClick={() => setSelectedSlot('all')}
            style={{
              padding: '6px 14px',
              borderRadius: '20px',
              border: selectedSlot === 'all' ? '1px solid #4f46e5' : '1px solid #cbd5e1',
              background: selectedSlot === 'all' ? '#4f46e5' : '#f8fafc',
              color: selectedSlot === 'all' ? '#ffffff' : '#334155',
              fontSize: '12px',
              fontWeight: 700,
              cursor: 'pointer',
            }}
          >
            Tất Cả ({modules.length})
          </button>
          {slots.map((s) => {
            const active = selectedSlot === s.id;
            const meta = SLOT_META[s.id] || {};
            return (
              <button
                key={s.id}
                type="button"
                onClick={() => setSelectedSlot(s.id)}
                style={{
                  padding: '6px 14px',
                  borderRadius: '20px',
                  border: active ? `1px solid ${meta.color || '#2563eb'}` : '1px solid #cbd5e1',
                  background: active ? (meta.color || '#2563eb') : '#ffffff',
                  color: active ? '#ffffff' : '#334155',
                  fontSize: '12px',
                  fontWeight: 700,
                  cursor: 'pointer',
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '6px',
                }}
              >
                <i className={meta.icon || 'fa-solid fa-cube'}></i>
                <span>{s.label}</span>
              </button>
            );
          })}
        </div>

        <button
          type="button"
          onClick={fetchModules}
          style={{
            padding: '6px 12px',
            borderRadius: '8px',
            border: '1px solid #cbd5e1',
            background: '#ffffff',
            color: '#334155',
            fontSize: '12px',
            fontWeight: 700,
            cursor: 'pointer',
            display: 'inline-flex',
            alignItems: 'center',
            gap: '6px',
          }}
        >
          <i className={`fa-solid fa-rotate ${loading ? 'fa-spin' : ''}`}></i>
          <span>Làm mới</span>
        </button>
      </div>

      {/* Slots Grid */}
      {loading && modules.length === 0 ? (
        <div style={{ padding: '40px', textAlign: 'center', background: '#fff', borderRadius: '12px', border: '1px solid #e2e8f0', color: '#64748b' }}>
          <i className="fa-solid fa-spinner fa-spin fa-2x"></i>
          <div style={{ marginTop: '10px', fontWeight: 600 }}>Đang nạp cấu trúc Module Hub...</div>
        </div>
      ) : (
        visibleSlots.map((slot) => {
          const meta = SLOT_META[slot.id] || { icon: 'fa-solid fa-cube', color: '#334155', bg: '#f8fafc', border: '#e2e8f0' };
          const slotModules = modules.filter((m) => m.slot === slot.id);

          return (
            <div
              key={slot.id}
              style={{
                background: '#ffffff',
                borderRadius: '12px',
                border: '1px solid #e2e8f0',
                overflow: 'hidden',
                boxShadow: '0 2px 6px rgba(15, 23, 42, 0.04)',
              }}
            >
              {/* Slot Header */}
              <div
                style={{
                  padding: '14px 20px',
                  background: meta.bg,
                  borderBottom: `1px solid ${meta.border}`,
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  flexWrap: 'wrap',
                  gap: '10px',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
                  <div
                    style={{
                      width: '38px',
                      height: '38px',
                      borderRadius: '10px',
                      background: '#ffffff',
                      color: meta.color,
                      border: `1px solid ${meta.border}`,
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                      fontSize: '16px',
                    }}
                  >
                    <i className={meta.icon}></i>
                  </div>
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                      <h3 style={{ margin: 0, fontSize: '15px', fontWeight: 800, color: '#0f172a' }}>{slot.label}</h3>
                      <code style={{ fontSize: '11px', background: '#ffffff', padding: '2px 8px', borderRadius: '6px', border: `1px solid ${meta.border}`, color: meta.color, fontWeight: 700 }}>
                        {slot.interface}
                      </code>
                    </div>
                    <div style={{ fontSize: '12px', color: '#475569', marginTop: '2px' }}>
                      {lang === 'vi' ? meta.descVi : meta.descEn}
                    </div>
                  </div>
                </div>
              </div>

              {/* Cards inside Slot */}
              <div
                style={{
                  padding: '16px 20px',
                  display: 'grid',
                  gridTemplateColumns: 'repeat(auto-fit, minmax(310px, 1fr))',
                  gap: '14px',
                }}
              >
                {slotModules.map((mod) => {
                  const tRes = testResults[mod.id];
                  return (
                    <div
                      key={mod.id}
                      style={{
                        borderRadius: '10px',
                        border: mod.is_active ? `2px solid ${meta.color}` : '1px solid #e2e8f0',
                        background: mod.is_active ? '#fcfdff' : '#ffffff',
                        padding: '15px',
                        display: 'flex',
                        flexDirection: 'column',
                        justifyContent: 'space-between',
                        gap: '12px',
                        position: 'relative',
                        boxShadow: mod.is_active ? `0 4px 12px ${meta.color}18` : 'none',
                      }}
                    >
                      <div>
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '8px', marginBottom: '8px' }}>
                          <div>
                            <div style={{ fontSize: '14px', fontWeight: 800, color: '#0f172a' }}>{mod.name}</div>
                            <div style={{ fontSize: '11px', color: '#64748b', marginTop: '2px' }}>
                              <code>{mod.id}</code> · <b>{mod.version}</b> · {mod.author}
                            </div>
                          </div>
                          {mod.is_active ? (
                            <span
                              style={{
                                background: '#dcfce7',
                                color: '#15803d',
                                border: '1px solid #86efac',
                                padding: '3px 9px',
                                borderRadius: '20px',
                                fontSize: '10.5px',
                                fontWeight: 800,
                                whiteSpace: 'nowrap',
                              }}
                            >
                              ● ĐANG CHẠY
                            </span>
                          ) : (
                            <span
                              style={{
                                background: mod.is_builtin ? '#f1f5f9' : '#fef3c7',
                                color: mod.is_builtin ? '#475569' : '#b45309',
                                padding: '3px 9px',
                                borderRadius: '20px',
                                fontSize: '10.5px',
                                fontWeight: 700,
                                whiteSpace: 'nowrap',
                              }}
                            >
                              {mod.is_builtin ? 'Sẵn Sàng' : 'Plugin Mở'}
                            </span>
                          )}
                        </div>

                        <p style={{ margin: '0 0 10px', fontSize: '12px', color: '#475569', lineHeight: 1.5 }}>
                          {mod.description || 'Module mở rộng theo chuẩn giao tiếp DLU WAF.'}
                        </p>

                        {/* Editable Endpoint */}
                        <div>
                          <label style={{ display: 'block', fontSize: '10.5px', fontWeight: 700, color: '#64748b', textTransform: 'uppercase', marginBottom: '4px' }}>
                            Endpoint / Target Path
                          </label>
                          <input
                            type="text"
                            value={editingEndpoints[mod.id] ?? mod.endpoint}
                            onChange={(e) => setEditingEndpoints((prev) => ({ ...prev, [mod.id]: e.target.value }))}
                            disabled={isAuditor}
                            style={{
                              width: '100%',
                              padding: '6px 10px',
                              borderRadius: '6px',
                              border: '1px solid #cbd5e1',
                              fontSize: '12px',
                              fontFamily: 'monospace',
                              color: '#0f172a',
                              background: '#f8fafc',
                              boxSizing: 'border-box',
                            }}
                          />
                        </div>

                        {tRes && (
                          <div
                            style={{
                              marginTop: '8px',
                              padding: '6px 10px',
                              borderRadius: '6px',
                              fontSize: '11.5px',
                              background: tRes.ok ? '#ecfdf5' : '#fef2f2',
                              color: tRes.ok ? '#047857' : '#b91c1c',
                              border: `1px solid ${tRes.ok ? '#a7f3d0' : '#fecaca'}`,
                            }}
                          >
                            <i className={`fa-solid ${tRes.ok ? 'fa-circle-check' : 'fa-circle-xmark'}`} style={{ marginRight: '6px' }}></i>
                            {tRes.message}
                          </div>
                        )}
                      </div>

                      {/* Card Actions */}
                      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px', flexWrap: 'wrap', paddingTop: '8px', borderTop: '1px solid #f1f5f9' }}>
                        <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap' }}>
                          <button
                            type="button"
                            onClick={() => handleTest(mod)}
                            disabled={busyId === 'test-' + mod.id}
                            style={{
                              padding: '6px 10px',
                              borderRadius: '6px',
                              border: '1px solid #cbd5e1',
                              background: '#ffffff',
                              color: '#334155',
                              fontSize: '11.5px',
                              fontWeight: 700,
                              cursor: 'pointer',
                              display: 'inline-flex',
                              alignItems: 'center',
                              gap: '5px',
                            }}
                          >
                            <i className={`fa-solid ${busyId === 'test-' + mod.id ? 'fa-spinner fa-spin' : 'fa-stethoscope'}`}></i>
                            <span>Test</span>
                          </button>

                          {slot.id === 'edge_proxy' && (
                            <button
                              type="button"
                              onClick={() => handleOpenAdapterConfig(mod.id)}
                              style={{
                                padding: '6px 10px',
                                borderRadius: '6px',
                                border: '1px solid #bae6fd',
                                background: '#f0f9ff',
                                color: '#0369a1',
                                fontSize: '11.5px',
                                fontWeight: 700,
                                cursor: 'pointer',
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: '5px',
                              }}
                            >
                              <i className="fa-solid fa-file-code"></i>
                              <span>Xuất Config</span>
                            </button>
                          )}

                          {!mod.is_builtin && !mod.is_active && !isAuditor && (
                            <button
                              type="button"
                              onClick={() => handleDeleteCustom(mod)}
                              style={{
                                padding: '6px 9px',
                                borderRadius: '6px',
                                border: '1px solid #fecaca',
                                background: '#fef2f2',
                                color: '#b91c1c',
                                fontSize: '11.5px',
                                fontWeight: 700,
                                cursor: 'pointer',
                              }}
                              title="Gỡ module"
                            >
                              <i className="fa-solid fa-trash"></i>
                            </button>
                          )}
                        </div>

                        {!isAuditor && (
                          <button
                            type="button"
                            onClick={() => handleSwitch(mod)}
                            disabled={busyId === mod.id}
                            style={{
                              padding: '7px 14px',
                              borderRadius: '7px',
                              border: 'none',
                              background: mod.is_active ? '#059669' : meta.color,
                              color: '#ffffff',
                              fontSize: '12px',
                              fontWeight: 800,
                              cursor: 'pointer',
                              display: 'inline-flex',
                              alignItems: 'center',
                              gap: '6px',
                            }}
                          >
                            <i className={`fa-solid ${busyId === mod.id ? 'fa-spinner fa-spin' : mod.is_active ? 'fa-arrows-rotate' : 'fa-bolt'}`}></i>
                            <span>{mod.is_active ? 'Áp Dụng Lại' : 'Thay Module'}</span>
                          </button>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          );
        })
      )}

      {/* Modal: Register Custom Module */}
      {showRegisterModal && (
        <div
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
          onClick={() => !regSubmitting && setShowRegisterModal(false)}
        >
          <div
            style={{
              background: '#ffffff',
              borderRadius: '14px',
              width: '100%',
              maxWidth: '540px',
              padding: '24px',
              boxShadow: '0 25px 50px -12px rgba(0,0,0,0.35)',
            }}
            onClick={(e) => e.stopPropagation()}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '16px' }}>
              <h3 style={{ margin: 0, fontSize: '16px', fontWeight: 800, color: '#0f172a' }}>
                <i className="fa-solid fa-plug-circle-plus" style={{ color: '#4f46e5', marginRight: '8px' }}></i>
                Đăng Ký Module Mã Nguồn Mở Mới
              </h3>
              <button type="button" onClick={() => setShowRegisterModal(false)} style={{ background: 'none', border: 'none', fontSize: '18px', color: '#94a3b8', cursor: 'pointer' }}>
                <i className="fa-solid fa-xmark"></i>
              </button>
            </div>

            <form onSubmit={handleRegisterSubmit} style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '10px' }}>
                <div>
                  <label style={{ fontSize: '11.5px', fontWeight: 700, color: '#334155', display: 'block', marginBottom: '4px' }}>Slot Kiến Trúc</label>
                  <select
                    value={regForm.slot}
                    onChange={(e) => setRegForm((p) => ({ ...p, slot: e.target.value }))}
                    style={{ width: '100%', padding: '8px 10px', borderRadius: '8px', border: '1px solid #cbd5e1', fontSize: '13px' }}
                  >
                    {slots.map((s) => (
                      <option key={s.id} value={s.id}>{s.label}</option>
                    ))}
                  </select>
                </div>
                <div>
                  <label style={{ fontSize: '11.5px', fontWeight: 700, color: '#334155', display: 'block', marginBottom: '4px' }}>Module ID (slug)</label>
                  <input
                    type="text"
                    placeholder="vd: custom-rust-waf"
                    value={regForm.id}
                    onChange={(e) => setRegForm((p) => ({ ...p, id: e.target.value.toLowerCase().replace(/[^a-z0-9_-]/g, '') }))}
                    required
                    style={{ width: '100%', padding: '8px 10px', borderRadius: '8px', border: '1px solid #cbd5e1', fontSize: '13px', boxSizing: 'border-box' }}
                  />
                </div>
              </div>

              <div>
                <label style={{ fontSize: '11.5px', fontWeight: 700, color: '#334155', display: 'block', marginBottom: '4px' }}>Tên Module Hiển Thị</label>
                <input
                  type="text"
                  placeholder="vd: Rust SPOP L7 Engine"
                  value={regForm.name}
                  onChange={(e) => setRegForm((p) => ({ ...p, name: e.target.value }))}
                  required
                  style={{ width: '100%', padding: '8px 10px', borderRadius: '8px', border: '1px solid #cbd5e1', fontSize: '13px', boxSizing: 'border-box' }}
                />
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '10px' }}>
                <div>
                  <label style={{ fontSize: '11.5px', fontWeight: 700, color: '#334155', display: 'block', marginBottom: '4px' }}>Phiên Bản</label>
                  <input
                    type="text"
                    value={regForm.version}
                    onChange={(e) => setRegForm((p) => ({ ...p, version: e.target.value }))}
                    style={{ width: '100%', padding: '8px 10px', borderRadius: '8px', border: '1px solid #cbd5e1', fontSize: '13px', boxSizing: 'border-box' }}
                  />
                </div>
                <div>
                  <label style={{ fontSize: '11.5px', fontWeight: 700, color: '#334155', display: 'block', marginBottom: '4px' }}>Tác Giả / Repo</label>
                  <input
                    type="text"
                    value={regForm.author}
                    onChange={(e) => setRegForm((p) => ({ ...p, author: e.target.value }))}
                    style={{ width: '100%', padding: '8px 10px', borderRadius: '8px', border: '1px solid #cbd5e1', fontSize: '13px', boxSizing: 'border-box' }}
                  />
                </div>
              </div>

              <div>
                <label style={{ fontSize: '11.5px', fontWeight: 700, color: '#334155', display: 'block', marginBottom: '4px' }}>Endpoint / Host:Port / Path</label>
                <input
                  type="text"
                  placeholder="vd: rust-spoa:9000 hoặc /etc/coraza-spoa/rules/custom.conf"
                  value={regForm.endpoint}
                  onChange={(e) => setRegForm((p) => ({ ...p, endpoint: e.target.value }))}
                  style={{ width: '100%', padding: '8px 10px', borderRadius: '8px', border: '1px solid #cbd5e1', fontSize: '13px', fontFamily: 'monospace', boxSizing: 'border-box' }}
                />
              </div>

              <div>
                <label style={{ fontSize: '11.5px', fontWeight: 700, color: '#334155', display: 'block', marginBottom: '4px' }}>Mô Tả Chức Năng</label>
                <textarea
                  rows={2}
                  placeholder="Mô tả ngắn cách module xử lý lưu lượng hoặc tích hợp vào DLU WAF..."
                  value={regForm.description}
                  onChange={(e) => setRegForm((p) => ({ ...p, description: e.target.value }))}
                  style={{ width: '100%', padding: '8px 10px', borderRadius: '8px', border: '1px solid #cbd5e1', fontSize: '13px', boxSizing: 'border-box' }}
                />
              </div>

              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '10px', marginTop: '6px' }}>
                <button type="button" onClick={() => setShowRegisterModal(false)} style={{ padding: '8px 16px', borderRadius: '8px', border: '1px solid #cbd5e1', background: '#fff', fontWeight: 600, cursor: 'pointer' }}>
                  Hủy
                </button>
                <button type="submit" disabled={regSubmitting} style={{ padding: '8px 20px', borderRadius: '8px', border: 'none', background: '#4f46e5', color: '#fff', fontWeight: 800, cursor: 'pointer' }}>
                  {regSubmitting ? 'Đang Nạp...' : 'Đăng Ký Module'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Modal: Edge Proxy Adapter Config Export */}
      {adapterModal.open && (
        <div
          style={{
            position: 'fixed',
            inset: 0,
            background: 'rgba(15, 23, 42, 0.75)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            zIndex: 10000,
            padding: '16px',
          }}
          onClick={() => setAdapterModal({ open: false, provider: '', config: '', loading: false })}
        >
          <div
            style={{
              background: '#0f172a',
              color: '#e2e8f0',
              borderRadius: '14px',
              width: '100%',
              maxWidth: '780px',
              maxHeight: '85vh',
              display: 'flex',
              flexDirection: 'column',
              border: '1px solid rgba(56, 189, 248, 0.35)',
              overflow: 'hidden',
            }}
            onClick={(e) => e.stopPropagation()}
          >
            <div style={{ padding: '16px 20px', borderBottom: '1px solid #1e293b', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <div>
                <h3 style={{ margin: 0, fontSize: '15px', fontWeight: 800, color: '#f8fafc' }}>
                  Cấu Hình Adapter Sinh Tự Động — <code>{adapterModal.provider}</code>
                </h3>
                <div style={{ fontSize: '11.5px', color: '#94a3b8', marginTop: '2px' }}>
                  Đồng bộ trực tiếp từ bảng Website &amp; Luật bảo vệ trong SQLite DLU WAF
                </div>
              </div>
              <div style={{ display: 'flex', gap: '8px' }}>
                <button
                  type="button"
                  onClick={() => {
                    navigator.clipboard.writeText(adapterModal.config);
                    notify('Đã sao chép cấu hình Adapter vào Clipboard!');
                  }}
                  style={{ padding: '6px 12px', borderRadius: '6px', border: '1px solid #38bdf8', background: 'rgba(56,189,248,0.15)', color: '#38bdf8', fontSize: '12px', fontWeight: 700, cursor: 'pointer' }}
                >
                  <i className="fa-regular fa-copy"></i> Copy
                </button>
                <button
                  type="button"
                  onClick={() => setAdapterModal({ open: false, provider: '', config: '', loading: false })}
                  style={{ background: 'none', border: 'none', color: '#94a3b8', fontSize: '18px', cursor: 'pointer' }}
                >
                  <i className="fa-solid fa-xmark"></i>
                </button>
              </div>
            </div>
            <pre style={{ margin: 0, padding: '16px 20px', overflow: 'auto', fontSize: '12px', fontFamily: 'monospace', lineHeight: 1.55, color: '#a5f3fc' }}>
              {adapterModal.loading ? 'Đang kết xuất cấu hình...' : adapterModal.config}
            </pre>
          </div>
        </div>
      )}

      {/* Modal: Git-style Rule Version Diff */}
      {diffModal.open && (
        <div
          style={{
            position: 'fixed',
            inset: 0,
            background: 'rgba(15, 23, 42, 0.78)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            zIndex: 10001,
            padding: '16px',
          }}
          onClick={() => setDiffModal({ open: false, version: null, previousId: 0, diff: [], loading: false })}
        >
          <div
            style={{
              background: '#0f172a',
              color: '#e2e8f0',
              borderRadius: '14px',
              width: '100%',
              maxWidth: '820px',
              maxHeight: '85vh',
              display: 'flex',
              flexDirection: 'column',
              border: '1px solid rgba(129, 140, 248, 0.4)',
              overflow: 'hidden',
            }}
            onClick={(e) => e.stopPropagation()}
          >
            <div style={{ padding: '14px 18px', borderBottom: '1px solid #1e293b', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <div>
                <h3 style={{ margin: 0, fontSize: '15px', fontWeight: 800, color: '#f8fafc' }}>
                  Git-style Diff · {diffModal.version?.target_file} (#{diffModal.version?.id} · {diffModal.version?.checksum})
                </h3>
                <div style={{ fontSize: '11.5px', color: '#94a3b8', marginTop: '2px' }}>
                  So sánh với phiên bản {diffModal.previousId ? `#${diffModal.previousId}` : 'trống ban đầu'}
                </div>
              </div>
              <div style={{ display: 'flex', gap: '8px', alignItems: 'center' }}>
                {!isAuditor && diffModal.version && (
                  <button
                    type="button"
                    onClick={() => handleRestoreVersion(diffModal.version.id)}
                    style={{
                      padding: '6px 12px',
                      borderRadius: '6px',
                      border: 'none',
                      background: '#dc2626',
                      color: '#fff',
                      fontSize: '12px',
                      fontWeight: 700,
                      cursor: 'pointer',
                    }}
                  >
                    Khôi Phục Bản Này
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => setDiffModal({ open: false, version: null, previousId: 0, diff: [], loading: false })}
                  style={{ background: 'none', border: 'none', color: '#94a3b8', fontSize: '18px', cursor: 'pointer' }}
                >
                  <i className="fa-solid fa-xmark"></i>
                </button>
              </div>
            </div>
            <div style={{ padding: '12px 16px', overflow: 'auto', fontFamily: 'monospace', fontSize: '12px', lineHeight: 1.55 }}>
              {diffModal.loading ? (
                <div style={{ color: '#94a3b8' }}>Đang tính toán diff...</div>
              ) : (
                diffModal.diff.map((line, idx) => (
                  <div
                    key={idx}
                    style={{
                      whiteSpace: 'pre-wrap',
                      padding: '1px 8px',
                      borderRadius: '3px',
                      background: line.type === 'add' ? 'rgba(16,185,129,0.16)' : line.type === 'del' ? 'rgba(239,68,68,0.18)' : 'transparent',
                      color: line.type === 'add' ? '#6ee7b7' : line.type === 'del' ? '#fca5a5' : '#cbd5e1',
                    }}
                  >
                    {line.type === 'add' ? '+ ' : line.type === 'del' ? '- ' : '  '}
                    {line.text}
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      )}

      {/* Modal: Open-Source Module Interface Contract */}
      {showContractModal && (
        <div
          style={{
            position: 'fixed',
            inset: 0,
            background: 'rgba(15, 23, 42, 0.75)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            zIndex: 10000,
            padding: '16px',
          }}
          onClick={() => setShowContractModal(false)}
        >
          <div
            style={{
              background: '#ffffff',
              borderRadius: '14px',
              width: '100%',
              maxWidth: '720px',
              maxHeight: '85vh',
              overflow: 'auto',
              padding: '24px',
            }}
            onClick={(e) => e.stopPropagation()}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '12px' }}>
              <h3 style={{ margin: 0, fontSize: '16px', fontWeight: 800, color: '#0f172a' }}>
                Chuẩn Giao Tiếp Mở Cho Nhà Phát Triển (DLU WAF Plugin Contract)
              </h3>
              <button type="button" onClick={() => setShowContractModal(false)} style={{ background: 'none', border: 'none', fontSize: '18px', color: '#94a3b8', cursor: 'pointer' }}>
                <i className="fa-solid fa-xmark"></i>
              </button>
            </div>
            <p style={{ fontSize: '13px', color: '#475569', lineHeight: 1.6 }}>
              Bất kỳ công cụ mã nguồn mở nào tuân thủ giao thức SPOP v2.0 hoặc xuất tệp cấu hình chuẩn đều có thể gắn vào DLU WAF qua 3 bước:
            </p>
            <pre style={{ background: '#0f172a', color: '#e2e8f0', padding: '14px', borderRadius: '10px', fontSize: '12px', overflow: 'auto', lineHeight: 1.5 }}>
{`// 1. WAF Engine Slot (TCP SPOP v2.0 Frame):
// HAProxy SPOE gửi biến: method, path, query, headers, body
// Engine trả về: txn.coraza.action = "allow" | "deny" | "drop" | "redirect"
//   -> Để thay Coraza bằng ModSecurity / Python AI Engine:
//      Chạy service lắng nghe cổng 9000 & đăng ký endpoint tại Module Hub.

// 2. Đăng ký qua REST API (/api/modules/register):
POST /api/modules/register
{
  "id": "custom-ai-spoa",
  "slot": "waf_engine",
  "name": "DLU AI Anomaly SPOA",
  "version": "v1.0.0",
  "endpoint": "ai-spoa:9000"
}`}
            </pre>
          </div>
        </div>
      )}
    </div>
  );
}
