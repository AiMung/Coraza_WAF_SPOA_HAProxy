import React, { useState, useEffect, useRef } from 'react';
import { wafApi } from '../api/client';
import { useLanguage } from '../i18n/LanguageContext';
import { useAuth } from '../context/AuthContext';

export default function Header({
  title,
  stats,
  wsConnected,
  soundEnabled,
  setSoundEnabled,
  onRefresh,
  onOpenDemo,
}) {
  const { lang, setLanguage, t } = useLanguage();
  const { user, isSuperAdmin, isSecOps, isAuditor } = useAuth();
  const count = stats?.total_attacks ?? 0;

  // Dropdown state for Cluster Operations
  const [showClusterMenu, setShowClusterMenu] = useState(false);
  const clusterMenuRef = useRef(null);

  // Close dropdown when clicking outside
  useEffect(() => {
    const handleClickOutside = (event) => {
      if (clusterMenuRef.current && !clusterMenuRef.current.contains(event.target)) {
        setShowClusterMenu(false);
      }
    };
    document.addEventListener('mousedown', handleClickOutside);
    return () => {
      document.removeEventListener('mousedown', handleClickOutside);
    };
  }, []);

  // Custom Enterprise Modal State
  const [modalState, setModalState] = useState({
    isOpen: false,
    title: '',
    message: '',
    type: 'success', // 'success' | 'info' | 'error'
    loading: false,
  });

  const closeModal = () => {
    setModalState((prev) => ({ ...prev, isOpen: false }));
  };

  const handleFix = async () => {
    setModalState({
      isOpen: true,
      title: lang === 'vi' ? 'Kiểm Tra & Chuẩn Đoán Engine WAF' : 'WAF Engine Diagnostic',
      message:
        lang === 'vi'
          ? 'Đang kiểm tra giao thức nhị phân SPOA, HAProxy filter và SQLite...'
          : 'Auditing binary SPOA and HAProxy engine...',
      type: 'info',
      loading: true,
    });

    try {
      const data = await wafApi.systemFix();
      setModalState({
        isOpen: true,
        title: lang === 'vi' ? 'Kiểm Toán WAF Engine Hoàn Tất' : 'WAF Engine Audit Complete',
        message:
          data.message ||
          (lang === 'vi'
            ? 'Toàn bộ tiến trình Coraza SPOA và HAProxy đang hoạt động chuẩn xác 100%.'
            : 'All WAF processes operational.'),
        type: 'success',
        loading: false,
      });
    } catch (e) {
      setModalState({
        isOpen: true,
        title: lang === 'vi' ? 'Sự Cố Kiểm Tra' : 'Diagnostic Error',
        message: String(e.message || e),
        type: 'error',
        loading: false,
      });
    }
  };

  const handleReboot = async () => {
    setModalState({
      isOpen: true,
      title: lang === 'vi' ? 'Làm Mới Cụm An Ninh WAF' : 'Reset WAF Telemetry Cluster',
      message:
        lang === 'vi'
          ? 'Đang xóa cache đệm và khởi tạo lại telemetry...'
          : 'Resetting cluster cache...',
      type: 'info',
      loading: true,
    });

    try {
      const data = await wafApi.systemReboot();
      setModalState({
        isOpen: true,
        title: lang === 'vi' ? 'Làm Mới Thành Công' : 'Cluster Refreshed',
        message:
          data.message ||
          (lang === 'vi'
            ? 'Đã làm mới bộ nhớ đệm và kết nối an ninh thành công.'
            : 'Security telemetry refreshed.'),
        type: 'success',
        loading: false,
      });
      if (onRefresh) onRefresh();
    } catch (e) {
      setModalState({
        isOpen: true,
        title: lang === 'vi' ? 'Lỗi Làm Mới' : 'Refresh Error',
        message: String(e.message || e),
        type: 'error',
        loading: false,
      });
    }
  };

  const toggleFullScreen = () => {
    if (!document.fullscreenElement) {
      document.documentElement.requestFullscreen().catch(() => {});
    } else {
      document.exitFullscreen().catch(() => {});
    }
  };

  const toggleSound = () => {
    if (!setSoundEnabled) return;
    const next = !soundEnabled;
    setSoundEnabled(next);
    if (next) {
      try {
        const ctx = new (window.AudioContext || window.webkitAudioContext)();
        const osc = ctx.createOscillator();
        const gain = ctx.createGain();
        osc.type = 'triangle';
        osc.frequency.setValueAtTime(587.33, ctx.currentTime);
        osc.frequency.exponentialRampToValueAtTime(880, ctx.currentTime + 0.12);
        gain.gain.setValueAtTime(0.08, ctx.currentTime);
        gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.2);
        osc.connect(gain);
        gain.connect(ctx.destination);
        osc.start();
        osc.stop(ctx.currentTime + 0.2);
      } catch {}
    }
  };

  const roleLabel = isSuperAdmin
    ? 'SUPER ADMIN'
    : isSecOps
    ? 'SECOPS'
    : isAuditor
    ? 'AUDITOR'
    : 'SECURITY';

  const roleClass = isSuperAdmin ? 'superadmin' : isSecOps ? 'secops' : 'auditor';

  return (
    <>
      <header className="aawaf-header-bar">
        {/* Left Section: Page Title & Realtime Security KPI */}
        <div className="header-title-left">
          <span className="hdr-title-txt">{title || t('hdr_title_overview')}</span>

          {/* Threat Metric Chip (Clearly labeled) */}
          <div
            className="hdr-threat-chip"
            title={
              lang === 'vi'
                ? `Tổng số ${Number(count).toLocaleString()} sự cố tấn công bị WAF phát hiện và ngăn chặn`
                : `Total ${Number(count).toLocaleString()} threats mitigated by WAF`
            }
          >
            <i className="fa-solid fa-shield-halved"></i>
            <span className="hdr-threat-val">{Number(count).toLocaleString()}</span>
            <span className="hdr-threat-lbl">{lang === 'vi' ? 'đã chặn' : 'blocked'}</span>
          </div>

          {/* Realtime WebSocket Stream Pill */}
          <div
            className={`hdr-ws-badge ${wsConnected ? 'online' : 'offline'}`}
            title={
              wsConnected
                ? lang === 'vi'
                  ? 'Kênh WebSocket SOC đang truyền phát dữ liệu thời gian thực'
                  : 'Realtime WebSocket feed operational'
                : lang === 'vi'
                ? 'Đang kết nối lại luồng dữ liệu thời gian thực...'
                : 'Reconnecting WebSocket stream...'
            }
          >
            <span className="hdr-pulse-dot"></span>
            <span>{wsConnected ? t('hdr_ws_live') : t('hdr_ws_reconnecting')}</span>
          </div>
        </div>

        {/* Right Section: Streamlined, Unified Controls */}
        <div className="header-actions-right">
          {/* 1. Council Demo Hub Trigger */}
          {onOpenDemo && (
            <button
              type="button"
              onClick={onOpenDemo}
              className="hdr-btn-demo"
              title={
                lang === 'vi'
                  ? 'Mở bộ kịch bản thực nghiệm trực quan phục vụ hội đồng nghiệm thu'
                  : 'Open Council Demo Showcase Hub'
              }
            >
              <i className="fa-solid fa-graduation-cap"></i>
              <span>{t('hdr_demo_council')}</span>
            </button>
          )}

          {/* 2. Cluster Operations Dropdown (Clean, Professional Engine Dispatcher) */}
          <div className="hdr-dropdown-container" ref={clusterMenuRef}>
            <button
              type="button"
              className={`hdr-btn-cluster ${showClusterMenu ? 'active' : ''}`}
              onClick={() => setShowClusterMenu(!showClusterMenu)}
              title={
                lang === 'vi'
                  ? 'Điều phối và vận hành cụm WAF Engine & Telemetry'
                  : 'WAF Cluster Engine & Telemetry Operations'
              }
            >
              <span className="hdr-cluster-dot"></span>
              <i className="fa-solid fa-server" style={{ color: '#059669', fontSize: '11.5px' }}></i>
              <span>{t('hdr_cluster_ops')}</span>
              <i className={`fa-solid fa-chevron-down hdr-chevron ${showClusterMenu ? 'rotate' : ''}`}></i>
            </button>

            {showClusterMenu && (
              <div className="hdr-dropdown-menu">
                <div className="hdr-dropdown-header">
                  <div className="hdr-dropdown-header-title">
                    <i className="fa-solid fa-shield-heart" style={{ color: '#10b981' }}></i>
                    <span>{t('hdr_cluster_title')}</span>
                  </div>
                  <span className="hdr-dropdown-badge">{t('hdr_cluster_status')}</span>
                </div>

                <div className="hdr-dropdown-body">
                  {/* Action 1: Diagnostic */}
                  <button
                    type="button"
                    className="hdr-dropdown-item"
                    onClick={() => {
                      setShowClusterMenu(false);
                      handleFix();
                    }}
                  >
                    <div className="hdr-item-icon bg-emerald">
                      <i className="fa-solid fa-screwdriver-wrench"></i>
                    </div>
                    <div className="hdr-item-content">
                      <span className="hdr-item-title">{t('hdr_engine_audit')}</span>
                      <span className="hdr-item-desc">{t('hdr_engine_audit_desc')}</span>
                    </div>
                  </button>

                  {/* Action 2: Reload */}
                  <button
                    type="button"
                    className="hdr-dropdown-item"
                    onClick={() => {
                      setShowClusterMenu(false);
                      handleReboot();
                    }}
                  >
                    <div className="hdr-item-icon bg-blue">
                      <i className="fa-solid fa-arrows-rotate"></i>
                    </div>
                    <div className="hdr-item-content">
                      <span className="hdr-item-title">{t('hdr_cluster_reload')}</span>
                      <span className="hdr-item-desc">{t('hdr_cluster_reload_desc')}</span>
                    </div>
                  </button>
                </div>

                <div className="hdr-dropdown-footer">
                  <span>HAProxy 2.8 LTS</span>
                  <span>•</span>
                  <span>Coraza v3 SPOA</span>
                  <span>•</span>
                  <span>Go Gin Core</span>
                </div>
              </div>
            )}
          </div>

          {/* 3. Utility Icons Group (Audio Alert & Fullscreen) */}
          {setSoundEnabled && (
            <button
              type="button"
              className={`hdr-icon-btn-round ${soundEnabled ? 'active' : ''}`}
              onClick={toggleSound}
              title={soundEnabled ? t('hdr_audio_on') : t('hdr_audio_off')}
            >
              <i className={`fa-solid ${soundEnabled ? 'fa-volume-high' : 'fa-volume-xmark'}`}></i>
            </button>
          )}

          <button
            type="button"
            className="hdr-icon-btn-round"
            onClick={toggleFullScreen}
            title={t('hdr_fullscreen')}
          >
            <i className="fa-solid fa-expand"></i>
          </button>

          {/* 4. Language Switcher (Compact Segmented Toggle) */}
          <div className="hdr-lang-switch">
            <button
              type="button"
              className={lang === 'vi' ? 'active' : ''}
              onClick={() => setLanguage('vi')}
              title="Tiếng Việt (Vietnamese)"
            >
              VI
            </button>
            <button
              type="button"
              className={lang === 'en' ? 'active' : ''}
              onClick={() => setLanguage('en')}
              title="English (International)"
            >
              EN
            </button>
          </div>

          {/* 5. Subtle Vertical Divider */}
          <div className="hdr-v-divider"></div>

          {/* 6. User Identity & RBAC Role Card */}
          {user && (
            <div className="hdr-user-pill">
              <div className="hdr-user-avatar">
                {user.username ? user.username.charAt(0).toUpperCase() : 'A'}
              </div>
              <div className="hdr-user-meta">
                <span className="hdr-user-name">{user.username}</span>
                <span className={`hdr-user-role-badge ${roleClass}`}>{roleLabel}</span>
              </div>
            </div>
          )}
        </div>
      </header>

      {/* Custom Enterprise Modal (Replaces browser alert) */}
      {modalState.isOpen && (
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
            zIndex: 99999,
            animation: 'fadeInPanel 0.15s ease',
          }}
          onClick={closeModal}
        >
          <div
            style={{
              background: '#ffffff',
              borderRadius: '14px',
              padding: '24px 28px',
              width: '100%',
              maxWidth: '480px',
              boxShadow: '0 25px 50px -12px rgba(0, 0, 0, 0.25)',
              border: '1px solid #e2e8f0',
              textAlign: 'left',
            }}
            onClick={(e) => e.stopPropagation()}
          >
            {/* Modal Header */}
            <div style={{ display: 'flex', alignItems: 'center', gap: '12px', marginBottom: '14px' }}>
              <div
                style={{
                  width: '42px',
                  height: '42px',
                  borderRadius: '10px',
                  background:
                    modalState.type === 'error'
                      ? '#fee2e2'
                      : modalState.type === 'info'
                      ? '#eff6ff'
                      : '#dcfce7',
                  color:
                    modalState.type === 'error'
                      ? '#dc2626'
                      : modalState.type === 'info'
                      ? '#2563eb'
                      : '#15803d',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  fontSize: '18px',
                }}
              >
                {modalState.loading ? (
                  <i className="fa-solid fa-spinner fa-spin"></i>
                ) : modalState.type === 'error' ? (
                  <i className="fa-solid fa-triangle-exclamation"></i>
                ) : modalState.type === 'info' ? (
                  <i className="fa-solid fa-circle-info"></i>
                ) : (
                  <i className="fa-solid fa-circle-check"></i>
                )}
              </div>
              <div>
                <h3 style={{ fontSize: '16px', fontWeight: 800, color: '#0f172a', margin: 0 }}>
                  {modalState.title}
                </h3>
                <span style={{ fontSize: '11px', color: '#64748b', fontWeight: 600 }}>
                  DLU WAF Enterprise Orchestration
                </span>
              </div>
            </div>

            {/* Modal Body */}
            <div
              style={{
                background: '#f8fafc',
                border: '1px solid #e2e8f0',
                borderRadius: '8px',
                padding: '14px 16px',
                fontSize: '13px',
                color: '#334155',
                lineHeight: 1.6,
                marginBottom: '20px',
                maxHeight: '200px',
                overflowY: 'auto',
                fontFamily: modalState.type === 'error' ? 'monospace' : 'inherit',
              }}
            >
              {modalState.message}
            </div>

            {/* Modal Footer */}
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '10px' }}>
              <button
                type="button"
                onClick={closeModal}
                disabled={modalState.loading}
                style={{
                  padding: '9px 24px',
                  borderRadius: '8px',
                  border: 'none',
                  background: modalState.type === 'error' ? '#ef4444' : '#2563eb',
                  color: '#ffffff',
                  fontSize: '13px',
                  fontWeight: 700,
                  cursor: 'pointer',
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '6px',
                  boxShadow: '0 2px 4px rgba(37, 99, 235, 0.25)',
                }}
              >
                <span>{lang === 'vi' ? 'Đã Hiểu / Đóng' : 'Acknowledge & Close'}</span>
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
