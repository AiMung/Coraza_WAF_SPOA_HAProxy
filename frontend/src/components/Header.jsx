import React, { useState } from 'react';
import { wafApi } from '../api/client';
import { useLanguage } from '../i18n/LanguageContext';
import { useAuth } from '../context/AuthContext';

export default function Header({ title, stats, wsConnected, soundEnabled, setSoundEnabled, onRefresh, onOpenDemo }) {
  const { lang, setLanguage, t } = useLanguage();
  const { user, role, isSuperAdmin, isSecOps, isAuditor } = useAuth();
  const count = stats?.total_attacks ?? 0;

  // Custom Enterprise Modal State (Replacing ugly browser alert)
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
      message: lang === 'vi' ? 'Đang kiểm tra giao thức nhị phân SPOA, HAProxy filter và SQLite...' : 'Auditing binary SPOA and HAProxy engine...',
      type: 'info',
      loading: true,
    });

    try {
      const data = await wafApi.systemFix();
      setModalState({
        isOpen: true,
        title: lang === 'vi' ? 'Kiểm Toán WAF Engine Hoàn Tất' : 'WAF Engine Audit Complete',
        message: data.message || (lang === 'vi' ? 'Toàn bộ tiến trình Coraza SPOA và HAProxy đang hoạt động chuẩn xác 100%.' : 'All WAF processes operational.'),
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
      message: lang === 'vi' ? 'Đang xóa cache đệm và khởi tạo lại telemetry...' : 'Resetting cluster cache...',
      type: 'info',
      loading: true,
    });

    try {
      const data = await wafApi.systemReboot();
      setModalState({
        isOpen: true,
        title: lang === 'vi' ? 'Làm Mới Thành Công' : 'Cluster Refreshed',
        message: data.message || (lang === 'vi' ? 'Đã làm mới bộ nhớ đệm và kết nối an ninh thành công.' : 'Security telemetry refreshed.'),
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

  return (
    <>
      <header className="aawaf-header-bar">
        <div className="header-title-left">
          <span className="hdr-title-txt">{title || t('hdr_title_overview')}</span>
          <span className="hdr-count-badge" title={lang === 'vi' ? 'Tổng số sự cố chặn' : 'Total Intercepted Attacks'}>
            {count}
          </span>
          <span className={`hdr-ws-pill ${wsConnected ? 'on' : 'off'}`}>
            <span className="hdr-ws-dot"></span>
            {wsConnected ? t('hdr_ws_live') : t('hdr_ws_reconnecting')}
          </span>
          <i className="fa-solid fa-expand hdr-icon-btn" title={t('hdr_fullscreen')} onClick={toggleFullScreen}></i>
        </div>
        <div className="header-actions-right" style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
          {/* Language Switcher Pill */}
          <div
            style={{
              display: 'inline-flex',
              background: '#f1f5f9',
              padding: '2px',
              borderRadius: '8px',
              border: '1px solid #cbd5e1',
            }}
          >
            <button
              type="button"
              onClick={() => setLanguage('vi')}
              style={{
                padding: '4px 9px',
                borderRadius: '6px',
                border: 'none',
                background: lang === 'vi' ? '#ffffff' : 'transparent',
                color: lang === 'vi' ? '#0f172a' : '#64748b',
                fontWeight: lang === 'vi' ? 700 : 500,
                fontSize: '11px',
                cursor: 'pointer',
                boxShadow: lang === 'vi' ? '0 1px 2px rgba(0,0,0,0.08)' : 'none',
                transition: 'all 0.15s ease',
              }}
            >
              🇻🇳 VI
            </button>
            <button
              type="button"
              onClick={() => setLanguage('en')}
              style={{
                padding: '4px 9px',
                borderRadius: '6px',
                border: 'none',
                background: lang === 'en' ? '#ffffff' : 'transparent',
                color: lang === 'en' ? '#0f172a' : '#64748b',
                fontWeight: lang === 'en' ? 700 : 500,
                fontSize: '11px',
                cursor: 'pointer',
                boxShadow: lang === 'en' ? '0 1px 2px rgba(0,0,0,0.08)' : 'none',
                transition: 'all 0.15s ease',
              }}
            >
              🇬🇧 EN
            </button>
          </div>

          {/* SOC Audio Alert Toggle Button */}
          {setSoundEnabled && (
            <button
              type="button"
              onClick={() => {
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
              }}
              title={soundEnabled ? (lang === 'vi' ? 'Âm thanh cảnh báo SOC: Đang Bật' : 'SOC Audio Alerts: ON') : (lang === 'vi' ? 'Âm thanh cảnh báo SOC: Đã Tắt' : 'SOC Audio Alerts: OFF')}
              style={{
                padding: '5px 10px',
                borderRadius: '8px',
                border: soundEnabled ? '1px solid #86efac' : '1px solid #cbd5e1',
                background: soundEnabled ? '#f0fdf4' : '#f8fafc',
                color: soundEnabled ? '#15803d' : '#64748b',
                fontSize: '11.5px',
                fontWeight: 700,
                cursor: 'pointer',
                display: 'inline-flex',
                alignItems: 'center',
                gap: '5px',
                transition: 'all 0.15s ease',
              }}
            >
              <i className={`fa-solid ${soundEnabled ? 'fa-volume-high' : 'fa-volume-xmark'}`} style={{ color: soundEnabled ? '#16a34a' : '#94a3b8' }}></i>
              <span>{soundEnabled ? (lang === 'vi' ? 'Chuông SOC' : 'SOC Sound') : (lang === 'vi' ? 'Tắt Chuông' : 'Muted')}</span>
            </button>
          )}

          {/* Council Demo Showcase Hub Trigger */}
          <button
            type="button"
            onClick={onOpenDemo}
            title={lang === 'vi' ? 'Mở bộ kịch bản thực nghiệm trực quan phục vụ hội đồng nghiệm thu' : 'Open Council Demo Hub'}
            style={{
              padding: '5px 12px',
              borderRadius: '8px',
              border: '1px solid #c7d2fe',
              background: 'linear-gradient(135deg, #eef2ff 0%, #e0e7ff 100%)',
              color: '#4338ca',
              fontSize: '11.5px',
              fontWeight: 700,
              cursor: 'pointer',
              display: 'inline-flex',
              alignItems: 'center',
              gap: '6px',
              boxShadow: '0 1px 2px rgba(67, 56, 202, 0.08)',
              transition: 'all 0.15s ease',
            }}
          >
            <i className="fa-solid fa-graduation-cap" style={{ color: '#4f46e5' }}></i>
            <span>{lang === 'vi' ? 'Demo Hội Đồng' : 'Council Demo'}</span>
          </button>

          <button className="btn-link-action" onClick={handleFix}>
            <i className="fa-solid fa-screwdriver-wrench" style={{ marginRight: '6px' }}></i>
            {t('hdr_fix')}
          </button>
          <button className="btn-link-action" onClick={handleReboot}>
            <i className="fa-solid fa-arrows-rotate" style={{ marginRight: '6px' }}></i>
            {t('hdr_reboot')}
          </button>

          {/* User Profile & Role Badge */}
          {user && (
            <div
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: '8px',
                padding: '4px 10px',
                borderRadius: '8px',
                background: isSuperAdmin
                  ? 'rgba(168, 85, 247, 0.12)'
                  : isSecOps
                  ? 'rgba(14, 165, 233, 0.12)'
                  : 'rgba(16, 185, 129, 0.12)',
                border: isSuperAdmin
                  ? '1px solid rgba(168, 85, 247, 0.3)'
                  : isSecOps
                  ? '1px solid rgba(14, 165, 233, 0.3)'
                  : '1px solid rgba(16, 185, 129, 0.3)',
              }}
            >
              <div
                style={{
                  width: '24px',
                  height: '24px',
                  borderRadius: '50%',
                  background: isSuperAdmin ? '#a855f7' : isSecOps ? '#0284c7' : '#10b981',
                  color: '#ffffff',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  fontSize: '11px',
                  fontWeight: 700,
                }}
              >
                {user.username ? user.username.charAt(0).toUpperCase() : 'U'}
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', lineHeight: '1.1' }}>
                <span style={{ fontSize: '12px', fontWeight: 700, color: '#0f172a' }}>
                  {user.username}
                </span>
                <span
                  style={{
                    fontSize: '10px',
                    fontWeight: 700,
                    color: isSuperAdmin ? '#7e22ce' : isSecOps ? '#0369a1' : '#15803d',
                    textTransform: 'uppercase',
                  }}
                >
                  {isSuperAdmin ? '👑 Super Admin' : isSecOps ? '🛡️ SecOps' : '📋 Auditor'}
                </span>
              </div>
            </div>
          )}
        </div>
      </header>

      {/* Custom Enterprise Modal (Replaces ugly browser alert) */}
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
                      ? '#e0f2fe'
                      : '#dcfce7',
                  color:
                    modalState.type === 'error'
                      ? '#dc2626'
                      : modalState.type === 'info'
                      ? '#0284c7'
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
                  aaWAF Enterprise Orchestration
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
                  background: modalState.type === 'error' ? '#ef4444' : '#0284c7',
                  color: '#ffffff',
                  fontSize: '13px',
                  fontWeight: 700,
                  cursor: 'pointer',
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '6px',
                  boxShadow: '0 2px 4px rgba(2, 132, 199, 0.25)',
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
