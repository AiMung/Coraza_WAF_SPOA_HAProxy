import React from 'react';
import { wafApi } from '../api/client';
import { useLanguage } from '../i18n/LanguageContext';

export default function Header({ title, stats, wsConnected, onRefresh }) {
  const { lang, setLanguage, t } = useLanguage();
  const count = stats?.total_attacks ?? 0;

  const handleFix = async () => {
    try {
      const data = await wafApi.systemFix();
      alert(data.message || (lang === 'vi' ? 'Engine hoạt động bình thường.' : 'Engine healthy.'));
    } catch (e) {
      alert(String(e.message || e));
    }
  };

  const handleReboot = async () => {
    try {
      const data = await wafApi.systemReboot();
      alert(data.message || (lang === 'vi' ? 'Đã làm mới cụm WAF thành công.' : 'Cluster refreshed.'));
      if (onRefresh) onRefresh();
    } catch (e) {
      alert(String(e.message || e));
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
    <header className="aawaf-header-bar">
      <div className="header-title-left">
        <span className="hdr-title-txt">{title || t('hdr_title_overview')}</span>
        <span className="hdr-count-badge" title={lang === 'vi' ? 'Tổng số sự cố chặn' : 'Total Intercepted Attacks'}>{count}</span>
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

        <button className="btn-link-action" onClick={handleFix}>{t('hdr_fix')}</button>
        <button className="btn-link-action" onClick={handleReboot}>{t('hdr_reboot')}</button>
      </div>
    </header>
  );
}

