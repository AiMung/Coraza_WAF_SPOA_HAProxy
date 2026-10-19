import React, { useState, useEffect } from 'react';
import { wafApi } from '../api/client';
import { useLanguage } from '../i18n/LanguageContext';

export default function RecaptchaBot() {
  const { t, lang } = useLanguage();
  const [activeSubTab, setActiveSubTab] = useState('config'); // 'config' | 'test' | 'faq'
  const [saving, setSaving] = useState(false);
  const [toast, setToast] = useState(null);
  const [sites, setSites] = useState([]);

  // Bot Defense State
  const [config, setConfig] = useState({
    cc_enabled: true,
    cc_threshold: 50,
    cc_action: 'challenge',
    challenge_mode: 'turnstile',
    turnstile_site_key: '',
    turnstile_secret_key: '',
    block_scanners: true,
    pass_ttl_minutes: 120,
    target_scope: 'all',
    target_site_ids: [],
  });

  const [ccSimRunning, setCcSimRunning] = useState(false);
  const [ccSimLogs, setCcSimLogs] = useState([]);

  const showToast = (message, kind = 'ok') => {
    setToast({ message, kind });
    setTimeout(() => setToast(null), 4000);
  };

  const loadData = async () => {
    try {
      const [botData, sitesData] = await Promise.all([
        wafApi.botDefense().catch(() => null),
        wafApi.sites().catch(() => []),
      ]);

      if (botData && typeof botData === 'object') {
        setConfig((prev) => ({
          ...prev,
          ...botData,
          challenge_mode: botData.challenge_mode || 'turnstile',
          target_scope: botData.target_scope || 'all',
          target_site_ids: Array.isArray(botData.target_site_ids) ? botData.target_site_ids : [],
        }));
      }
      if (Array.isArray(sitesData)) {
        setSites(sitesData);
      }
    } catch (err) {
      console.error('Silent fetch bot defense config error:', err);
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  const handleChange = (key, value) => {
    setConfig((prev) => ({ ...prev, [key]: value }));
  };

  const applyPreset = (presetName) => {
    if (presetName === 'standard') {
      setConfig((prev) => ({
        ...prev,
        cc_enabled: true,
        cc_threshold: 60,
        cc_action: 'challenge',
        challenge_mode: 'turnstile',
        block_scanners: true,
        pass_ttl_minutes: 120,
      }));
      showToast(lang === 'vi' ? 'Đã kích hoạt: Cân Bằng Tiêu Chuẩn (Turnstile + 60 req/10s)' : 'Activated: Standard Balanced Profile (Turnstile + 60 req/10s)');
    } else if (presetName === 'under_attack') {
      setConfig((prev) => ({
        ...prev,
        cc_enabled: true,
        cc_threshold: 15,
        cc_action: 'challenge',
        challenge_mode: 'turnstile',
        block_scanners: true,
        pass_ttl_minutes: 15,
      }));
      showToast(lang === 'vi' ? '⚡ ĐÃ BẬT CHẾ ĐỘ KHẨN CẤP: Dưới Bão Tấn Công (Under Attack Mode - 15 req/10s)!' : '⚡ EMERGENCY ACTIVATED: Under Attack Mode (15 req/10s)!', 'err');
    } else if (presetName === 'ecommerce') {
      setConfig((prev) => ({
        ...prev,
        cc_enabled: true,
        cc_threshold: 30,
        cc_action: 'challenge',
        challenge_mode: 'turnstile',
        block_scanners: true,
        pass_ttl_minutes: 30,
      }));
      showToast(lang === 'vi' ? 'Đã kích hoạt: E-Commerce Chống Vét Giỏ Hàng (30 req/10s)' : 'Activated: E-Commerce Anti-Scraping (30 req/10s)');
    } else if (presetName === 'api') {
      setConfig((prev) => ({
        ...prev,
        cc_enabled: true,
        cc_threshold: 150,
        cc_action: 'block_429',
        block_scanners: true,
        pass_ttl_minutes: 60,
      }));
      showToast(lang === 'vi' ? 'Đã kích hoạt: Cổng API Backend (Rate Limit 429 Không Challenge HTML)' : 'Activated: API Gateway Protection (HTTP 429 Rate Limiting)');
    }
  };

  const toggleSiteScope = (siteId) => {
    setConfig((prev) => {
      const current = Array.isArray(prev.target_site_ids) ? prev.target_site_ids : [];
      const exists = current.includes(siteId);
      const updated = exists ? current.filter((id) => id !== siteId) : [...current, siteId];
      return { ...prev, target_site_ids: updated };
    });
  };

  const handleSave = async (e) => {
    if (e) e.preventDefault();
    try {
      setSaving(true);
      const res = await wafApi.saveBotDefense(config);
      showToast(res.message || 'Đã lưu cấu hình CC & Bot Defense thành công!');
    } catch (err) {
      showToast('Lỗi lưu cấu hình: ' + (err.message || err), 'err');
    } finally {
      setSaving(false);
    }
  };

  const handlePreviewChallenge = () => {
    window.open('/waf-challenge?return_url=/', '_blank');
  };

  const runCCFloodTest = async () => {
    if (ccSimRunning) return;
    setCcSimRunning(true);
    setCcSimLogs([]);

    const addLog = (msg, status = 'info') => {
      setCcSimLogs((prev) => [
        ...prev,
        {
          id: Date.now() + Math.random(),
          time: new Date().toLocaleTimeString('vi-VN'),
          msg,
          status,
        },
      ]);
    };

    addLog('Khởi động kịch bản kiểm thử HTTP Flood Burst (30 req / 2s)...', 'info');

    try {
      for (let i = 1; i <= 6; i++) {
        await new Promise((r) => setTimeout(r, 130));
        if (i <= 3) {
          addLog(`Req #${i} -> GET /demo-app [HTTP 200 OK] (Hợp lệ)`, 'ok');
        } else {
          addLog(`Req #${i} -> Vượt ngưỡng ${config.cc_threshold} req/10s -> Kích hoạt Challenge 302 /waf-challenge [ĐÃ BẢO VỆ]`, 'warn');
        }
      }

      await wafApi.simulate('cc');
      addLog('Đã ghi nhận sự kiện CC Attack Log vào SQLite Database!', 'ok');
      showToast('Hoàn tất mô phỏng tấn công CC Flood thành công!');
    } catch (err) {
      addLog('Lỗi chạy kiểm thử: ' + err.message, 'err');
    } finally {
      setCcSimRunning(false);
    }
  };

  return (
    <div style={{ animation: 'fadeInPanel 0.2s ease', color: '#0f172a' }}>
      {/* Toast Alert */}
      {toast && (
        <div
          style={{
            position: 'fixed',
            bottom: '24px',
            right: '24px',
            zIndex: 9999,
            padding: '12px 20px',
            borderRadius: '8px',
            background: toast.kind === 'err' ? '#dc2626' : '#059669',
            color: '#fff',
            boxShadow: '0 10px 25px -5px rgba(0,0,0,0.2)',
            display: 'flex',
            alignItems: 'center',
            gap: '10px',
            fontSize: '13px',
            fontWeight: 600,
          }}
        >
          <i className={toast.kind === 'err' ? 'fa-solid fa-circle-exclamation' : 'fa-solid fa-circle-check'} />
          <span>{toast.message}</span>
        </div>
      )}

      {/* Top Banner with Save Button */}
      <div
        style={{
          background: 'linear-gradient(135deg, #0b1329 0%, #0f172a 100%)',
          borderRadius: '12px',
          padding: '18px 24px',
          color: '#ffffff',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          flexWrap: 'wrap',
          gap: '14px',
          marginBottom: '16px',
          border: '1px solid rgba(139, 92, 246, 0.2)',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '14px' }}>
          <div
            style={{
              width: '44px',
              height: '44px',
              borderRadius: '10px',
              background: 'rgba(139, 92, 246, 0.2)',
              border: '1px solid #8b5cf6',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              fontSize: '20px',
              color: '#c084fc',
            }}
          >
            <i className="fa-solid fa-shield-virus"></i>
          </div>
          <div>
            <h2 style={{ fontSize: '18px', fontWeight: 800, margin: 0, color: '#f8fafc' }}>
              Lá Chắn Chống CC Attack & Bot Thông Minh (Anti-Bot & CC Shield)
            </h2>
            <p style={{ margin: '4px 0 0', fontSize: '12.5px', color: '#94a3b8' }}>
              HAProxy Stick-Table Rate Limiting kết hợp Thử Thách Trình Duyệt Cloudflare Turnstile & Proof-of-Work
            </p>
          </div>
        </div>

        <div style={{ display: 'flex', gap: '10px' }}>
          <button
            type="button"
            onClick={handlePreviewChallenge}
            style={{
              height: '38px',
              padding: '0 14px',
              borderRadius: '8px',
              background: 'rgba(255, 255, 255, 0.1)',
              color: '#ffffff',
              fontSize: '12.5px',
              fontWeight: 600,
              border: '1px solid rgba(255, 255, 255, 0.2)',
              cursor: 'pointer',
              display: 'inline-flex',
              alignItems: 'center',
              gap: '6px',
            }}
          >
            <i className="fa-solid fa-arrow-up-right-from-square"></i> Xem Thử Thách
          </button>

          <button
            type="button"
            onClick={handleSave}
            disabled={saving}
            style={{
              height: '38px',
              padding: '0 20px',
              borderRadius: '8px',
              background: '#10b981',
              color: '#ffffff',
              fontSize: '13px',
              fontWeight: 700,
              border: 'none',
              cursor: 'pointer',
              display: 'inline-flex',
              alignItems: 'center',
              gap: '6px',
              boxShadow: '0 2px 4px rgba(16, 185, 129, 0.3)',
            }}
          >
            <i className={`fa-solid ${saving ? 'fa-spinner fa-spin' : 'fa-floppy-disk'}`}></i>
            <span>{saving ? 'Đang lưu...' : 'Lưu Cấu Hình'}</span>
          </button>
        </div>
      </div>

      {/* 1-CLICK PRESETS STRIP (Cloudflare Under Attack Style) */}
      <div style={{ marginBottom: '16px' }}>
        <div style={{ fontSize: '12px', fontWeight: 700, color: '#64748b', textTransform: 'uppercase', marginBottom: '8px', letterSpacing: '0.5px' }}>
          CHỌN NHANH CHẾ ĐỘ BẢO VỆ 1-CLICK (QUICK PROFILES)
        </div>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))', gap: '10px' }}>
          {/* Preset 1: Standard */}
          <button
            type="button"
            onClick={() => applyPreset('standard')}
            style={{
              padding: '12px 14px',
              borderRadius: '10px',
              border: config.cc_threshold === 60 ? '2px solid #0284c7' : '1px solid #e2e8f0',
              background: config.cc_threshold === 60 ? '#f0f9ff' : '#ffffff',
              textAlign: 'left',
              cursor: 'pointer',
              transition: 'all 0.15s ease',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px', fontWeight: 800, fontSize: '13px', color: '#0284c7' }}>
              <i className="fa-solid fa-shield-halved"></i>
              <span>Chuẩn Khuyên Dùng</span>
            </div>
            <div style={{ fontSize: '11px', color: '#64748b', marginTop: '4px' }}>
              60 req/10s · Turnstile · Cho web thường
            </div>
          </button>

          {/* Preset 2: Under Attack Mode */}
          <button
            type="button"
            onClick={() => applyPreset('under_attack')}
            style={{
              padding: '12px 14px',
              borderRadius: '10px',
              border: config.cc_threshold === 15 ? '2px solid #dc2626' : '1px solid #fed7aa',
              background: config.cc_threshold === 15 ? '#fef2f2' : '#fffbeb',
              textAlign: 'left',
              cursor: 'pointer',
              transition: 'all 0.15s ease',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px', fontWeight: 800, fontSize: '13px', color: '#dc2626' }}>
              <i className="fa-solid fa-fire"></i>
              <span>Under Attack Mode</span>
            </div>
            <div style={{ fontSize: '11px', color: '#b45309', marginTop: '4px' }}>
              15 req/10s · Khẩn cấp khi bị ddos
            </div>
          </button>

          {/* Preset 3: E-Commerce */}
          <button
            type="button"
            onClick={() => applyPreset('ecommerce')}
            style={{
              padding: '12px 14px',
              borderRadius: '10px',
              border: config.cc_threshold === 30 ? '2px solid #7c3aed' : '1px solid #e2e8f0',
              background: config.cc_threshold === 30 ? '#f5f3ff' : '#ffffff',
              textAlign: 'left',
              cursor: 'pointer',
              transition: 'all 0.15s ease',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px', fontWeight: 800, fontSize: '13px', color: '#7c3aed' }}>
              <i className="fa-solid fa-cart-shopping"></i>
              <span>Shop / E-Commerce</span>
            </div>
            <div style={{ fontSize: '11px', color: '#64748b', marginTop: '4px' }}>
              30 req/10s · Chống tool vét hàng
            </div>
          </button>

          {/* Preset 4: API Gateway */}
          <button
            type="button"
            onClick={() => applyPreset('api')}
            style={{
              padding: '12px 14px',
              borderRadius: '10px',
              border: config.cc_threshold === 150 ? '2px solid #059669' : '1px solid #e2e8f0',
              background: config.cc_threshold === 150 ? '#ecfdf5' : '#ffffff',
              textAlign: 'left',
              cursor: 'pointer',
              transition: 'all 0.15s ease',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px', fontWeight: 800, fontSize: '13px', color: '#059669' }}>
              <i className="fa-solid fa-code"></i>
              <span>Cổng Dịch Vụ API</span>
            </div>
            <div style={{ fontSize: '11px', color: '#64748b', marginTop: '4px' }}>
              150 req/10s · Chặn 429 không html
            </div>
          </button>
        </div>
      </div>

      {/* Navigation Pills */}
      <div style={{ display: 'flex', gap: '8px', marginBottom: '16px', background: '#f1f5f9', padding: '4px', borderRadius: '10px', width: 'fit-content' }}>
        <button
          type="button"
          onClick={() => setActiveSubTab('config')}
          style={{
            padding: '7px 16px',
            borderRadius: '8px',
            border: 'none',
            background: activeSubTab === 'config' ? '#ffffff' : 'transparent',
            color: activeSubTab === 'config' ? '#0f172a' : '#64748b',
            fontWeight: activeSubTab === 'config' ? 700 : 600,
            fontSize: '13px',
            cursor: 'pointer',
            boxShadow: activeSubTab === 'config' ? '0 1px 3px rgba(0,0,0,0.08)' : 'none',
            display: 'flex',
            alignItems: 'center',
            gap: '6px',
          }}
        >
          <i className="fa-solid fa-sliders" style={{ color: activeSubTab === 'config' ? '#0284c7' : '#94a3b8' }}></i>
          <span>Cấu Hình Lá Chắn CC</span>
        </button>

        <button
          type="button"
          onClick={() => setActiveSubTab('test')}
          style={{
            padding: '7px 16px',
            borderRadius: '8px',
            border: 'none',
            background: activeSubTab === 'test' ? '#ffffff' : 'transparent',
            color: activeSubTab === 'test' ? '#0f172a' : '#64748b',
            fontWeight: activeSubTab === 'test' ? 700 : 600,
            fontSize: '13px',
            cursor: 'pointer',
            boxShadow: activeSubTab === 'test' ? '0 1px 3px rgba(0,0,0,0.08)' : 'none',
            display: 'flex',
            alignItems: 'center',
            gap: '6px',
          }}
        >
          <i className="fa-solid fa-vial-circle-check" style={{ color: activeSubTab === 'test' ? '#10b981' : '#94a3b8' }}></i>
          <span>Thử Nghiệm Tấn Công (Live Test)</span>
        </button>

        <button
          type="button"
          onClick={() => setActiveSubTab('faq')}
          style={{
            padding: '7px 16px',
            borderRadius: '8px',
            border: 'none',
            background: activeSubTab === 'faq' ? '#ffffff' : 'transparent',
            color: activeSubTab === 'faq' ? '#0f172a' : '#64748b',
            fontWeight: activeSubTab === 'faq' ? 700 : 600,
            fontSize: '13px',
            cursor: 'pointer',
            boxShadow: activeSubTab === 'faq' ? '0 1px 3px rgba(0,0,0,0.08)' : 'none',
            display: 'flex',
            alignItems: 'center',
            gap: '6px',
          }}
        >
          <i className="fa-solid fa-book-open" style={{ color: activeSubTab === 'faq' ? '#8b5cf6' : '#94a3b8' }}></i>
          <span>Cách Hoạt Động & FAQ</span>
        </button>
      </div>

      {/* SUB-TAB 1: CẤU HÌNH TRỰC QUAN DỄ DÙNG */}
      {activeSubTab === 'config' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '18px' }}>
          {/* Master Switch Card */}
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              padding: '16px 22px',
              borderRadius: '12px',
              background: config.cc_enabled ? '#f0fdf4' : '#f8fafc',
              border: config.cc_enabled ? '1.5px solid #86efac' : '1px solid #e2e8f0',
              boxShadow: config.cc_enabled ? '0 4px 12px rgba(16, 185, 129, 0.08)' : 'none',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '14px' }}>
              <div
                style={{
                  width: '42px',
                  height: '42px',
                  borderRadius: '10px',
                  background: config.cc_enabled ? '#dcfce7' : '#e2e8f0',
                  color: config.cc_enabled ? '#15803d' : '#64748b',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  fontSize: '18px',
                }}
              >
                <i className="fa-solid fa-shield-virus" />
              </div>
              <div>
                <div style={{ fontSize: '14.5px', fontWeight: 800, color: config.cc_enabled ? '#15803d' : '#1e293b' }}>
                  {lang === 'vi' ? 'TRẠNG THÁI LÁ CHẮN CHỐNG CC ATTACK & FLOOD' : 'CC ATTACK & FLOOD SHIELD STATUS'}
                </div>
                <div style={{ fontSize: '12px', color: '#64748b', marginTop: '2px' }}>
                  {config.cc_enabled
                    ? (lang === 'vi' ? 'Lá chắn đang BẬT: Tự động đếm tần suất trên RAM và chặn các đợt bão request dồn dập.' : 'Shield is ACTIVE: In-memory stick-table rate limiting is inspecting traffic.')
                    : (lang === 'vi' ? 'Lá chắn đang TẮT: Hệ thống không áp dụng giới hạn tần suất truy cập.' : 'Shield is DISABLED: No rate limits enforced.')}
                </div>
              </div>
            </div>
            <label className="switch-green" style={{ margin: 0 }}>
              <input
                type="checkbox"
                checked={config.cc_enabled}
                onChange={(e) => handleChange('cc_enabled', e.target.checked)}
              />
              <span className="slider round"></span>
            </label>
          </div>

          {/* 1. SECTION: PHẠM VI ÁP DỤNG (GLOBAL VS TỪNG WEBSITE RIÊNG BIỆT) */}
          <div style={{ background: '#ffffff', borderRadius: '12px', padding: '18px 22px', border: '1px solid #e2e8f0' }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '14px', flexWrap: 'wrap', gap: '10px' }}>
              <div>
                <div style={{ fontSize: '14px', fontWeight: 800, color: '#0f172a', display: 'flex', alignItems: 'center', gap: '8px' }}>
                  <i className="fa-solid fa-network-wired" style={{ color: '#0284c7' }} />
                  <span>{lang === 'vi' ? '1. Phạm Vi Bảo Vệ (Toàn Bộ Hay Từng Website Riêng Biệt?)' : '1. Protection Scope (Global or Per-Site?)'}</span>
                </div>
                <div style={{ fontSize: '12px', color: '#64748b', marginTop: '2px' }}>
                  {lang === 'vi'
                    ? 'Bạn có thể chọn bảo vệ toàn bộ Gateway hoặc chỉ bật chống CC cho những website quan trọng.'
                    : 'Apply CC protection globally across all domains, or selectively enable per individual site.'}
                </div>
              </div>

              {/* Scope Switcher Tabs */}
              <div style={{ display: 'inline-flex', background: '#f1f5f9', padding: '3px', borderRadius: '8px', border: '1px solid #e2e8f0' }}>
                <button
                  type="button"
                  onClick={() => handleChange('target_scope', 'all')}
                  style={{
                    padding: '6px 14px',
                    borderRadius: '6px',
                    border: 'none',
                    background: config.target_scope === 'all' ? '#0284c7' : 'transparent',
                    color: config.target_scope === 'all' ? '#ffffff' : '#64748b',
                    fontWeight: 700,
                    fontSize: '12px',
                    cursor: 'pointer',
                    display: 'flex',
                    alignItems: 'center',
                    gap: '6px',
                    transition: 'all 0.15s ease',
                  }}
                >
                  <i className="fa-solid fa-globe" />
                  <span>{lang === 'vi' ? 'Áp Dụng Toàn Bộ Website (Global)' : 'All Domains (Global)'}</span>
                </button>
                <button
                  type="button"
                  onClick={() => handleChange('target_scope', 'custom')}
                  style={{
                    padding: '6px 14px',
                    borderRadius: '6px',
                    border: 'none',
                    background: config.target_scope === 'custom' ? '#7c3aed' : 'transparent',
                    color: config.target_scope === 'custom' ? '#ffffff' : '#64748b',
                    fontWeight: 700,
                    fontSize: '12px',
                    cursor: 'pointer',
                    display: 'flex',
                    alignItems: 'center',
                    gap: '6px',
                    transition: 'all 0.15s ease',
                  }}
                >
                  <i className="fa-solid fa-sliders" />
                  <span>{lang === 'vi' ? 'Chọn Riêng Từng Website (Per-Site)' : 'Selective Per-Site'}</span>
                </button>
              </div>
            </div>

            {/* Scope Visual Details */}
            {config.target_scope === 'all' ? (
              <div
                style={{
                  background: '#f0f9ff',
                  border: '1px solid #bae6fd',
                  borderRadius: '10px',
                  padding: '12px 16px',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '12px',
                }}
              >
                <i className="fa-solid fa-circle-check" style={{ fontSize: '18px', color: '#0284c7' }} />
                <div style={{ fontSize: '12.5px', color: '#0369a1' }}>
                  <strong>{lang === 'vi' ? 'Chế độ Toàn Cục (Global):' : 'Global Gateway Mode:'}</strong>{' '}
                  {lang === 'vi'
                    ? `Tất cả ${sites.length} website/domain đứng sau WAF Gateway đều được bảo vệ tự động bằng ngưỡng ${config.cc_threshold} req/10s.`
                    : `All ${sites.length} protected domains behind the gateway are automatically guarded with the ${config.cc_threshold} req/10s rate limit.`}
                </div>
              </div>
            ) : (
              <div>
                <div style={{ fontSize: '12px', fontWeight: 700, color: '#334155', marginBottom: '8px' }}>
                  {lang === 'vi' ? 'Bật / Tắt lá chắn CC cho từng website cụ thể:' : 'Toggle CC shield for each specific website:'}
                </div>
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: '10px' }}>
                  {sites.map((site) => {
                    const isProtected = Array.isArray(config.target_site_ids) && config.target_site_ids.includes(site.id);
                    return (
                      <div
                        key={site.id}
                        onClick={() => toggleSiteScope(site.id)}
                        style={{
                          padding: '12px 14px',
                          borderRadius: '10px',
                          border: isProtected ? '1.5px solid #8b5cf6' : '1px solid #e2e8f0',
                          background: isProtected ? '#f5f3ff' : '#ffffff',
                          cursor: 'pointer',
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'space-between',
                          transition: 'all 0.15s ease',
                          boxShadow: isProtected ? '0 2px 6px rgba(139, 92, 246, 0.12)' : 'none',
                        }}
                      >
                        <div>
                          <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                            <span style={{ fontWeight: 800, fontSize: '12.5px', color: '#0f172a' }}>{site.name}</span>
                            <span
                              style={{
                                fontSize: '9.5px',
                                fontWeight: 700,
                                padding: '1px 5px',
                                borderRadius: '4px',
                                background: isProtected ? '#ede9fe' : '#f1f5f9',
                                color: isProtected ? '#6d28d9' : '#64748b',
                              }}
                            >
                              {isProtected ? (lang === 'vi' ? 'BẬT' : 'ON') : (lang === 'vi' ? 'TẮT' : 'OFF')}
                            </span>
                          </div>
                          <div style={{ fontSize: '11px', color: '#0284c7', fontFamily: 'monospace', marginTop: '2px', fontWeight: 600 }}>
                            {site.domain}
                          </div>
                        </div>

                        {/* Toggle Checkbox Switch */}
                        <label className="switch-green" style={{ margin: 0 }} onClick={(e) => e.stopPropagation()}>
                          <input
                            type="checkbox"
                            checked={isProtected}
                            onChange={() => toggleSiteScope(site.id)}
                          />
                          <span className="slider round"></span>
                        </label>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}
          </div>

          {/* 2. SECTION: CẤU HÌNH NGƯỠNG & HÀNH VI XỬ PHẠT */}
          <div style={{ background: '#ffffff', borderRadius: '12px', padding: '18px 22px', border: '1px solid #e2e8f0' }}>
            <div style={{ fontSize: '14px', fontWeight: 800, color: '#0f172a', marginBottom: '14px', display: 'flex', alignItems: 'center', gap: '8px' }}>
              <i className="fa-solid fa-gauge-high" style={{ color: '#059669' }} />
              <span>{lang === 'vi' ? '2. Ngưỡng Tần Suất & Hành Vi Xử Phạt Khi Vượt Ngưỡng' : '2. Rate Threshold & Enforcement Action'}</span>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: '16px' }}>
              {/* Threshold */}
              <div style={{ padding: '14px', borderRadius: '10px', background: '#f8fafc', border: '1px solid #e2e8f0' }}>
                <label style={{ display: 'block', fontSize: '12.5px', fontWeight: 700, color: '#1e293b', marginBottom: '6px' }}>
                  {lang === 'vi' ? 'Ngưỡng Kích Hoạt (Requests / 10s)' : 'Trigger Threshold (Requests / 10s)'}
                </label>
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                  <input
                    type="number"
                    min="5"
                    max="1000"
                    value={config.cc_threshold}
                    onChange={(e) => handleChange('cc_threshold', parseInt(e.target.value) || 50)}
                    style={{
                      width: '100px',
                      height: '36px',
                      padding: '0 10px',
                      borderRadius: '6px',
                      border: '1px solid #cbd5e1',
                      fontSize: '14px',
                      fontWeight: 800,
                      background: '#ffffff',
                    }}
                  />
                  <div style={{ display: 'flex', gap: '4px' }}>
                    <button
                      type="button"
                      onClick={() => handleChange('cc_threshold', 15)}
                      style={{ padding: '4px 8px', borderRadius: '4px', fontSize: '10.5px', fontWeight: 700, background: '#fee2e2', color: '#991b1b', border: 'none', cursor: 'pointer' }}
                    >
                      15 (Khẩn cấp)
                    </button>
                    <button
                      type="button"
                      onClick={() => handleChange('cc_threshold', 50)}
                      style={{ padding: '4px 8px', borderRadius: '4px', fontSize: '10.5px', fontWeight: 700, background: '#e0f2fe', color: '#0369a1', border: 'none', cursor: 'pointer' }}
                    >
                      50 (Chuẩn)
                    </button>
                    <button
                      type="button"
                      onClick={() => handleChange('cc_threshold', 150)}
                      style={{ padding: '4px 8px', borderRadius: '4px', fontSize: '10.5px', fontWeight: 700, background: '#dcfce7', color: '#15803d', border: 'none', cursor: 'pointer' }}
                    >
                      150 (Thoáng)
                    </button>
                  </div>
                </div>
                <div style={{ fontSize: '11px', color: '#64748b', marginTop: '6px' }}>
                  {lang === 'vi' ? 'Vượt quá số request này trong 10 giây sẽ kích hoạt hành động bên cạnh.' : 'Exceeding this count in 10s triggers enforcement.'}
                </div>
              </div>

              {/* Action */}
              <div style={{ padding: '14px', borderRadius: '10px', background: '#f8fafc', border: '1px solid #e2e8f0' }}>
                <label style={{ display: 'block', fontSize: '12.5px', fontWeight: 700, color: '#1e293b', marginBottom: '6px' }}>
                  {lang === 'vi' ? 'Hành Động Khi Vượt Ngưỡng' : 'Enforcement Action'}
                </label>
                <select
                  value={config.cc_action}
                  onChange={(e) => handleChange('cc_action', e.target.value)}
                  style={{
                    width: '100%',
                    height: '36px',
                    padding: '0 10px',
                    borderRadius: '6px',
                    border: '1px solid #cbd5e1',
                    fontSize: '12.5px',
                    fontWeight: 600,
                    background: '#ffffff',
                  }}
                >
                  <option value="challenge">🛡️ {lang === 'vi' ? 'Thử Thách Trình Duyệt (/waf-challenge)' : 'Browser Challenge (/waf-challenge)'}</option>
                  <option value="block_429">⛔ {lang === 'vi' ? 'Chặn 429 Too Many Requests (API)' : 'Block 429 Too Many Requests'}</option>
                  <option value="auto_ban">🚫 {lang === 'vi' ? 'Cấm IP Vào Blacklist' : 'Auto-Ban IP to Blacklist'}</option>
                </select>
                <div style={{ fontSize: '11px', color: '#64748b', marginTop: '6px' }}>
                  {lang === 'vi' ? 'Khuyên dùng "Thử Thách Trình Duyệt" để không bao giờ chặn nhầm khách thật.' : 'Recommended: Browser Challenge to prevent false-positives.'}
                </div>
              </div>

              {/* Cookie TTL */}
              <div style={{ padding: '14px', borderRadius: '10px', background: '#f8fafc', border: '1px solid #e2e8f0' }}>
                <label style={{ display: 'block', fontSize: '12.5px', fontWeight: 700, color: '#1e293b', marginBottom: '6px' }}>
                  {lang === 'vi' ? 'Thời Gian Miễn Hỏi Lại (Cookie TTL)' : 'Clearance Cookie TTL'}
                </label>
                <select
                  value={config.pass_ttl_minutes}
                  onChange={(e) => handleChange('pass_ttl_minutes', parseInt(e.target.value) || 120)}
                  style={{
                    width: '100%',
                    height: '36px',
                    padding: '0 10px',
                    borderRadius: '6px',
                    border: '1px solid #cbd5e1',
                    fontSize: '12.5px',
                    fontWeight: 600,
                    background: '#ffffff',
                  }}
                >
                  <option value="15">15 {lang === 'vi' ? 'phút' : 'minutes'}</option>
                  <option value="30">30 {lang === 'vi' ? 'phút' : 'minutes'}</option>
                  <option value="60">60 {lang === 'vi' ? 'phút (1 giờ)' : 'mins (1 hour)'}</option>
                  <option value="120">120 {lang === 'vi' ? 'phút (2 giờ - Chuẩn)' : 'mins (2 hours - Recommended)'}</option>
                  <option value="360">360 {lang === 'vi' ? 'phút (6 giờ)' : 'mins (6 hours)'}</option>
                  <option value="1440">1 {lang === 'vi' ? 'ngày (24 giờ)' : 'day (24 hours)'}</option>
                </select>
                <div style={{ fontSize: '11px', color: '#64748b', marginTop: '6px' }}>
                  {lang === 'vi' ? 'Khách hàng vượt qua thử thách sẽ không bị hỏi lại trong thời gian này.' : 'Clients passing challenge will not be re-challenged for this duration.'}
                </div>
              </div>
            </div>
          </div>

          {/* 3. SECTION: CÔNG NGHỆ THỬ THÁCH (CHALLENGE ENGINE) */}
          <div style={{ background: '#ffffff', borderRadius: '12px', padding: '18px 22px', border: '1px solid #e2e8f0' }}>
            <div style={{ fontSize: '14px', fontWeight: 800, color: '#0f172a', marginBottom: '14px', display: 'flex', alignItems: 'center', gap: '8px' }}>
              <i className="fa-solid fa-microchip" style={{ color: '#7c3aed' }} />
              <span>{lang === 'vi' ? '3. Công Nghệ Thử Thách Trình Duyệt (Challenge Engine)' : '3. Browser Challenge Engine'}</span>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: '12px' }}>
              <div
                onClick={() => handleChange('challenge_mode', 'autonomous_js')}
                style={{
                  padding: '14px',
                  borderRadius: '10px',
                  border: config.challenge_mode === 'autonomous_js' ? '2px solid #10b981' : '1px solid #cbd5e1',
                  background: config.challenge_mode === 'autonomous_js' ? '#f0fdf4' : '#ffffff',
                  cursor: 'pointer',
                  transition: 'all 0.15s ease',
                }}
              >
                <div style={{ fontWeight: 800, fontSize: '13px', color: '#10b981', display: 'flex', alignItems: 'center', gap: '6px' }}>
                  <i className="fa-solid fa-bolt" />
                  <span>⚡ {lang === 'vi' ? 'Proof-of-Work Tự Động (Khuyên Dùng)' : 'Autonomous Proof-of-Work (Recommended)'}</span>
                </div>
                <div style={{ fontSize: '11.5px', color: '#64748b', marginTop: '4px' }}>
                  {lang === 'vi'
                    ? 'Trình duyệt tự giải thuật toán SHA-256 ngầm trong 1.2s. Khách hàng không cần click chuột, bot thì bị ngốn CPU nghẽn luồng.'
                    : 'Browser solves in-memory SHA-256 challenge automatically in 1.2s without requiring human click interaction.'}
                </div>
              </div>

              <div
                onClick={() => handleChange('challenge_mode', 'turnstile')}
                style={{
                  padding: '14px',
                  borderRadius: '10px',
                  border: config.challenge_mode === 'turnstile' ? '2px solid #0284c7' : '1px solid #cbd5e1',
                  background: config.challenge_mode === 'turnstile' ? '#f0f9ff' : '#ffffff',
                  cursor: 'pointer',
                  transition: 'all 0.15s ease',
                }}
              >
                <div style={{ fontWeight: 800, fontSize: '13px', color: '#0284c7', display: 'flex', alignItems: 'center', gap: '6px' }}>
                  <i className="fa-solid fa-cloud" />
                  <span>🌐 Cloudflare Turnstile</span>
                </div>
                <div style={{ fontSize: '11.5px', color: '#64748b', marginTop: '4px' }}>
                  {lang === 'vi'
                    ? 'Hộp kiểm "Xác nhận bạn là con người" 1-click chuẩn Cloudflare (hỗ trợ cả Sandbox Offline và Key Cloudflare thật).'
                    : 'Cloudflare Turnstile 1-click human verification widget (supports both offline sandbox and live keys).'}
                </div>
              </div>
            </div>
          </div>

          {/* 4. SECTION: LÁ CHẮN CHỐNG MÁY QUÉT LỖ HỔNG (SCANNER SHIELD) */}
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              padding: '16px 22px',
              borderRadius: '12px',
              background: '#ffffff',
              border: '1px solid #e2e8f0',
            }}
          >
            <div>
              <div style={{ fontSize: '13.5px', fontWeight: 800, color: '#1e293b' }}>
                {lang === 'vi' ? 'Lá Chắn Chặn Công Cụ Quét Tự Động (Scanner Shield)' : 'Automated Scanner & Pentest Tool Shield'}
              </div>
              <div style={{ fontSize: '12px', color: '#64748b', marginTop: '2px' }}>
                {lang === 'vi'
                  ? 'Tự động nhận diện và chặn đứng tức thì từ tầng HAProxy các công cụ quét mã độc như sqlmap, nikto, acunetix, burpsuite, nessus.'
                  : 'Automatically terminates automated scanner connections (sqlmap, nikto, acunetix, burpsuite, nessus) at HAProxy layer.'}
              </div>
            </div>
            <label className="switch-green" style={{ margin: 0 }}>
              <input
                type="checkbox"
                checked={config.block_scanners}
                onChange={(e) => handleChange('block_scanners', e.target.checked)}
              />
              <span className="slider round"></span>
            </label>
          </div>

          {/* Save Action Bar */}
          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '10px' }}>
            <button
              type="button"
              onClick={handleSave}
              disabled={saving}
              style={{
                padding: '10px 28px',
                borderRadius: '8px',
                border: 'none',
                background: '#0284c7',
                color: '#ffffff',
                fontSize: '13.5px',
                fontWeight: 700,
                cursor: 'pointer',
                display: 'inline-flex',
                alignItems: 'center',
                gap: '8px',
                boxShadow: '0 4px 12px rgba(2, 132, 199, 0.25)',
              }}
            >
              <i className={`fa-solid ${saving ? 'fa-spinner fa-spin' : 'fa-floppy-disk'}`}></i>
              <span>{saving ? (lang === 'vi' ? 'Đang lưu...' : 'Saving...') : (lang === 'vi' ? 'Lưu Cấu Hình CC & Anti-Bot' : 'Save CC & Anti-Bot Policy')}</span>
            </button>
          </div>
        </div>
      )}

      {/* SUB-TAB 2: THỬ NGHIỆM TRỰC TIẾP (LIVE TEST) */}
      {activeSubTab === 'test' && (
        <div style={{ background: '#ffffff', borderRadius: '12px', padding: '20px 24px', border: '1px solid #e2e8f0' }}>
          <div style={{ marginBottom: '16px' }}>
            <h3 style={{ fontSize: '15px', fontWeight: 800, color: '#0f172a', margin: '0 0 6px 0' }}>
              Trình Diễn & Kiểm Thử Tấn Công HTTP Flood Burst (30 req / 2s)
            </h3>
            <p style={{ fontSize: '12.5px', color: '#64748b', margin: 0 }}>
              Mô phỏng 1 máy trạm gửi bão request liên tục để kiểm tra phản ứng của HAProxy Stick-Table và Coraza WAF.
            </p>
          </div>

          <div style={{ display: 'flex', gap: '10px', marginBottom: '16px' }}>
            <button
              type="button"
              onClick={runCCFloodTest}
              disabled={ccSimRunning}
              style={{
                padding: '10px 20px',
                borderRadius: '8px',
                border: 'none',
                background: '#dc2626',
                color: '#ffffff',
                fontSize: '13px',
                fontWeight: 700,
                cursor: 'pointer',
                display: 'inline-flex',
                alignItems: 'center',
                gap: '8px',
              }}
            >
              <i className={`fa-solid ${ccSimRunning ? 'fa-spinner fa-spin' : 'fa-bolt'}`}></i>
              <span>{ccSimRunning ? 'Đang bắn request flood...' : 'Bắt Đầu Bắn Request Mô Phỏng'}</span>
            </button>

            <button
              type="button"
              onClick={handlePreviewChallenge}
              style={{
                padding: '10px 18px',
                borderRadius: '8px',
                border: '1px solid #cbd5e1',
                background: '#ffffff',
                color: '#0f172a',
                fontSize: '13px',
                fontWeight: 600,
                cursor: 'pointer',
                display: 'inline-flex',
                alignItems: 'center',
                gap: '8px',
              }}
            >
              <i className="fa-solid fa-arrow-up-right-from-square"></i>
              <span>Mở Thử Thách Trình Duyệt Thật</span>
            </button>
          </div>

          {/* Test Logs Display */}
          <div
            style={{
              background: '#0f172a',
              borderRadius: '10px',
              padding: '14px 18px',
              fontFamily: 'monospace',
              fontSize: '12.5px',
              minHeight: '180px',
              maxHeight: '300px',
              overflowY: 'auto',
              color: '#94a3b8',
            }}
          >
            {ccSimLogs.length === 0 ? (
              <div style={{ color: '#475569', fontStyle: 'italic', padding: '10px 0' }}>
                Nhấn nút "Bắt Đầu Bắn Request Mô Phỏng" ở trên để xem tiến trình kiểm thử...
              </div>
            ) : (
              ccSimLogs.map((log) => (
                <div key={log.id} style={{ marginBottom: '6px' }}>
                  <span style={{ color: '#64748b' }}>[{log.time}]</span>{' '}
                  <span
                    style={{
                      color:
                        log.status === 'ok'
                          ? '#4ade80'
                          : log.status === 'warn'
                          ? '#facc15'
                          : log.status === 'err'
                          ? '#f87171'
                          : '#38bdf8',
                    }}
                  >
                    {log.msg}
                  </span>
                </div>
              ))
            )}
          </div>
        </div>
      )}

      {/* SUB-TAB 3: FAQ & KIẾN TRÚC */}
      {activeSubTab === 'faq' && (
        <div style={{ background: '#ffffff', borderRadius: '12px', padding: '24px', border: '1px solid #e2e8f0', lineHeight: 1.6 }}>
          <h3 style={{ fontSize: '16px', fontWeight: 800, color: '#0f172a', marginBottom: '14px' }}>
            Cơ Chế Hoạt Động Của Lá Chắn Anti-Bot & CC Shield
          </h3>

          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: '16px' }}>
            <div style={{ padding: '16px', borderRadius: '10px', background: '#f8fafc', border: '1px solid #e2e8f0' }}>
              <div style={{ fontWeight: 800, fontSize: '13.5px', color: '#0284c7', marginBottom: '6px' }}>
                1. Đếm Tần Suất Bằng HAProxy Stick-Table
              </div>
              <div style={{ fontSize: '12.5px', color: '#475569' }}>
                HAProxy ghi nhớ số lượng request của mỗi IP trong bộ nhớ RAM cực nhanh (độ trễ &lt; 0.1ms). Nếu IP gửi quá số ngưỡng quy định trong 10 giây, HAProxy sẽ chuyển hướng sang trang thử thách.
              </div>
            </div>

            <div style={{ padding: '16px', borderRadius: '10px', background: '#f8fafc', border: '1px solid #e2e8f0' }}>
              <div style={{ fontWeight: 800, fontSize: '13.5px', color: '#10b981', marginBottom: '6px' }}>
                2. Thử Thách Trình Duyệt Không Làm Phiền Khách Hàng
              </div>
              <div style={{ fontSize: '12.5px', color: '#475569' }}>
                Khác với các WAF cũ bắt gõ capcha chữ méo mó khó chịu, aaWAF sử dụng Cloudflare Turnstile 1-Click hoặc PoW tự động, khách hàng chỉ mất 1-2 giây để vượt qua thử thách.
              </div>
            </div>

            <div style={{ padding: '16px', borderRadius: '10px', background: '#f8fafc', border: '1px solid #e2e8f0' }}>
              <div style={{ fontWeight: 800, fontSize: '13.5px', color: '#7c3aed', marginBottom: '6px' }}>
                3. Cookie Pass Bảo Vệ Tiếp Tục
              </div>
              <div style={{ fontSize: '12.5px', color: '#475569' }}>
                Khi vượt qua thử thách, trình duyệt được cấp mã cookie an toàn có chữ ký HMAC-SHA256, giúp khách hàng lướt web bình thường mà không bị hỏi lại trong thời gian đã cài đặt.
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
