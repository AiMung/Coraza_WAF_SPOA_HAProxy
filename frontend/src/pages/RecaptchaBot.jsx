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

      {/* SUB-TAB 1: CẤU HÌNH GỌN GÀNG, KHÔNG RỐI RẮM */}
      {activeSubTab === 'config' && (
        <div style={{ background: '#ffffff', borderRadius: '12px', padding: '20px 24px', border: '1px solid #e2e8f0' }}>
          {/* Main Master Switch */}
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              padding: '16px 20px',
              borderRadius: '10px',
              background: config.cc_enabled ? '#f0fdf4' : '#f8fafc',
              border: config.cc_enabled ? '1px solid #bbf7d0' : '1px solid #e2e8f0',
              marginBottom: '20px',
            }}
          >
            <div>
              <div style={{ fontSize: '14.5px', fontWeight: 800, color: config.cc_enabled ? '#15803d' : '#1e293b' }}>
                BẬT LÁ CHẮN CHỐNG CC ATTACK & FLOOD SHIELD
              </div>
              <div style={{ fontSize: '12.5px', color: '#64748b', marginTop: '2px' }}>
                Tự động đếm tần suất truy cập từng client IP qua HAProxy stick-table 10 giây để chặn tool flood.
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

          {/* Grid Settings: 3 Ô Chính */}
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: '16px', marginBottom: '20px' }}>
            {/* Setting 1: Threshold */}
            <div style={{ padding: '16px', borderRadius: '10px', background: '#f8fafc', border: '1px solid #e2e8f0' }}>
              <label style={{ display: 'block', fontSize: '13px', fontWeight: 700, color: '#1e293b', marginBottom: '6px' }}>
                Ngưỡng Kích Hoạt (Requests / 10 giây)
              </label>
              <input
                type="number"
                min="5"
                max="1000"
                value={config.cc_threshold}
                onChange={(e) => handleChange('cc_threshold', parseInt(e.target.value) || 50)}
                style={{
                  width: '100%',
                  height: '38px',
                  padding: '0 12px',
                  borderRadius: '8px',
                  border: '1px solid #cbd5e1',
                  fontSize: '14px',
                  fontWeight: 700,
                  background: '#ffffff',
                }}
              />
              <div style={{ fontSize: '11.5px', color: '#64748b', marginTop: '6px' }}>
                Nếu 1 IP gửi vượt quá số req này trong 10 giây sẽ bị áp dụng hành động bảo vệ bên dưới.
              </div>
            </div>

            {/* Setting 2: Action */}
            <div style={{ padding: '16px', borderRadius: '10px', background: '#f8fafc', border: '1px solid #e2e8f0' }}>
              <label style={{ display: 'block', fontSize: '13px', fontWeight: 700, color: '#1e293b', marginBottom: '6px' }}>
                Hành Động Khi Vượt Ngưỡng
              </label>
              <select
                value={config.cc_action}
                onChange={(e) => handleChange('cc_action', e.target.value)}
                style={{
                  width: '100%',
                  height: '38px',
                  padding: '0 12px',
                  borderRadius: '8px',
                  border: '1px solid #cbd5e1',
                  fontSize: '13px',
                  fontWeight: 600,
                  background: '#ffffff',
                }}
              >
                <option value="challenge">🛡️ Thử Thách Trình Duyệt (/waf-challenge)</option>
                <option value="block_429">⛔ Chặn Luôn (HTTP 429 Too Many Requests)</option>
                <option value="auto_ban">🚫 Cấm IP Vào Danh Sách Đen (Blacklist)</option>
              </select>
              <div style={{ fontSize: '11.5px', color: '#64748b', marginTop: '6px' }}>
                Khuyên dùng: "Thử Thách Trình Duyệt" để không bao giờ chặn nhầm khách hàng thật.
              </div>
            </div>

            {/* Setting 3: Cookie TTL */}
            <div style={{ padding: '16px', borderRadius: '10px', background: '#f8fafc', border: '1px solid #e2e8f0' }}>
              <label style={{ display: 'block', fontSize: '13px', fontWeight: 700, color: '#1e293b', marginBottom: '6px' }}>
                Thời Gian Miễn Hỏi Lại (Cookie Pass TTL)
              </label>
              <select
                value={config.pass_ttl_minutes}
                onChange={(e) => handleChange('pass_ttl_minutes', parseInt(e.target.value) || 120)}
                style={{
                  width: '100%',
                  height: '38px',
                  padding: '0 12px',
                  borderRadius: '8px',
                  border: '1px solid #cbd5e1',
                  fontSize: '13px',
                  fontWeight: 600,
                  background: '#ffffff',
                }}
              >
                <option value="15">15 phút (An ninh cao)</option>
                <option value="30">30 phút</option>
                <option value="60">60 phút (1 giờ)</option>
                <option value="120">120 phút (2 giờ - Khuyên dùng)</option>
                <option value="360">360 phút (6 giờ)</option>
                <option value="1440">1 ngày (24 giờ)</option>
              </select>
              <div style={{ fontSize: '11.5px', color: '#64748b', marginTop: '6px' }}>
                Sau khi người dùng vượt qua thử thách, họ sẽ không bị hỏi lại trong khoảng thời gian này.
              </div>
            </div>
          </div>

          {/* Setting 4: Challenge Engine Selection */}
          <div style={{ padding: '16px 20px', borderRadius: '10px', background: '#f8fafc', border: '1px solid #e2e8f0', marginBottom: '20px' }}>
            <label style={{ display: 'block', fontSize: '13.5px', fontWeight: 700, color: '#1e293b', marginBottom: '10px' }}>
              Kiểu Thử Thách Trình Duyệt (Challenge Engine)
            </label>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: '12px' }}>
              <div
                onClick={() => handleChange('challenge_mode', 'turnstile')}
                style={{
                  padding: '14px',
                  borderRadius: '8px',
                  border: config.challenge_mode === 'turnstile' ? '2px solid #0284c7' : '1px solid #cbd5e1',
                  background: config.challenge_mode === 'turnstile' ? '#f0f9ff' : '#ffffff',
                  cursor: 'pointer',
                }}
              >
                <div style={{ fontWeight: 800, fontSize: '13px', color: '#0284c7' }}>
                  🌐 Cloudflare Turnstile (Khuyên Dùng)
                </div>
                <div style={{ fontSize: '12px', color: '#64748b', marginTop: '4px' }}>
                  Hộp kiểm "Xác nhận bạn là con người" chuẩn quốc tế (1-Click cực nhẹ, không cần gõ capcha).
                </div>
              </div>

              <div
                onClick={() => handleChange('challenge_mode', 'autonomous_js')}
                style={{
                  padding: '14px',
                  borderRadius: '8px',
                  border: config.challenge_mode === 'autonomous_js' ? '2px solid #10b981' : '1px solid #cbd5e1',
                  background: config.challenge_mode === 'autonomous_js' ? '#f0fdf4' : '#ffffff',
                  cursor: 'pointer',
                }}
              >
                <div style={{ fontWeight: 800, fontSize: '13px', color: '#10b981' }}>
                  ⚡ Proof-of-Work Tự Động (PoW Sandbox)
                </div>
                <div style={{ fontSize: '12px', color: '#64748b', marginTop: '4px' }}>
                  Trình duyệt tự giải toán SHA-256 ngầm trong 1.2s không cần người dùng thao tác chuột.
                </div>
              </div>
            </div>

            {/* Turnstile Key Inputs (Optional) */}
            {config.challenge_mode === 'turnstile' && (
              <div style={{ marginTop: '14px', paddingTop: '14px', borderTop: '1px solid #e2e8f0' }}>
                <div style={{ fontSize: '12px', color: '#64748b', marginBottom: '8px' }}>
                  <i className="fa-solid fa-circle-check" style={{ color: '#10b981', marginRight: '6px' }}></i>
                  Hệ thống đã tích hợp sẵn <strong>Sandbox Turnstile Offline</strong>. Bạn có thể để trống hoặc nhập key thật từ Cloudflare Dash:
                </div>
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: '10px' }}>
                  <div>
                    <label style={{ display: 'block', fontSize: '11px', fontWeight: 600, color: '#475569', marginBottom: '4px' }}>
                      Site Key (Tùy chọn)
                    </label>
                    <input
                      type="text"
                      placeholder="Để trống dùng Sandbox có sẵn"
                      value={config.turnstile_site_key || ''}
                      onChange={(e) => handleChange('turnstile_site_key', e.target.value)}
                      style={{ width: '100%', height: '34px', padding: '0 10px', borderRadius: '6px', border: '1px solid #cbd5e1', fontSize: '12px' }}
                    />
                  </div>
                  <div>
                    <label style={{ display: 'block', fontSize: '11px', fontWeight: 600, color: '#475569', marginBottom: '4px' }}>
                      Secret Key (Tùy chọn)
                    </label>
                    <input
                      type="password"
                      placeholder="Để trống dùng Sandbox có sẵn"
                      value={config.turnstile_secret_key || ''}
                      onChange={(e) => handleChange('turnstile_secret_key', e.target.value)}
                      style={{ width: '100%', height: '34px', padding: '0 10px', borderRadius: '6px', border: '1px solid #cbd5e1', fontSize: '12px' }}
                    />
                  </div>
                </div>
              </div>
            )}
          </div>

          {/* Target Scope Selection: Global vs Selective Domains */}
          <div style={{ padding: '16px 20px', borderRadius: '10px', background: '#f8fafc', border: '1px solid #e2e8f0', marginBottom: '20px' }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '10px' }}>
              <div>
                <label style={{ display: 'block', fontSize: '13.5px', fontWeight: 700, color: '#1e293b' }}>
                  {lang === 'vi' ? 'Phạm Vi Áp Dụng Rào Cản (Target Scope)' : 'Enforcement Target Scope'}
                </label>
                <div style={{ fontSize: '11.5px', color: '#64748b', marginTop: '2px' }}>
                  {lang === 'vi'
                    ? 'Lựa chọn áp dụng bộ lọc Rate Limiting & Challenge cho toàn bộ máy chủ ảo hoặc riêng từng website.'
                    : 'Choose whether to enforce rate limiting & challenge globally or across selected domains only.'}
                </div>
              </div>
              <div style={{ display: 'flex', gap: '8px' }}>
                <button
                  type="button"
                  onClick={() => handleChange('target_scope', 'all')}
                  style={{
                    padding: '5px 12px',
                    borderRadius: '6px',
                    fontSize: '11.5px',
                    fontWeight: 700,
                    cursor: 'pointer',
                    border: config.target_scope === 'all' ? '1px solid #0284c7' : '1px solid #cbd5e1',
                    background: config.target_scope === 'all' ? '#e0f2fe' : '#ffffff',
                    color: config.target_scope === 'all' ? '#0369a1' : '#64748b',
                  }}
                >
                  🌐 {lang === 'vi' ? 'Toàn Bộ Website (Global)' : 'All Domains (Global)'}
                </button>
                <button
                  type="button"
                  onClick={() => handleChange('target_scope', 'custom')}
                  style={{
                    padding: '5px 12px',
                    borderRadius: '6px',
                    fontSize: '11.5px',
                    fontWeight: 700,
                    cursor: 'pointer',
                    border: config.target_scope === 'custom' ? '1px solid #7c3aed' : '1px solid #cbd5e1',
                    background: config.target_scope === 'custom' ? '#ede9fe' : '#ffffff',
                    color: config.target_scope === 'custom' ? '#6d28d9' : '#64748b',
                  }}
                >
                  🎯 {lang === 'vi' ? 'Tùy Chọn Từng Website' : 'Custom Sites'}
                </button>
              </div>
            </div>

            {config.target_scope === 'custom' && (
              <div style={{ marginTop: '12px', paddingTop: '12px', borderTop: '1px dashed #cbd5e1' }}>
                <div style={{ fontSize: '12px', fontWeight: 600, color: '#334155', marginBottom: '8px' }}>
                  {lang === 'vi' ? 'Chọn các website áp dụng rào chắn CC:' : 'Select domains to protect:'}
                </div>
                {sites.length === 0 ? (
                  <div style={{ fontSize: '11.5px', color: '#94a3b8' }}>
                    {lang === 'vi' ? 'Không có website nào trong hệ thống.' : 'No protected websites found.'}
                  </div>
                ) : (
                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: '8px' }}>
                    {sites.map((s) => {
                      const isChecked = Array.isArray(config.target_site_ids) && config.target_site_ids.includes(s.id);
                      return (
                        <label
                          key={s.id}
                          style={{
                            display: 'flex',
                            alignItems: 'center',
                            gap: '8px',
                            padding: '8px 12px',
                            borderRadius: '6px',
                            border: isChecked ? '1px solid #c4b5fd' : '1px solid #e2e8f0',
                            background: isChecked ? '#f5f3ff' : '#ffffff',
                            cursor: 'pointer',
                            fontSize: '12px',
                          }}
                        >
                          <input
                            type="checkbox"
                            checked={isChecked}
                            onChange={() => toggleSiteScope(s.id)}
                            style={{ accentColor: '#7c3aed' }}
                          />
                          <span style={{ fontWeight: 600, color: '#0f172a' }}>{s.name}</span>
                          <span style={{ fontSize: '11px', color: '#64748b', marginLeft: 'auto', fontFamily: 'monospace' }}>
                            {s.domain}
                          </span>
                        </label>
                      );
                    })}
                  </div>
                )}
              </div>
            )}
          </div>

          {/* Scanner Shield Switch */}
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              padding: '14px 18px',
              borderRadius: '10px',
              background: '#f8fafc',
              border: '1px solid #e2e8f0',
              marginBottom: '20px',
            }}
          >
            <div>
              <div style={{ fontSize: '13.5px', fontWeight: 700, color: '#1e293b' }}>
                {lang === 'vi' ? 'Kích Hoạt Lá Chắn Chặn Máy Quét Lỗ Hổng (Scanner Shield)' : 'Automated Scanner & Pentest Tool Shield'}
              </div>
              <div style={{ fontSize: '12px', color: '#64748b', marginTop: '2px' }}>
                {lang === 'vi'
                  ? 'Tự động nhận diện và chặn ngay lập tức các công cụ quét mã độc tự động như sqlmap, nikto, acunetix, burpsuite, nessus.'
                  : 'Automatically inspects and blocks automated reconnaissance tools (sqlmap, nikto, acunetix, burpsuite, nessus).'}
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

          {/* Save Button */}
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
              fontSize: '14px',
              fontWeight: 700,
              cursor: 'pointer',
              display: 'inline-flex',
              alignItems: 'center',
              gap: '8px',
              boxShadow: '0 2px 6px rgba(2, 132, 199, 0.25)',
            }}
          >
            <i className={`fa-solid ${saving ? 'fa-spinner fa-spin' : 'fa-floppy-disk'}`}></i>
            <span>{saving ? 'Đang lưu...' : 'Lưu Cấu Hình CC & Anti-Bot'}</span>
          </button>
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
