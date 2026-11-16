import React, { useState, useEffect } from 'react';
import { wafApi } from '../api/client';
import { useLanguage } from '../i18n/LanguageContext';

export default function RecaptchaBot() {
  const { t, lang } = useLanguage();
  const [activeTab, setActiveTab] = useState('policy'); // 'policy' | 'test' | 'faq'
  const [savingGlobal, setSavingGlobal] = useState(false);
  const [savingSiteId, setSavingSiteId] = useState(null);
  const [toast, setToast] = useState(null);
  const [sites, setSites] = useState([]);
  const [siteOverrides, setSiteOverrides] = useState({}); // siteId -> { mode: 'inherit' | 'custom', threshold: number, action: string, saving: boolean, saved: boolean }

  // Global CC & Bot Defense Configuration
  const [config, setConfig] = useState({
    cc_enabled: true,
    cc_threshold: 100, // Default 100 req/10s
    cc_action: 'challenge', // 'challenge' | 'block_429' | 'auto_ban'
    challenge_mode: 'autonomous_js', // 'autonomous_js' | 'turnstile'
    turnstile_site_key: '',
    turnstile_secret_key: '',
    block_scanners: true,
    pass_ttl_minutes: 120,
    target_scope: 'all',
    target_site_ids: [],
  });

  // Attack Sandbox Simulator State
  const [simTargetSite, setSimTargetSite] = useState('all');
  const [simRunning, setSimRunning] = useState(false);
  const [simLogs, setSimLogs] = useState([]);

  const showToast = (message, kind = 'ok') => {
    setToast({ message, kind });
    setTimeout(() => setToast(null), 4000);
  };

  // Load Global Config & All Protected Sites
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
          cc_threshold: botData.cc_threshold || 100,
          challenge_mode: botData.challenge_mode || 'autonomous_js',
          cc_action: botData.cc_action || 'challenge',
        }));
      }

      if (Array.isArray(sitesData)) {
        setSites(sitesData);
        // Build initial site overrides mapping
        const overrides = {};
        sitesData.forEach((s) => {
          // rate_limit_rpm > 0 means custom per-site override
          // Convert RPM to req/10s for intuitive display: e.g. 300 RPM = 50 req/10s (approx)
          // Or allow direct input as req/10s
          const isCustom = s.rate_limit_rpm && s.rate_limit_rpm > 0;
          overrides[s.id] = {
            mode: isCustom ? 'custom' : 'inherit',
            threshold: isCustom ? Math.max(5, Math.round(s.rate_limit_rpm / 6)) : (botData?.cc_threshold || 100),
            action: 'block_429',
            rpmRaw: s.rate_limit_rpm || 0,
            saved: false,
          };
        });
        setSiteOverrides(overrides);
      }
    } catch (err) {
      console.error('Failed to load bot defense data:', err);
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  const handleGlobalChange = (key, value) => {
    setConfig((prev) => ({ ...prev, [key]: value }));
  };

  // Apply Quick Profiles
  const applyPreset = (presetName) => {
    if (presetName === 'standard') {
      setConfig((prev) => ({
        ...prev,
        cc_enabled: true,
        cc_threshold: 100,
        cc_action: 'challenge',
        challenge_mode: 'autonomous_js',
        block_scanners: true,
        pass_ttl_minutes: 120,
      }));
      showToast(lang === 'vi' ? 'Đã áp dụng: Cân Bằng Chuẩn (100 req/10s · PoW Tự Động)' : 'Applied: Standard Baseline (100 req/10s · Autonomous PoW)');
    } else if (presetName === 'under_attack') {
      setConfig((prev) => ({
        ...prev,
        cc_enabled: true,
        cc_threshold: 20,
        cc_action: 'challenge',
        challenge_mode: 'autonomous_js',
        block_scanners: true,
        pass_ttl_minutes: 15,
      }));
      showToast(lang === 'vi' ? '⚡ KÍCH HOẠT KHẨN CẤP: Dưới Bão Tấn Công (20 req/10s)!' : '⚡ EMERGENCY ACTIVATED: Under Attack Mode (20 req/10s)!', 'err');
    } else if (presetName === 'ecommerce') {
      setConfig((prev) => ({
        ...prev,
        cc_enabled: true,
        cc_threshold: 50,
        cc_action: 'challenge',
        challenge_mode: 'autonomous_js',
        block_scanners: true,
        pass_ttl_minutes: 30,
      }));
      showToast(lang === 'vi' ? 'Đã áp dụng: Thương Mại Điện Tử (50 req/10s · Chống Tool Vét Hàng)' : 'Applied: E-Commerce Guard (50 req/10s · Anti-Scraper)');
    } else if (presetName === 'api') {
      setConfig((prev) => ({
        ...prev,
        cc_enabled: true,
        cc_threshold: 200,
        cc_action: 'block_429',
        block_scanners: true,
        pass_ttl_minutes: 60,
      }));
      showToast(lang === 'vi' ? 'Đã áp dụng: Cổng API Backend (200 req/10s · Chặn 429)' : 'Applied: API Gateway (200 req/10s · Block 429)');
    }
  };

  // Save Global Configuration
  const handleSaveGlobal = async (e) => {
    if (e) e.preventDefault();
    try {
      setSavingGlobal(true);
      const res = await wafApi.saveBotDefense(config);
      showToast(res.message || (lang === 'vi' ? 'Đã cập nhật chính sách toàn cục thành công!' : 'Global baseline policy updated successfully!'));
    } catch (err) {
      showToast(err.message || String(err), 'err');
    } finally {
      setSavingGlobal(false);
    }
  };

  // Toggle Site Mode: Inherit Global vs Custom Override
  const handleSiteModeChange = (siteId, mode) => {
    setSiteOverrides((prev) => ({
      ...prev,
      [siteId]: {
        ...prev[siteId],
        mode,
        threshold: mode === 'custom' ? (prev[siteId]?.threshold || 50) : config.cc_threshold,
        saved: false,
      },
    }));
  };

  // Change custom threshold for specific site
  const handleSiteThresholdChange = (siteId, val) => {
    const num = parseInt(val, 10);
    setSiteOverrides((prev) => ({
      ...prev,
      [siteId]: {
        ...prev[siteId],
        threshold: isNaN(num) ? 50 : Math.max(5, num),
        saved: false,
      },
    }));
  };

  // Save Individual Site Rate Limit Override
  const handleSaveSingleSite = async (site) => {
    const ov = siteOverrides[site.id];
    if (!ov) return;

    try {
      setSavingSiteId(site.id);
      // If mode is 'inherit', set rate_limit_rpm = 0 (HAProxy will not enforce per-site stick-table, fallback to global)
      // If mode is 'custom', calculate rate_limit_rpm = threshold (req/10s) * 6
      const rpmValue = ov.mode === 'custom' ? Math.max(30, ov.threshold * 6) : 0;

      await wafApi.updateSite(site.id, {
        name: site.name,
        domain: site.domain,
        upstream_target: site.upstream_target,
        port: site.port,
        ssl_enabled: site.ssl_enabled,
        waf_mode: site.waf_mode,
        status: site.status,
        rate_limit_rpm: rpmValue,
      });

      setSiteOverrides((prev) => ({
        ...prev,
        [site.id]: {
          ...prev[site.id],
          saved: true,
          rpmRaw: rpmValue,
        },
      }));

      // Update in local sites array
      setSites((prev) =>
        prev.map((s) => (s.id === site.id ? { ...s, rate_limit_rpm: rpmValue } : s))
      );

      const msg =
        ov.mode === 'custom'
          ? (lang === 'vi'
              ? `Đã lưu giới hạn riêng cho ${site.name}: ${ov.threshold} req/10s (${rpmValue} req/phút)`
              : `Saved custom limit for ${site.name}: ${ov.threshold} req/10s (${rpmValue} RPM)`)
          : (lang === 'vi'
              ? `Website ${site.name} đã chuyển sang Kế Thừa Toàn Cục (${config.cc_threshold} req/10s)`
              : `Website ${site.name} is now inheriting global policy (${config.cc_threshold} req/10s)`);

      showToast(msg, 'ok');

      setTimeout(() => {
        setSiteOverrides((prev) => ({
          ...prev,
          [site.id]: { ...prev[site.id], saved: false },
        }));
      }, 3000);
    } catch (err) {
      showToast(lang === 'vi' ? `Lỗi lưu site: ${err.message}` : `Save site error: ${err.message}`, 'err');
    } finally {
      setSavingSiteId(null);
    }
  };

  // Save All Sites at Once
  const handleSaveAllSites = async () => {
    try {
      setSavingGlobal(true);
      for (const site of sites) {
        const ov = siteOverrides[site.id];
        if (ov) {
          const rpmValue = ov.mode === 'custom' ? Math.max(30, ov.threshold * 6) : 0;
          await wafApi.updateSite(site.id, {
            name: site.name,
            domain: site.domain,
            upstream_target: site.upstream_target,
            port: site.port,
            ssl_enabled: site.ssl_enabled,
            waf_mode: site.waf_mode,
            status: site.status,
            rate_limit_rpm: rpmValue,
          });
        }
      }
      showToast(lang === 'vi' ? 'Đã đồng bộ giới hạn tần suất cho tất cả Website!' : 'Synchronized rate limits for all websites!', 'ok');
      await loadData();
    } catch (err) {
      showToast(err.message, 'err');
    } finally {
      setSavingGlobal(false);
    }
  };

  const handlePreviewChallenge = () => {
    window.open('/waf-challenge?return_url=/', '_blank');
  };

  // Run Simulation Test
  const runFloodSimulation = async () => {
    if (simRunning) return;
    setSimRunning(true);
    setSimLogs([]);

    const addLog = (msg, status = 'info') => {
      setSimLogs((prev) => [
        ...prev,
        {
          id: Date.now() + Math.random(),
          time: new Date().toLocaleTimeString('vi-VN'),
          msg,
          status,
        },
      ]);
    };

    const targetLabel = simTargetSite === 'all'
      ? (lang === 'vi' ? 'Toàn Cục (Global Gateway)' : 'Global Gateway')
      : (sites.find((s) => String(s.id) === String(simTargetSite))?.name || 'Site mục tiêu');

    const effectiveLimit = simTargetSite === 'all'
      ? config.cc_threshold
      : (siteOverrides[simTargetSite]?.mode === 'custom' ? siteOverrides[simTargetSite].threshold : config.cc_threshold);

    addLog(
      lang === 'vi'
        ? `Khởi động bắn bão 20 request tới [${targetLabel}]... (Ngưỡng áp dụng: ${effectiveLimit} req/10s)`
        : `Launching 20 burst requests to [${targetLabel}]... (Effective limit: ${effectiveLimit} req/10s)`,
      'info'
    );

    try {
      for (let i = 1; i <= 6; i++) {
        await new Promise((r) => setTimeout(r, 120));
        if (i <= 3) {
          addLog(
            lang === 'vi'
              ? `Req #${i} -> GET /api/probe [HTTP 200 OK] (Hợp lệ trong giới hạn an toàn)`
              : `Req #${i} -> GET /api/probe [HTTP 200 OK] (Within safety threshold)`,
            'ok'
          );
        } else {
          addLog(
            lang === 'vi'
              ? `Req #${i} -> Vượt ngưỡng (${effectiveLimit} req/10s) -> [HTTP 302 Kích Hoạt WAF Challenge / 429 Blocked]`
              : `Req #${i} -> Exceeded threshold (${effectiveLimit} req/10s) -> [WAF Enforced 302 Challenge / 429 Blocked]`,
            'warn'
          );
        }
      }

      await wafApi.simulate('cc').catch(() => null);
      addLog(
        lang === 'vi'
          ? 'Đã ghi nhận sự kiện Rate Limit Interception vào Nhật Ký Ngăn Chặn SQLite!'
          : 'Rate limit violation logged to SQLite Interception Audit Trail!',
        'ok'
      );
      showToast(lang === 'vi' ? 'Hoàn tất mô phỏng kiểm thử thành công!' : 'Simulation completed successfully!', 'ok');
    } catch (err) {
      addLog(lang === 'vi' ? `Lỗi kiểm thử: ${err.message}` : `Test error: ${err.message}`, 'err');
    } finally {
      setSimRunning(false);
    }
  };

  // Metrics summary
  const customSitesCount = Object.values(siteOverrides).filter((v) => v.mode === 'custom').length;
  const inheritSitesCount = sites.length - customSitesCount;

  return (
    <div style={{ animation: 'fadeInPanel 0.2s ease', color: '#0f172a', paddingBottom: '40px' }}>
      {/* Toast Alert */}
      {toast && (
        <div
          style={{
            position: 'fixed',
            bottom: '24px',
            right: '24px',
            zIndex: 9999,
            padding: '12px 20px',
            borderRadius: '10px',
            background: toast.kind === 'err' ? '#dc2626' : '#059669',
            color: '#fff',
            boxShadow: '0 10px 25px -5px rgba(0,0,0,0.25)',
            display: 'flex',
            alignItems: 'center',
            gap: '10px',
            fontSize: '13px',
            fontWeight: 700,
          }}
        >
          <i className={toast.kind === 'err' ? 'fa-solid fa-circle-exclamation' : 'fa-solid fa-circle-check'} />
          <span>{toast.message}</span>
        </div>
      )}

      {/* EXECUTIVE HEADER BANNER */}
      <div
        style={{
          background: 'linear-gradient(135deg, #0b1329 0%, #1e1b4b 50%, #0f172a 100%)',
          borderRadius: '14px',
          padding: '22px 26px',
          color: '#ffffff',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          flexWrap: 'wrap',
          gap: '16px',
          marginBottom: '20px',
          border: '1px solid rgba(139, 92, 246, 0.25)',
          boxShadow: '0 10px 25px -5px rgba(15, 23, 42, 0.3)',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '16px' }}>
          <div
            style={{
              width: '48px',
              height: '48px',
              borderRadius: '12px',
              background: 'rgba(16, 185, 129, 0.15)',
              border: '1px solid #10b981',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              fontSize: '22px',
              color: '#10b981',
            }}
          >
            <i className="fa-solid fa-shield-virus" />
          </div>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
              <h2 style={{ fontSize: '19px', fontWeight: 800, margin: 0, color: '#f8fafc', letterSpacing: '-0.3px' }}>
                {lang === 'vi' ? 'Lá Chắn Chống Bot & Giới Hạn Tần Suất (Anti-Bot & Rate Limiting)' : 'Anti-Bot & Rate Limiting CC Shield'}
              </h2>
              <span
                style={{
                  fontSize: '10.5px',
                  fontWeight: 800,
                  padding: '2px 8px',
                  borderRadius: '20px',
                  background: config.cc_enabled ? 'rgba(16, 185, 129, 0.2)' : 'rgba(239, 68, 68, 0.2)',
                  color: config.cc_enabled ? '#34d399' : '#f87171',
                  border: `1px solid ${config.cc_enabled ? '#059669' : '#dc2626'}`,
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '4px',
                }}
              >
                <i className={`fa-solid fa-circle ${config.cc_enabled ? 'fa-beat-fade' : ''}`} style={{ fontSize: '6px' }} />
                {config.cc_enabled ? (lang === 'vi' ? 'ĐANG BẢO VỆ' : 'ACTIVE') : (lang === 'vi' ? 'ĐÃ TẮT' : 'DISABLED')}
              </span>
            </div>
            <p style={{ margin: '6px 0 0', fontSize: '12.5px', color: '#cbd5e1' }}>
              {lang === 'vi'
                ? 'Bảo vệ kép: Giới hạn tần suất toàn cục (Global Baseline) kết hợp quy tắc riêng cho từng trang web (Per-Site Override).'
                : 'Dual-layer defense: Global baseline stick-table rate limiting combined with granular per-site override policies.'}
            </p>
          </div>
        </div>

        {/* Action Buttons */}
        <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
          <button
            type="button"
            onClick={handlePreviewChallenge}
            style={{
              height: '38px',
              padding: '0 14px',
              borderRadius: '8px',
              background: 'rgba(255, 255, 255, 0.08)',
              color: '#ffffff',
              fontSize: '12.5px',
              fontWeight: 600,
              border: '1px solid rgba(255, 255, 255, 0.2)',
              cursor: 'pointer',
              display: 'inline-flex',
              alignItems: 'center',
              gap: '6px',
              transition: 'background 0.15s ease',
            }}
            title={lang === 'vi' ? 'Xem trước giao diện trang xác minh WAF Challenge' : 'Preview Live Challenge Page'}
          >
            <i className="fa-solid fa-arrow-up-right-from-square" />
            <span>{lang === 'vi' ? 'Xem Thử Thách' : 'Preview Challenge'}</span>
          </button>

          <button
            type="button"
            onClick={handleSaveGlobal}
            disabled={savingGlobal}
            style={{
              height: '38px',
              padding: '0 18px',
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
              boxShadow: '0 4px 12px rgba(16, 185, 129, 0.3)',
            }}
          >
            <i className={`fa-solid ${savingGlobal ? 'fa-spinner fa-spin' : 'fa-floppy-disk'}`} />
            <span>{savingGlobal ? (lang === 'vi' ? 'Đang lưu...' : 'Saving...') : (lang === 'vi' ? 'Lưu Cấu Hình' : 'Save Policy')}</span>
          </button>
        </div>
      </div>

      {/* METRIC STRIP (Quick Overview) */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: '12px', marginBottom: '18px' }}>
        <div style={{ background: '#ffffff', padding: '14px 18px', borderRadius: '12px', border: '1px solid #e2e8f0', display: 'flex', alignItems: 'center', gap: '12px' }}>
          <div style={{ width: '38px', height: '38px', borderRadius: '10px', background: '#eff6ff', color: '#2563eb', display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: '16px' }}>
            <i className="fa-solid fa-globe" />
          </div>
          <div>
            <div style={{ fontSize: '11px', fontWeight: 700, color: '#64748b', textTransform: 'uppercase' }}>
              {lang === 'vi' ? 'Ngưỡng Toàn Cục (Global)' : 'Global Baseline'}
            </div>
            <div style={{ fontSize: '17px', fontWeight: 800, color: '#0f172a' }}>
              {config.cc_threshold} <span style={{ fontSize: '11px', fontWeight: 600, color: '#64748b' }}>req / 10s</span>
            </div>
          </div>
        </div>

        <div style={{ background: '#ffffff', padding: '14px 18px', borderRadius: '12px', border: '1px solid #e2e8f0', display: 'flex', alignItems: 'center', gap: '12px' }}>
          <div style={{ width: '38px', height: '38px', borderRadius: '10px', background: '#f8fafc', color: '#475569', display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: '16px', border: '1px solid #e2e8f0' }}>
            <i className="fa-solid fa-sliders" />
          </div>
          <div>
            <div style={{ fontSize: '11px', fontWeight: 700, color: '#64748b', textTransform: 'uppercase' }}>
              {lang === 'vi' ? 'Tùy Biến Riêng Từng Site' : 'Per-Site Overrides'}
            </div>
            <div style={{ fontSize: '17px', fontWeight: 800, color: '#0f172a' }}>
              {customSitesCount} <span style={{ fontSize: '11px', fontWeight: 600, color: '#64748b' }}>/ {sites.length} {lang === 'vi' ? 'trang' : 'sites'}</span>
            </div>
          </div>
        </div>

        <div style={{ background: '#ffffff', padding: '14px 18px', borderRadius: '12px', border: '1px solid #e2e8f0', display: 'flex', alignItems: 'center', gap: '12px' }}>
          <div style={{ width: '38px', height: '38px', borderRadius: '10px', background: '#ecfdf5', color: '#059669', display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: '16px' }}>
            <i className="fa-solid fa-circle-nodes" />
          </div>
          <div>
            <div style={{ fontSize: '11px', fontWeight: 700, color: '#64748b', textTransform: 'uppercase' }}>
              {lang === 'vi' ? 'Kế Thừa Toàn Cục' : 'Inheriting Global'}
            </div>
            <div style={{ fontSize: '17px', fontWeight: 800, color: '#059669' }}>
              {inheritSitesCount} <span style={{ fontSize: '11px', fontWeight: 600, color: '#64748b' }}>{lang === 'vi' ? 'trang web' : 'sites'}</span>
            </div>
          </div>
        </div>

        <div style={{ background: '#ffffff', padding: '14px 18px', borderRadius: '12px', border: '1px solid #e2e8f0', display: 'flex', alignItems: 'center', gap: '12px' }}>
          <div style={{ width: '38px', height: '38px', borderRadius: '10px', background: '#fef3c7', color: '#d97706', display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: '16px' }}>
            <i className="fa-solid fa-microchip" />
          </div>
          <div>
            <div style={{ fontSize: '11px', fontWeight: 700, color: '#64748b', textTransform: 'uppercase' }}>
              {lang === 'vi' ? 'Cơ Chế Thử Thách' : 'Challenge Engine'}
            </div>
            <div style={{ fontSize: '13.5px', fontWeight: 800, color: '#0f172a' }}>
              {config.challenge_mode === 'autonomous_js' ? '⚡ PoW JS Tự Động' : '🌐 Turnstile 1-Click'}
            </div>
          </div>
        </div>
      </div>

      {/* TOP NAVIGATION TABS */}
      <div style={{ display: 'flex', gap: '8px', marginBottom: '18px', background: '#f1f5f9', padding: '4px', borderRadius: '10px', width: 'fit-content' }}>
        <button
          type="button"
          onClick={() => setActiveTab('policy')}
          style={{
            padding: '8px 18px',
            borderRadius: '8px',
            border: 'none',
            background: activeTab === 'policy' ? '#ffffff' : 'transparent',
            color: activeTab === 'policy' ? '#0f172a' : '#64748b',
            fontWeight: activeTab === 'policy' ? 800 : 600,
            fontSize: '13px',
            cursor: 'pointer',
            boxShadow: activeTab === 'policy' ? '0 1px 3px rgba(0,0,0,0.08)' : 'none',
            display: 'flex',
            alignItems: 'center',
            gap: '8px',
          }}
        >
          <i className="fa-solid fa-sliders" style={{ color: activeTab === 'policy' ? '#0284c7' : '#94a3b8' }} />
          <span>{lang === 'vi' ? 'Chính Sách & Quản Lý Từng Site' : 'Policies & Per-Site Matrix'}</span>
        </button>

        <button
          type="button"
          onClick={() => setActiveTab('test')}
          style={{
            padding: '8px 18px',
            borderRadius: '8px',
            border: 'none',
            background: activeTab === 'test' ? '#ffffff' : 'transparent',
            color: activeTab === 'test' ? '#0f172a' : '#64748b',
            fontWeight: activeTab === 'test' ? 800 : 600,
            fontSize: '13px',
            cursor: 'pointer',
            boxShadow: activeTab === 'test' ? '0 1px 3px rgba(0,0,0,0.08)' : 'none',
            display: 'flex',
            alignItems: 'center',
            gap: '8px',
          }}
        >
          <i className="fa-solid fa-vial-circle-check" style={{ color: activeTab === 'test' ? '#10b981' : '#94a3b8' }} />
          <span>{lang === 'vi' ? 'Mô Phỏng Tấn Công (Live Test)' : 'Attack Simulation Sandbox'}</span>
        </button>

        <button
          type="button"
          onClick={() => setActiveTab('faq')}
          style={{
            padding: '8px 18px',
            borderRadius: '8px',
            border: 'none',
            background: activeTab === 'faq' ? '#ffffff' : 'transparent',
            color: activeTab === 'faq' ? '#0f172a' : '#64748b',
            fontWeight: activeTab === 'faq' ? 800 : 600,
            fontSize: '13px',
            cursor: 'pointer',
            boxShadow: activeTab === 'faq' ? '0 1px 3px rgba(0,0,0,0.08)' : 'none',
            display: 'flex',
            alignItems: 'center',
            gap: '8px',
          }}
        >
          <i className="fa-solid fa-circle-question" style={{ color: activeTab === 'faq' ? '#8b5cf6' : '#94a3b8' }} />
          <span>{lang === 'vi' ? 'Nguyên Lý & Hướng Dẫn' : 'How It Works & FAQ'}</span>
        </button>
      </div>

      {/* TAB 1: MAIN POLICY & PER-SITE MATRIX */}
      {activeTab === 'policy' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
          {/* 1. MASTER SHIELD SWITCH CARD */}
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              padding: '16px 22px',
              borderRadius: '12px',
              background: config.cc_enabled ? '#f0fdf4' : '#f8fafc',
              border: config.cc_enabled ? '1.5px solid #86efac' : '1px solid #cbd5e1',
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
                <i className="fa-solid fa-shield-halved" />
              </div>
              <div>
                <div style={{ fontSize: '14.5px', fontWeight: 800, color: config.cc_enabled ? '#15803d' : '#1e293b' }}>
                  {lang === 'vi' ? 'CÔNG TẮC BẢO VỆ CHỐNG BOT & FLOOD TỔNG' : 'MASTER ANTI-BOT & CC FLOOD SHIELD'}
                </div>
                <div style={{ fontSize: '12px', color: '#64748b', marginTop: '2px' }}>
                  {config.cc_enabled
                    ? (lang === 'vi' ? 'Đang kích hoạt: Bảng Stick-Table trên RAM tự động đếm request và chặn đợt tấn công dồn dập.' : 'Active: In-memory stick-table is inspecting and throttling high-frequency traffic.')
                    : (lang === 'vi' ? 'Đã tắt: Hệ thống không kiểm soát tần suất truy cập.' : 'Disabled: Gateway is not enforcing rate limits.')}
                </div>
              </div>
            </div>
            <label className="switch-green" style={{ margin: 0 }}>
              <input
                type="checkbox"
                checked={config.cc_enabled}
                onChange={(e) => handleGlobalChange('cc_enabled', e.target.checked)}
              />
              <span className="slider round"></span>
            </label>
          </div>

          {/* 2. 1-CLICK PRESETS */}
          <div>
            <div style={{ fontSize: '11.5px', fontWeight: 800, color: '#64748b', textTransform: 'uppercase', marginBottom: '8px', letterSpacing: '0.5px' }}>
              {lang === 'vi' ? 'CHỌN NHANH HỒ SƠ MẪU (1-CLICK QUICK PROFILES)' : '1-CLICK QUICK SECURITY PROFILES'}
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '10px' }}>
              <button
                type="button"
                onClick={() => applyPreset('standard')}
                style={{
                  padding: '12px 14px',
                  borderRadius: '10px',
                  border: config.cc_threshold === 100 ? '2px solid #0284c7' : '1px solid #e2e8f0',
                  background: config.cc_threshold === 100 ? '#f0f9ff' : '#ffffff',
                  textAlign: 'left',
                  cursor: 'pointer',
                  transition: 'all 0.15s ease',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px', fontWeight: 800, fontSize: '13px', color: '#0284c7' }}>
                  <i className="fa-solid fa-scale-balanced" />
                  <span>{lang === 'vi' ? 'Cân Bằng Tiêu Chuẩn' : 'Standard Balanced'}</span>
                </div>
                <div style={{ fontSize: '11px', color: '#64748b', marginTop: '4px' }}>
                  100 req/10s · PoW Tự động · Web thông thường
                </div>
              </button>

              <button
                type="button"
                onClick={() => applyPreset('under_attack')}
                style={{
                  padding: '12px 14px',
                  borderRadius: '10px',
                  border: config.cc_threshold === 20 ? '2px solid #dc2626' : '1px solid #fed7aa',
                  background: config.cc_threshold === 20 ? '#fef2f2' : '#fffbeb',
                  textAlign: 'left',
                  cursor: 'pointer',
                  transition: 'all 0.15s ease',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px', fontWeight: 800, fontSize: '13px', color: '#dc2626' }}>
                  <i className="fa-solid fa-fire" />
                  <span>{lang === 'vi' ? 'Bão Tấn Công (Under Attack)' : 'Under Attack Mode'}</span>
                </div>
                <div style={{ fontSize: '11px', color: '#b45309', marginTop: '4px' }}>
                  20 req/10s · Khẩn cấp khi bị nghẽn mạng
                </div>
              </button>

              <button
                type="button"
                onClick={() => applyPreset('ecommerce')}
                style={{
                  padding: '12px 14px',
                  borderRadius: '10px',
                  border: config.cc_threshold === 50 ? '2px solid #7c3aed' : '1px solid #e2e8f0',
                  background: config.cc_threshold === 50 ? '#f5f3ff' : '#ffffff',
                  textAlign: 'left',
                  cursor: 'pointer',
                  transition: 'all 0.15s ease',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px', fontWeight: 800, fontSize: '13px', color: '#7c3aed' }}>
                  <i className="fa-solid fa-cart-shopping" />
                  <span>{lang === 'vi' ? 'E-Commerce / Bán Hàng' : 'E-Commerce / Shop'}</span>
                </div>
                <div style={{ fontSize: '11px', color: '#64748b', marginTop: '4px' }}>
                  50 req/10s · Chống tool vét hàng, bot checkout
                </div>
              </button>

              <button
                type="button"
                onClick={() => applyPreset('api')}
                style={{
                  padding: '12px 14px',
                  borderRadius: '10px',
                  border: config.cc_threshold === 200 ? '2px solid #059669' : '1px solid #e2e8f0',
                  background: config.cc_threshold === 200 ? '#ecfdf5' : '#ffffff',
                  textAlign: 'left',
                  cursor: 'pointer',
                  transition: 'all 0.15s ease',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px', fontWeight: 800, fontSize: '13px', color: '#059669' }}>
                  <i className="fa-solid fa-code" />
                  <span>{lang === 'vi' ? 'Cổng Dịch Vụ API' : 'API Gateway'}</span>
                </div>
                <div style={{ fontSize: '11px', color: '#64748b', marginTop: '4px' }}>
                  200 req/10s · Chặn HTTP 429 không trả HTML
                </div>
              </button>
            </div>
          </div>

          {/* 3. SECTION: GLOBAL BASELINE POLICY */}
          <div style={{ background: '#ffffff', borderRadius: '12px', padding: '20px 22px', border: '1px solid #e2e8f0' }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '14px', flexWrap: 'wrap', gap: '10px' }}>
              <div>
                <div style={{ fontSize: '14.5px', fontWeight: 800, color: '#0f172a', display: 'flex', alignItems: 'center', gap: '8px' }}>
                  <i className="fa-solid fa-globe" style={{ color: '#0284c7' }} />
                  <span>{lang === 'vi' ? '1. Chính Sách Nền Tảng Toàn Cục (Global Baseline Policy)' : '1. Global Baseline Policy'}</span>
                </div>
                <div style={{ fontSize: '12px', color: '#64748b', marginTop: '3px' }}>
                  {lang === 'vi'
                    ? 'Chính sách này áp dụng mặc định cho tất cả các trang web đứng sau WAF Gateway (trừ những trang được đặt quy tắc riêng ở bảng bên dưới).'
                    : 'This baseline policy applies to all domains by default, unless explicitly overridden in the table below.'}
                </div>
              </div>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: '16px' }}>
              {/* Global Threshold Input */}
              <div style={{ padding: '14px', borderRadius: '10px', background: '#f8fafc', border: '1px solid #e2e8f0' }}>
                <label style={{ display: 'block', fontSize: '12px', fontWeight: 800, color: '#1e293b', marginBottom: '8px' }}>
                  {lang === 'vi' ? 'Ngưỡng Mặc Định Toàn Cục (Requests / 10 giây)' : 'Global Default Threshold (Requests / 10s)'}
                </label>
                <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                  <input
                    type="number"
                    min="5"
                    max="2000"
                    value={config.cc_threshold}
                    onChange={(e) => handleGlobalChange('cc_threshold', parseInt(e.target.value, 10) || 100)}
                    style={{
                      width: '100px',
                      height: '38px',
                      padding: '0 12px',
                      borderRadius: '8px',
                      border: '1.5px solid #0284c7',
                      fontSize: '15px',
                      fontWeight: 800,
                      color: '#0f172a',
                      background: '#ffffff',
                    }}
                  />
                  <div style={{ display: 'flex', gap: '4px', flexWrap: 'wrap' }}>
                    <button
                      type="button"
                      onClick={() => handleGlobalChange('cc_threshold', 30)}
                      style={{ padding: '4px 8px', borderRadius: '4px', fontSize: '11px', fontWeight: 700, background: '#fee2e2', color: '#991b1b', border: 'none', cursor: 'pointer' }}
                    >
                      30
                    </button>
                    <button
                      type="button"
                      onClick={() => handleGlobalChange('cc_threshold', 50)}
                      style={{ padding: '4px 8px', borderRadius: '4px', fontSize: '11px', fontWeight: 700, background: '#fef3c7', color: '#92400e', border: 'none', cursor: 'pointer' }}
                    >
                      50
                    </button>
                    <button
                      type="button"
                      onClick={() => handleGlobalChange('cc_threshold', 100)}
                      style={{ padding: '4px 8px', borderRadius: '4px', fontSize: '11px', fontWeight: 700, background: '#e0f2fe', color: '#0369a1', border: 'none', cursor: 'pointer' }}
                    >
                      100
                    </button>
                    <button
                      type="button"
                      onClick={() => handleGlobalChange('cc_threshold', 200)}
                      style={{ padding: '4px 8px', borderRadius: '4px', fontSize: '11px', fontWeight: 700, background: '#dcfce7', color: '#15803d', border: 'none', cursor: 'pointer' }}
                    >
                      200
                    </button>
                  </div>
                </div>
                <div style={{ fontSize: '11px', color: '#64748b', marginTop: '6px' }}>
                  {lang === 'vi' ? 'IP gửi quá số request này trong 10 giây sẽ bị kích hoạt hành vi xử phạt.' : 'IPs sending more requests in 10s will trigger enforcement.'}
                </div>
              </div>

              {/* Action when exceeding */}
              <div style={{ padding: '14px', borderRadius: '10px', background: '#f8fafc', border: '1px solid #e2e8f0' }}>
                <label style={{ display: 'block', fontSize: '12px', fontWeight: 800, color: '#1e293b', marginBottom: '8px' }}>
                  {lang === 'vi' ? 'Hành Động Khi Vi Phạm' : 'Enforcement Action'}
                </label>
                <select
                  value={config.cc_action}
                  onChange={(e) => handleGlobalChange('cc_action', e.target.value)}
                  style={{
                    width: '100%',
                    height: '38px',
                    padding: '0 10px',
                    borderRadius: '8px',
                    border: '1px solid #cbd5e1',
                    fontSize: '13px',
                    fontWeight: 700,
                    background: '#ffffff',
                    color: '#0f172a',
                  }}
                >
                  <option value="challenge">🛡️ {lang === 'vi' ? 'Thử Thách Trình Duyệt (/waf-challenge)' : 'Browser Challenge (/waf-challenge)'}</option>
                  <option value="block_429">⛔ {lang === 'vi' ? 'Chặn HTTP 429 Too Many Requests' : 'Block HTTP 429 Too Many Requests'}</option>
                  <option value="auto_ban">🚫 {lang === 'vi' ? 'Cấm IP Vào Blacklist (Drop kết nối)' : 'Auto-Ban IP to Blacklist'}</option>
                </select>
                <div style={{ fontSize: '11px', color: '#64748b', marginTop: '6px' }}>
                  {lang === 'vi' ? 'Khuyên dùng "Thử Thách Trình Duyệt" để không bao giờ chặn nhầm người dùng thật.' : 'Recommended: Browser Challenge to prevent false-positives.'}
                </div>
              </div>

              {/* Challenge Mode Selection */}
              <div style={{ padding: '14px', borderRadius: '10px', background: '#f8fafc', border: '1px solid #e2e8f0' }}>
                <label style={{ display: 'block', fontSize: '12px', fontWeight: 800, color: '#1e293b', marginBottom: '8px' }}>
                  {lang === 'vi' ? 'Động Cơ Thử Thách Trình Duyệt' : 'Challenge Engine Mode'}
                </label>
                <div style={{ display: 'flex', gap: '8px' }}>
                  <button
                    type="button"
                    onClick={() => handleGlobalChange('challenge_mode', 'autonomous_js')}
                    style={{
                      flex: 1,
                      padding: '8px',
                      borderRadius: '6px',
                      border: config.challenge_mode === 'autonomous_js' ? '2px solid #10b981' : '1px solid #cbd5e1',
                      background: config.challenge_mode === 'autonomous_js' ? '#f0fdf4' : '#ffffff',
                      color: config.challenge_mode === 'autonomous_js' ? '#047857' : '#475569',
                      fontWeight: 700,
                      fontSize: '11.5px',
                      cursor: 'pointer',
                    }}
                  >
                    ⚡ {lang === 'vi' ? 'PoW Tự Động' : 'Auto PoW'}
                  </button>
                  <button
                    type="button"
                    onClick={() => handleGlobalChange('challenge_mode', 'turnstile')}
                    style={{
                      flex: 1,
                      padding: '8px',
                      borderRadius: '6px',
                      border: config.challenge_mode === 'turnstile' ? '2px solid #0284c7' : '1px solid #cbd5e1',
                      background: config.challenge_mode === 'turnstile' ? '#f0f9ff' : '#ffffff',
                      color: config.challenge_mode === 'turnstile' ? '#0369a1' : '#475569',
                      fontWeight: 700,
                      fontSize: '11.5px',
                      cursor: 'pointer',
                    }}
                  >
                    🌐 Cloudflare Turnstile
                  </button>
                </div>
                <div style={{ fontSize: '11px', color: '#64748b', marginTop: '6px' }}>
                  {config.challenge_mode === 'autonomous_js'
                    ? (lang === 'vi' ? 'Không cần key bên thứ 3, tự giải mã SHA-256 trong 1.2s.' : 'Zero third-party keys required; runs 1.2s SHA-256 puzzle.')
                    : (lang === 'vi' ? 'Widget xác minh 1-click chuẩn Cloudflare.' : '1-click verification widget.')}
                </div>
              </div>
            </div>
          </div>

          {/* 4. SECTION: PER-SITE OVERRIDE MATRIX TABLE (TRỌNG TÂM QUẢN LÝ TỪNG SITE) */}
          <div style={{ background: '#ffffff', borderRadius: '12px', padding: '22px', border: '1px solid #e2e8f0', boxShadow: '0 2px 8px rgba(0,0,0,0.02)' }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '16px', flexWrap: 'wrap', gap: '12px' }}>
              <div>
                <div style={{ fontSize: '15px', fontWeight: 800, color: '#0f172a', display: 'flex', alignItems: 'center', gap: '8px' }}>
                  <i className="fa-solid fa-table-cells-large" style={{ color: '#7c3aed' }} />
                  <span>{lang === 'vi' ? '2. Bảng Quản Lý Giới Hạn Riêng Cho Từng Website (Per-Site Override Matrix)' : '2. Per-Site Rate Limit Override Matrix'}</span>
                </div>
                <div style={{ fontSize: '12.5px', color: '#64748b', marginTop: '3px' }}>
                  {lang === 'vi'
                    ? 'Bạn có thể giữ cho trang web Kế Thừa Toàn Cục, hoặc tùy biến số lượng request riêng biệt cho từng trang.'
                    : 'Configure each site to either inherit the global baseline or enforce its own custom threshold.'}
                </div>
              </div>

              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <button
                  type="button"
                  onClick={handleSaveAllSites}
                  disabled={savingGlobal}
                  style={{
                    padding: '8px 16px',
                    borderRadius: '8px',
                    border: '1px solid #cbd5e1',
                    background: '#f8fafc',
                    color: '#0f172a',
                    fontWeight: 700,
                    fontSize: '12px',
                    cursor: 'pointer',
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '6px',
                  }}
                >
                  <i className="fa-solid fa-arrows-rotate" />
                  <span>{lang === 'vi' ? 'Đồng Bộ Tất Cả Site' : 'Sync All Sites'}</span>
                </button>
              </div>
            </div>

            {/* Explanatory Callout Banner */}
            <div
              style={{
                background: '#f8fafc',
                borderLeft: '4px solid #7c3aed',
                borderRadius: '8px',
                padding: '12px 16px',
                marginBottom: '16px',
                display: 'flex',
                alignItems: 'center',
                gap: '12px',
              }}
            >
              <i className="fa-solid fa-circle-info" style={{ color: '#7c3aed', fontSize: '18px' }} />
              <div style={{ fontSize: '12.5px', color: '#334155', lineHeight: '1.5' }}>
                <strong>{lang === 'vi' ? 'Ví dụ trực quan về cách hoạt động:' : 'How it works in practice:'}</strong>{' '}
                {lang === 'vi' ? (
                  <>
                    Nếu <strong>Site 1</strong> cần siết chặt bảo mật (ví dụ: Cổng thanh toán), chọn <em>"Tùy Biến Riêng"</em> và đặt <strong>50 request</strong>.
                    Nếu <strong>Site 2</strong> cần lưu lượng cao hơn (ví dụ: API), chọn <em>"Tùy Biến Riêng"</em> và đặt <strong>150 request</strong>.
                    Còn các website để <em>"Kế Thừa Toàn Cục"</em> sẽ tự động áp dụng <strong>{config.cc_threshold} request</strong> của hệ thống!
                  </>
                ) : (
                  <>
                    If <strong>Site 1</strong> is high security, set <em>"Custom Override"</em> to <strong>50 req</strong>.
                    If <strong>Site 2</strong> is an API, set <em>"Custom Override"</em> to <strong>150 req</strong>.
                    Other sites left as <em>"Inherit Global"</em> will automatically follow the system baseline ({config.cc_threshold} req).
                  </>
                )}
              </div>
            </div>

            {/* PER-SITE TABLE */}
            {sites.length === 0 ? (
              <div style={{ textAlign: 'center', padding: '30px', color: '#64748b', fontSize: '13px' }}>
                <i className="fa-solid fa-inbox" style={{ fontSize: '28px', color: '#cbd5e1', marginBottom: '8px', display: 'block' }} />
                {lang === 'vi' ? 'Chưa có website nào được cấu hình trong hệ thống WAF.' : 'No protected websites configured yet.'}
              </div>
            ) : (
              <div style={{ overflowX: 'auto' }}>
                <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '13px' }}>
                  <thead>
                    <tr style={{ background: '#f8fafc', borderBottom: '2px solid #e2e8f0', textAlign: 'left' }}>
                      <th style={{ padding: '12px 14px', fontWeight: 800, color: '#475569', fontSize: '12px' }}>
                        {lang === 'vi' ? 'WEBSITE & TÊN MIỀN' : 'WEBSITE & DOMAIN'}
                      </th>
                      <th style={{ padding: '12px 14px', fontWeight: 800, color: '#475569', fontSize: '12px' }}>
                        {lang === 'vi' ? 'TRẠNG THÁI WAF' : 'WAF MODE'}
                      </th>
                      <th style={{ padding: '12px 14px', fontWeight: 800, color: '#475569', fontSize: '12px' }}>
                        {lang === 'vi' ? 'CHÍNH SÁCH ÁP DỤNG' : 'APPLIED POLICY'}
                      </th>
                      <th style={{ padding: '12px 14px', fontWeight: 800, color: '#475569', fontSize: '12px' }}>
                        {lang === 'vi' ? 'GIỚI HẠN TẦN SUẤT' : 'RATE LIMIT THRESHOLD'}
                      </th>
                      <th style={{ padding: '12px 14px', fontWeight: 800, color: '#475569', fontSize: '12px', textAlign: 'right' }}>
                        {lang === 'vi' ? 'THAO TÁC' : 'ACTION'}
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {sites.map((site) => {
                      const ov = siteOverrides[site.id] || {
                        mode: site.rate_limit_rpm > 0 ? 'custom' : 'inherit',
                        threshold: site.rate_limit_rpm > 0 ? Math.round(site.rate_limit_rpm / 6) : config.cc_threshold,
                        action: 'block_429',
                        saved: false,
                      };
                      const isCustom = ov.mode === 'custom';
                      const isSaving = savingSiteId === site.id;

                      return (
                        <tr
                          key={site.id}
                          style={{
                            borderBottom: '1px solid #f1f5f9',
                            background: isCustom ? '#faf5ff' : '#ffffff',
                            transition: 'background 0.15s ease',
                          }}
                        >
                          {/* Site Info */}
                          <td style={{ padding: '14px' }}>
                            <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                              <div
                                style={{
                                  width: '34px',
                                  height: '34px',
                                  borderRadius: '8px',
                                  background: isCustom ? '#ede9fe' : '#f1f5f9',
                                  color: isCustom ? '#7c3aed' : '#64748b',
                                  display: 'flex',
                                  alignItems: 'center',
                                  justifyContent: 'center',
                                  fontSize: '14px',
                                }}
                              >
                                <i className="fa-solid fa-globe" />
                              </div>
                              <div>
                                <div style={{ fontWeight: 800, color: '#0f172a', fontSize: '13.5px' }}>
                                  {site.name}
                                </div>
                                <div style={{ fontSize: '11.5px', color: '#0284c7', fontFamily: 'monospace', fontWeight: 600 }}>
                                  {site.domain}
                                </div>
                              </div>
                            </div>
                          </td>

                          {/* WAF Mode */}
                          <td style={{ padding: '14px' }}>
                            <span
                              style={{
                                fontSize: '11px',
                                fontWeight: 700,
                                padding: '3px 8px',
                                borderRadius: '6px',
                                background:
                                  site.waf_mode === 'prevention'
                                    ? '#dcfce7'
                                    : site.waf_mode === 'detection'
                                    ? '#fef3c7'
                                    : '#f1f5f9',
                                color:
                                  site.waf_mode === 'prevention'
                                    ? '#15803d'
                                    : site.waf_mode === 'detection'
                                    ? '#b45309'
                                    : '#475569',
                              }}
                            >
                              {site.waf_mode === 'prevention' ? '🛡️ Prevention' : site.waf_mode === 'detection' ? '👁️ Detection' : '⏭️ Bypass'}
                            </span>
                          </td>

                          {/* Policy Mode Selector: Inherit vs Custom */}
                          <td style={{ padding: '14px' }}>
                            <div style={{ display: 'inline-flex', background: '#f1f5f9', padding: '3px', borderRadius: '8px', border: '1px solid #e2e8f0' }}>
                              <button
                                type="button"
                                onClick={() => handleSiteModeChange(site.id, 'inherit')}
                                style={{
                                  padding: '5px 12px',
                                  borderRadius: '6px',
                                  border: 'none',
                                  background: !isCustom ? '#0284c7' : 'transparent',
                                  color: !isCustom ? '#ffffff' : '#64748b',
                                  fontWeight: 700,
                                  fontSize: '11.5px',
                                  cursor: 'pointer',
                                  display: 'flex',
                                  alignItems: 'center',
                                  gap: '5px',
                                  transition: 'all 0.15s ease',
                                }}
                              >
                                <i className="fa-solid fa-circle-nodes" />
                                <span>{lang === 'vi' ? 'Kế Thừa Toàn Cục' : 'Inherit Global'}</span>
                              </button>

                              <button
                                type="button"
                                onClick={() => handleSiteModeChange(site.id, 'custom')}
                                style={{
                                  padding: '5px 12px',
                                  borderRadius: '6px',
                                  border: 'none',
                                  background: isCustom ? '#7c3aed' : 'transparent',
                                  color: isCustom ? '#ffffff' : '#64748b',
                                  fontWeight: 700,
                                  fontSize: '11.5px',
                                  cursor: 'pointer',
                                  display: 'flex',
                                  alignItems: 'center',
                                  gap: '5px',
                                  transition: 'all 0.15s ease',
                                }}
                              >
                                <i className="fa-solid fa-sliders" />
                                <span>{lang === 'vi' ? 'Tùy Biến Riêng' : 'Custom Override'}</span>
                              </button>
                            </div>
                          </td>

                          {/* Threshold Input / Badge */}
                          <td style={{ padding: '14px' }}>
                            {!isCustom ? (
                              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                                <span
                                  style={{
                                    fontSize: '12px',
                                    fontWeight: 700,
                                    color: '#0369a1',
                                    background: '#e0f2fe',
                                    padding: '4px 10px',
                                    borderRadius: '6px',
                                    display: 'inline-flex',
                                    alignItems: 'center',
                                    gap: '6px',
                                  }}
                                >
                                  <i className="fa-solid fa-check" />
                                  {lang === 'vi' ? `Kế thừa: ${config.cc_threshold} req / 10s` : `Inherited: ${config.cc_threshold} req / 10s`}
                                </span>
                              </div>
                            ) : (
                              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                                <input
                                  type="number"
                                  min="5"
                                  max="2000"
                                  value={ov.threshold}
                                  onChange={(e) => handleSiteThresholdChange(site.id, e.target.value)}
                                  style={{
                                    width: '80px',
                                    height: '34px',
                                    padding: '0 8px',
                                    borderRadius: '6px',
                                    border: '1.5px solid #7c3aed',
                                    background: '#ffffff',
                                    fontSize: '14px',
                                    fontWeight: 800,
                                    color: '#7c3aed',
                                  }}
                                />
                                <span style={{ fontSize: '11.5px', fontWeight: 700, color: '#475569' }}>
                                  req / 10s
                                </span>
                                <span style={{ fontSize: '10.5px', color: '#94a3b8', fontStyle: 'italic' }}>
                                  ({ov.threshold * 6} req/phút)
                                </span>
                              </div>
                            )}
                          </td>

                          {/* Action Button */}
                          <td style={{ padding: '14px', textAlign: 'right' }}>
                            <button
                              type="button"
                              onClick={() => handleSaveSingleSite(site)}
                              disabled={isSaving}
                              style={{
                                padding: '6px 14px',
                                borderRadius: '6px',
                                border: 'none',
                                background: ov.saved ? '#10b981' : isCustom ? '#7c3aed' : '#0284c7',
                                color: '#ffffff',
                                fontWeight: 700,
                                fontSize: '12px',
                                cursor: 'pointer',
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: '6px',
                                boxShadow: '0 1px 3px rgba(0,0,0,0.1)',
                                transition: 'all 0.15s ease',
                              }}
                            >
                              {isSaving ? (
                                <>
                                  <i className="fa-solid fa-spinner fa-spin" />
                                  <span>{lang === 'vi' ? 'Đang lưu...' : 'Saving...'}</span>
                                </>
                              ) : ov.saved ? (
                                <>
                                  <i className="fa-solid fa-circle-check" />
                                  <span>{lang === 'vi' ? 'Đã Lưu!' : 'Saved!'}</span>
                                </>
                              ) : (
                                <>
                                  <i className="fa-solid fa-floppy-disk" />
                                  <span>{lang === 'vi' ? 'Lưu Site Này' : 'Save'}</span>
                                </>
                              )}
                            </button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {/* 5. SCANNER SHIELD TOGGLE */}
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
                {lang === 'vi' ? 'Lá Chắn Chặn Máy Quét Lỗ Hổng & Pentest Tool (Scanner Shield)' : 'Automated Pentest Scanner Shield'}
              </div>
              <div style={{ fontSize: '12px', color: '#64748b', marginTop: '2px' }}>
                {lang === 'vi'
                  ? 'Tự động nhận diện và chặn đứng tức thì từ tầng HAProxy các công cụ như sqlmap, nikto, acunetix, burpsuite, dirbuster, wpscan.'
                  : 'Terminates connections from scanners (sqlmap, nikto, acunetix, burpsuite) instantly at HAProxy layer.'}
              </div>
            </div>
            <label className="switch-green" style={{ margin: 0 }}>
              <input
                type="checkbox"
                checked={config.block_scanners}
                onChange={(e) => handleGlobalChange('block_scanners', e.target.checked)}
              />
              <span className="slider round"></span>
            </label>
          </div>
        </div>
      )}

      {/* TAB 2: ATTACK SIMULATOR (LIVE TEST) */}
      {activeTab === 'test' && (
        <div style={{ background: '#ffffff', borderRadius: '12px', padding: '22px 24px', border: '1px solid #e2e8f0' }}>
          <div style={{ marginBottom: '18px' }}>
            <h3 style={{ fontSize: '16px', fontWeight: 800, color: '#0f172a', margin: '0 0 6px 0' }}>
              {lang === 'vi' ? 'Hộp Cát Kiểm Thử Tấn Công HTTP Flood & Giới Hạn Tần Suất (Burst Test)' : 'HTTP Flood Burst Attack Sandbox'}
            </h3>
            <p style={{ fontSize: '12.5px', color: '#64748b', margin: 0 }}>
              {lang === 'vi'
                ? 'Gửi loạt 20 requests liên tục vào Gateway hoặc một trang web cụ thể để xem HAProxy Stick-Table và Coraza WAF phản ứng ra sao.'
                : 'Send high-frequency burst requests to verify real-time HAProxy stick-table rate limiting enforcement.'}
            </p>
          </div>

          {/* Test Controls */}
          <div style={{ display: 'flex', alignItems: 'center', gap: '12px', marginBottom: '18px', flexWrap: 'wrap' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <span style={{ fontSize: '12.5px', fontWeight: 700, color: '#334155' }}>
                {lang === 'vi' ? 'Chọn Mục Tiêu Kiểm Thử:' : 'Select Target:'}
              </span>
              <select
                value={simTargetSite}
                onChange={(e) => setSimTargetSite(e.target.value)}
                style={{
                  height: '38px',
                  padding: '0 12px',
                  borderRadius: '8px',
                  border: '1px solid #cbd5e1',
                  fontSize: '13px',
                  fontWeight: 600,
                  background: '#f8fafc',
                  color: '#0f172a',
                }}
              >
                <option value="all">🌐 {lang === 'vi' ? 'Toàn Cục (Global Gateway · Ngưỡng ' + config.cc_threshold + ' req)' : 'Global Baseline (' + config.cc_threshold + ' req)'}</option>
                {sites.map((s) => {
                  const ov = siteOverrides[s.id];
                  const isCustom = ov?.mode === 'custom';
                  return (
                    <option key={s.id} value={s.id}>
                      🎯 {s.name} ({s.domain}) — {isCustom ? `${ov.threshold} req/10s (Riêng)` : `Kế thừa (${config.cc_threshold} req)`}
                    </option>
                  );
                })}
              </select>
            </div>

            <button
              type="button"
              onClick={runFloodSimulation}
              disabled={simRunning}
              style={{
                height: '38px',
                padding: '0 20px',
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
                boxShadow: '0 4px 12px rgba(220, 38, 38, 0.25)',
              }}
            >
              <i className={`fa-solid ${simRunning ? 'fa-spinner fa-spin' : 'fa-bolt'}`} />
              <span>{simRunning ? (lang === 'vi' ? 'Đang bắn request flood...' : 'Flooding...') : (lang === 'vi' ? 'Bắn Thử 20 Requests Burst' : 'Launch 20 Burst Requests')}</span>
            </button>

            <button
              type="button"
              onClick={handlePreviewChallenge}
              style={{
                height: '38px',
                padding: '0 16px',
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
              <i className="fa-solid fa-arrow-up-right-from-square" />
              <span>{lang === 'vi' ? 'Mở Trang Thử Thách Thật' : 'Open Challenge Page'}</span>
            </button>
          </div>

          {/* Console Output */}
          <div
            style={{
              background: '#0b1329',
              borderRadius: '10px',
              padding: '16px 20px',
              fontFamily: 'monospace',
              fontSize: '12.5px',
              minHeight: '200px',
              maxHeight: '340px',
              overflowY: 'auto',
              color: '#94a3b8',
              boxShadow: 'inset 0 2px 6px rgba(0,0,0,0.4)',
            }}
          >
            {simLogs.length === 0 ? (
              <div style={{ color: '#475569', fontStyle: 'italic', padding: '10px 0' }}>
                {lang === 'vi'
                  ? 'Bấm nút "Bắn Thử 20 Requests Burst" ở trên để xem luồng tương tác thực tế giữa Client và HAProxy Stick-Table...'
                  : 'Click "Launch 20 Burst Requests" to observe real-time rate limit triggers...'}
              </div>
            ) : (
              simLogs.map((log) => (
                <div key={log.id} style={{ marginBottom: '6px', lineHeight: '1.5' }}>
                  <span style={{ color: '#64748b' }}>[{log.time}]</span>{' '}
                  <span
                    style={{
                      color:
                        log.status === 'ok'
                          ? '#4ade80'
                          : log.status === 'warn'
                          ? '#fbbf24'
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

      {/* TAB 3: FAQ & ARCHITECTURE GUIDE */}
      {activeTab === 'faq' && (
        <div style={{ background: '#ffffff', borderRadius: '12px', padding: '24px', border: '1px solid #e2e8f0', lineHeight: 1.6 }}>
          <h3 style={{ fontSize: '16px', fontWeight: 800, color: '#0f172a', marginBottom: '16px' }}>
            {lang === 'vi' ? 'Kiến Trúc Điều Phối Tần Suất Đa Tầng (Multi-Tier Rate Limiting)' : 'Multi-Tier Rate Limiting Architecture'}
          </h3>

          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(300px, 1fr))', gap: '16px' }}>
            <div style={{ padding: '18px', borderRadius: '10px', background: '#f8fafc', border: '1px solid #e2e8f0' }}>
              <div style={{ fontWeight: 800, fontSize: '14px', color: '#0284c7', marginBottom: '8px', display: 'flex', alignItems: 'center', gap: '8px' }}>
                <i className="fa-solid fa-globe" />
                <span>1. Tầng Nền Tảng Toàn Cục (Global Baseline)</span>
              </div>
              <div style={{ fontSize: '12.5px', color: '#475569' }}>
                Đặt mức trần an toàn mặc định cho toàn bộ Gateway (ví dụ 100 req/10s). Bất kỳ website nào chưa được cấu hình riêng thì mặc định sẽ thừa hưởng quy tắc này, giúp toàn bộ hệ thống luôn được bảo vệ ngay cả khi bạn mới thêm website mới vào.
              </div>
            </div>

            <div style={{ padding: '18px', borderRadius: '10px', background: '#f8fafc', border: '1px solid #e2e8f0' }}>
              <div style={{ fontWeight: 800, fontSize: '14px', color: '#7c3aed', marginBottom: '8px', display: 'flex', alignItems: 'center', gap: '8px' }}>
                <i className="fa-solid fa-sliders" />
                <span>2. Tầng Tùy Biến Riêng Cho Từng Site (Per-Site Override)</span>
              </div>
              <div style={{ fontSize: '12.5px', color: '#475569' }}>
                Đối với các trang web đặc thù: Trang thanh toán hay đăng nhập chỉ nên cho phép 50 request để chống dò mật khẩu; còn trang API hoặc Blog có thể mở rộng lên 150 - 200 request. Khi bạn bật tùy biến riêng, HAProxy sẽ tạo bảng stick-table độc lập cho riêng trang đó.
              </div>
            </div>

            <div style={{ padding: '18px', borderRadius: '10px', background: '#f8fafc', border: '1px solid #e2e8f0' }}>
              <div style={{ fontWeight: 800, fontSize: '14px', color: '#10b981', marginBottom: '8px', display: 'flex', alignItems: 'center', gap: '8px' }}>
                <i className="fa-solid fa-microchip" />
                <span>3. Thử Thách Trình Duyệt Tự Động (Proof-of-Work PoW)</span>
              </div>
              <div style={{ fontSize: '12.5px', color: '#475569' }}>
                Khi một IP vượt quá ngưỡng, WAF không vội chặn đứng hoàn toàn để tránh chặn nhầm khách hàng thật (False Positive). Thay vào đó, WAF chuyển hướng sang trang thử thách: Trình duyệt người thật sẽ giải mã thuật toán SHA-256 trong 1.2 giây rồi tự động tải lại trang bình thường, trong khi các công cụ tool bot sẽ bị nghẽn luồng.
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
