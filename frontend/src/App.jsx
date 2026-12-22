import React, { useState, useEffect, useRef, useCallback } from 'react';
import Sidebar from './components/Sidebar';
import Header from './components/Header';
import Overview from './pages/Overview';
import AttackMap from './pages/AttackMap';
import WebsiteList from './pages/WebsiteList';
import InterceptionLogs from './pages/InterceptionLogs';
import BlackWhiteList from './pages/BlackWhiteList';
import CustomRules from './pages/CustomRules';
import RecaptchaBot from './pages/RecaptchaBot';
import TelegramSettings from './pages/TelegramSettings';
import ModuleHub from './pages/ModuleHub';
import Settings from './pages/Settings';
import WebTerminal from './pages/WebTerminal';
import ErrorBoundary from './components/ErrorBoundary';
import { wafApi, WS_URL } from './api/client';
import { useLanguage } from './i18n/LanguageContext';
import { useAuth } from './context/AuthContext';
import { useModal } from './context/ModalContext';
import LoginModal from './components/LoginModal';
import MobileQRApproval from './pages/MobileQRApproval';
import CouncilDemoModal from './components/CouncilDemoModal';



const playAlertChime = () => {
  try {
    const AudioContext = window.AudioContext || window.webkitAudioContext;
    if (!AudioContext) return;
    const ctx = new AudioContext();
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.type = 'sine';
    osc.frequency.setValueAtTime(880, ctx.currentTime);
    osc.frequency.exponentialRampToValueAtTime(440, ctx.currentTime + 0.15);
    gain.gain.setValueAtTime(0.15, ctx.currentTime);
    gain.gain.exponentialRampToValueAtTime(0.01, ctx.currentTime + 0.2);
    osc.connect(gain);
    gain.connect(ctx.destination);
    osc.start();
    osc.stop(ctx.currentTime + 0.2);
  } catch {
    /* Audio may be blocked until user gesture */
  }
};

export default function App() {
  const { lang, t } = useLanguage();
  const modal = useModal();
  const [activeTab, setActiveTab] = useState('overview');
  // SWR: Initialize with cached data from sessionStorage for 0ms instant dashboard render
  const [stats, setStats] = useState(() => {
    try {
      const cached = sessionStorage.getItem('aawaf_cached_stats');
      return cached ? JSON.parse(cached) : {};
    } catch {
      return {};
    }
  });
  const [logs, setLogs] = useState(() => {
    try {
      const cached = sessionStorage.getItem('aawaf_cached_logs');
      return cached ? JSON.parse(cached) : [];
    } catch {
      return [];
    }
  });
  const [liveLogs, setLiveLogs] = useState([]);
  const [ipRules, setIpRules] = useState([]);
  const [rules, setRules] = useState([]);
  const [telegramConfig, setTelegramConfig] = useState({});
  const [attackPins, setAttackPins] = useState([]);
  const [wsConnected, setWsConnected] = useState(false);
  const [liveEnabled, setLiveEnabled] = useState(true);
  const [soundEnabled, setSoundEnabled] = useState(false);
  const [range, setRange] = useState('30days');
  const [category, setCategory] = useState('ip_rank');
  const [toast, setToast] = useState(null);
  const [totalLogsCount, setTotalLogsCount] = useState(0);

  const [showAddIPModal, setShowAddIPModal] = useState(false);
  const [showDemoModal, setShowDemoModal] = useState(false);
  const [newIP, setNewIP] = useState('');
  const [newIPType, setNewIPType] = useState('blacklist');
  const [newIPReason, setNewIPReason] = useState('');
  const [newIPDuration, setNewIPDuration] = useState('15m');
  const [newIPCustomNum, setNewIPCustomNum] = useState(10);
  const [newIPCustomUnit, setNewIPCustomUnit] = useState('m');

  const liveEnabledRef = useRef(liveEnabled);
  const soundEnabledRef = useRef(soundEnabled);
  useEffect(() => {
    liveEnabledRef.current = liveEnabled;
    soundEnabledRef.current = soundEnabled;
  }, [liveEnabled, soundEnabled]);

  const showToast = (message, kind = 'ok') => {
    setToast({ message, kind });
    setTimeout(() => setToast(null), 3200);
  };

  const loadStats = useCallback(async (nextRange = range, nextCat = category) => {
    try {
      const fresh = await wafApi.stats(nextRange, nextCat);
      setStats(fresh);
      try {
        sessionStorage.setItem('aawaf_cached_stats', JSON.stringify(fresh));
      } catch {}
    } catch (e) {
      console.error('Failed to load stats:', e);
    }
  }, [range, category]);

  const loadLogs = useCallback(async (ip = '', type = '', q = '', limit = 500) => {
    try {
      const data = await wafApi.logs({ limit, ip, type, q });
      const fetched = data?.data || [];
      setLogs(fetched);
      if (data && typeof data.total_count === 'number') {
        setTotalLogsCount(data.total_count);
      }
      try {
        sessionStorage.setItem('aawaf_cached_logs', JSON.stringify(fetched.slice(0, 50)));
      } catch {}
    } catch (e) {
      console.error('Failed to load logs:', e);
    }
  }, []);

  const loadIPRules = useCallback(async () => {
    try {
      setIpRules((await wafApi.ipRules()) || []);
    } catch (e) {
      console.error('Failed to load IP rules:', e);
    }
  }, []);

  const loadRules = useCallback(async () => {
    try {
      setRules((await wafApi.rules()) || []);
    } catch (e) {
      console.error('Failed to load rules:', e);
    }
  }, []);

  const loadTelegram = useCallback(async () => {
    try {
      setTelegramConfig(await wafApi.telegram());
    } catch (e) {
      console.error('Failed to load Telegram config:', e);
    }
  }, []);

  const handleRangeChange = (nextRange, nextCat = category) => {
    setRange(nextRange);
    setCategory(nextCat);
    loadStats(nextRange, nextCat);
  };

  const loadStatsRef = useRef(loadStats);
  useEffect(() => {
    loadStatsRef.current = loadStats;
  }, [loadStats]);

  useEffect(() => {
    loadStats();
    loadLogs('', '', '', 50); // Fast lightweight payload for initial overview
    loadIPRules();
    loadRules();
    loadTelegram();
  }, [loadStats, loadLogs, loadIPRules, loadRules, loadTelegram]);

  // Always refresh full logs whenever navigating to the logs tab, and Telegram config on telegram tab
  useEffect(() => {
    if (activeTab === 'logs') {
      loadLogs('', '', '', 500);
    } else if (activeTab === 'telegram') {
      loadTelegram();
    }
  }, [activeTab, loadLogs, loadTelegram]);

  useEffect(() => {
    let socket = null;
    let reconnectTimeout = null;

    const connectWS = () => {
      socket = new WebSocket(WS_URL);
      socket.onopen = () => {
        setWsConnected(true);
      };
      socket.onmessage = (event) => {
        setWsConnected(true);
        try {
          const msg = JSON.parse(event.data);

          // Handle Real-Time IP Access Control Sync (Blacklist / Whitelist / Expiration)
          if (msg.event === 'ip_rules_updated') {
            loadIPRules();
            loadStatsRef.current();
            return;
          }

          if (msg.event !== 'new_attack') return;
          const attackData = msg.data || {};
          const enriched = {
            ...attackData,
            // GeoIP data is now provided by the backend
            country: attackData.country || 'Unknown',
            flag: attackData.flag || '🌐',
            lat: attackData.lat || 10.8231,
            lng: attackData.lng || 106.6297,
          };

          if (soundEnabledRef.current) playAlertChime();
          if (!liveEnabledRef.current) return;

          const isDup = (item) =>
            (enriched.id && item.id === enriched.id) || (enriched.txn_id && item.txn_id === enriched.txn_id);

          setLiveLogs((prev) => (prev.some(isDup) ? prev : [enriched, ...prev.slice(0, 49)]));
          setLogs((prev) => (prev.some(isDup) ? prev : [enriched, ...prev]));
          setAttackPins((prev) => [...prev.slice(-20), enriched]);
          loadStatsRef.current();
        } catch (err) {
          console.error('WS parse error:', err);
        }
      };
      socket.onclose = () => {
        setWsConnected(false);
        reconnectTimeout = setTimeout(connectWS, 3000);
      };
      socket.onerror = () => setWsConnected(false);
    };

    connectWS();
    const poll = setInterval(() => loadStatsRef.current(), 20000);
    const ipPoll = setInterval(() => loadIPRules(), 5000);

    return () => {
      if (socket) socket.close();
      if (reconnectTimeout) clearTimeout(reconnectTimeout);
      clearInterval(poll);
      clearInterval(ipPoll);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleSimulateAttack = async (type = 'sqli') => {
    try {
      await wafApi.simulate(type);
      if (soundEnabled) playAlertChime();
      showToast(`Đã mô phỏng ${String(type).toUpperCase()} — Coraza chặn 403`);
      loadStats();
      loadLogs();
    } catch (e) {
      showToast(String(e.message || e), 'err');
    }
  };

const isValidIPOrCIDR = (val) => {
  if (!val || typeof val !== 'string') return false;
  const s = val.trim();
  const ipv4Regex = /^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)(?:\/(?:[0-9]|[1-2][0-9]|3[0-2]))?$/;
  const ipv6Regex = /^([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}(\/(12[0-8]|1[0-1][0-9]|[1-9]?[0-9]))?$/;
  return ipv4Regex.test(s) || ipv6Regex.test(s) || s === '::1';
};

  const handleDirectAddBlacklist = async (ip, reason = 'Blocked from Dashboard', duration = '15m') => {
    if (!ip) return;
    const trimmed = ip.trim();
    if (!isValidIPOrCIDR(trimmed)) {
      showToast(`Địa chỉ IP không hợp lệ: "${trimmed}"`, 'err');
      return;
    }
    try {
      await wafApi.addIpRule({ ip: trimmed, rule_type: 'blacklist', reason, duration: duration || '15m' });
      showToast(`Đã đưa ${trimmed} vào Blacklist (${duration || '15m'})`);
      loadIPRules();
      loadStats();
    } catch (e) {
      showToast(String(e.message || e), 'err');
    }
  };

  const handleDirectAddWhitelist = async (ip, reason = 'Whitelisted from Dashboard') => {
    if (!ip) return;
    const trimmed = ip.trim();
    if (!isValidIPOrCIDR(trimmed)) {
      showToast(`Địa chỉ IP không hợp lệ: "${trimmed}"`, 'err');
      return;
    }
    try {
      await wafApi.addIpRule({ ip: trimmed, rule_type: 'whitelist', reason, duration: 'permanent' });
      showToast(`Đã thêm ${trimmed} vào Whitelist (Miễn trừ kiểm tra WAF)`);
      loadIPRules();
      loadStats();
    } catch (e) {
      showToast(String(e.message || e), 'err');
    }
  };

  const handleSaveTelegram = async (cfg) => {
    try {
      await wafApi.saveTelegram(cfg);
      showToast('Đã lưu cấu hình Telegram');
    } catch (e) {
      showToast(String(e.message || e), 'err');
    }
  };

  const handleTestTelegram = async () => {
    try {
      const data = await wafApi.testTelegram();
      showToast(data.message || 'Đã gửi tin test');
    } catch (e) {
      showToast(String(e.message || e), 'err');
    }
  };

  const handleSaveIPRule = async () => {
    const trimmedIP = newIP.trim();
    if (!trimmedIP) {
      showToast('Vui lòng nhập địa chỉ IP hoặc dải mạng CIDR', 'err');
      return;
    }
    if (!isValidIPOrCIDR(trimmedIP)) {
      showToast('Định dạng IP/CIDR không hợp lệ! Ví dụ đúng: 192.168.1.1 hoặc 192.168.1.0/24', 'err');
      return;
    }

    let finalDuration = newIPDuration;
    if (newIPType === 'blacklist' && newIPDuration === 'custom') {
      const num = parseInt(newIPCustomNum, 10);
      if (isNaN(num) || num <= 0) {
        showToast('Vui lòng nhập số lượng thời gian hợp lệ lớn hơn 0', 'err');
        return;
      }
      finalDuration = `${num}${newIPCustomUnit}`;
    }

    try {
      await wafApi.addIpRule({
        ip: trimmedIP,
        rule_type: newIPType,
        reason: newIPReason.trim() || (newIPType === 'blacklist' ? 'Thủ công từ Dashboard' : 'Whitelist tin cậy'),
        duration: newIPType === 'blacklist' ? finalDuration : 'permanent',
      });
      setShowAddIPModal(false);
      setNewIP('');
      setNewIPReason('');
      setNewIPDuration('15m');
      loadIPRules();
      loadStats();
      showToast(
        newIPType === 'blacklist'
          ? `Đã thêm ${trimmedIP} vào Blacklist (Cấm ${finalDuration === 'permanent' ? 'vĩnh viễn' : finalDuration})`
          : `Đã thêm ${trimmedIP} vào Whitelist (Miễn trừ kiểm tra WAF)`
      );
    } catch (e) {
      showToast(String(e.message || e), 'err');
    }
  };

  const handleDeleteIPRule = async (id, ip = '', silent = false) => {
    if (!silent) {
      const ok = await modal.confirm({
        title: lang === 'vi' ? 'Gỡ Bỏ Quy Tắc IP' : 'Remove IP Access Rule',
        message: lang === 'vi'
          ? `Bạn có chắc chắn muốn gỡ bỏ quy tắc đối với IP ${ip || ''}? Địa chỉ này sẽ được giải phóng ngay lập tức trên HAProxy.`
          : `Are you sure you want to remove the access rule for IP ${ip || ''}? Traffic from this IP will be unblocked on HAProxy immediately.`,
        confirmText: lang === 'vi' ? 'Gỡ Bỏ IP' : 'Remove Rule',
        cancelText: lang === 'vi' ? 'Hủy Bỏ' : 'Cancel',
        variant: 'danger',
      });
      if (!ok) return;
    }
    try {
      await wafApi.deleteIpRule(id);
      loadIPRules();
      loadStats();
      if (!silent) {
        showToast(`Đã gỡ bỏ quy tắc IP ${ip || ''}`);
      } else {
        showToast(`⚡ IP ${ip || ''} đã hết hạn cấm và được tự động giải phóng!`);
      }
    } catch (e) {
      console.error(e);
      if (!silent) showToast(String(e.message || e), 'err');
    }
  };

  const handleQuickExtendIP = async (ip, extraDuration = '15m', isCumulative = true) => {
    try {
      await wafApi.addIpRule({
        ip,
        rule_type: 'blacklist',
        duration: extraDuration,
        extend: isCumulative,
        reason: 'Gia hạn lệnh cấm',
      });
      loadIPRules();
      showToast(`Đã gia hạn cấm ${ip} thêm ${extraDuration}`);
    } catch (e) {
      showToast(String(e.message || e), 'err');
    }
  };

  useEffect(() => {
    const handleKeyDown = (e) => {
      if (e.key === 'Escape') {
        if (showAddIPModal) setShowAddIPModal(false);
        else if (showDemoModal) setShowDemoModal(false);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [showAddIPModal, showDemoModal]);

  const pageTitles = {
    overview: t('hdr_title_overview'),
    website: t('hdr_title_website'),
    logs: t('hdr_title_logs'),
    'ip-control': t('hdr_title_ip_control'),
    rules: t('hdr_title_rules'),
    bot: t('hdr_title_bot'),
    telegram: t('hdr_title_telegram'),
    modules: t('hdr_title_modules'),
    terminal: 'Web Terminal CLI · DLU WAF',
    settings: t('hdr_title_settings'),
  };

  const { isAuthenticated, loading: authLoading } = useAuth();

  if (authLoading) {
    return (
      <div style={{ minHeight: '100vh', display: 'flex', alignItems: 'center', justifyContent: 'center', background: '#090d16', color: '#38bdf8' }}>
        <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: '1rem' }}>
          <div style={{ width: '38px', height: '38px', border: '3px solid rgba(56,189,248,0.2)', borderTopColor: '#38bdf8', borderRadius: '50%', animation: 'spin 0.8s linear infinite' }} />
          <span style={{ fontSize: '0.85rem', fontWeight: 600, letterSpacing: '0.05em' }}>DLU WAF Enterprise SOC Initializing...</span>
        </div>
      </div>
    );
  }

  // Mobile QR Authorization Route (Accessible via smartphone camera scan)
  if (window.location.pathname === '/qr-auth' || (window.location.search && window.location.search.includes('ticket='))) {
    return <MobileQRApproval />;
  }

  if (!isAuthenticated) {
    return <LoginModal />;
  }

  return (
    <div className="aawaf-layout">
      <Sidebar
        activeTab={activeTab === 'map' ? 'overview' : activeTab}
        setActiveTab={setActiveTab}
        totalBlocked={stats.total_attacks || logs.length}
      />

      <main className="aawaf-main">
        <Header
          title={pageTitles[activeTab] || 'Overview'}
          stats={stats}
          wsConnected={wsConnected}
          soundEnabled={soundEnabled}
          setSoundEnabled={setSoundEnabled}
          onRefresh={() => {
            loadStats();
            loadLogs();
            loadIPRules();
          }}
          onSimulateAttack={handleSimulateAttack}
          onOpenDemo={() => setShowDemoModal(true)}
        />

        <div className="aawaf-content">
          <ErrorBoundary key={activeTab}>
          {(activeTab === 'overview' || activeTab === 'map') && (
            <Overview
              stats={stats}
              liveLogs={liveLogs}
              attackPins={attackPins}
              timeFilter={range}
              onTimeFilterChange={(nextRange, cat) => handleRangeChange(nextRange, cat || category)}
              onCategoryFilterChange={(nextRange, cat) => handleRangeChange(nextRange || range, cat)}
              onSimulateAttack={handleSimulateAttack}
              onAddBlacklist={handleDirectAddBlacklist}
              onRefresh={() => loadStats()}
            />
          )}

          {activeTab === 'website' && <WebsiteList stats={stats} />}

          {activeTab === 'logs' && (
            <InterceptionLogs
              logs={logs}
              stats={stats}
              totalLogsCount={totalLogsCount}
              onFilter={loadLogs}
              onRefresh={() => loadLogs()}
              onAddBlacklist={handleDirectAddBlacklist}
              onAddWhitelist={handleDirectAddWhitelist}
              liveEnabled={liveEnabled}
              setLiveEnabled={setLiveEnabled}
              soundEnabled={soundEnabled}
              setSoundEnabled={setSoundEnabled}
              wsConnected={wsConnected}
            />
          )}

          {activeTab === 'ip-control' && (
            <BlackWhiteList
              ipRules={ipRules}
              onOpenAddModal={() => setShowAddIPModal(true)}
              onDeleteRule={handleDeleteIPRule}
              onQuickExtend={handleQuickExtendIP}
              onAddBlacklist={handleDirectAddBlacklist}
              onAddWhitelist={handleDirectAddWhitelist}
            />
          )}

          {activeTab === 'rules' && <CustomRules rules={rules} />}
          {activeTab === 'bot' && <RecaptchaBot />}
          {activeTab === 'telegram' && (
            <TelegramSettings
              telegramConfig={telegramConfig}
              onSave={handleSaveTelegram}
              onTest={handleTestTelegram}
            />
          )}
          {activeTab === 'modules' && <ModuleHub showToast={showToast} />}
          {activeTab === 'terminal' && <WebTerminal />}
          {activeTab === 'settings' && <Settings />}
          </ErrorBoundary>
        </div>
      </main>

      {toast && (
        <div className={`app-toast ${toast.kind === 'err' ? 'err' : 'ok'}`}>
          {toast.message}
        </div>
      )}

      {showAddIPModal && (
        <div className="modal-overlay" onClick={() => setShowAddIPModal(false)}>
          <div className="modal-dialog" style={{ maxWidth: '480px' }} onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <div className="modal-title">
                <i className="fa-solid fa-shield-halved" style={{ color: '#10b981' }}></i>
                <span>{lang === 'vi' ? 'Khai Báo Quy Tắc Kiểm Soát IP' : 'Add IP Access Rule'}</span>
              </div>
              <button className="modal-close-btn" onClick={() => setShowAddIPModal(false)}>
                <i className="fa-solid fa-xmark"></i>
              </button>
            </div>
            <div className="modal-body">
              <div style={{ marginBottom: '14px' }}>
                <label className="form-label-caps">{lang === 'vi' ? 'Địa Chỉ IP / Subnet CIDR' : 'IP Address / Subnet CIDR'}</label>
                <input
                  type="text"
                  className="form-ctrl"
                  style={{ width: '100%' }}
                  placeholder={lang === 'vi' ? 'VD: 192.168.246.55 hoặc 192.168.1.0/24' : 'e.g. 192.168.246.55 or 192.168.1.0/24'}
                  value={newIP}
                  onChange={(e) => setNewIP(e.target.value)}
                />
              </div>
              <div style={{ marginBottom: '14px' }}>
                <label className="form-label-caps">{lang === 'vi' ? 'Chính Sách Kiểm Soát' : 'Access Policy'}</label>
                <select className="form-ctrl" style={{ width: '100%' }} value={newIPType} onChange={(e) => setNewIPType(e.target.value)}>
                  <option value="blacklist">{lang === 'vi' ? 'Danh Sách Đen (Chặn 403 Forbidden)' : 'Blacklist (Block 403 Forbidden)'}</option>
                  <option value="whitelist">{lang === 'vi' ? 'Danh Sách Trắng (Bỏ qua kiểm tra WAF)' : 'Whitelist (Bypass WAF Inspection)'}</option>
                </select>
              </div>

              {newIPType === 'blacklist' && (
                <div style={{ marginBottom: '14px' }}>
                  <label className="form-label-caps">
                    <i className="fa-solid fa-stopwatch" style={{ color: '#ec4899', marginRight: '6px' }}></i>
                    {lang === 'vi' ? 'Thời Hạn Cấm (Countdown TTL)' : 'Block Duration (Countdown TTL)'}
                  </label>
                  <select
                    className="form-ctrl"
                    style={{ width: '100%' }}
                    value={newIPDuration}
                    onChange={(e) => setNewIPDuration(e.target.value)}
                  >
                    <option value="20s">{lang === 'vi' ? '⚡ 20 giây (Kịch bản Demo Hội Đồng - Tự động gỡ)' : '⚡ 20 seconds (Council Live Demo - Auto-unblock)'}</option>
                    <option value="5m">{lang === 'vi' ? '⏱️ 5 phút' : '⏱️ 5 minutes'}</option>
                    <option value="15m">{lang === 'vi' ? '⏳ 15 phút (Khuyên dùng để tránh False Positive)' : '⏳ 15 minutes (Recommended)'}</option>
                    <option value="30m">{lang === 'vi' ? '⏳ 30 phút' : '⏳ 30 minutes'}</option>
                    <option value="1h">{lang === 'vi' ? '🕐 1 giờ' : '🕐 1 hour'}</option>
                    <option value="6h">{lang === 'vi' ? '🕒 6 giờ' : '🕒 6 hours'}</option>
                    <option value="24h">{lang === 'vi' ? '🕛 24 giờ (1 ngày)' : '🕛 24 hours (1 day)'}</option>
                    <option value="7d">{lang === 'vi' ? '📅 7 ngày' : '📅 7 days'}</option>
                    <option value="permanent">{lang === 'vi' ? '🔒 Vô thời hạn (Cấm vĩnh viễn)' : '🔒 Permanent (No Expiry)'}</option>
                    <option value="custom">{lang === 'vi' ? '✍️ Tùy chỉnh tự do (Custom minutes/hours/days)...' : '✍️ Custom duration...'}</option>
                  </select>

                  {newIPDuration === 'custom' && (
                    <div style={{ display: 'flex', gap: '8px', marginTop: '8px', alignItems: 'center' }}>
                      <span style={{ fontSize: '12px', color: '#64748b' }}>{lang === 'vi' ? 'Thời gian:' : 'Time:'}</span>
                      <input
                        type="number"
                        min="1"
                        max="999"
                        className="form-ctrl"
                        style={{ width: '80px' }}
                        value={newIPCustomNum}
                        onChange={(e) => setNewIPCustomNum(e.target.value)}
                      />
                      <select
                        className="form-ctrl"
                        style={{ flex: 1 }}
                        value={newIPCustomUnit}
                        onChange={(e) => setNewIPCustomUnit(e.target.value)}
                      >
                        <option value="s">{lang === 'vi' ? 'Giây (s)' : 'Seconds (s)'}</option>
                        <option value="m">{lang === 'vi' ? 'Phút (m)' : 'Minutes (m)'}</option>
                        <option value="h">{lang === 'vi' ? 'Giờ (h)' : 'Hours (h)'}</option>
                        <option value="d">{lang === 'vi' ? 'Ngày (d)' : 'Days (d)'}</option>
                      </select>
                    </div>
                  )}

                  <small style={{ color: '#64748b', fontSize: '11px', marginTop: '5px', display: 'block' }}>
                    {lang === 'vi'
                      ? 'Hết thời gian đếm ngược, hệ thống WAF sẽ tự động mở khóa và phục hồi quyền truy cập.'
                      : 'When the timer expires, DLU-WAF will automatically unblock the IP on HAProxy.'}
                  </small>
                </div>
              )}
              <div style={{ marginBottom: '18px' }}>
                <label className="form-label-caps">{lang === 'vi' ? 'Lý Do / Ghi Chú' : 'Reason / Notes'}</label>
                <input
                  type="text"
                  className="form-ctrl"
                  style={{ width: '100%' }}
                  placeholder={lang === 'vi' ? 'Ghi chú lý do' : 'Reason note'}
                  value={newIPReason}
                  onChange={(e) => setNewIPReason(e.target.value)}
                />
              </div>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '8px' }}>
                <button className="btn-outline" onClick={() => setShowAddIPModal(false)}>
                  {lang === 'vi' ? 'Hủy Bỏ' : 'Cancel'}
                </button>
                <button className="btn-green" onClick={handleSaveIPRule}>
                  <i className="fa-solid fa-check"></i> {lang === 'vi' ? 'Lưu Quy Tắc IP' : 'Save IP Rule'}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Council Test Suite & Live Demo Hub Modal */}
      <CouncilDemoModal
        isOpen={showDemoModal}
        onClose={() => setShowDemoModal(false)}
        onRefresh={() => {
          loadStats();
          loadLogs();
          loadIPRules();
        }}
        setActiveTab={setActiveTab}
      />
    </div>
  );
}
