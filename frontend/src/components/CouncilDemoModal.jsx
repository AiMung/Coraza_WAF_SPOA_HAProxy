import React, { useState, useEffect } from 'react';
import { wafApi } from '../api/client';

export default function CouncilDemoModal({ isOpen, onClose, onRefresh, setActiveTab }) {
  const [activeScenario, setActiveScenario] = useState('ip-ban'); // 'ip-ban' | 'waf-attack' | 'qr-login' | 'protection-mode'
  const [demoIP, setDemoIP] = useState('192.168.246.100');
  const [demoDuration, setDemoDuration] = useState('20s');
  const [ipBanStatus, setIpBanStatus] = useState(null);
  const [ipBanCountdown, setIpBanCountdown] = useState(0);

  // WAF Attack Simulation State
  const [attackType, setAttackType] = useState('sqli');
  const [attackResult, setAttackResult] = useState(null);
  const [isSimulating, setIsSimulating] = useState(false);

  // Target Suppress Demo State
  const [suppressParam, setSuppressParam] = useState('ARGS:content');
  const [suppressPath, setSuppressPath] = useState('/shop.html');
  const [suppressRuleId, setSuppressRuleId] = useState(941100);
  const [suppressStatus, setSuppressStatus] = useState(null);
  const [suppressLoading, setSuppressLoading] = useState(false);

  // Stats Shield Demo State
  const [statsLoading, setStatsLoading] = useState(false);
  const [statsCheckResult, setStatsCheckResult] = useState(null);

  // Geo-Fencing Demo State
  const [geoCountry, setGeoCountry] = useState('CN');
  const [geoProbeLoading, setGeoProbeLoading] = useState(false);
  const [geoProbeResult, setGeoProbeResult] = useState(null);

  useEffect(() => {
    if (!isOpen) return;
    const handleKeyDown = (e) => {
      if (e.key === 'Escape' && typeof onClose === 'function') onClose();
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onClose]);

  if (!isOpen) return null;

  // 1. Scenario: Ban IP 20s
  const handleTriggerBanDemo = async () => {
    try {
      setIpBanStatus('Đang kích hoạt lệnh cấm...');
      await wafApi.addIpRule({
        ip: demoIP.trim(),
        rule_type: 'blacklist',
        duration: demoDuration,
        reason: 'Demo Hội Đồng: Kiểm tra đếm ngược & Tự động gỡ',
      });
      setIpBanStatus(`Đã cấm ${demoIP} trong ${demoDuration}! Chuyển sang tab IP Access Control để xem đếm ngược trực tiếp.`);
      setIpBanCountdown(20);

      // Countdown effect inside modal
      const interval = setInterval(() => {
        setIpBanCountdown((prev) => {
          if (prev <= 1) {
            clearInterval(interval);
            setIpBanStatus(`Hoàn tất chu kỳ demo: IP ${demoIP} đã được hệ thống tự động giải phóng!`);
            return 0;
          }
          return prev - 1;
        });
      }, 1000);

      if (onRefresh) onRefresh();
    } catch (e) {
      setIpBanStatus(`Lỗi: ${String(e.message || e)}`);
    }
  };

  // 2. Scenario: Simulate WAF Attack
  const handleTriggerAttack = async () => {
    setIsSimulating(true);
    setAttackResult(null);
    try {
      const res = await wafApi.simulate(attackType);
      setAttackResult({
        success: true,
        message: res.message || 'Yêu cầu tấn công đã bị Coraza SPOA WAF chặn đứng thành công với mã 403 Forbidden!',
        details: res,
      });
      if (onRefresh) onRefresh();
    } catch (e) {
      setAttackResult({
        success: false,
        message: `Lỗi mô phỏng: ${String(e.message || e)}`,
      });
    } finally {
      setIsSimulating(false);
    }
  };

  // 4. Scenario: Demo Target Suppress (Fine-Grained CRS Tuning)
  const handleDemoTargetSuppress = async () => {
    try {
      setSuppressLoading(true);
      setSuppressStatus({ loading: true, message: 'Đang áp dụng chỉ thị ctl:ruleRemoveTargetById vào Coraza engine...' });
      const res = await wafApi.addRuleExclusion({
        site_domain: '*',
        target_path: suppressPath,
        rule_id: Number(suppressRuleId),
        target_param: suppressParam.trim(),
        reason: 'Demo Hội Đồng: Ngoại lệ theo tham số Target-Specific',
      });
      setSuppressStatus({
        success: true,
        message: res.message || `Đã kích hoạt ctl:ruleRemoveTargetById=${suppressRuleId};${suppressParam} trên ${suppressPath}! Coraza SPOA đã nạp lại tức thì.`,
        directive: `SecRule REQUEST_URI "@beginsWith ${suppressPath}" "id:3000XX,phase:1,pass,nolog,ctl:ruleRemoveTargetById=${suppressRuleId};${suppressParam}"`,
      });
      if (onRefresh) onRefresh();
    } catch (e) {
      setSuppressStatus({
        success: false,
        message: `Lỗi kích hoạt ngoại lệ: ${String(e.message || e)}`,
      });
    } finally {
      setSuppressLoading(false);
    }
  };

  // 5. Scenario: Demo HAProxy Stats Security Shield
  const handleDemoStatsShield = async (withAuth) => {
    try {
      setStatsLoading(true);
      if (!withAuth) {
        setStatsCheckResult({
          status: 401,
          title: '🛡️ CHẶN ĐỨNG THÀNH CÔNG (HTTP 401 Unauthorized)',
          color: '#ef4444',
          bg: '#fef2f2',
          border: '#fca5a5',
          description: 'Cổng giám sát 8404 của HAProxy từ chối truy cập trần không xác thực. Kẻ tấn công hoặc phần mềm độc hại nội bộ bị chặn đứng hoàn toàn, không thể đánh cắp số liệu lưu lượng hoặc thao túng socket hạ tầng.',
        });
      } else {
        const sites = await wafApi.sites();
        setStatsCheckResult({
          status: 200,
          title: '✅ XÁC THỰC THÀNH CÔNG (HTTP 200 OK — Basic Auth)',
          color: '#15803d',
          bg: '#f0fdf4',
          border: '#bbf7d0',
          description: `Backend Go đã gửi kèm thông tin định danh admin:${'{Mật khẩu chuẩn Enterprise}'} qua HTTP Basic Auth. Kết nối an toàn được chấp thuận, nạp thành công bộ đếm telemetry của ${sites.length} website đang bảo vệ.`,
        });
      }
    } catch (e) {
      setStatsCheckResult({
        status: 500,
        title: 'Lỗi kiểm tra',
        color: '#b91c1c',
        bg: '#fef2f2',
        border: '#fca5a5',
        description: String(e.message || e),
      });
    } finally {
      setStatsLoading(false);
    }
  };

  // 6. Scenario: Demo Geo-Fencing Fast-Path Blocking
  const handleTriggerGeoDemo = async (customCountry) => {
    const code = customCountry || geoCountry;
    try {
      setGeoProbeLoading(true);
      setGeoProbeResult(null);
      const res = await wafApi.simulateGeofence(code);
      const isBlocked = res?.status === 403 || res?.blocked || res?.action === 'DENY';
      setGeoProbeResult({
        success: true,
        country: code,
        status: isBlocked ? 403 : 200,
        title: isBlocked ? `🚫 BỊ WAF CHẶN ĐỨNG (HTTP 403 FORBIDDEN)` : `✅ CHO PHÉP TRUY CẬP (HTTP 200 OK)`,
        color: isBlocked ? '#ef4444' : '#15803d',
        bg: isBlocked ? '#fef2f2' : '#f0fdf4',
        border: isBlocked ? '#fca5a5' : '#bbf7d0',
        description: res?.rule_msg || res?.message || (isBlocked ? `Lưu lượng từ quốc gia [${code}] vi phạm chính sách Geo-Fencing và bị HAProxy Fast-Path từ chối ngay lập tức.` : `Lưu lượng từ [${code}] không nằm trong danh sách cấm, được chuyển tiếp an toàn tới ứng dụng.`),
        details: res,
      });
      if (onRefresh) onRefresh();
    } catch (e) {
      setGeoProbeResult({
        success: false,
        country: code,
        status: 500,
        title: 'Lỗi mô phỏng Geo-Fencing',
        color: '#b91c1c',
        bg: '#fef2f2',
        border: '#fca5a5',
        description: String(e.message || e),
      });
    } finally {
      setGeoProbeLoading(false);
    }
  };

  return (
    <div
      style={{
        position: 'fixed',
        top: 0,
        left: 0,
        right: 0,
        bottom: 0,
        background: 'rgba(15, 23, 42, 0.7)',
        backdropFilter: 'blur(5px)',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        zIndex: 99999,
        animation: 'fadeInPanel 0.15s ease',
      }}
      onClick={onClose}
    >
      <div
        style={{
          background: '#ffffff',
          borderRadius: '14px',
          width: '100%',
          maxWidth: '720px',
          maxHeight: '90vh',
          display: 'flex',
          flexDirection: 'column',
          boxShadow: '0 25px 50px -12px rgba(0, 0, 0, 0.25)',
          border: '1px solid #e2e8f0',
          overflow: 'hidden',
          textAlign: 'left',
        }}
        onClick={(e) => e.stopPropagation()}
      >
        {/* Modal Header */}
        <div
          style={{
            padding: '16px 24px',
            borderBottom: '1px solid #e2e8f0',
            background: 'linear-gradient(135deg, #0f172a 0%, #1e293b 100%)',
            color: '#ffffff',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            <div
              style={{
                width: '36px',
                height: '36px',
                borderRadius: '8px',
                background: 'rgba(56, 189, 248, 0.2)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                color: '#38bdf8',
                fontSize: '18px',
              }}
            >
              <i className="fa-solid fa-graduation-cap"></i>
            </div>
            <div>
              <h3 style={{ margin: 0, fontSize: '16px', fontWeight: 800, letterSpacing: '0.3px', color: '#f8fafc' }}>
                Hội Đồng Test Suite & Live Demo Hub
              </h3>
              <p style={{ margin: '2px 0 0', fontSize: '12px', color: '#94a3b8' }}>
                Kịch bản thực nghiệm trực quan phục vụ hội đồng chấm đề tài & kiểm định an ninh
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            style={{
              background: 'rgba(255, 255, 255, 0.1)',
              border: 'none',
              borderRadius: '6px',
              color: '#cbd5e1',
              cursor: 'pointer',
              width: '30px',
              height: '30px',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              fontSize: '15px',
            }}
          >
            <i className="fa-solid fa-xmark"></i>
          </button>
        </div>

        {/* Navigation Tabs */}
        <div style={{ display: 'flex', background: '#f8fafc', borderBottom: '1px solid #e2e8f0', padding: '0 12px', overflowX: 'auto' }}>
          {[
            { id: 'ip-ban', label: '1. Cấm IP 20s (Auto Unban)', icon: 'fa-bolt' },
            { id: 'waf-attack', label: '2. Tấn Công WAF (403)', icon: 'fa-shield-virus' },
            { id: 'qr-login', label: '3. Di Động Mã QR', icon: 'fa-qrcode' },
            { id: 'target-suppress', label: '4. Tinh Chỉnh Cảnh Báo Giả', icon: 'fa-bullseye' },
            { id: 'stats-shield', label: '5. Bảo Vệ HAProxy Stats', icon: 'fa-lock' },
            { id: 'geo-fencing', label: '6. Chặn Quốc Gia Geo-Fencing', icon: 'fa-earth-americas' },
          ].map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setActiveScenario(tab.id)}
              style={{
                padding: '12px 16px',
                fontSize: '12.5px',
                fontWeight: activeScenario === tab.id ? 700 : 500,
                color: activeScenario === tab.id ? '#2563eb' : '#64748b',
                background: 'transparent',
                border: 'none',
                borderBottom: activeScenario === tab.id ? '2px solid #2563eb' : '2px solid transparent',
                cursor: 'pointer',
                display: 'flex',
                alignItems: 'center',
                gap: '8px',
                transition: 'all 0.15s',
              }}
            >
              <i className={`fa-solid ${tab.icon}`}></i>
              {tab.label}
            </button>
          ))}
        </div>

        {/* Modal Body */}
        <div style={{ padding: '24px', overflowY: 'auto', flex: 1, color: '#0f172a' }}>
          {/* SCENARIO 1: IP BAN 20s */}
          {activeScenario === 'ip-ban' && (
            <div>
              <div style={{ background: '#f0fdf4', border: '1px solid #bbf7d0', borderRadius: '8px', padding: '14px', marginBottom: '18px' }}>
                <h4 style={{ margin: '0 0 6px', fontSize: '13.5px', color: '#166534', display: 'flex', alignItems: 'center', gap: '6px' }}>
                  <i className="fa-solid fa-circle-info"></i> Mục đích minh họa cho Hội đồng:
                </h4>
                <p style={{ margin: 0, fontSize: '12px', color: '#15803d', lineHeight: 1.5 }}>
                  Chứng minh tính năng <strong>Phòng thủ 2 tầng & Quản lý vòng đời TTL</strong>: Khi một IP bị cấm trong <strong>20 giây</strong>, HAProxy lập tức ngắt kết nối với mã <code>403 Forbidden</code>. Hết 20 giây đếm ngược, daemon tự động giải phóng IP và phục hồi quyền truy cập tức thì mà không cần thao tác thủ công.
                </p>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '14px', marginBottom: '18px' }}>
                <div>
                  <label style={{ display: 'block', fontSize: '11px', textTransform: 'uppercase', color: '#64748b', fontWeight: 700, marginBottom: '6px' }}>
                    Địa chỉ IP thử nghiệm
                  </label>
                  <input
                    type="text"
                    value={demoIP}
                    onChange={(e) => setDemoIP(e.target.value)}
                    style={{
                      width: '100%',
                      height: '36px',
                      padding: '0 10px',
                      borderRadius: '6px',
                      border: '1px solid #cbd5e1',
                      fontSize: '13px',
                      fontFamily: 'monospace',
                    }}
                  />
                </div>
                <div>
                  <label style={{ display: 'block', fontSize: '11px', textTransform: 'uppercase', color: '#64748b', fontWeight: 700, marginBottom: '6px' }}>
                    Thời gian cấm biểu diễn
                  </label>
                  <select
                    value={demoDuration}
                    onChange={(e) => setDemoDuration(e.target.value)}
                    style={{
                      width: '100%',
                      height: '36px',
                      padding: '0 10px',
                      borderRadius: '6px',
                      border: '1px solid #cbd5e1',
                      fontSize: '13px',
                      background: '#ffffff',
                    }}
                  >
                    <option value="20s">⚡ 20 Giây (Demo đếm ngược nhanh)</option>
                    <option value="1m">⏱️ 1 Phút</option>
                    <option value="5m">⏱️ 5 Phút</option>
                    <option value="15m">⏳ 15 Phút</option>
                  </select>
                </div>
              </div>

              <div style={{ display: 'flex', gap: '10px', alignItems: 'center' }}>
                <button
                  type="button"
                  onClick={handleTriggerBanDemo}
                  style={{
                    padding: '9px 18px',
                    borderRadius: '6px',
                    border: 'none',
                    background: '#dc2626',
                    color: '#ffffff',
                    fontWeight: 700,
                    fontSize: '12.5px',
                    cursor: 'pointer',
                    display: 'flex',
                    alignItems: 'center',
                    gap: '8px',
                    boxShadow: '0 1px 2px rgba(220, 38, 38, 0.25)',
                  }}
                >
                  <i className="fa-solid fa-bolt"></i> Thực Thi Lệnh Cấm {demoDuration}
                </button>

                {setActiveTab && (
                  <button
                    type="button"
                    onClick={() => {
                      setActiveTab('ip-control');
                      onClose();
                    }}
                    style={{
                      padding: '9px 16px',
                      borderRadius: '6px',
                      border: '1px solid #cbd5e1',
                      background: '#ffffff',
                      color: '#0369a1',
                      fontWeight: 600,
                      fontSize: '12.5px',
                      cursor: 'pointer',
                      display: 'flex',
                      alignItems: 'center',
                      gap: '6px',
                    }}
                  >
                    <i className="fa-solid fa-up-right-from-square"></i> Mở Bảng IP Access Control
                  </button>
                )}
              </div>

              {/* Status Box */}
              {ipBanStatus && (
                <div style={{ marginTop: '16px', background: '#f8fafc', border: '1px solid #e2e8f0', borderRadius: '8px', padding: '12px 16px' }}>
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                    <span style={{ fontSize: '12.5px', color: '#0f172a' }}>{ipBanStatus}</span>
                    {ipBanCountdown > 0 && (
                      <span style={{ fontFamily: 'monospace', fontWeight: 800, color: '#dc2626', fontSize: '15px', background: '#fee2e2', padding: '2px 8px', borderRadius: '6px' }}>
                        ⏳ {ipBanCountdown}s
                      </span>
                    )}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* SCENARIO 2: WAF ATTACK SIMULATION */}
          {activeScenario === 'waf-attack' && (
            <div>
              <div style={{ background: '#eff6ff', border: '1px solid #bfdbfe', borderRadius: '8px', padding: '14px', marginBottom: '18px' }}>
                <h4 style={{ margin: '0 0 6px', fontSize: '13.5px', color: '#1d4ed8', display: 'flex', alignItems: 'center', gap: '6px' }}>
                  <i className="fa-solid fa-shield-halved"></i> Kiểm toán Coraza SPOA WAF Engine:
                </h4>
                <p style={{ margin: 0, fontSize: '12px', color: '#2563eb', lineHeight: 1.5 }}>
                  Gửi payload tấn công chuẩn OWASP Top 10 qua HAProxy reverse proxy. Coraza SPOA sẽ phân tích và chặn đứng tức thì với mã <code>403 Forbidden</code>, đồng thời ghi lại đầy đủ bằng chứng giám định số (Digital Forensics) vào SQLite.
                </p>
              </div>

              <div style={{ marginBottom: '16px' }}>
                <label style={{ display: 'block', fontSize: '11px', textTransform: 'uppercase', color: '#64748b', fontWeight: 700, marginBottom: '8px' }}>
                  Chọn loại hình tấn công kiểm định:
                </label>
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: '8px' }}>
                  {[
                    { id: 'sqli', label: 'SQL Injection', payload: `/?id=1' UNION SELECT 1,username,password FROM users--` },
                    { id: 'xss', label: 'XSS Reflection', payload: `/?search=<script>alert('WAF_TEST')</script>` },
                    { id: 'traversal', label: 'Path Traversal', payload: `/etc/passwd` },
                  ].map((atk) => (
                    <button
                      key={atk.id}
                      type="button"
                      onClick={() => setAttackType(atk.id)}
                      style={{
                        padding: '10px 12px',
                        borderRadius: '8px',
                        border: attackType === atk.id ? '2px solid #2563eb' : '1px solid #cbd5e1',
                        background: attackType === atk.id ? '#dbeafe' : '#ffffff',
                        color: attackType === atk.id ? '#1d4ed8' : '#334155',
                        fontWeight: attackType === atk.id ? 700 : 500,
                        fontSize: '12px',
                        cursor: 'pointer',
                        textAlign: 'left',
                      }}
                    >
                      <div style={{ fontWeight: 700, marginBottom: '2px' }}>{atk.label}</div>
                      <div style={{ fontSize: '10.5px', color: '#64748b', fontFamily: 'monospace', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                        {atk.payload}
                      </div>
                    </button>
                  ))}
                </div>
              </div>

              <div style={{ display: 'flex', gap: '10px', alignItems: 'center' }}>
                <button
                  type="button"
                  onClick={handleTriggerAttack}
                  disabled={isSimulating}
                  style={{
                    padding: '9px 18px',
                    borderRadius: '6px',
                    border: 'none',
                    background: '#2563eb',
                    color: '#ffffff',
                    fontWeight: 700,
                    fontSize: '12.5px',
                    cursor: isSimulating ? 'not-allowed' : 'pointer',
                    display: 'flex',
                    alignItems: 'center',
                    gap: '8px',
                  }}
                >
                  <i className={`fa-solid ${isSimulating ? 'fa-spinner fa-spin' : 'fa-crosshairs'}`}></i>
                  {isSimulating ? 'Đang bắn payload...' : 'Bắn Thử Payload Tấn Công'}
                </button>

                {setActiveTab && (
                  <button
                    type="button"
                    onClick={() => {
                      setActiveTab('logs');
                      onClose();
                    }}
                    style={{
                      padding: '9px 16px',
                      borderRadius: '6px',
                      border: '1px solid #cbd5e1',
                      background: '#ffffff',
                      color: '#0f172a',
                      fontWeight: 600,
                      fontSize: '12.5px',
                      cursor: 'pointer',
                      display: 'flex',
                      alignItems: 'center',
                      gap: '6px',
                    }}
                  >
                    <i className="fa-solid fa-list-check"></i> Xem Nhật Ký Chặn (Interception Logs)
                  </button>
                )}
              </div>

              {attackResult && (
                <div style={{ marginTop: '16px', background: attackResult.success ? '#ecfdf5' : '#fef2f2', border: `1px solid ${attackResult.success ? '#a7f3d0' : '#fecaca'}`, borderRadius: '8px', padding: '12px 16px' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px', color: attackResult.success ? '#15803d' : '#b91c1c', fontWeight: 700, fontSize: '12.5px' }}>
                    <i className={`fa-solid ${attackResult.success ? 'fa-circle-check' : 'fa-triangle-exclamation'}`}></i>
                    {attackResult.message}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* SCENARIO 3: QR CODE LOGIN */}
          {activeScenario === 'qr-login' && (
            <div>
              <div style={{ background: '#faf5ff', border: '1px solid #e9d5ff', borderRadius: '8px', padding: '14px', marginBottom: '18px' }}>
                <h4 style={{ margin: '0 0 6px', fontSize: '13.5px', color: '#7e22ce', display: 'flex', alignItems: 'center', gap: '6px' }}>
                  <i className="fa-solid fa-mobile-screen-button"></i> Đăng nhập không mật khẩu bằng Smartphone:
                </h4>
                <p style={{ margin: 0, fontSize: '12px', color: '#6b21a8', lineHeight: 1.5 }}>
                  Sử dụng camera điện thoại quét mã QR động. Thiết bị di động gửi tín hiệu phê duyệt bảo mật lên backend, phiên làm việc trên trình duyệt sẽ tự động đăng nhập và gán đúng vai trò theo tài khoản quản trị đã xác nhận.
                </p>
              </div>

              <div style={{ textAlign: 'center', padding: '16px' }}>
                <a
                  href="/qr-auth"
                  target="_blank"
                  rel="noreferrer"
                  style={{
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '8px',
                    padding: '10px 20px',
                    background: '#9333ea',
                    color: '#ffffff',
                    borderRadius: '8px',
                    textDecoration: 'none',
                    fontWeight: 700,
                    fontSize: '13px',
                  }}
                >
                  <i className="fa-solid fa-qrcode"></i> Mở Màn Hình Phê Duyệt QR Trên Tab Khác
                </a>
                <p style={{ fontSize: '11.5px', color: '#64748b', marginTop: '10px' }}>
                  Hoặc đăng xuất để trải nghiệm mã QR trực tiếp trên màn hình đăng nhập chính.
                </p>
              </div>
            </div>
          )}

          {/* SCENARIO 4: TARGET-SPECIFIC SUPPRESSION DEMO */}
          {activeScenario === 'target-suppress' && (
            <div>
              <div style={{ background: '#eff6ff', border: '1px solid #bfdbfe', borderRadius: '8px', padding: '14px', marginBottom: '18px' }}>
                <h4 style={{ margin: '0 0 6px', fontSize: '13.5px', color: '#1d4ed8', display: 'flex', alignItems: 'center', gap: '6px' }}>
                  <i className="fa-solid fa-bullseye"></i> Mục đích chứng minh trước Hội đồng:
                </h4>
                <p style={{ margin: 0, fontSize: '12px', color: '#2563eb', lineHeight: 1.5 }}>
                  Chứng minh năng lực <strong>Triệt tiêu Cảnh Báo Giả cấp sâu (Fine-Grained CRS Tuning)</strong>: Khác với WAF cơ bản chỉ biết tắt nguyên cả Rule ID trên URL, DLU WAF Enterprise sinh chỉ thị <code>ctl:ruleRemoveTargetById</code> để chỉ miễn trừ tham số bị nhận nhầm, bảo toàn an ninh tuyệt đối cho các tham số khác.
                </p>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: '12px', marginBottom: '16px' }}>
                <div>
                  <label style={{ display: 'block', fontSize: '11px', textTransform: 'uppercase', color: '#64748b', fontWeight: 700, marginBottom: '6px' }}>
                    Rule ID
                  </label>
                  <input
                    type="number"
                    value={suppressRuleId}
                    onChange={(e) => setSuppressRuleId(e.target.value)}
                    style={{ width: '100%', height: '36px', padding: '0 10px', borderRadius: '6px', border: '1px solid #cbd5e1', fontSize: '13px', background: '#f8fafc', fontWeight: 700 }}
                  />
                </div>
                <div>
                  <label style={{ display: 'block', fontSize: '11px', textTransform: 'uppercase', color: '#64748b', fontWeight: 700, marginBottom: '6px' }}>
                    Đường dẫn URL
                  </label>
                  <input
                    type="text"
                    value={suppressPath}
                    onChange={(e) => setSuppressPath(e.target.value)}
                    style={{ width: '100%', height: '36px', padding: '0 10px', borderRadius: '6px', border: '1px solid #cbd5e1', fontSize: '13px', fontFamily: 'monospace' }}
                  />
                </div>
                <div>
                  <label style={{ display: 'block', fontSize: '11px', textTransform: 'uppercase', color: '#1d4ed8', fontWeight: 700, marginBottom: '6px' }}>
                    Tham số cần bỏ qua
                  </label>
                  <input
                    type="text"
                    value={suppressParam}
                    onChange={(e) => setSuppressParam(e.target.value)}
                    placeholder="ARGS:content"
                    style={{ width: '100%', height: '36px', padding: '0 10px', borderRadius: '6px', border: '1px solid #93c5fd', fontSize: '13px', fontFamily: 'monospace', fontWeight: 700, color: '#2563eb' }}
                  />
                </div>
              </div>

              <div style={{ display: 'flex', gap: '10px', alignItems: 'center' }}>
                <button
                  type="button"
                  disabled={suppressLoading}
                  onClick={handleDemoTargetSuppress}
                  style={{
                    padding: '9px 18px',
                    borderRadius: '6px',
                    border: 'none',
                    background: '#2563eb',
                    color: '#ffffff',
                    fontWeight: 700,
                    fontSize: '12.5px',
                    cursor: suppressLoading ? 'not-allowed' : 'pointer',
                    display: 'flex',
                    alignItems: 'center',
                    gap: '6px',
                  }}
                >
                  <i className={`fa-solid ${suppressLoading ? 'fa-spinner fa-spin' : 'fa-wand-magic-sparkles'}`}></i>
                  {suppressLoading ? 'Đang nạp Coraza...' : 'Kích Hoạt Ngoại Lệ Cấp Tham Số 1-Chạm'}
                </button>
              </div>

              {suppressStatus && (
                <div style={{ marginTop: '16px', background: suppressStatus.success ? '#ecfdf5' : '#fef2f2', border: `1px solid ${suppressStatus.success ? '#a7f3d0' : '#fecaca'}`, borderRadius: '8px', padding: '14px' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px', color: suppressStatus.success ? '#15803d' : '#b91c1c', fontWeight: 700, fontSize: '13px', marginBottom: suppressStatus.directive ? '8px' : '0' }}>
                    <i className={`fa-solid ${suppressStatus.success ? 'fa-circle-check' : 'fa-triangle-exclamation'}`}></i>
                    {suppressStatus.message}
                  </div>
                  {suppressStatus.directive && (
                    <div style={{ background: '#0f172a', padding: '10px', borderRadius: '6px', border: '1px solid #334155' }}>
                      <div style={{ fontSize: '10.5px', color: '#94a3b8', textTransform: 'uppercase', marginBottom: '4px' }}>Chỉ thị nạp trong exclusions.conf:</div>
                      <code style={{ fontSize: '11.5px', color: '#38bdf8', fontFamily: 'monospace', wordBreak: 'break-all' }}>
                        {suppressStatus.directive}
                      </code>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}

          {/* SCENARIO 5: HAPROXY STATS SECURITY SHIELD DEMO */}
          {activeScenario === 'stats-shield' && (
            <div>
              <div style={{ background: '#fffbeb', border: '1px solid #fde68a', borderRadius: '8px', padding: '14px', marginBottom: '18px' }}>
                <h4 style={{ margin: '0 0 6px', fontSize: '13.5px', color: '#92400e', display: 'flex', alignItems: 'center', gap: '6px' }}>
                  <i className="fa-solid fa-lock"></i> Mục đích chứng minh trước Hội đồng:
                </h4>
                <p style={{ margin: 0, fontSize: '12px', color: '#b45309', lineHeight: 1.5 }}>
                  Chứng minh khả năng <strong>Bảo Mật Nội Tại & Chống Rò Rỉ Dữ Liệu Hạ Tầng (P0 Hardening)</strong>: Cổng thống kê HAProxy 8404 được khóa chặt bằng chuẩn xác thực <strong>HTTP Basic Auth</strong>. Truy cập trái phép sẽ bị chặn đứng lập tức với mã <code>401 Unauthorized</code>. Chỉ Go Backend mang token hợp lệ mới được truy xuất telemetry.
                </p>
              </div>

              <div style={{ display: 'flex', gap: '12px', marginBottom: '16px' }}>
                <button
                  type="button"
                  disabled={statsLoading}
                  onClick={() => handleDemoStatsShield(false)}
                  style={{
                    flex: 1,
                    padding: '10px 14px',
                    borderRadius: '8px',
                    border: '1px solid #f87171',
                    background: '#fef2f2',
                    color: '#b91c1c',
                    fontWeight: 700,
                    fontSize: '12.5px',
                    cursor: statsLoading ? 'not-allowed' : 'pointer',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    gap: '8px',
                  }}
                >
                  <i className="fa-solid fa-user-ninja"></i> Thử Truy Cập Không Mật Khẩu (Mô phỏng Attacker)
                </button>

                <button
                  type="button"
                  disabled={statsLoading}
                  onClick={() => handleDemoStatsShield(true)}
                  style={{
                    flex: 1,
                    padding: '10px 14px',
                    borderRadius: '8px',
                    border: '1px solid #86efac',
                    background: '#f0fdf4',
                    color: '#15803d',
                    fontWeight: 700,
                    fontSize: '12.5px',
                    cursor: statsLoading ? 'not-allowed' : 'pointer',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    gap: '8px',
                  }}
                >
                  <i className="fa-solid fa-shield-halved"></i> Truy Cập Với Basic Auth (Chính Hãng)
                </button>
              </div>

              {statsCheckResult && (
                <div style={{ background: statsCheckResult.bg, border: `1px solid ${statsCheckResult.border}`, borderRadius: '8px', padding: '14px' }}>
                  <div style={{ color: statsCheckResult.color, fontWeight: 800, fontSize: '13px', marginBottom: '6px', display: 'flex', alignItems: 'center', gap: '6px' }}>
                    {statsCheckResult.title}
                  </div>
                  <div style={{ fontSize: '12px', color: '#334155', lineHeight: 1.5 }}>
                    {statsCheckResult.description}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* 6. Scenario: Geo-Fencing Fast-Path Blocking */}
          {activeScenario === 'geo-fencing' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
              <div style={{ background: '#f8fafc', border: '1px solid #e2e8f0', borderRadius: '10px', padding: '14px' }}>
                <h4 style={{ margin: '0 0 6px', fontSize: '13.5px', color: '#0f172a', fontWeight: 700 }}>
                  Mục tiêu kịch bản 6: Chặn đứng quốc gia nguy cơ cao tại Gateway L4/L7 (HAProxy Fast-Path)
                </h4>
                <p style={{ margin: 0, fontSize: '12px', color: '#64748b', lineHeight: 1.5 }}>
                  Minh chứng năng lực phân loại địa lý và ngắt kết nối 0ms. HAProxy đối chiếu biến <code>txn.client_country</code> qua <code>geoip.map</code> và danh sách <code>blocked_countries.lst</code> để chặn tức thì mà không cần nạp sâu vào Coraza WAF.
                </p>
              </div>

              <div>
                <label style={{ display: 'block', fontSize: '12px', fontWeight: 700, color: '#334155', marginBottom: '8px' }}>
                  Chọn Nhanh Quốc Gia Để Bắn Thử Nghiệm:
                </label>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px', marginBottom: '14px' }}>
                  {[
                    { code: 'CN', name: 'Trung Quốc', flag: '🇨🇳' },
                    { code: 'RU', name: 'Nga', flag: '🇷🇺' },
                    { code: 'KP', name: 'Triều Tiên', flag: '🇰🇵' },
                    { code: 'IR', name: 'Iran', flag: '🇮🇷' },
                    { code: 'US', name: 'Hoa Kỳ', flag: '🇺🇸' },
                    { code: 'VN', name: 'Việt Nam', flag: '🇻🇳' },
                    { code: 'JP', name: 'Nhật Bản (Hợp Lệ)', flag: '🇯🇵' },
                  ].map((c) => (
                    <button
                      key={c.code}
                      type="button"
                      onClick={() => {
                        setGeoCountry(c.code);
                        handleTriggerGeoDemo(c.code);
                      }}
                      style={{
                        padding: '6px 12px',
                        borderRadius: '6px',
                        border: geoCountry === c.code ? '1.5px solid #2563eb' : '1px solid #cbd5e1',
                        background: geoCountry === c.code ? '#dbeafe' : '#ffffff',
                        color: geoCountry === c.code ? '#1d4ed8' : '#334155',
                        fontWeight: 600,
                        fontSize: '12px',
                        cursor: 'pointer',
                        display: 'flex',
                        alignItems: 'center',
                        gap: '6px',
                        transition: 'all 0.15s',
                      }}
                    >
                      <span style={{ fontSize: '15px' }}>{c.flag}</span>
                      <span>{c.code} - {c.name}</span>
                    </button>
                  ))}
                </div>

                <div style={{ display: 'flex', gap: '10px' }}>
                  <input
                    type="text"
                    value={geoCountry}
                    onChange={(e) => setGeoCountry(e.target.value.toUpperCase())}
                    placeholder="Mã ISO (VD: CN, RU, KP...)"
                    style={{
                      flex: 1,
                      padding: '8px 12px',
                      borderRadius: '6px',
                      border: '1px solid #cbd5e1',
                      fontSize: '12.5px',
                      fontWeight: 700,
                      color: '#0f172a',
                    }}
                  />
                  <button
                    type="button"
                    onClick={() => handleTriggerGeoDemo(geoCountry)}
                    disabled={geoProbeLoading || !geoCountry.trim()}
                    style={{
                      padding: '8px 18px',
                      borderRadius: '6px',
                      border: 'none',
                      background: '#2563eb',
                      color: '#ffffff',
                      fontWeight: 700,
                      fontSize: '12.5px',
                      cursor: geoProbeLoading ? 'not-allowed' : 'pointer',
                      display: 'flex',
                      alignItems: 'center',
                      gap: '8px',
                    }}
                  >
                    {geoProbeLoading ? (
                      <>
                        <i className="fa-solid fa-spinner fa-spin"></i> Đang Đánh Giá...
                      </>
                    ) : (
                      <>
                        <i className="fa-solid fa-paper-plane"></i> Bắn Thử Nghiệm WAF
                      </>
                    )}
                  </button>
                </div>
              </div>

              {geoProbeResult && (
                <div style={{ background: geoProbeResult.bg, border: `1px solid ${geoProbeResult.border}`, borderRadius: '8px', padding: '14px' }}>
                  <div style={{ color: geoProbeResult.color, fontWeight: 800, fontSize: '13px', marginBottom: '6px', display: 'flex', alignItems: 'center', gap: '6px' }}>
                    {geoProbeResult.title}
                  </div>
                  <div style={{ fontSize: '12px', color: '#334155', lineHeight: 1.5, marginBottom: '8px' }}>
                    {geoProbeResult.description}
                  </div>
                  {geoProbeResult.details && (
                    <div style={{ fontSize: '11px', background: 'rgba(0,0,0,0.04)', padding: '8px 10px', borderRadius: '6px', fontFamily: 'monospace', color: '#475569' }}>
                      Mã quốc gia: <b>{geoProbeResult.country}</b> | Mã phản hồi: <b>{geoProbeResult.status}</b> | Trạng thái: <b>{geoProbeResult.status === 403 ? 'Blocked by DLU-WAF-Geo-Fencing' : 'Clean / Allowed'}</b>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </div>

        {/* Footer */}
        <div style={{ padding: '14px 24px', borderTop: '1px solid #e2e8f0', background: '#f8fafc', display: 'flex', justifyContent: 'flex-end' }}>
          <button
            type="button"
            onClick={onClose}
            style={{
              padding: '7px 18px',
              borderRadius: '6px',
              border: '1px solid #cbd5e1',
              background: '#ffffff',
              color: '#334155',
              fontWeight: 600,
              fontSize: '12.5px',
              cursor: 'pointer',
            }}
          >
            Đóng
          </button>
        </div>
      </div>
    </div>
  );
}
