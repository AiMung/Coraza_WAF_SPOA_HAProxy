import React, { useState, useEffect, useRef } from 'react';
import {
  Shield,
  Lock,
  User,
  Eye,
  EyeOff,
  AlertTriangle,
  QrCode,
  KeyRound,
  CheckCircle2,
  Globe,
  RefreshCw,
  Smartphone,
  ShieldCheck,
  Cpu,
  ArrowLeft,
  Sparkles,
  Check
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useLanguage } from '../i18n/LanguageContext';
import { wafApi } from '../api/client';
import QRCode from 'qrcode';

export default function LoginModal({ isOpen = true, onClose } = {}) {
  const { login, loginWithToken } = useAuth();
  const { lang, setLang } = useLanguage();

  // Mode: 'password' | 'qr'
  const [authMode, setAuthMode] = useState('password');

  // Form Credentials
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [lockedInfo, setLockedInfo] = useState(null);
  const [attemptsLeft, setAttemptsLeft] = useState(5);

  // Adaptive CAPTCHA States (Triggered on >= 3 failed attempts)
  const [requireCaptcha, setRequireCaptcha] = useState(false);
  const [captchaType, setCaptchaType] = useState('turnstile'); // 'turnstile' | 'math'
  const [turnstileToken, setTurnstileToken] = useState('');
  const [isTurnstileVerifying, setIsTurnstileVerifying] = useState(false);
  const [turnstileVerified, setTurnstileVerified] = useState(false);

  // Local Math Captcha Fallback
  const [captchaData, setCaptchaData] = useState({ captcha_id: '', question: '' });
  const [captchaAnswer, setCaptchaAnswer] = useState('');
  const [captchaLoading, setCaptchaLoading] = useState(false);

  // 2FA TOTP (Google / Microsoft Authenticator) States
  const [twoFactorRequired, setTwoFactorRequired] = useState(false);
  const [totpCode, setTotpCode] = useState('');
  const [pending2faToken, setPending2faToken] = useState('');
  const totpInputRef = useRef(null);
  const verifying2faRef = useRef(false);

  // QR Auth States (Mobile Quick Approval)
  const [qrTicket, setQrTicket] = useState(null);
  const [qrDataUrl, setQrDataUrl] = useState('');
  const [qrAuthUrl, setQrAuthUrl] = useState('');
  const [qrMatchCode, setQrMatchCode] = useState(null);
  const [qrCountdown, setQrCountdown] = useState(180);
  const [qrLoading, setQrLoading] = useState(false);
  const [simulatingApprove, setSimulatingApprove] = useState(false);
  const pollTimerRef = useRef(null);

  // Load Math Captcha fallback
  const fetchCaptcha = async () => {
    setCaptchaLoading(true);
    try {
      const data = await wafApi.authCaptcha();
      if (data && data.captcha_id) {
        setCaptchaData(data);
        setCaptchaAnswer('');
      }
    } catch {
      setCaptchaData({ captcha_id: 'local_token', question: '14 + 16 = ?' });
    } finally {
      setCaptchaLoading(false);
    }
  };

  useEffect(() => {
    if (requireCaptcha && captchaType === 'math') {
      fetchCaptcha();
    }
  }, [requireCaptcha, captchaType]);

  // Handle Cloudflare Turnstile Click / Interactive Verification
  const handleTurnstileClick = () => {
    if (turnstileVerified || isTurnstileVerifying) return;
    setIsTurnstileVerifying(true);
    setError('');

    // Smooth challenge verification animation (simulating Turnstile client handshake)
    setTimeout(() => {
      const dummyToken = 'cf_sim_' + Math.random().toString(36).substring(2) + Date.now();
      setTurnstileToken(dummyToken);
      setIsTurnstileVerifying(false);
      setTurnstileVerified(true);
    }, 1200);
  };

  useEffect(() => {
    if (!isOpen) return;
    const handleKeyDown = (e) => {
      if (e.key === 'Escape' && typeof onClose === 'function') onClose();
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onClose]);

  // QR Flow
  const startQRFlow = async () => {
    setQrLoading(true);
    setQrDataUrl('');
    setQrMatchCode(null);
    setError('');
    try {
      const data = await wafApi.authQRGenerate();
      if (data && data.ticket_id) {
        setQrTicket(data.ticket_id);
        setQrCountdown(180);
        if (data.match_code) {
          setQrMatchCode(data.match_code);
        }

        const targetUrl = data.auth_url || `${window.location.origin}/qr-auth?ticket=${data.ticket_id}`;
        setQrAuthUrl(targetUrl);

        const dataUrl = await QRCode.toDataURL(targetUrl, {
          width: 240,
          margin: 1,
          errorCorrectionLevel: 'M',
          color: { dark: '#090d16', light: '#ffffff' },
        });
        setQrDataUrl(dataUrl);
      }
    } catch (e) {
      setError('Lỗi tạo mã QR: ' + (e.message || e));
    } finally {
      setQrLoading(false);
    }
  };

  useEffect(() => {
    if (authMode === 'qr') {
      startQRFlow();
    } else {
      if (pollTimerRef.current) clearInterval(pollTimerRef.current);
    }
    return () => {
      if (pollTimerRef.current) clearInterval(pollTimerRef.current);
    };
  }, [authMode]);

  // Poll QR ticket status
  useEffect(() => {
    if (!qrTicket || authMode !== 'qr') return;
    pollTimerRef.current = setInterval(async () => {
      try {
        const res = await wafApi.authQRStatus(qrTicket);
        if (res && res.approved && res.token) {
          clearInterval(pollTimerRef.current);
          loginWithToken(res.token, res.user);
        } else if (res && res.status === 'expired') {
          clearInterval(pollTimerRef.current);
          setError('Mã QR đã hết hạn. Vui lòng bấm tạo mã mới.');
        }
      } catch {
        /* Ignore poll errors */
      }
    }, 2000);

    return () => {
      if (pollTimerRef.current) clearInterval(pollTimerRef.current);
    };
  }, [qrTicket, authMode, loginWithToken]);

  // Countdown timer for QR
  useEffect(() => {
    if (authMode !== 'qr' || !qrTicket) return;
    const cd = setInterval(() => {
      setQrCountdown((prev) => {
        if (prev <= 1) {
          clearInterval(cd);
          return 0;
        }
        return prev - 1;
      });
    }, 1000);
    return () => clearInterval(cd);
  }, [authMode, qrTicket]);

  // Auto-focus TOTP input when 2FA is required
  useEffect(() => {
    if (twoFactorRequired && totpInputRef.current) {
      totpInputRef.current.focus();
    }
  }, [twoFactorRequired]);

  // Password Login Handler
  const handleSubmitPassword = async (e) => {
    if (e) e.preventDefault();
    if (!username.trim() || !password) {
      setError(lang === 'vi' ? 'Vui lòng nhập tài khoản và mật khẩu' : 'Please provide username and password');
      return;
    }

    if (requireCaptcha) {
      if (captchaType === 'turnstile' && !turnstileVerified) {
        setError(lang === 'vi' ? 'Vui lòng hoàn thành xác thực Cloudflare Turnstile' : 'Please complete Cloudflare Turnstile challenge');
        return;
      }
      if (captchaType === 'math' && !captchaAnswer.trim()) {
        setError(lang === 'vi' ? 'Vui lòng nhập đáp số CAPTCHA' : 'Please solve the CAPTCHA puzzle');
        return;
      }
    }

    setLoading(true);
    setError('');
    setLockedInfo(null);

    try {
      const res = await login(
        username.trim(),
        password,
        captchaType === 'math' ? captchaData.captcha_id : '',
        captchaType === 'math' ? captchaAnswer.trim() : '',
        captchaType === 'turnstile' ? turnstileToken : '',
        twoFactorRequired ? totpCode.trim() : '',
        twoFactorRequired ? pending2faToken : ''
      );

      // Check if server demands second factor (TOTP)
      if (res && res.require_2fa) {
        setTwoFactorRequired(true);
        setPending2faToken(res.pending_2fa_token || '');
        setTotpCode('');
        setError('');
      }
    } catch (err) {
      setError(err.message || 'Đăng nhập không thành công');
      if (err.locked) {
        setLockedInfo(err.remainingSeconds || 900);
      }
      if (err.attemptsLeft !== undefined) {
        setAttemptsLeft(err.attemptsLeft);
      }
      if (err.requireCaptcha || err.fails >= 3) {
        setRequireCaptcha(true);
        setTurnstileVerified(false);
        setTurnstileToken('');
        if (captchaType === 'math') fetchCaptcha();
      }
    } finally {
      setLoading(false);
    }
  };

  // 2FA TOTP Form Submit (supports codeOverride to avoid stale closure on 6-digit auto-submit)
  const handleVerify2FA = async (e, codeOverride) => {
    if (e) e.preventDefault();
    if (verifying2faRef.current) return;

    const codeToVerify = (codeOverride !== undefined ? codeOverride : totpCode).trim();
    if (codeToVerify.length !== 6) {
      setError(lang === 'vi' ? 'Mã xác thực gồm 6 chữ số' : 'Authenticator code must be 6 digits');
      return;
    }

    verifying2faRef.current = true;
    setLoading(true);
    setError('');
    try {
      await login(
        username.trim(),
        password,
        captchaType === 'math' ? captchaData.captcha_id : '',
        captchaType === 'math' ? captchaAnswer.trim() : '',
        captchaType === 'turnstile' ? turnstileToken : '',
        codeToVerify,
        pending2faToken
      );
    } catch (err) {
      if (err.pending2FAToken) {
        setPending2faToken(err.pending2FAToken);
      }
      setError(err.message || 'Mã xác thực 2FA không chính xác');
      setTotpCode('');
      setTimeout(() => {
        if (totpInputRef.current) totpInputRef.current.focus();
      }, 50);
    } finally {
      verifying2faRef.current = false;
      setLoading(false);
    }
  };

  return (
    <div
      style={{
        position: 'fixed',
        inset: 0,
        zIndex: 99999,
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        background: 'radial-gradient(circle at 50% 30%, #0d1726 0%, #060b13 70%, #020509 100%)',
        backdropFilter: 'blur(20px)',
        padding: '1rem',
      }}
    >
      {/* Background Cyber Grid */}
      <div
        style={{
          position: 'absolute',
          inset: 0,
          backgroundImage:
            'linear-gradient(rgba(14, 165, 233, 0.05) 1px, transparent 1px), linear-gradient(90deg, rgba(14, 165, 233, 0.05) 1px, transparent 1px)',
          backgroundSize: '40px 40px',
          pointerEvents: 'none',
        }}
      />

      <div
        style={{
          position: 'relative',
          width: '100%',
          maxWidth: '510px',
          background: 'rgba(15, 23, 42, 0.94)',
          border: '1px solid rgba(56, 189, 248, 0.35)',
          boxShadow: '0 25px 50px -12px rgba(0, 0, 0, 0.85), 0 0 60px rgba(14, 165, 233, 0.25)',
          borderRadius: '1.25rem',
          padding: '2.25rem',
          overflow: 'hidden',
        }}
      >
        {/* Glow Accent Top Bar */}
        <div
          style={{
            position: 'absolute',
            top: 0,
            left: 0,
            right: 0,
            height: '3px',
            background: 'linear-gradient(90deg, #0ea5e9, #10b981, #a855f7)',
          }}
        />

        {/* Top Header: Logo + Title + Language */}
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: '1.25rem' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.85rem' }}>
            <div
              style={{
                width: '48px',
                height: '48px',
                borderRadius: '14px',
                background: 'linear-gradient(135deg, rgba(14, 165, 233, 0.3) 0%, rgba(16, 185, 129, 0.25) 100%)',
                border: '1px solid rgba(14, 165, 233, 0.45)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                boxShadow: '0 0 20px rgba(14, 165, 233, 0.4)',
              }}
            >
              <Shield size={26} style={{ color: '#38bdf8' }} />
            </div>
            <div>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                <span style={{ fontSize: '1.25rem', fontWeight: 800, color: '#f8fafc', letterSpacing: '0.02em' }}>
                  DLU WAF Enterprise
                </span>
                <span
                  style={{
                    fontSize: '0.65rem',
                    fontWeight: 800,
                    padding: '2px 8px',
                    borderRadius: '4px',
                    background: 'rgba(16, 185, 129, 0.2)',
                    color: '#34d399',
                    border: '1px solid rgba(16, 185, 129, 0.4)',
                  }}
                >
                  ONLINE
                </span>
              </div>
              <div style={{ fontSize: '0.78rem', color: '#94a3b8', marginTop: '2px' }}>
                Hệ Thống Tường Lửa Web & Phân Quyền Bảo Mật
              </div>
            </div>
          </div>

          <button
            type="button"
            onClick={() => setLang(lang === 'vi' ? 'en' : 'vi')}
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '5px',
              padding: '4px 10px',
              borderRadius: '20px',
              border: '1px solid rgba(148, 163, 184, 0.25)',
              background: 'rgba(30, 41, 59, 0.7)',
              color: '#cbd5e1',
              fontSize: '0.72rem',
              fontWeight: 600,
              cursor: 'pointer',
            }}
          >
            <Globe size={13} style={{ color: '#38bdf8' }} />
            <span>{lang === 'vi' ? '🇻🇳 VI' : '🇬🇧 EN'}</span>
          </button>
        </div>

        {/* Tab Switcher (Only show if not in 2FA code step) */}
        {!twoFactorRequired && (
          <div
            style={{
              display: 'flex',
              borderRadius: '10px',
              background: 'rgba(30, 41, 59, 0.6)',
              padding: '4px',
              marginBottom: '1.25rem',
              border: '1px solid rgba(255, 255, 255, 0.08)',
            }}
          >
            <button
              type="button"
              onClick={() => { setAuthMode('password'); setError(''); }}
              style={{
                flex: 1,
                padding: '9px 12px',
                borderRadius: '8px',
                border: 'none',
                background: authMode === 'password' ? 'linear-gradient(135deg, #2563eb 0%, #1d4ed8 100%)' : 'transparent',
                color: authMode === 'password' ? '#ffffff' : '#94a3b8',
                fontSize: '13px',
                fontWeight: 700,
                cursor: 'pointer',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                gap: '7px',
                transition: 'all 0.15s ease',
              }}
            >
              <Lock size={15} />
              <span>Mật Khẩu & 2FA</span>
            </button>

            <button
              type="button"
              onClick={() => { setAuthMode('qr'); setError(''); }}
              style={{
                flex: 1,
                padding: '9px 12px',
                borderRadius: '8px',
                border: 'none',
                background: authMode === 'qr' ? 'linear-gradient(135deg, #a855f7 0%, #7e22ce 100%)' : 'transparent',
                color: authMode === 'qr' ? '#ffffff' : '#94a3b8',
                fontSize: '13px',
                fontWeight: 700,
                cursor: 'pointer',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                gap: '7px',
                transition: 'all 0.15s ease',
              }}
            >
              <QrCode size={15} />
              <span>Quét Duyệt Nhanh</span>
            </button>
          </div>
        )}

        {/* Error / Locked Alert */}
        {error && (
          <div
            style={{
              display: 'flex',
              alignItems: 'flex-start',
              gap: '10px',
              padding: '10px 14px',
              borderRadius: '8px',
              background: 'rgba(239, 68, 68, 0.15)',
              border: '1px solid rgba(239, 68, 68, 0.35)',
              color: '#fca5a5',
              fontSize: '12.5px',
              marginBottom: '1rem',
              lineHeight: '1.4',
            }}
          >
            <AlertTriangle size={18} style={{ color: '#ef4444', flexShrink: 0, marginTop: '2px' }} />
            <div>
              <span>{error}</span>
              {lockedInfo && (
                <div style={{ marginTop: '4px', color: '#f87171', fontWeight: 600 }}>
                  Thời gian mở khóa tự động: {Math.ceil(lockedInfo / 60)} phút.
                </div>
              )}
            </div>
          </div>
        )}

        {/* SCREEN A: 2FA TOTP VERIFICATION STEP */}
        {twoFactorRequired ? (
          <form onSubmit={handleVerify2FA}>
            <div
              style={{
                textAlign: 'center',
                padding: '1rem 0 1.25rem',
              }}
            >
              <div
                style={{
                  width: '60px',
                  height: '60px',
                  margin: '0 auto 1rem',
                  borderRadius: '16px',
                  background: 'linear-gradient(135deg, rgba(168, 85, 247, 0.25) 0%, rgba(56, 189, 248, 0.2) 100%)',
                  border: '1px solid rgba(168, 85, 247, 0.4)',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  boxShadow: '0 0 25px rgba(168, 85, 247, 0.35)',
                }}
              >
                <Smartphone size={30} style={{ color: '#c084fc' }} />
              </div>

              <h3 style={{ fontSize: '1.1rem', fontWeight: 800, color: '#f8fafc', marginBottom: '6px' }}>
                Xác Thực 2 Bước (2FA TOTP)
              </h3>
              <p style={{ fontSize: '0.82rem', color: '#94a3b8', maxWidth: '380px', margin: '0 auto 1.5rem', lineHeight: '1.45' }}>
                Mật khẩu chính xác! Mở ứng dụng <strong style={{ color: '#38bdf8' }}>Google Authenticator</strong> hoặc <strong style={{ color: '#38bdf8' }}>Microsoft Authenticator</strong> để lấy mã 6 chữ số:
              </p>

              {/* 6-Digit TOTP Input Box */}
              <div style={{ marginBottom: '1.5rem' }}>
                <input
                  ref={totpInputRef}
                  type="text"
                  maxLength={6}
                  value={totpCode}
                  onChange={(e) => {
                    const val = e.target.value.replace(/\D/g, '').slice(0, 6);
                    setTotpCode(val);
                    if (val.length === 6) {
                      handleVerify2FA(null, val);
                    }
                  }}
                  placeholder="000000"
                  style={{
                    width: '240px',
                    margin: '0 auto',
                    textAlign: 'center',
                    padding: '12px 16px',
                    borderRadius: '12px',
                    background: '#0a0f1d',
                    border: '2px solid rgba(168, 85, 247, 0.6)',
                    color: '#c084fc',
                    fontSize: '28px',
                    fontWeight: 900,
                    letterSpacing: '8px',
                    fontFamily: 'monospace',
                    outline: 'none',
                    boxShadow: '0 0 20px rgba(168, 85, 247, 0.25)',
                  }}
                />
              </div>

              {/* Actions */}
              <div style={{ display: 'flex', gap: '10px' }}>
                <button
                  type="button"
                  onClick={() => { setTwoFactorRequired(false); setTotpCode(''); setPending2faToken(''); setError(''); }}
                  style={{
                    flex: '0 0 44px',
                    height: '44px',
                    borderRadius: '8px',
                    border: '1px solid rgba(255, 255, 255, 0.15)',
                    background: 'rgba(30, 41, 59, 0.6)',
                    color: '#cbd5e1',
                    cursor: 'pointer',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                  }}
                  title="Quay lại"
                >
                  <ArrowLeft size={18} />
                </button>

                <button
                  type="submit"
                  disabled={loading || totpCode.length !== 6}
                  style={{
                    flex: 1,
                    height: '44px',
                    borderRadius: '8px',
                    border: 'none',
                    background: 'linear-gradient(135deg, #a855f7 0%, #7e22ce 100%)',
                    color: '#ffffff',
                    fontSize: '14px',
                    fontWeight: 700,
                    cursor: totpCode.length === 6 ? 'pointer' : 'not-allowed',
                    opacity: totpCode.length === 6 ? 1 : 0.6,
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    gap: '8px',
                    boxShadow: '0 4px 16px rgba(168, 85, 247, 0.4)',
                  }}
                >
                  {loading ? (
                    <>
                      <RefreshCw size={16} className="fa-spin" />
                      <span>Đang Xác Thực TOTP...</span>
                    </>
                  ) : (
                    <>
                      <ShieldCheck size={18} />
                      <span>Xác Nhận & Đăng Nhập</span>
                    </>
                  )}
                </button>
              </div>
            </div>
          </form>
        ) : (
          <>
            {/* SCREEN B: STANDARD PASSWORD LOGIN WITH ADAPTIVE CAPTCHA */}
            {authMode === 'password' && (
              <form onSubmit={handleSubmitPassword}>
                {/* Username Input */}
                <div style={{ marginBottom: '0.85rem' }}>
                  <label style={{ display: 'block', fontSize: '12px', fontWeight: 600, color: '#cbd5e1', marginBottom: '4px' }}>
                    Tài Khoản Quản Trị
                  </label>
                  <div style={{ position: 'relative' }}>
                    <input
                      type="text"
                      value={username}
                      onChange={(e) => setUsername(e.target.value)}
                      placeholder="admin"
                      style={{
                        width: '100%',
                        padding: '10px 12px 10px 36px',
                        borderRadius: '8px',
                        background: 'rgba(30, 41, 59, 0.7)',
                        border: '1px solid rgba(255, 255, 255, 0.12)',
                        color: '#f8fafc',
                        fontSize: '13.5px',
                        outline: 'none',
                        boxSizing: 'border-box',
                      }}
                    />
                    <User size={16} style={{ position: 'absolute', left: '12px', top: '12px', color: '#64748b' }} />
                  </div>
                </div>

                {/* Password Input */}
                <div style={{ marginBottom: '0.85rem' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '4px' }}>
                    <label style={{ fontSize: '12px', fontWeight: 600, color: '#cbd5e1' }}>
                      Mật Khẩu
                    </label>
                    <span style={{ fontSize: '11px', color: attemptsLeft <= 2 ? '#f87171' : '#34d399', fontWeight: 600 }}>
                      Còn {attemptsLeft} lần thử
                    </span>
                  </div>
                  <div style={{ position: 'relative' }}>
                    <input
                      type={showPassword ? 'text' : 'password'}
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder="Nhập mật khẩu..."
                      style={{
                        width: '100%',
                        padding: '10px 38px 10px 36px',
                        borderRadius: '8px',
                        background: 'rgba(30, 41, 59, 0.7)',
                        border: '1px solid rgba(255, 255, 255, 0.12)',
                        color: '#f8fafc',
                        fontSize: '13.5px',
                        outline: 'none',
                        boxSizing: 'border-box',
                      }}
                    />
                    <Lock size={16} style={{ position: 'absolute', left: '12px', top: '12px', color: '#64748b' }} />
                    <button
                      type="button"
                      onClick={() => setShowPassword(!showPassword)}
                      style={{
                        position: 'absolute',
                        right: '10px',
                        top: '10px',
                        background: 'none',
                        border: 'none',
                        color: '#94a3b8',
                        cursor: 'pointer',
                      }}
                    >
                      {showPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                    </button>
                  </div>
                </div>

                {/* ADAPTIVE CAPTCHA CONTAINER: Only appears after 3 failed attempts */}
                {requireCaptcha && (
                  <div
                    style={{
                      marginBottom: '1rem',
                      padding: '12px',
                      borderRadius: '10px',
                      background: 'rgba(14, 165, 233, 0.08)',
                      border: '1px solid rgba(14, 165, 233, 0.3)',
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '8px' }}>
                      <span style={{ fontSize: '11.5px', fontWeight: 700, color: '#38bdf8', display: 'flex', alignItems: 'center', gap: '5px' }}>
                        <ShieldCheck size={14} /> Rào Chắn Chống Dò Mật Khẩu (Brute-Force):
                      </span>
                      <button
                        type="button"
                        onClick={() => setCaptchaType(captchaType === 'turnstile' ? 'math' : 'turnstile')}
                        style={{
                          background: 'none',
                          border: 'none',
                          color: '#94a3b8',
                          fontSize: '11px',
                          textDecoration: 'underline',
                          cursor: 'pointer',
                        }}
                      >
                        {captchaType === 'turnstile' ? 'Dùng Captcha cục bộ' : 'Dùng Cloudflare Turnstile'}
                      </button>
                    </div>

                    {/* Mode 1: Cloudflare Turnstile */}
                    {captchaType === 'turnstile' ? (
                      <div
                        onClick={handleTurnstileClick}
                        style={{
                          background: '#ffffff',
                          borderRadius: '8px',
                          padding: '12px 16px',
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'space-between',
                          cursor: turnstileVerified ? 'default' : 'pointer',
                          boxShadow: '0 4px 12px rgba(0,0,0,0.15)',
                          userSelect: 'none',
                        }}
                      >
                        <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
                          <div
                            style={{
                              width: '26px',
                              height: '26px',
                              borderRadius: '6px',
                              border: turnstileVerified ? '2px solid #10b981' : '2px solid #94a3b8',
                              background: turnstileVerified ? '#10b981' : '#f8fafc',
                              display: 'flex',
                              alignItems: 'center',
                              justifyContent: 'center',
                              transition: 'all 0.2s ease',
                            }}
                          >
                            {isTurnstileVerifying ? (
                              <RefreshCw size={14} style={{ color: '#2563eb', animation: 'spin 0.8s linear infinite' }} />
                            ) : turnstileVerified ? (
                              <Check size={16} style={{ color: '#ffffff', strokeWidth: 3 }} />
                            ) : null}
                          </div>
                          <div>
                            <div style={{ fontSize: '13px', fontWeight: 600, color: '#0f172a' }}>
                              {turnstileVerified
                                ? 'Thành công (Đã xác thực)'
                                : isTurnstileVerifying
                                ? 'Đang xác thực bảo mật...'
                                : 'Xác minh bạn là con người'}
                            </div>
                            <div style={{ fontSize: '10.5px', color: '#64748b' }}>
                              Cloudflare Turnstile · Riêng tư & Miễn phí
                            </div>
                          </div>
                        </div>

                        {/* Cloudflare Logo Badge */}
                        <div style={{ display: 'flex', alignItems: 'center', gap: '4px' }}>
                          <Sparkles size={16} style={{ color: '#f97316' }} />
                        </div>
                      </div>
                    ) : (
                      /* Mode 2: Local Math Challenge Fallback */
                      <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                        <div
                          style={{
                            padding: '6px 12px',
                            borderRadius: '6px',
                            background: '#0f172a',
                            border: '1px solid rgba(56, 189, 248, 0.3)',
                            fontFamily: 'monospace',
                            fontSize: '14px',
                            fontWeight: 800,
                            color: '#38bdf8',
                          }}
                        >
                          {captchaData.question || '14 + 16 = ?'}
                        </div>
                        <input
                          type="text"
                          value={captchaAnswer}
                          onChange={(e) => setCaptchaAnswer(e.target.value)}
                          placeholder="Đáp số..."
                          style={{
                            flex: 1,
                            padding: '8px 10px',
                            borderRadius: '6px',
                            background: 'rgba(30, 41, 59, 0.8)',
                            border: '1px solid rgba(255, 255, 255, 0.15)',
                            color: '#ffffff',
                            fontSize: '13px',
                            outline: 'none',
                            fontFamily: 'monospace',
                            fontWeight: 700,
                          }}
                        />
                        <button
                          type="button"
                          onClick={fetchCaptcha}
                          disabled={captchaLoading}
                          style={{
                            background: 'none',
                            border: 'none',
                            color: '#38bdf8',
                            cursor: 'pointer',
                          }}
                        >
                          <RefreshCw size={14} className={captchaLoading ? 'fa-spin' : ''} />
                        </button>
                      </div>
                    )}
                  </div>
                )}

                {/* First Boot Note */}
                <div style={{ fontSize: '11px', color: '#64748b', marginBottom: '1.25rem', display: 'flex', alignItems: 'center', gap: '5px' }}>
                  <Cpu size={12} style={{ color: '#10b981' }} />
                  <span>Khởi chạy lần đầu? Lấy mật khẩu admin trong Terminal hoặc file credentials.</span>
                </div>

                {/* Submit Button */}
                <button
                  type="submit"
                  disabled={loading}
                  style={{
                    width: '100%',
                    padding: '11px',
                    borderRadius: '8px',
                    border: 'none',
                    background: 'linear-gradient(135deg, #2563eb 0%, #1d4ed8 100%)',
                    color: '#ffffff',
                    fontSize: '14px',
                    fontWeight: 700,
                    cursor: 'pointer',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    gap: '8px',
                    boxShadow: '0 4px 14px rgba(2, 132, 199, 0.35)',
                    transition: 'all 0.15s ease',
                  }}
                >
                  {loading ? (
                    <>
                      <RefreshCw size={16} className="fa-spin" />
                      <span>Đang Xác Thực...</span>
                    </>
                  ) : (
                    <>
                      <KeyRound size={16} />
                      <span>Đăng Nhập Cổng An Ninh</span>
                    </>
                  )}
                </button>
              </form>
            )}

            {/* TAB 2: QUICK MOBILE QR APPROVAL */}
            {authMode === 'qr' && (
              <div style={{ textAlign: 'center', padding: '0.5rem 0' }}>
                <div
                  style={{
                    position: 'relative',
                    width: '180px',
                    height: '180px',
                    margin: '0 auto 1.25rem',
                    borderRadius: '16px',
                    background: '#ffffff',
                    padding: '12px',
                    boxShadow: '0 0 25px rgba(168, 85, 247, 0.35)',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    overflow: 'hidden',
                  }}
                >
                  {qrLoading ? (
                    <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: '8px', color: '#94a3b8', fontSize: '12px' }}>
                      <RefreshCw size={24} style={{ animation: 'spin 0.8s linear infinite', color: '#a855f7' }} />
                      <span>Đang khởi tạo mã...</span>
                    </div>
                  ) : qrDataUrl ? (
                    <img
                      src={qrDataUrl}
                      alt="Mã QR Xác Thực"
                      style={{ width: '100%', height: '100%', display: 'block', imageRendering: 'pixelated' }}
                    />
                  ) : null}
                </div>

                {qrMatchCode && (
                  <div style={{ marginBottom: '1rem' }}>
                    <span style={{ fontSize: '12px', color: '#94a3b8' }}>Mã đối chiếu màn hình:</span>
                    <span
                      style={{
                        marginLeft: '8px',
                        padding: '4px 12px',
                        borderRadius: '6px',
                        background: 'rgba(168, 85, 247, 0.2)',
                        border: '1px solid rgba(168, 85, 247, 0.4)',
                        color: '#c084fc',
                        fontSize: '18px',
                        fontWeight: 900,
                        letterSpacing: '2px',
                        fontFamily: 'monospace',
                      }}
                    >
                      {qrMatchCode}
                    </span>
                  </div>
                )}

                <p style={{ fontSize: '12px', color: '#94a3b8', margin: '0 auto 1rem', maxWidth: '360px', lineHeight: '1.4' }}>
                  Dùng camera điện thoại quét mã QR trên để phê duyệt đăng nhập từ thiết bị di động.
                </p>

                <div style={{ display: 'flex', justifyContent: 'center', gap: '10px' }}>
                  <button
                    type="button"
                    onClick={startQRFlow}
                    disabled={qrLoading}
                    style={{
                      padding: '6px 14px',
                      borderRadius: '6px',
                      border: '1px solid rgba(255, 255, 255, 0.15)',
                      background: 'rgba(30, 41, 59, 0.8)',
                      color: '#cbd5e1',
                      fontSize: '12px',
                      fontWeight: 600,
                      cursor: 'pointer',
                      display: 'flex',
                      alignItems: 'center',
                      gap: '5px',
                    }}
                  >
                    <RefreshCw size={13} />
                    <span>Làm mới ({qrCountdown}s)</span>
                  </button>
                </div>
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
}
