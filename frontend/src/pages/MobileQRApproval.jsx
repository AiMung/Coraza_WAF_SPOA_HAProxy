import React, { useState, useEffect } from 'react';
import { ShieldCheck, Smartphone, CheckCircle, XCircle, AlertTriangle, Lock, UserCheck, RefreshCw, KeyRound, Eye, EyeOff } from 'lucide-react';

export default function MobileQRApproval() {
  const [ticketId, setTicketId] = useState('');
  const [ticketInfo, setTicketInfo] = useState(null);
  const [loading, setLoading] = useState(true);
  
  // Security Verification States
  const [selectedMatch, setSelectedMatch] = useState(null);
  const [securityPin, setSecurityPin] = useState(''); // Secure empty state, requires explicit input
  const [showPin, setShowPin] = useState(false);
  
  const [approving, setApproving] = useState(false);
  const [status, setStatus] = useState('pending'); // pending, approved, rejected, expired, error
  const [statusMsg, setStatusMsg] = useState('');

  useEffect(() => {
    // Extract ticket from URL search params
    const params = new URLSearchParams(window.location.search);
    const t = params.get('ticket');
    if (t) {
      setTicketId(t);
      fetchTicketInfo(t);
    } else {
      setLoading(false);
      setStatus('error');
      setStatusMsg('Không tìm thấy mã phiên (Ticket ID). Vui lòng quét lại mã QR trên màn hình Desktop.');
    }
  }, []);

  const fetchTicketInfo = async (t) => {
    try {
      setLoading(true);
      const res = await fetch(`/api/auth/qr/info?ticket=${encodeURIComponent(t)}`);
      const data = await res.json();
      if (!res.ok) {
        setStatus('expired');
        setStatusMsg(data.error || 'Mã QR này đã hết hạn hoặc không tồn tại.');
      } else {
        setTicketInfo(data);
        if (data.approved) {
          setStatus('approved');
          setStatusMsg('Phiên đăng nhập này đã được phê duyệt thành công trước đó.');
        }
      }
    } catch (e) {
      setStatus('error');
      setStatusMsg('Lỗi kết nối tới máy chủ aaWAF SOC Gateway.');
    } finally {
      setLoading(false);
    }
  };

  const handleApprove = async () => {
    if (!ticketId || approving) return;

    if (!selectedMatch) {
      setStatus('error');
      setStatusMsg('Vui lòng chọn Số Đối Chiếu hiển thị trên màn hình Desktop để xác nhận vị trí của bạn!');
      return;
    }

    if (!securityPin.trim()) {
      setStatus('error');
      setStatusMsg('Vui lòng nhập Mã PIN Bảo Mật hoặc Mật Khẩu Quản Trị để xác thực quyền truy cập!');
      return;
    }

    try {
      setApproving(true);
      const res = await fetch('/api/auth/qr/approve', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ticket_id: ticketId,
          match_code: selectedMatch,
          security_pin: securityPin.trim(),
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setStatus('error');
        setStatusMsg(data.error || 'Xác thực thất bại! Số đối chiếu hoặc Mã PIN không đúng.');
      } else {
        setStatus('approved');
        const userRole = data.user?.role ? data.user.role.toUpperCase() : 'QUẢN TRỊ';
        setStatusMsg(`Đã xác thực danh tính thành công cho tài khoản [${data.user?.username || 'Admin'}] với vai trò [${userRole}]. Phiên làm việc trên Desktop đã được mở khóa!`);
      }
    } catch (e) {
      setStatus('error');
      setStatusMsg('Lỗi gửi lệnh phê duyệt tới máy chủ.');
    } finally {
      setApproving(false);
    }
  };

  const handleReject = () => {
    setStatus('rejected');
    setStatusMsg('Bạn đã từ chối yêu cầu đăng nhập này. Phiên làm việc đã bị hủy an toàn.');
  };

  return (
    <div style={{
      minHeight: '100vh',
      background: 'radial-gradient(ellipse at top, #0d1527 0%, #060911 100%)',
      color: '#f8fafc',
      display: 'flex',
      flexDirection: 'column',
      alignItems: 'center',
      justifyContent: 'center',
      padding: '1.25rem',
      fontFamily: "'Inter', sans-serif"
    }}>
      <div style={{
        width: '100%',
        maxWidth: '430px',
        background: 'rgba(15, 23, 42, 0.78)',
        border: '1px solid rgba(56, 189, 248, 0.25)',
        backdropFilter: 'blur(20px)',
        borderRadius: '24px',
        padding: '2rem 1.4rem',
        boxShadow: '0 25px 60px -15px rgba(0, 0, 0, 0.8), 0 0 40px rgba(56, 189, 248, 0.1)',
        textAlign: 'center',
        position: 'relative',
        overflow: 'hidden'
      }}>
        {/* Glow decoration */}
        <div style={{
          position: 'absolute',
          top: '-50px',
          left: '50%',
          transform: 'translateX(-50%)',
          width: '180px',
          height: '180px',
          background: 'radial-gradient(circle, rgba(56, 189, 248, 0.25) 0%, transparent 70%)',
          pointerEvents: 'none'
        }} />

        {/* Logo / Badge */}
        <div style={{
          width: '68px',
          height: '68px',
          borderRadius: '20px',
          background: 'linear-gradient(135deg, rgba(56, 189, 248, 0.2), rgba(37, 99, 235, 0.3))',
          border: '1px solid rgba(56, 189, 248, 0.4)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          margin: '0 auto 1.2rem',
          boxShadow: '0 0 25px rgba(56, 189, 248, 0.3)'
        }}>
          <ShieldCheck size={38} color="#38bdf8" />
        </div>

        <h1 style={{ fontSize: '1.4rem', fontWeight: 800, margin: '0 0 0.3rem', letterSpacing: '-0.02em', color: '#fff' }}>
          DLU-WAF SOC Mobile
        </h1>
        <p style={{ fontSize: '0.825rem', color: '#94a3b8', margin: '0 0 1.35rem' }}>
          Xác Thực Ủy Quyền Đăng Nhập Di Động (Zero-Trust 2FA)
        </p>

        {loading ? (
          <div style={{ padding: '2.5rem 0', display: 'flex', flexDirection: 'column', alignItems: 'center', gap: '1rem' }}>
            <div style={{ width: '36px', height: '36px', border: '3px solid rgba(56, 189, 248, 0.2)', borderTopColor: '#38bdf8', borderRadius: '50%', animation: 'spin 0.8s linear infinite' }} />
            <span style={{ fontSize: '0.85rem', color: '#38bdf8' }}>Đang nạp thông tin phiên...</span>
          </div>
        ) : status === 'approved' ? (
          <div style={{
            background: 'rgba(16, 185, 129, 0.12)',
            border: '1px solid rgba(16, 185, 129, 0.3)',
            borderRadius: '16px',
            padding: '1.75rem 1.25rem',
            margin: '1rem 0'
          }}>
            <CheckCircle size={52} color="#10b981" style={{ margin: '0 auto 0.75rem' }} />
            <h3 style={{ fontSize: '1.15rem', fontWeight: 700, color: '#34d399', margin: '0 0 0.5rem' }}>
              Xác Thực Thành Công!
            </h3>
            <p style={{ fontSize: '0.825rem', color: '#cbd5e1', lineHeight: 1.5, margin: 0 }}>
              {statusMsg}
            </p>
          </div>
        ) : status === 'rejected' || status === 'expired' || status === 'error' ? (
          <div style={{
            background: 'rgba(239, 68, 68, 0.12)',
            border: '1px solid rgba(239, 68, 68, 0.3)',
            borderRadius: '16px',
            padding: '1.75rem 1.25rem',
            margin: '1rem 0'
          }}>
            <XCircle size={52} color="#ef4444" style={{ margin: '0 auto 0.75rem' }} />
            <h3 style={{ fontSize: '1.15rem', fontWeight: 700, color: '#f87171', margin: '0 0 0.5rem' }}>
              {status === 'expired' ? 'Mã QR Hết Hạn' : status === 'rejected' ? 'Đã Từ Chối' : 'Xác Thực Thất Bại'}
            </h3>
            <p style={{ fontSize: '0.825rem', color: '#cbd5e1', lineHeight: 1.5, margin: 0 }}>
              {statusMsg}
            </p>
            {status === 'error' && (
              <button
                type="button"
                onClick={() => setStatus('pending')}
                style={{
                  marginTop: '1rem',
                  padding: '6px 14px',
                  borderRadius: '8px',
                  border: '1px solid rgba(255,255,255,0.2)',
                  background: 'rgba(255,255,255,0.06)',
                  color: '#fff',
                  fontSize: '0.8rem',
                  cursor: 'pointer'
                }}
              >
                Thử Lại Lần Nữa
              </button>
            )}
          </div>
        ) : (
          <div>
            {/* 1. VISUAL NUMBER MATCHING CHALLENGE (Google Prompt Pattern) */}
            <div style={{
              background: 'rgba(30, 41, 59, 0.7)',
              border: '1px solid rgba(56, 189, 248, 0.25)',
              borderRadius: '16px',
              padding: '1rem',
              marginBottom: '1.1rem',
              textAlign: 'left'
            }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.45rem' }}>
                <span style={{ fontSize: '0.9rem' }}>🔢</span>
                <span style={{ fontSize: '0.825rem', fontWeight: 700, color: '#38bdf8' }}>
                  BƯỚC 1: CHỌN SỐ ĐỐI CHIẾU TRÊN MÀN HÌNH
                </span>
              </div>
              <p style={{ fontSize: '0.74rem', color: '#94a3b8', margin: '0 0 0.75rem', lineHeight: '1.3' }}>
                Nhìn lên màn hình Desktop của bạn và bấm chọn đúng con số đang hiển thị:
              </p>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: '0.65rem' }}>
                {(ticketInfo?.match_options || [18, 58, 72]).map(num => (
                  <button
                    key={num}
                    type="button"
                    onClick={() => setSelectedMatch(num)}
                    style={{
                      padding: '0.75rem 0',
                      borderRadius: '12px',
                      border: selectedMatch === num ? '2px solid #38bdf8' : '1px solid rgba(255,255,255,0.12)',
                      background: selectedMatch === num ? 'linear-gradient(135deg, rgba(14,165,233,0.3), rgba(2,132,199,0.5))' : 'rgba(15,23,42,0.6)',
                      color: selectedMatch === num ? '#fff' : '#cbd5e1',
                      fontSize: '1.25rem',
                      fontFamily: 'monospace',
                      fontWeight: 800,
                      cursor: 'pointer',
                      boxShadow: selectedMatch === num ? '0 0 15px rgba(56,189,248,0.4)' : 'none',
                      transition: 'all 0.15s ease'
                    }}
                  >
                    {num}
                  </button>
                ))}
              </div>
            </div>

            {/* 2. ADMIN SECURITY MASTER PIN / PASSWORD INPUT */}
            <div style={{
              background: 'rgba(30, 41, 59, 0.7)',
              border: '1px solid rgba(255, 255, 255, 0.08)',
              borderRadius: '16px',
              padding: '1rem',
              marginBottom: '1.1rem',
              textAlign: 'left'
            }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '0.45rem' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                  <Lock size={15} color="#c084fc" />
                  <span style={{ fontSize: '0.825rem', fontWeight: 700, color: '#c084fc' }}>
                    BƯỚC 2: XÁC THỰC MÃ PIN HOẶC MẬT KHẨU QUẢN TRỊ
                  </span>
                </div>
                <span style={{ fontSize: '0.7rem', color: '#38bdf8', fontWeight: 600 }}>Zero-Trust 2FA</span>
              </div>
              <p style={{ fontSize: '0.74rem', color: '#94a3b8', margin: '0 0 0.65rem' }}>
                Nhập mã PIN Bảo Mật Cá Nhân hoặc Mật khẩu Quản trị của bạn để phê duyệt:
              </p>

              <div style={{ position: 'relative' }}>
                <input
                  type={showPin ? 'text' : 'password'}
                  value={securityPin}
                  onChange={(e) => setSecurityPin(e.target.value)}
                  placeholder="Nhập mã PIN hoặc mật khẩu..."
                  style={{
                    width: '100%',
                    padding: '0.75rem 2.5rem 0.75rem 0.85rem',
                    borderRadius: '10px',
                    border: '1px solid rgba(192, 132, 252, 0.4)',
                    background: 'rgba(15, 23, 42, 0.8)',
                    color: '#ffffff',
                    fontSize: '0.95rem',
                    fontFamily: 'monospace',
                    fontWeight: 700,
                    letterSpacing: '0.08em',
                    outline: 'none',
                    boxSizing: 'border-box'
                  }}
                />
                <button
                  type="button"
                  onClick={() => setShowPin(!showPin)}
                  style={{
                    position: 'absolute',
                    right: '10px',
                    top: '50%',
                    transform: 'translateY(-50%)',
                    background: 'none',
                    border: 'none',
                    color: '#94a3b8',
                    cursor: 'pointer',
                    padding: '4px'
                  }}
                >
                  {showPin ? <EyeOff size={16} /> : <Eye size={16} />}
                </button>
              </div>
            </div>

            {/* Action Buttons */}
            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.65rem' }}>
              <button
                type="button"
                onClick={handleApprove}
                disabled={approving || !selectedMatch}
                style={{
                  width: '100%',
                  padding: '0.9rem',
                  borderRadius: '14px',
                  border: 'none',
                  background: !selectedMatch
                    ? 'rgba(100, 116, 139, 0.4)'
                    : 'linear-gradient(135deg, #2563eb, #2563eb)',
                  color: '#fff',
                  fontSize: '0.925rem',
                  fontWeight: 700,
                  cursor: !selectedMatch || approving ? 'not-allowed' : 'pointer',
                  boxShadow: selectedMatch ? '0 4px 20px rgba(37, 99, 235, 0.4)' : 'none',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  gap: '0.6rem',
                  transition: 'all 0.15s ease'
                }}
              >
                {approving ? (
                  <>
                    <RefreshCw size={18} style={{ animation: 'spin 0.8s linear infinite' }} />
                    Đang Xác Thực Danh Tính...
                  </>
                ) : (
                  <>
                    <UserCheck size={20} />
                    Xác Nhận Cấp Quyền Đăng Nhập
                  </>
                )}
              </button>

              <button
                type="button"
                onClick={handleReject}
                style={{
                  width: '100%',
                  padding: '0.65rem',
                  borderRadius: '12px',
                  border: '1px solid rgba(239, 68, 68, 0.3)',
                  background: 'rgba(239, 68, 68, 0.08)',
                  color: '#f87171',
                  fontSize: '0.825rem',
                  fontWeight: 600,
                  cursor: 'pointer'
                }}
              >
                Hủy Bỏ / Không Phải Tôi
              </button>
            </div>
          </div>
        )}

        <div style={{ marginTop: '1.5rem', fontSize: '0.72rem', color: '#475569' }}>
          aaWAF SOC Enterprise · Zero-Trust Multi-Factor Gateway
        </div>
      </div>
    </div>
  );
}
