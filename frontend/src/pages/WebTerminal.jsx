import React, { useState, useEffect, useRef } from 'react';
import { useLanguage } from '../i18n/LanguageContext';
import { useAuth } from '../context/AuthContext';
import { wafApi } from '../api/client';

export default function WebTerminal() {
  const { t, lang } = useLanguage();
  const { user } = useAuth();

  const isSuperAdmin = user?.role === 'superadmin';

  const getWelcomeBanner = () => {
    if (lang === 'en') {
      return `╔══════════════════════════════════════════════════════════════════════════════╗
║        🛡️  DLU WAF ENTERPRISE · WEB TERMINAL CONSOLE (MOBAXTERM STYLE)       ║
║          Coraza SPOA WAF + HAProxy Engine + Go Management Microservices       ║
╚══════════════════════════════════════════════════════════════════════════════╝
  Active Session : TTY1 (Zero-Latency Web Shell)
  Operator       : ${user?.username || 'admin'} [${user?.role || 'superadmin'}]
  WAF Status     : Operating in PREVENTION Mode (Active Real-Time Blocking)
  RBAC Policy    : ${user?.role === 'superadmin' ? 'SuperAdmin (Full administrative & password control)' : 'SecOps Analyst (Operational scope - Least Privilege CWE-269)'}

  👉 Type 'help' or 'dluwaf' to view available management commands.
  👉 You can also click 1-Click Rapid Macros on the toolbar above!`;
    }
    return `╔══════════════════════════════════════════════════════════════════════════════╗
║        🛡️  DLU WAF ENTERPRISE · WEB TERMINAL CONSOLE (MOBAXTERM STYLE)       ║
║          Coraza SPOA WAF + HAProxy Engine + Go Management Microservices       ║
╚══════════════════════════════════════════════════════════════════════════════╝
  Phiên làm việc : TTY1 (Zero-Latency Web Shell)
  Người vận hành : ${user?.username || 'admin'} [${user?.role || 'superadmin'}]
  Trạng thái WAF : Đang hoạt động ở chế độ PREVENTION (Chặn đứng tức thì)
  Kiểm soát quyền: ${user?.role === 'superadmin' ? 'SuperAdmin (Toàn quyền quản trị & mật khẩu)' : 'SecOps Analyst (Giới hạn vận hành - Chống leo thang đặc quyền CWE-269)'}

  👉 Gõ 'help' hoặc 'dluwaf' để xem các lệnh quản trị khả dụng.
  👉 Bạn cũng có thể click trực tiếp các nút lệnh nhanh (Macros) ở thanh công cụ phía trên!`;
  };

  const [inputCmd, setInputCmd] = useState('');
  const [history, setHistory] = useState([
    {
      id: 1,
      type: 'system',
      text: getWelcomeBanner(),
      timestamp: new Date().toLocaleTimeString(lang === 'en' ? 'en-US' : 'vi-VN'),
    },
  ]);

  const [cmdHistory, setCmdHistory] = useState([]);
  const [historyIndex, setHistoryIndex] = useState(-1);
  const [loading, setLoading] = useState(false);
  const [terminalTheme, setTerminalTheme] = useState('mobaxterm'); // 'mobaxterm' | 'matrix' | 'cyberpunk'
  const [fontSize, setFontSize] = useState('normal'); // 'small' | 'normal' | 'large'
  const [toastMsg, setToastMsg] = useState(null);

  const terminalEndRef = useRef(null);
  const inputRef = useRef(null);

  // Auto-scroll to bottom when new output arrives
  useEffect(() => {
    terminalEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [history, loading]);

  // Focus input automatically on click
  const focusInput = () => {
    inputRef.current?.focus();
  };

  const showNotification = (msg) => {
    setToastMsg(msg);
    setTimeout(() => setToastMsg(null), 3000);
  };

  const executeCommand = async (cmdToRun) => {
    const trimmed = cmdToRun.trim();
    if (!trimmed) return;

    // Handle client-side 'clear' or 'cls'
    if (trimmed.toLowerCase() === 'clear' || trimmed.toLowerCase() === 'cls') {
      setHistory([]);
      setInputCmd('');
      return;
    }

    // Add command to terminal history view
    const cmdEntry = {
      id: Date.now(),
      type: 'command',
      command: trimmed,
      user: user?.username || 'admin',
      timestamp: new Date().toLocaleTimeString(lang === 'en' ? 'en-US' : 'vi-VN'),
    };

    setHistory((prev) => [...prev, cmdEntry]);
    setCmdHistory((prev) => [trimmed, ...prev]);
    setHistoryIndex(-1);
    setInputCmd('');
    setLoading(true);

    try {
      const res = await wafApi.execTerminalCommand(trimmed);
      const outEntry = {
        id: Date.now() + 1,
        type: 'output',
        text: res.output || (lang === 'en' ? '(No output returned)' : '(Không có kết quả trả về)'),
        exitCode: res.exit_code,
        duration: res.duration || '0ms',
        timestamp: res.timestamp || new Date().toLocaleTimeString(lang === 'en' ? 'en-US' : 'vi-VN'),
      };
      setHistory((prev) => [...prev, outEntry]);
    } catch (err) {
      const errEntry = {
        id: Date.now() + 1,
        type: 'error',
        text: lang === 'en' 
          ? `❌ Execution error: ${err?.message || 'Cannot connect to API server'}`
          : `❌ Lỗi thực thi: ${err?.message || 'Không thể kết nối đến máy chủ API'}`,
        timestamp: new Date().toLocaleTimeString(lang === 'en' ? 'en-US' : 'vi-VN'),
      };
      setHistory((prev) => [...prev, errEntry]);
    } finally {
      setLoading(false);
      setTimeout(focusInput, 50);
    }
  };

  const handleKeyDown = (e) => {
    if (e.key === 'Enter') {
      executeCommand(inputCmd);
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (cmdHistory.length > 0) {
        const nextIdx = Math.min(historyIndex + 1, cmdHistory.length - 1);
        setHistoryIndex(nextIdx);
        setInputCmd(cmdHistory[nextIdx]);
      }
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (historyIndex > 0) {
        const nextIdx = historyIndex - 1;
        setHistoryIndex(nextIdx);
        setInputCmd(cmdHistory[nextIdx]);
      } else if (historyIndex === 0) {
        setHistoryIndex(-1);
        setInputCmd('');
      }
    } else if (e.key === 'Tab') {
      e.preventDefault();
      // Simple autocomplete
      if (inputCmd.startsWith('dl')) setInputCmd('dluwaf ');
      else if (inputCmd === 'dluwaf p') setInputCmd('dluwaf password');
      else if (inputCmd === 'dluwaf s') setInputCmd('dluwaf status');
      else if (inputCmd === 'dluwaf t') setInputCmd('dluwaf test');
      else if (inputCmd === 'dluwaf u') setInputCmd('dluwaf users');
      else if (inputCmd === 'dluwaf r') setInputCmd('dluwaf reset-password');
      else if (inputCmd === 'doc') setInputCmd('docker ps');
    }
  };

  const handleCopyAll = () => {
    const fullText = history
      .map((item) => {
        if (item.type === 'command') return `${user?.username || 'admin'}@dlu-waf:~$ ${item.command}`;
        return item.text;
      })
      .join('\n');
    navigator.clipboard?.writeText(fullText);
    showNotification(lang === 'en' ? 'Copied terminal session to clipboard!' : 'Đã sao chép toàn bộ nhật ký Terminal vào bộ nhớ tạm!');
  };

  const handleDownloadLog = () => {
    const fullText = history
      .map((item) => {
        if (item.type === 'command') return `[${item.timestamp}] ${user?.username || 'admin'}@dlu-waf:~$ ${item.command}`;
        return item.text;
      })
      .join('\n');
    const blob = new Blob([fullText], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `dluwaf-terminal-session-${new Date().toISOString().slice(0, 10)}.log`;
    a.click();
    URL.revokeObjectURL(url);
    showNotification(lang === 'en' ? 'Downloaded session log!' : 'Đã tải tệp nhật ký phiên làm việc!');
  };

  // Quick action macros
  const quickMacros = [
    { label: 'dluwaf status', cmd: 'dluwaf status', icon: 'fa-solid fa-chart-line', color: '#2563eb' },
    { label: 'dluwaf password', cmd: 'dluwaf password', icon: 'fa-solid fa-key', color: '#f59e0b', superOnly: true },
    { label: 'dluwaf reset-password', cmd: 'dluwaf reset-password', icon: 'fa-solid fa-dice', color: '#8b5cf6', superOnly: true },
    { label: 'dluwaf unlock admin', cmd: 'dluwaf unlock admin', icon: 'fa-solid fa-lock-open', color: '#10b981', superOnly: true },
    { label: 'dluwaf users', cmd: 'dluwaf users', icon: 'fa-solid fa-users-gear', color: '#06b6d4', superOnly: true },
    { label: lang === 'en' ? 'dluwaf test (Attack Probe)' : 'dluwaf test (Bắn mã độc)', cmd: 'dluwaf test', icon: 'fa-solid fa-shield-virus', color: '#ef4444' },
    { label: 'Logs SPOA', cmd: 'dluwaf logs coraza-spoa', icon: 'fa-solid fa-file-code', color: '#64748b' },
    { label: 'Logs Backend', cmd: 'dluwaf logs waf-backend', icon: 'fa-solid fa-server', color: '#64748b' },
    { label: 'docker ps', cmd: 'docker ps', icon: 'fa-brands fa-docker', color: '#2563eb' },
    { label: 'df -h', cmd: 'df -h', icon: 'fa-solid fa-hard-drive', color: '#64748b' },
    { label: 'free -m', cmd: 'free -m', icon: 'fa-solid fa-memory', color: '#64748b' },
    { label: 'help', cmd: 'help', icon: 'fa-solid fa-circle-question', color: '#10b981' },
  ];

  // Theme palettes
  const themeStyles = {
    mobaxterm: {
      bg: '#090d16',
      border: '#1e293b',
      text: '#f1f5f9',
      prompt: '#38bdf8',
      headerBg: '#0f172a',
      accent: '#38bdf8',
    },
    matrix: {
      bg: '#051105',
      border: '#0d3810',
      text: '#4ade80',
      prompt: '#22c55e',
      headerBg: '#081c0b',
      accent: '#22c55e',
    },
    cyberpunk: {
      bg: '#0d0714',
      border: '#3b0764',
      text: '#f472b6',
      prompt: '#fb7185',
      headerBg: '#1e0a2d',
      accent: '#ec4899',
    },
  }[terminalTheme];

  const fontSizes = {
    small: '12px',
    normal: '13.5px',
    large: '15.5px',
  }[fontSize];

  return (
    <div className="terminal-panel-container" style={{ padding: '0 0 24px 0', animation: 'fadeInPanel 0.2s ease' }}>
      {/* Toast Notification */}
      {toastMsg && (
        <div
          style={{
            position: 'fixed',
            bottom: '24px',
            right: '24px',
            zIndex: 9999,
            padding: '12px 20px',
            borderRadius: '8px',
            background: '#2563eb',
            color: '#fff',
            boxShadow: '0 10px 25px -5px rgba(0,0,0,0.25)',
            display: 'flex',
            alignItems: 'center',
            gap: '10px',
            fontSize: '13px',
            fontWeight: 700,
          }}
        >
          <i className="fa-solid fa-circle-check" />
          <span>{toastMsg}</span>
        </div>
      )}

      {/* Top Header & Page Description */}
      <div
        style={{
          background: 'linear-gradient(135deg, #0b1329 0%, #1e1b4b 50%, #0f172a 100%)',
          borderRadius: '14px',
          padding: '20px 24px',
          color: '#ffffff',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          flexWrap: 'wrap',
          gap: '16px',
          marginBottom: '16px',
          border: '1px solid rgba(56, 189, 248, 0.2)',
          boxShadow: '0 10px 25px -5px rgba(15, 23, 42, 0.3)',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '14px' }}>
          <div
            style={{
              width: '46px',
              height: '46px',
              borderRadius: '12px',
              background: 'rgba(56, 189, 248, 0.15)',
              border: '1px solid #38bdf8',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              fontSize: '20px',
              color: '#38bdf8',
            }}
          >
            <i className="fa-solid fa-terminal" />
          </div>
          <div>
            <h2 style={{ fontSize: '18px', fontWeight: 800, color: '#f8fafc', margin: 0 }}>
              {t('term_title')}
            </h2>
            <p style={{ margin: '4px 0 0', fontSize: '12.5px', color: '#cbd5e1', maxWidth: '780px', lineHeight: 1.5 }}>
              {t('term_desc')}
            </p>
          </div>
        </div>

        {/* Toolbar Controls */}
        <div style={{ display: 'flex', gap: '8px', alignItems: 'center', flexWrap: 'wrap' }}>
          <select
            value={terminalTheme}
            onChange={(e) => setTerminalTheme(e.target.value)}
            style={{
              padding: '7px 12px',
              borderRadius: '8px',
              border: '1px solid rgba(255,255,255,0.2)',
              background: 'rgba(255,255,255,0.1)',
              fontSize: '12px',
              fontWeight: 700,
              color: '#ffffff',
              cursor: 'pointer',
              outline: 'none',
            }}
          >
            <option value="mobaxterm" style={{ background: '#0f172a', color: '#fff' }}>{t('term_theme_mobaxterm')}</option>
            <option value="matrix" style={{ background: '#051105', color: '#4ade80' }}>{t('term_theme_matrix')}</option>
            <option value="cyberpunk" style={{ background: '#1e0a2d', color: '#f472b6' }}>{t('term_theme_cyberpunk')}</option>
          </select>

          <select
            value={fontSize}
            onChange={(e) => setFontSize(e.target.value)}
            style={{
              padding: '7px 12px',
              borderRadius: '8px',
              border: '1px solid rgba(255,255,255,0.2)',
              background: 'rgba(255,255,255,0.1)',
              fontSize: '12px',
              fontWeight: 700,
              color: '#ffffff',
              cursor: 'pointer',
              outline: 'none',
            }}
          >
            <option value="small" style={{ background: '#0f172a', color: '#fff' }}>{t('term_font_small')}</option>
            <option value="normal" style={{ background: '#0f172a', color: '#fff' }}>{t('term_font_normal')}</option>
            <option value="large" style={{ background: '#0f172a', color: '#fff' }}>{t('term_font_large')}</option>
          </select>

          <button
            type="button"
            onClick={handleCopyAll}
            title={lang === 'en' ? 'Copy all terminal contents' : 'Sao chép toàn bộ nội dung Terminal'}
            style={{
              padding: '7px 14px',
              borderRadius: '8px',
              border: '1px solid rgba(255,255,255,0.2)',
              background: 'rgba(255,255,255,0.12)',
              color: '#ffffff',
              fontSize: '12px',
              fontWeight: 700,
              cursor: 'pointer',
              display: 'inline-flex',
              alignItems: 'center',
              gap: '6px',
            }}
          >
            <i className="fa-regular fa-copy"></i>
            <span>{t('term_btn_copy')}</span>
          </button>

          <button
            type="button"
            onClick={handleDownloadLog}
            title={lang === 'en' ? 'Download session log file (.log)' : 'Tải tệp tin nhật ký phiên làm việc (.log)'}
            style={{
              padding: '7px 14px',
              borderRadius: '8px',
              border: '1px solid rgba(255,255,255,0.2)',
              background: 'rgba(255,255,255,0.12)',
              color: '#ffffff',
              fontSize: '12px',
              fontWeight: 700,
              cursor: 'pointer',
              display: 'inline-flex',
              alignItems: 'center',
              gap: '6px',
            }}
          >
            <i className="fa-solid fa-download"></i>
            <span>{t('term_btn_log')}</span>
          </button>
        </div>
      </div>

      {/* MobaXterm Quick-Action Macro Toolbar */}
      <div
        style={{
          background: '#ffffff',
          borderRadius: '12px',
          padding: '14px 18px',
          border: '1px solid #e2e8f0',
          marginBottom: '16px',
          boxShadow: '0 2px 6px -2px rgba(0,0,0,0.04)',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '10px', flexWrap: 'wrap', gap: '8px' }}>
          <span style={{ fontSize: '12px', fontWeight: 800, color: '#334155', textTransform: 'uppercase', letterSpacing: '0.04em', display: 'flex', alignItems: 'center', gap: '6px' }}>
            <i className="fa-solid fa-bolt" style={{ color: '#f59e0b' }}></i>
            {t('term_macro_title')}
          </span>
          <span style={{ fontSize: '11.5px', color: '#64748b' }}>
            {t('term_macro_hint')}
          </span>
        </div>

        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px' }}>
          {quickMacros.map((macro, idx) => {
            const isRestricted = macro.superOnly && !isSuperAdmin;
            return (
              <button
                key={idx}
                type="button"
                onClick={() => {
                  if (isRestricted) {
                    const errEntry = {
                      id: Date.now(),
                      type: 'error',
                      text: lang === 'en'
                        ? `⛔ ACCESS DENIED (CWE-269 Privilege Escalation Guard):\nCommand '${macro.cmd}' requires SuperAdmin privileges.\nYour account is '${user?.username}' [${user?.role}], which cannot modify administrative credentials!`
                        : `⛔ TỪ CHỐI TRUY CẬP (ACCESS DENIED - CWE-269):\nLệnh '${macro.cmd}' yêu cầu đặc quyền Quản Trị Tối Cao (SuperAdmin).\nTài khoản của bạn là '${user?.username}' [${user?.role}], không có quyền xem/đổi mật khẩu để ngăn ngừa Leo thang đặc quyền!`,
                      timestamp: new Date().toLocaleTimeString(lang === 'en' ? 'en-US' : 'vi-VN'),
                    };
                    setHistory((prev) => [...prev, errEntry]);
                    return;
                  }
                  executeCommand(macro.cmd);
                }}
                disabled={loading}
                title={isRestricted ? (lang === 'en' ? 'SuperAdmin Only' : 'Chỉ dành riêng cho SuperAdmin') : macro.cmd}
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '6px',
                  padding: '6px 12px',
                  borderRadius: '7px',
                  background: isRestricted ? '#f8fafc' : '#ffffff',
                  border: isRestricted ? '1px dashed #cbd5e1' : '1px solid #e2e8f0',
                  color: isRestricted ? '#94a3b8' : '#1e293b',
                  fontSize: '12px',
                  fontWeight: 600,
                  cursor: loading ? 'not-allowed' : isRestricted ? 'not-allowed' : 'pointer',
                  opacity: isRestricted ? 0.6 : 1,
                  transition: 'all 0.15s ease',
                  boxShadow: '0 1px 2px rgba(0,0,0,0.03)',
                }}
              >
                <i className={isRestricted ? 'fa-solid fa-lock' : macro.icon} style={{ color: isRestricted ? '#94a3b8' : macro.color }}></i>
                <code style={{ fontFamily: 'monospace', fontWeight: 700 }}>{macro.label}</code>
                {isRestricted && (
                  <span style={{ fontSize: '9px', background: '#fee2e2', color: '#b91c1c', padding: '1px 5px', borderRadius: '4px', fontWeight: 800 }}>
                    SuperAdmin
                  </span>
                )}
              </button>
            );
          })}
          <button
            type="button"
            onClick={() => executeCommand('clear')}
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: '6px',
              padding: '6px 14px',
              borderRadius: '7px',
              background: '#fff1f2',
              border: '1px solid #fecdd3',
              color: '#be123c',
              fontSize: '12px',
              fontWeight: 700,
              cursor: 'pointer',
            }}
          >
            <i className="fa-solid fa-broom"></i>
            <span>{t('term_btn_clear')}</span>
          </button>
        </div>
      </div>

      {/* Main Terminal Window (MobaXterm Aesthetic) */}
      <div
        style={{
          borderRadius: '14px',
          overflow: 'hidden',
          boxShadow: '0 12px 30px -5px rgba(0, 0, 0, 0.4), 0 8px 10px -6px rgba(0, 0, 0, 0.2)',
          border: `1.5px solid ${themeStyles.border}`,
          background: themeStyles.bg,
        }}
      >
        {/* Terminal Window Header (MobaXterm / Unix Style) */}
        <div
          style={{
            background: themeStyles.headerBg,
            padding: '12px 18px',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            borderBottom: `1px solid ${themeStyles.border}`,
            userSelect: 'none',
            flexWrap: 'wrap',
            gap: '10px',
          }}
        >
          {/* macOS 3 Window Buttons */}
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <span style={{ width: '12px', height: '12px', borderRadius: '50%', background: '#ef4444', display: 'inline-block' }} />
            <span style={{ width: '12px', height: '12px', borderRadius: '50%', background: '#f59e0b', display: 'inline-block' }} />
            <span style={{ width: '12px', height: '12px', borderRadius: '50%', background: '#10b981', display: 'inline-block' }} />
            <span style={{ marginLeft: '12px', fontSize: '12px', fontFamily: 'monospace', color: '#94a3b8', fontWeight: 700 }}>
              dluwaf-terminal-session@localhost:8080 ~ bash (SSH: 127.0.0.1:22)
            </span>
          </div>

          {/* Badges on right */}
          <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
            <span
              style={{
                fontSize: '11px',
                fontFamily: 'monospace',
                background: 'rgba(16, 185, 129, 0.15)',
                color: '#34d399',
                padding: '3px 9px',
                borderRadius: '6px',
                border: '1px solid rgba(16, 185, 129, 0.3)',
                display: 'inline-flex',
                alignItems: 'center',
                gap: '6px',
                fontWeight: 700,
              }}
            >
              <span style={{ width: '6px', height: '6px', borderRadius: '50%', background: '#10b981', animation: 'pulse 1.5s infinite' }} />
              {t('term_active_status')}
            </span>
            <span style={{ fontSize: '11.5px', color: '#94a3b8', fontFamily: 'monospace' }}>
              {t('term_operator')}: <strong style={{ color: themeStyles.accent }}>{user?.username || 'admin'}</strong>
            </span>
          </div>
        </div>

        {/* Terminal Canvas */}
        <div
          onClick={focusInput}
          style={{
            minHeight: '480px',
            maxHeight: '620px',
            overflowY: 'auto',
            padding: '18px 22px',
            fontFamily: '"Fira Code", "JetBrains Mono", Consolas, "Courier New", monospace',
            fontSize: fontSizes,
            lineHeight: 1.6,
            color: themeStyles.text,
            cursor: 'text',
          }}
        >
          {history.map((item) => {
            if (item.type === 'system') {
              return (
                <div key={item.id} style={{ whiteSpace: 'pre-wrap', color: themeStyles.accent, marginBottom: '16px', opacity: 0.95 }}>
                  {item.text}
                </div>
              );
            }

            if (item.type === 'command') {
              return (
                <div key={item.id} style={{ display: 'flex', alignItems: 'center', gap: '8px', margin: '8px 0 4px 0', flexWrap: 'wrap' }}>
                  <span style={{ color: '#10b981', fontWeight: 700 }}>{item.user || user?.username || 'operator'}@dlu-waf:~$</span>
                  <span style={{ color: '#ffffff', fontWeight: 600 }}>{item.command}</span>
                  <span style={{ marginLeft: 'auto', fontSize: '11px', color: '#64748b' }}>{item.timestamp}</span>
                </div>
              );
            }

            if (item.type === 'error') {
              return (
                <div key={item.id} style={{ color: '#f87171', whiteSpace: 'pre-wrap', margin: '4px 0 10px 0', background: 'rgba(239,68,68,0.1)', padding: '8px 12px', borderRadius: '6px' }}>
                  {item.text}
                </div>
              );
            }

            return (
              <div
                key={item.id}
                style={{
                  whiteSpace: 'pre-wrap',
                  margin: '4px 0 12px 0',
                  color: item.exitCode === 0 ? themeStyles.text : '#fca5a5',
                  paddingLeft: '8px',
                  borderLeft: `2px solid ${item.exitCode === 0 ? 'rgba(56, 189, 248, 0.5)' : 'rgba(239, 68, 68, 0.6)'}`,
                }}
              >
                {item.text}
                {item.duration && (
                  <div style={{ fontSize: '11px', color: '#64748b', marginTop: '4px' }}>
                    [{lang === 'en' ? `Executed in ${item.duration} · Exit code: ${item.exitCode}` : `Thực thi xong trong ${item.duration} · Mã thoát: ${item.exitCode}`}]
                  </div>
                )}
              </div>
            );
          })}

          {loading && (
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px', color: themeStyles.accent, margin: '8px 0' }}>
              <i className="fa-solid fa-spinner fa-spin"></i>
              <span>{lang === 'en' ? 'Executing command on server...' : 'Đang thực thi lệnh trên hệ thống...'}</span>
            </div>
          )}

          {/* Active Command Input Line */}
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginTop: '10px' }}>
            <span style={{ color: '#10b981', fontWeight: 700, flexShrink: 0 }}>{user?.username || 'operator'}@dlu-waf:~$</span>
            <input
              ref={inputRef}
              type="text"
              value={inputCmd}
              onChange={(e) => setInputCmd(e.target.value)}
              onKeyDown={handleKeyDown}
              disabled={loading}
              placeholder={t('term_input_placeholder')}
              style={{
                flex: 1,
                background: 'transparent',
                border: 'none',
                outline: 'none',
                fontFamily: 'inherit',
                fontSize: 'inherit',
                color: '#ffffff',
                caretColor: '#10b981',
                padding: '0',
              }}
              autoFocus
            />
          </div>

          <div ref={terminalEndRef} />
        </div>
      </div>
    </div>
  );
}
