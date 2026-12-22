import React, { useState, useEffect } from 'react';
import { wafApi } from '../api/client';
import { useLanguage } from '../i18n/LanguageContext';

export default function TelegramSettings({ telegramConfig, onSave, onTest }) {
  const { t, lang } = useLanguage();
  // Active Tab: 'telegram' | 'email' | 'webhook'
  const [activeTab, setActiveTab] = useState('telegram');

  // Telegram States
  const [token, setToken] = useState('');
  const [chatId, setChatId] = useState('');
  const [enabled, setEnabled] = useState(false);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [detecting, setDetecting] = useState(false);
  const [demoRunning, setDemoRunning] = useState(false);
  const [archiving, setArchiving] = useState(false);
  const [toast, setToast] = useState(null);
  const [botInfo, setBotInfo] = useState(null);

  // Email / Gmail States
  const [emailEnabled, setEmailEnabled] = useState(false);
  const [smtpHost, setSmtpHost] = useState('smtp.gmail.com');
  const [smtpPort, setSmtpPort] = useState(587);
  const [senderEmail, setSenderEmail] = useState('');
  const [appPassword, setAppPassword] = useState('');
  const [recipient, setRecipient] = useState('');
  const [savingEmail, setSavingEmail] = useState(false);
  const [sendingEmailTest, setSendingEmailTest] = useState(false);
  const [sendingReport, setSendingReport] = useState(false);

  // Webhook States (Discord & Slack)
  const [discordUrl, setDiscordUrl] = useState('');
  const [discordEnabled, setDiscordEnabled] = useState(false);
  const [slackUrl, setSlackUrl] = useState('');
  const [slackEnabled, setSlackEnabled] = useState(false);
  const [savingWebhook, setSavingWebhook] = useState(false);
  const [testingDiscord, setTestingDiscord] = useState(false);
  const [testingSlack, setTestingSlack] = useState(false);

  useEffect(() => {
    if (telegramConfig && (telegramConfig.bot_token || telegramConfig.chat_id || typeof telegramConfig.enabled === 'boolean')) {
      setToken(telegramConfig.bot_token || '');
      setChatId(telegramConfig.chat_id || '');
      setEnabled(Boolean(telegramConfig.enabled));
    }
  }, [telegramConfig]);

  useEffect(() => {
    // Always fetch latest Telegram settings directly so values never appear wiped after login/navigation
    wafApi
      .telegram()
      .then((cfg) => {
        if (cfg) {
          setToken(cfg.bot_token || '');
          setChatId(cfg.chat_id || '');
          setEnabled(Boolean(cfg.enabled));
        }
      })
      .catch(() => { });

    // Load email settings
    wafApi
      .emailSettings()
      .then((cfg) => {
        if (cfg) {
          setEmailEnabled(cfg.enabled || false);
          setSmtpHost(cfg.smtp_host || 'smtp.gmail.com');
          setSmtpPort(cfg.smtp_port || 587);
          setSenderEmail(cfg.sender_email || '');
          setAppPassword(cfg.app_password || '');
          setRecipient(cfg.recipient || '');
        }
      })
      .catch(() => { });

    // Load webhook settings (Discord & Slack)
    wafApi
      .getWebhooks()
      .then((cfg) => {
        if (cfg) {
          setDiscordUrl(cfg.discord_url || '');
          setDiscordEnabled(cfg.discord_enabled || false);
          setSlackUrl(cfg.slack_url || '');
          setSlackEnabled(cfg.slack_enabled || false);
        }
      })
      .catch(() => { });
  }, []);

  const showToast = (ok, msg) => {
    setToast({ ok, msg });
    setTimeout(() => setToast(null), 5000);
  };

  const handleSaveTelegram = async (e) => {
    if (e) e.preventDefault();
    setSaving(true);
    try {
      await onSave({
        bot_token: token.trim(),
        chat_id: chatId.trim(),
        enabled,
      });
      showToast(true, 'Đã lưu cấu hình Telegram thành công!');
    } catch (err) {
      showToast(false, `Lỗi lưu: ${err.message || err}`);
    }
    setSaving(false);
  };

  const handleVerifyToken = async () => {
    if (!token.trim()) {
      showToast(false, 'Vui lòng nhập Bot Token trước khi kiểm tra.');
      return;
    }
    setVerifying(true);
    try {
      const res = await wafApi.verifyTelegram(token.trim());
      if (res && res.valid) {
        setBotInfo(res.bot);
        showToast(true, `Kết nối thành công với Bot: @${res.bot?.username || 'Bot'} (${res.bot?.first_name || 'WAF Bot'})`);
      } else {
        setBotInfo(null);
        showToast(false, res.error || 'Token không hợp lệ');
      }
    } catch (err) {
      setBotInfo(null);
      showToast(false, `Lỗi kiểm tra: ${err.message || err}`);
    } finally {
      setVerifying(false);
    }
  };

  const handleDetectChatId = async () => {
    if (!token.trim()) {
      showToast(false, 'Vui lòng nhập Bot Token trước khi tìm Chat ID.');
      return;
    }
    setDetecting(true);
    try {
      const res = await wafApi.detectTelegramChatId(token.trim());
      if (res && res.found) {
        const currentList = chatId.split(',').map((s) => s.trim()).filter(Boolean);
        const newIdStr = String(res.chat_id);
        if (!currentList.includes(newIdStr)) {
          const updated = currentList.length > 0 ? `${chatId}, ${newIdStr}` : newIdStr;
          setChatId(updated);
          showToast(true, `Đã tìm thấy Chat ID mới: ${newIdStr} (${res.chat_title || res.user_name || 'Kênh Telegram'})!`);
        } else {
          showToast(true, `Kênh này đã có trong danh sách: ${newIdStr}`);
        }
      } else {
        showToast(false, res.message || 'Chưa tìm thấy tin nhắn mới. Hãy mở Telegram gõ /start hoặc /link vào bot rồi bấm lại nút này.');
      }
    } catch (err) {
      showToast(false, `Lỗi tìm Chat ID: ${err.message || err}`);
    } finally {
      setDetecting(false);
    }
  };

  const handleTestTelegram = async () => {
    if (!token.trim() || !chatId.trim()) {
      showToast(false, 'Vui lòng điền đủ Bot Token và Chat ID trước khi test.');
      return;
    }
    setTesting(true);
    try {
      await onTest();
      showToast(true, 'Đã gửi bản tin cảnh báo WAF thử nghiệm đến toàn bộ kênh Telegram!');
    } catch (err) {
      showToast(false, `Lỗi gửi test: ${err.message || err}`);
    } finally {
      setTesting(false);
    }
  };

  const handleSimulateDemoBan = async () => {
    setDemoRunning(true);
    try {
      await wafApi.addIpRule({
        ip: '203.0.113.88',
        rule_type: 'blacklist',
        duration: '20s',
        reason: 'Demo Chặn 20s qua Trung Tâm Điều Khiển',
      });
      showToast(true, '⚡ Đã kích hoạt kịch bản Chặn IP 203.0.113.88 trong 20s! Hãy quan sát thông báo trên Telegram.');
    } catch (err) {
      showToast(false, `Lỗi kích hoạt demo: ${err.message || err}`);
    } finally {
      setDemoRunning(false);
    }
  };

  const handlePushArchiveTelegram = async () => {
    setArchiving(true);
    try {
      const res = await wafApi.archiveLogsNow(0, true);
      showToast(true, res.message || 'Đã nén kho lạnh và đẩy file sao lưu an toàn sang Telegram thành công!');
    } catch (err) {
      showToast(false, 'Lỗi đẩy bản sao lưu: ' + (err.message || err));
    } finally {
      setArchiving(false);
    }
  };

  const handleSaveEmail = async (e) => {
    if (e) e.preventDefault();
    setSavingEmail(true);
    try {
      await wafApi.saveEmailSettings({
        enabled: emailEnabled,
        smtp_host: smtpHost.trim(),
        smtp_port: Number(smtpPort) || 587,
        sender_email: senderEmail.trim(),
        app_password: appPassword.trim(),
        recipient: recipient.trim(),
      });
      showToast(true, 'Đã lưu cấu hình Email SMTP thành công!');
    } catch (err) {
      showToast(false, `Lỗi lưu email: ${err.message || err}`);
    }
    setSavingEmail(false);
  };

  const handleTestEmail = async () => {
    if (!senderEmail.trim() || !appPassword.trim() || !recipient.trim()) {
      showToast(false, 'Vui lòng nhập đầy đủ Gmail gửi, App Password và Email nhận trước khi test.');
      return;
    }
    setSendingEmailTest(true);
    try {
      const res = await wafApi.testEmail({
        smtp_host: smtpHost.trim(),
        smtp_port: Number(smtpPort) || 587,
        sender_email: senderEmail.trim(),
        app_password: appPassword.trim(),
        recipient: recipient.trim(),
      });
      showToast(true, res.message || 'Đã gửi email thử nghiệm thành công! Vui lòng kiểm tra hộp thư đến.');
    } catch (err) {
      showToast(false, `Lỗi gửi test email: ${err.message || err}`);
    }
    setSendingEmailTest(false);
  };

  const handleSendReportNow = async () => {
    if (!recipient.trim()) {
      showToast(false, 'Vui lòng cấu hình Email người nhận trước khi xuất báo cáo.');
      return;
    }
    setSendingReport(true);
    try {
      const res = await wafApi.sendReportEmail({
        recipient: recipient.trim(),
        smtp_host: smtpHost.trim(),
        smtp_port: Number(smtpPort) || 587,
        sender_email: senderEmail.trim(),
        app_password: appPassword.trim(),
      });
      showToast(true, res.message || 'Đã gửi Báo cáo Kiểm toán An ninh WAF về Gmail thành công!');
    } catch (err) {
      showToast(false, `Lỗi gửi báo cáo: ${err.message || err}`);
    }
    setSendingReport(false);
  };

  const handleSaveWebhooks = async (e) => {
    if (e) e.preventDefault();
    setSavingWebhook(true);
    try {
      await wafApi.saveWebhooks({
        discord_url: discordUrl.trim(),
        discord_enabled: discordEnabled,
        slack_url: slackUrl.trim(),
        slack_enabled: slackEnabled,
      });
      showToast(true, 'Đã lưu cấu hình Webhook (Discord / Slack) thành công!');
    } catch (err) {
      showToast(false, `Lỗi lưu Webhook: ${err.message || err}`);
    } finally {
      setSavingWebhook(false);
    }
  };

  const handleTestDiscord = async () => {
    if (!discordUrl.trim()) {
      showToast(false, 'Vui lòng nhập Discord Webhook URL trước khi thử nghiệm.');
      return;
    }
    setTestingDiscord(true);
    try {
      const res = await wafApi.testDiscordWebhook(discordUrl.trim());
      showToast(true, res.message || 'Đã gửi bản tin thử nghiệm thành công tới kênh Discord!');
    } catch (err) {
      showToast(false, `Lỗi gửi test Discord: ${err.message || err}`);
    } finally {
      setTestingDiscord(false);
    }
  };

  const handleTestSlack = async () => {
    if (!slackUrl.trim()) {
      showToast(false, 'Vui lòng nhập Slack Webhook URL trước khi thử nghiệm.');
      return;
    }
    setTestingSlack(true);
    try {
      const res = await wafApi.testSlackWebhook(slackUrl.trim());
      showToast(true, res.message || 'Đã gửi bản tin thử nghiệm thành công tới kênh Slack!');
    } catch (err) {
      showToast(false, `Lỗi gửi test Slack: ${err.message || err}`);
    } finally {
      setTestingSlack(false);
    }
  };

  const targetList = chatId.split(',').map((s) => s.trim()).filter(Boolean);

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
            background: toast.ok ? '#059669' : '#dc2626',
            color: '#fff',
            boxShadow: '0 10px 25px -5px rgba(0,0,0,0.2)',
            display: 'flex',
            alignItems: 'center',
            gap: '10px',
            fontSize: '13px',
            fontWeight: 600,
          }}
        >
          <i className={toast.ok ? 'fa-solid fa-circle-check' : 'fa-solid fa-circle-exclamation'} />
          <span>{toast.msg}</span>
          <button
            onClick={() => setToast(null)}
            style={{ background: 'none', border: 'none', cursor: 'pointer', color: '#fff', fontSize: '16px', marginLeft: '8px' }}
          >
            ×
          </button>
        </div>
      )}

      {/* 1. EXECUTIVE ALERT DISPATCHER BANNER */}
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
          marginBottom: '18px',
          border: '1px solid rgba(139, 92, 246, 0.25)',
          boxShadow: '0 10px 25px -5px rgba(15, 23, 42, 0.3)',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '16px', minWidth: '260px', flex: 1 }}>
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
              flexShrink: 0,
            }}
          >
            <i className="fa-solid fa-bullhorn" />
          </div>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '10px', flexWrap: 'wrap' }}>
              <h2 style={{ fontSize: '19px', fontWeight: 800, margin: 0, color: '#f8fafc', letterSpacing: '-0.3px' }}>
                {t('tg_banner_title')}
              </h2>
              <span
                style={{
                  fontSize: '11px',
                  fontWeight: 800,
                  padding: '2px 9px',
                  borderRadius: '20px',
                  background: enabled ? 'rgba(16, 185, 129, 0.2)' : 'rgba(239, 68, 68, 0.2)',
                  color: enabled ? '#34d399' : '#f87171',
                  border: `1px solid ${enabled ? '#059669' : '#dc2626'}`,
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '5px',
                }}
              >
                <i className={`fa-solid fa-circle ${enabled ? 'fa-beat-fade' : ''}`} style={{ fontSize: '6px' }} />
                {enabled ? t('tg_mode_realtime') : t('tg_mode_disabled')}
              </span>
            </div>
            <p style={{ margin: '6px 0 0', fontSize: '12.5px', color: '#cbd5e1' }}>
              {t('tg_banner_desc')}
            </p>
          </div>
        </div>

        {/* Global Quick Actions */}
        <div style={{ display: 'flex', alignItems: 'center', gap: '10px', flexWrap: 'wrap' }}>
          <button
            type="button"
            onClick={onTest}
            disabled={testing || !enabled}
            style={{
              height: '38px',
              padding: '0 16px',
              borderRadius: '8px',
              background: 'rgba(255, 255, 255, 0.08)',
              color: '#ffffff',
              fontSize: '12.5px',
              fontWeight: 700,
              border: '1px solid rgba(255, 255, 255, 0.2)',
              cursor: testing || !enabled ? 'not-allowed' : 'pointer',
              display: 'inline-flex',
              alignItems: 'center',
              gap: '6px',
              transition: 'background 0.15s ease',
            }}
          >
            <i className={`fa-solid ${testing ? 'fa-spinner fa-spin' : 'fa-paper-plane'}`} style={{ color: '#38bdf8' }} />
            <span>{testing ? (lang === 'vi' ? 'Đang gửi...' : 'Sending...') : t('tg_btn_test')}</span>
          </button>

          <button
            type="button"
            onClick={activeTab === 'telegram' ? handleSaveTelegram : activeTab === 'email' ? handleSaveEmail : handleSaveWebhooks}
            disabled={saving || savingEmail || savingWebhook}
            style={{
              height: '38px',
              padding: '0 20px',
              borderRadius: '8px',
              background: '#10b981',
              color: '#ffffff',
              fontSize: '13px',
              fontWeight: 700,
              border: 'none',
              cursor: (saving || savingEmail || savingWebhook) ? 'not-allowed' : 'pointer',
              display: 'inline-flex',
              alignItems: 'center',
              gap: '7px',
              boxShadow: '0 4px 12px rgba(16, 185, 129, 0.3)',
            }}
          >
            <i className={`fa-solid ${(saving || savingEmail || savingWebhook) ? 'fa-spinner fa-spin' : 'fa-floppy-disk'}`} />
            <span>{(saving || savingEmail || savingWebhook) ? (lang === 'vi' ? 'Đang lưu...' : 'Saving...') : t('tg_btn_save')}</span>
          </button>
        </div>
      </div>

      {/* 2. REFINED TELEMETRY CHIPS */}
      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))',
          gap: '12px',
          marginBottom: '18px',
        }}
      >
        {/* KPI 1 */}
        <div style={{ background: '#ffffff', border: '1px solid #e2e8f0', borderRadius: '10px', padding: '14px 18px', display: 'flex', alignItems: 'center', gap: '12px', boxShadow: '0 1px 3px rgba(0,0,0,0.02)' }}>
          <div style={{ width: '40px', height: '40px', borderRadius: '10px', background: enabled ? '#f0fdf4' : '#f8fafc', color: enabled ? '#16a34a' : '#94a3b8', display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: '18px', border: enabled ? '1px solid #dcfce7' : '1px solid #e2e8f0' }}>
            <i className="fa-brands fa-telegram" />
          </div>
          <div>
            <div style={{ fontSize: '11px', fontWeight: 700, color: '#64748b', textTransform: 'uppercase' }}>
              {t('tg_kpi_telegram')}
            </div>
            <div style={{ fontSize: '15px', fontWeight: 800, color: enabled ? '#15803d' : '#64748b', marginTop: '2px' }}>
              {enabled ? (lang === 'vi' ? 'Đang Kích Hoạt' : 'Active') : (lang === 'vi' ? 'Chưa Kích Hoạt' : 'Disabled')}
            </div>
          </div>
        </div>

        {/* KPI 2 */}
        <div style={{ background: '#ffffff', border: '1px solid #e2e8f0', borderRadius: '10px', padding: '14px 18px', display: 'flex', alignItems: 'center', gap: '12px', boxShadow: '0 1px 3px rgba(0,0,0,0.02)' }}>
          <div style={{ width: '40px', height: '40px', borderRadius: '10px', background: '#f8fafc', color: '#475569', display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: '18px', border: '1px solid #e2e8f0' }}>
            <i className="fa-solid fa-users" />
          </div>
          <div>
            <div style={{ fontSize: '11px', fontWeight: 700, color: '#64748b', textTransform: 'uppercase' }}>
              {t('tg_kpi_channels')}
            </div>
            <div style={{ fontSize: '15px', fontWeight: 800, color: '#0f172a', marginTop: '2px' }}>
              {targetList.length} <span style={{ fontSize: '12px', fontWeight: 600, color: '#64748b' }}>{lang === 'vi' ? 'kênh/nhóm' : 'targets'}</span>
            </div>
          </div>
        </div>

        {/* KPI 3 */}
        <div style={{ background: '#ffffff', border: '1px solid #e2e8f0', borderRadius: '10px', padding: '14px 18px', display: 'flex', alignItems: 'center', gap: '12px', boxShadow: '0 1px 3px rgba(0,0,0,0.02)' }}>
          <div style={{ width: '40px', height: '40px', borderRadius: '10px', background: emailEnabled ? '#f0fdf4' : '#f8fafc', color: emailEnabled ? '#16a34a' : '#94a3b8', display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: '18px', border: emailEnabled ? '1px solid #dcfce7' : '1px solid #e2e8f0' }}>
            <i className="fa-solid fa-envelope" />
          </div>
          <div>
            <div style={{ fontSize: '11px', fontWeight: 700, color: '#64748b', textTransform: 'uppercase' }}>
              {t('tg_kpi_email')}
            </div>
            <div style={{ fontSize: '15px', fontWeight: 800, color: emailEnabled ? '#15803d' : '#64748b', marginTop: '2px' }}>
              {emailEnabled ? (lang === 'vi' ? 'Đã Cấu Hình' : 'Configured') : (lang === 'vi' ? 'Đang Tắt' : 'Disabled')}
            </div>
          </div>
        </div>

        {/* KPI 4 */}
        <div style={{ background: '#ffffff', border: '1px solid #e2e8f0', borderRadius: '10px', padding: '14px 18px', display: 'flex', alignItems: 'center', gap: '12px', boxShadow: '0 1px 3px rgba(0,0,0,0.02)' }}>
          <div style={{ width: '40px', height: '40px', borderRadius: '10px', background: '#f0fdf4', color: '#16a34a', display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: '18px', border: '1px solid #dcfce7' }}>
            <i className="fa-solid fa-cloud-arrow-up" />
          </div>
          <div>
            <div style={{ fontSize: '11px', fontWeight: 700, color: '#64748b', textTransform: 'uppercase' }}>
              {t('tg_kpi_backup')}
            </div>
            <div style={{ fontSize: '15px', fontWeight: 800, color: '#0f172a', marginTop: '2px' }}>
              .json.gz Telegram <span style={{ fontSize: '11px', color: '#16a34a' }}>● {lang === 'vi' ? 'Sẵn sàng' : 'Ready'}</span>
            </div>
          </div>
        </div>
      </div>

      {/* 3. MAIN WORKSPACE CONTAINER */}
      <div
        style={{
          background: '#ffffff',
          border: '1px solid #e2e8f0',
          borderRadius: '12px',
          padding: '20px 24px',
          boxShadow: '0 1px 3px rgba(0,0,0,0.02)',
        }}
      >
        {/* Sub-tab Switcher Ribbon */}
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            flexWrap: 'wrap',
            gap: '12px',
            paddingBottom: '16px',
            borderBottom: '1px solid #f1f5f9',
            marginBottom: '20px',
          }}
        >
          <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
            <button
              type="button"
              onClick={() => setActiveTab('telegram')}
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: '8px',
                padding: '8px 18px',
                borderRadius: '8px',
                border: activeTab === 'telegram' ? '1px solid #0284c7' : '1px solid #e2e8f0',
                background: activeTab === 'telegram' ? '#f0f9ff' : '#ffffff',
                color: activeTab === 'telegram' ? '#0284c7' : '#64748b',
                fontWeight: activeTab === 'telegram' ? 800 : 600,
                fontSize: '13px',
                cursor: 'pointer',
                transition: 'all 0.15s ease',
                boxShadow: activeTab === 'telegram' ? '0 1px 3px rgba(2, 132, 199, 0.15)' : 'none',
              }}
            >
              <i className="fa-brands fa-telegram" style={{ color: activeTab === 'telegram' ? '#0284c7' : '#94a3b8' }} />
              <span>{t('tg_tab_telegram')}</span>
              <span
                style={{
                  fontSize: '10.5px',
                  padding: '2px 7px',
                  borderRadius: '10px',
                  background: enabled ? '#dcfce7' : '#f1f5f9',
                  color: enabled ? '#15803d' : '#64748b',
                  fontWeight: 800,
                }}
              >
                {enabled ? (lang === 'vi' ? 'Bật' : 'ON') : (lang === 'vi' ? 'Tắt' : 'OFF')}
              </span>
            </button>

            <button
              type="button"
              onClick={() => setActiveTab('email')}
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: '8px',
                padding: '8px 18px',
                borderRadius: '8px',
                border: activeTab === 'email' ? '1px solid #db2777' : '1px solid #e2e8f0',
                background: activeTab === 'email' ? '#fdf2f8' : '#ffffff',
                color: activeTab === 'email' ? '#db2777' : '#64748b',
                fontWeight: activeTab === 'email' ? 800 : 600,
                fontSize: '13px',
                cursor: 'pointer',
                transition: 'all 0.15s ease',
                boxShadow: activeTab === 'email' ? '0 1px 3px rgba(219, 39, 119, 0.15)' : 'none',
              }}
            >
              <i className="fa-solid fa-envelope" style={{ color: activeTab === 'email' ? '#db2777' : '#94a3b8' }} />
              <span>{t('tg_tab_email')}</span>
              <span
                style={{
                  fontSize: '10.5px',
                  padding: '2px 7px',
                  borderRadius: '10px',
                  background: emailEnabled ? '#dcfce7' : '#f1f5f9',
                  color: emailEnabled ? '#15803d' : '#64748b',
                  fontWeight: 800,
                }}
              >
                {emailEnabled ? (lang === 'vi' ? 'Bật' : 'ON') : (lang === 'vi' ? 'Tắt' : 'OFF')}
              </span>
            </button>

            <button
              type="button"
              onClick={() => setActiveTab('webhook')}
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: '8px',
                padding: '8px 18px',
                borderRadius: '8px',
                border: activeTab === 'webhook' ? '1px solid #4f46e5' : '1px solid #e2e8f0',
                background: activeTab === 'webhook' ? '#eef2ff' : '#ffffff',
                color: activeTab === 'webhook' ? '#4f46e5' : '#64748b',
                fontWeight: activeTab === 'webhook' ? 800 : 600,
                fontSize: '13px',
                cursor: 'pointer',
                transition: 'all 0.15s ease',
                boxShadow: activeTab === 'webhook' ? '0 1px 3px rgba(79, 70, 229, 0.15)' : 'none',
              }}
            >
              <i className="fa-solid fa-tower-broadcast" style={{ color: activeTab === 'webhook' ? '#4f46e5' : '#94a3b8' }} />
              <span>{t('tg_tab_webhooks')}</span>
              <span
                style={{
                  fontSize: '10.5px',
                  padding: '2px 7px',
                  borderRadius: '10px',
                  background: (discordEnabled || slackEnabled) ? '#dcfce7' : '#f1f5f9',
                  color: (discordEnabled || slackEnabled) ? '#15803d' : '#64748b',
                  fontWeight: 800,
                }}
              >
                {(discordEnabled || slackEnabled) ? `${(discordEnabled ? 1 : 0) + (slackEnabled ? 1 : 0)} ${lang === 'vi' ? 'Bật' : 'ON'}` : (lang === 'vi' ? 'Tắt' : 'OFF')}
              </span>
            </button>
          </div>

          <div style={{ fontSize: '12px', color: '#64748b', fontWeight: 600 }}>
            {activeTab === 'telegram' ? (
              <span>⚡ {lang === 'vi' ? 'Cảnh báo tức thời qua Telegram Bot API (Độ trễ < 0.5s)' : 'Sub-second real-time threat dispatch via Telegram Bot API (< 0.5s)'}</span>
            ) : activeTab === 'email' ? (
              <span>📧 {lang === 'vi' ? 'Báo cáo an ninh tuần/tháng qua Gmail TLS bảo mật' : 'Scheduled security audit digests via TLS encrypted Gmail'}</span>
            ) : (
              <span>🌐 {lang === 'vi' ? 'Đẩy sự kiện tấn công tới Discord Embed & Slack Block Kit' : 'Stream security incident webhooks to Discord and Slack'}</span>
            )}
          </div>
        </div>

        {/* TAB 1: TELEGRAM BOT - 3-STEP INTUITIVE WIZARD */}
        {activeTab === 'telegram' && (
          <form onSubmit={handleSaveTelegram} style={{ width: '100%' }}>
            {/* Master Switch on Top */}
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                padding: '16px 20px',
                borderRadius: '12px',
                background: enabled ? '#f0fdf4' : '#f8fafc',
                border: enabled ? '1px solid #86efac' : '1px solid #e2e8f0',
                marginBottom: '20px',
              }}
            >
              <div>
                <div style={{ fontSize: '14.5px', fontWeight: 800, color: enabled ? '#15803d' : '#1e293b' }}>
                  {lang === 'vi' ? 'KÍCH HOẠT HỆ THỐNG CẢNH BÁO TELEGRAM' : 'ENABLE TELEGRAM ALERT DISPATCHER'}
                </div>
                <div style={{ fontSize: '12.5px', color: '#64748b', marginTop: '3px' }}>
                  {lang === 'vi'
                    ? 'Tự động gửi thông báo khi Coraza phát hiện tấn công L7 (SQLi/XSS/RCE/CC) hoặc khi IP bị cấm vào Blacklist.'
                    : 'Automatically dispatch real-time alerts when Coraza detects L7 attacks or when malicious IPs are blacklisted.'}
                </div>
              </div>
              <label className="switch-green" style={{ margin: 0 }}>
                <input
                  type="checkbox"
                  checked={enabled}
                  onChange={(e) => setEnabled(e.target.checked)}
                />
                <span className="slider round"></span>
              </label>
            </div>

            {/* Step 1: Token */}
            <div
              style={{
                padding: '18px 20px',
                borderRadius: '12px',
                background: '#ffffff',
                border: '1px solid #e2e8f0',
                marginBottom: '16px',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px', marginBottom: '10px' }}>
                <span
                  style={{
                    width: '26px',
                    height: '26px',
                    borderRadius: '50%',
                    background: '#0284c7',
                    color: '#ffffff',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    fontWeight: 800,
                    fontSize: '12.5px',
                  }}
                >
                  1
                </span>
                <span style={{ fontSize: '14px', fontWeight: 800, color: '#0f172a' }}>
                  {t('tg_step1_title')}
                </span>
                <span style={{ fontSize: '12px', color: '#ef4444' }}>*</span>
              </div>

              <div style={{ display: 'flex', gap: '10px', flexWrap: 'wrap' }}>
                <input
                  type="password"
                  placeholder="VD: 8920491204:AAHZFy2PookU8fWtZsyeyhEj6ItrTq0ofUA"
                  value={token}
                  onChange={(e) => setToken(e.target.value)}
                  style={{
                    flex: '1 1 300px',
                    minWidth: '220px',
                    height: '40px',
                    padding: '0 14px',
                    borderRadius: '8px',
                    border: '1px solid #cbd5e1',
                    fontSize: '13.5px',
                    fontFamily: 'monospace',
                  }}
                />
                <button
                  type="button"
                  onClick={handleVerifyToken}
                  disabled={verifying}
                  style={{
                    padding: '0 18px',
                    height: '40px',
                    borderRadius: '8px',
                    border: '1px solid #cbd5e1',
                    background: '#f8fafc',
                    color: '#0f172a',
                    fontSize: '13px',
                    fontWeight: 700,
                    cursor: verifying ? 'not-allowed' : 'pointer',
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '6px',
                  }}
                >
                  <i className={`fa-solid ${verifying ? 'fa-spinner fa-spin' : 'fa-circle-check'}`} style={{ color: '#0284c7' }}></i>
                  <span>{verifying ? (lang === 'vi' ? 'Đang kiểm tra...' : 'Verifying...') : t('tg_step1_btn_verify')}</span>
                </button>
              </div>

              {botInfo ? (
                <div
                  style={{
                    marginTop: '12px',
                    padding: '10px 14px',
                    borderRadius: '8px',
                    background: '#f0fdf4',
                    border: '1px solid #bbf7d0',
                    fontSize: '12.5px',
                    color: '#166534',
                    display: 'flex',
                    alignItems: 'center',
                    gap: '8px',
                  }}
                >
                  <i className="fa-solid fa-check-double" style={{ color: '#16a34a' }}></i>
                  <span>
                    {lang === 'vi' ? 'Đã xác nhận bot:' : 'Verified bot:'} <strong>{botInfo.first_name}</strong> (<code>@{botInfo.username}</code>) — ID: {botInfo.id}
                  </span>
                </div>
              ) : (
                <div style={{ fontSize: '12px', color: '#64748b', marginTop: '8px' }}>
                  <i className="fa-solid fa-circle-question" style={{ marginRight: '6px' }}></i>
                  {lang === 'vi'
                    ? 'Chưa có bot? Mở ứng dụng Telegram, tìm @BotFather, gửi lệnh /newbot để nhận token miễn phí.'
                    : 'Need a bot? Open Telegram, search @BotFather, send /newbot to generate a free token.'}
                </div>
              )}
            </div>

            {/* Step 2: Chat ID */}
            <div
              style={{
                padding: '18px 20px',
                borderRadius: '12px',
                background: '#ffffff',
                border: '1px solid #e2e8f0',
                marginBottom: '16px',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px', marginBottom: '10px' }}>
                <span
                  style={{
                    width: '26px',
                    height: '26px',
                    borderRadius: '50%',
                    background: '#0284c7',
                    color: '#ffffff',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    fontWeight: 800,
                    fontSize: '12.5px',
                  }}
                >
                  2
                </span>
                <span style={{ fontSize: '14px', fontWeight: 800, color: '#0f172a' }}>
                  {t('tg_step2_title')}
                </span>
                <span style={{ fontSize: '12px', color: '#ef4444' }}>*</span>
              </div>

              <div style={{ display: 'flex', gap: '10px', flexWrap: 'wrap' }}>
                <input
                  type="text"
                  placeholder={lang === 'vi' ? 'VD: -1003880486094 (Nhóm SOC) hoặc 8732919865 (Cá nhân)' : 'e.g. -1003880486094 (SOC Group) or 8732919865 (Personal)'}
                  value={chatId}
                  onChange={(e) => setChatId(e.target.value)}
                  style={{
                    flex: '1 1 300px',
                    minWidth: '220px',
                    height: '40px',
                    padding: '0 14px',
                    borderRadius: '8px',
                    border: '1px solid #cbd5e1',
                    fontSize: '13.5px',
                    fontFamily: 'monospace',
                  }}
                />
                <button
                  type="button"
                  onClick={handleDetectChatId}
                  disabled={detecting}
                  style={{
                    padding: '0 18px',
                    height: '40px',
                    borderRadius: '8px',
                    border: '1px solid #bae6fd',
                    background: '#f0f9ff',
                    color: '#0284c7',
                    fontSize: '13px',
                    fontWeight: 700,
                    cursor: detecting ? 'not-allowed' : 'pointer',
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '6px',
                  }}
                  title={lang === 'vi' ? 'Tự động tìm kiếm ID nhóm hoặc người dùng gửi tin gần nhất' : 'Auto-detect latest user or group ID sending updates to this bot'}
                >
                  <i className={`fa-solid ${detecting ? 'fa-spinner fa-spin' : 'fa-wand-magic-sparkles'}`}></i>
                  <span>{detecting ? (lang === 'vi' ? 'Đang dò...' : 'Detecting...') : t('tg_step2_btn_detect')}</span>
                </button>
              </div>

              <div style={{ fontSize: '12px', color: '#64748b', marginTop: '8px', lineHeight: 1.5 }}>
                <i className="fa-solid fa-lightbulb" style={{ color: '#f59e0b', marginRight: '6px' }}></i>
                {lang === 'vi' ? (
                  <>
                    <strong>Cách lấy Chat ID siêu nhanh:</strong> Thêm bot vào Nhóm hoặc mở chat với bot, gõ <code>/start</code> hoặc bất kỳ tin nhắn nào, sau đó bấm nút <b>"✨ Tự Động Tìm Chat ID"</b> ở trên. (ID Nhóm có dấu trừ <code>-100...</code>).
                  </>
                ) : (
                  <>
                    <strong>Quick Chat ID Tip:</strong> Add the bot to your Group or DM the bot, send <code>/start</code> or any message, then click <b>"✨ Auto-Detect Chat ID"</b> above. (Group IDs start with a minus <code>-100...</code>).
                  </>
                )}
              </div>

              {/* Badges for targets */}
              {targetList.length > 0 && (
                <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap', marginTop: '12px' }}>
                  {targetList.map((id, idx) => {
                    const isGroup = id.startsWith('-');
                    return (
                      <span
                        key={idx}
                        style={{
                          fontSize: '12px',
                          fontWeight: 700,
                          padding: '4px 10px',
                          borderRadius: '6px',
                          background: isGroup ? '#eff6ff' : '#f0fdf4',
                          color: isGroup ? '#1d4ed8' : '#15803d',
                          border: `1px solid ${isGroup ? '#bfdbfe' : '#bbf7d0'}`,
                          display: 'inline-flex',
                          alignItems: 'center',
                          gap: '6px',
                        }}
                      >
                        <i className={`fa-solid ${isGroup ? 'fa-users' : 'fa-user'}`}></i>
                        <span>{isGroup ? (lang === 'vi' ? 'Nhóm:' : 'Group:') : (lang === 'vi' ? 'Cá nhân:' : 'User:')} <code>{id}</code></span>
                      </span>
                    );
                  })}
                </div>
              )}
            </div>

            {/* Step 3: Quick Test & Backup Push */}
            <div
              style={{
                padding: '18px 20px',
                borderRadius: '12px',
                background: '#f8fafc',
                border: '1px solid #e2e8f0',
                marginBottom: '20px',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px', marginBottom: '12px' }}>
                <span
                  style={{
                    width: '26px',
                    height: '26px',
                    borderRadius: '50%',
                    background: '#10b981',
                    color: '#ffffff',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    fontWeight: 800,
                    fontSize: '12.5px',
                  }}
                >
                  3
                </span>
                <span style={{ fontSize: '14px', fontWeight: 800, color: '#0f172a' }}>
                  {t('tg_step3_title')}
                </span>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: '12px' }}>
                {/* Action 1: Test Alert */}
                <button
                  type="button"
                  onClick={handleTestTelegram}
                  disabled={testing}
                  style={{
                    padding: '12px 16px',
                    borderRadius: '8px',
                    border: '1px solid #cbd5e1',
                    background: '#ffffff',
                    color: '#0f172a',
                    fontSize: '13px',
                    fontWeight: 700,
                    cursor: testing ? 'not-allowed' : 'pointer',
                    display: 'flex',
                    alignItems: 'center',
                    gap: '10px',
                    textAlign: 'left',
                  }}
                >
                  <i className={`fa-solid ${testing ? 'fa-spinner fa-spin' : 'fa-paper-plane'}`} style={{ color: '#0284c7', fontSize: '16px' }}></i>
                  <div>
                    <div>{t('tg_action_test_alert')}</div>
                    <div style={{ fontSize: '11px', color: '#64748b', fontWeight: 500 }}>{t('tg_action_test_sub')}</div>
                  </div>
                </button>

                {/* Action 2: Demo Ban 20s */}
                <button
                  type="button"
                  onClick={handleSimulateDemoBan}
                  disabled={demoRunning}
                  style={{
                    padding: '12px 16px',
                    borderRadius: '8px',
                    border: '1px solid #fef08a',
                    background: '#fefce8',
                    color: '#854d0e',
                    fontSize: '13px',
                    fontWeight: 700,
                    cursor: demoRunning ? 'not-allowed' : 'pointer',
                    display: 'flex',
                    alignItems: 'center',
                    gap: '10px',
                    textAlign: 'left',
                  }}
                >
                  <i className={`fa-solid ${demoRunning ? 'fa-spinner fa-spin' : 'fa-stopwatch'}`} style={{ color: '#d97706', fontSize: '16px' }}></i>
                  <div>
                    <div>{t('tg_action_demo_ban')}</div>
                    <div style={{ fontSize: '11px', color: '#a16207', fontWeight: 500 }}>{t('tg_action_demo_sub')}</div>
                  </div>
                </button>

                {/* Action 3: Push Cold Archive */}
                <button
                  type="button"
                  onClick={handlePushArchiveTelegram}
                  disabled={archiving}
                  style={{
                    padding: '12px 16px',
                    borderRadius: '8px',
                    border: '1px solid #bbf7d0',
                    background: '#f0fdf4',
                    color: '#15803d',
                    fontSize: '13px',
                    fontWeight: 700,
                    cursor: archiving ? 'not-allowed' : 'pointer',
                    display: 'flex',
                    alignItems: 'center',
                    gap: '10px',
                    textAlign: 'left',
                  }}
                >
                  <i className={`fa-solid ${archiving ? 'fa-spinner fa-spin' : 'fa-file-zipper'}`} style={{ color: '#16a34a', fontSize: '16px' }}></i>
                  <div>
                    <div>{t('tg_action_push_archive')}</div>
                    <div style={{ fontSize: '11px', color: '#166534', fontWeight: 500 }}>{t('tg_action_push_sub')}</div>
                  </div>
                </button>
              </div>
            </div>

            {/* Submit Button */}
            <div style={{ display: 'flex', justifyContent: 'flex-start', gap: '12px' }}>
              <button
                type="submit"
                disabled={saving}
                style={{
                  padding: '10px 28px',
                  borderRadius: '8px',
                  border: 'none',
                  background: '#0284c7',
                  color: '#ffffff',
                  fontSize: '14px',
                  fontWeight: 700,
                  cursor: saving ? 'not-allowed' : 'pointer',
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '8px',
                  boxShadow: '0 2px 6px rgba(2, 132, 199, 0.25)',
                }}
              >
                <i className={`fa-solid ${saving ? 'fa-spinner fa-spin' : 'fa-floppy-disk'}`}></i>
                <span>{saving ? (lang === 'vi' ? 'Đang lưu...' : 'Saving...') : t('tg_btn_save_telegram')}</span>
              </button>
            </div>
          </form>
        )}

        {/* TAB 2: EMAIL / GMAIL CONFIG */}
        {activeTab === 'email' && (
          <form onSubmit={handleSaveEmail} style={{ width: '100%' }}>
            <div style={{ display: 'flex', flexDirection: 'column', gap: '18px' }}>
              {/* Enable Switch */}
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  padding: '16px 20px',
                  borderRadius: '12px',
                  background: emailEnabled ? '#fdf2f8' : '#f8fafc',
                  border: emailEnabled ? '1px solid #fbcfe8' : '1px solid #e2e8f0',
                }}
              >
                <div>
                  <div style={{ fontSize: '14.5px', fontWeight: 800, color: emailEnabled ? '#db2777' : '#1e293b' }}>
                    {t('tg_email_enable_title')}
                  </div>
                  <div style={{ fontSize: '12.5px', color: '#64748b', marginTop: '3px' }}>
                    {t('tg_email_enable_sub')}
                  </div>
                </div>
                <label className="switch-green" style={{ margin: 0 }}>
                  <input
                    type="checkbox"
                    checked={emailEnabled}
                    onChange={(e) => setEmailEnabled(e.target.checked)}
                  />
                  <span className="slider round"></span>
                </label>
              </div>

              {/* Recipient */}
              <div>
                <label style={{ display: 'block', fontSize: '13px', fontWeight: 700, color: '#1e293b', marginBottom: '6px' }}>
                  {t('tg_email_recipient')} <span style={{ color: '#ef4444' }}>*</span>
                </label>
                <input
                  type="email"
                  placeholder="e.g. admin@company.vn, security-audit@company.vn"
                  value={recipient}
                  onChange={(e) => setRecipient(e.target.value)}
                  style={{
                    width: '100%',
                    height: '40px',
                    padding: '0 14px',
                    borderRadius: '8px',
                    border: '1px solid #cbd5e1',
                    fontSize: '13.5px',
                  }}
                />
              </div>

              {/* Sender & App Password */}
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: '16px' }}>
                <div>
                  <label style={{ display: 'block', fontSize: '13px', fontWeight: 700, color: '#1e293b', marginBottom: '6px' }}>
                    {t('tg_email_sender')} <span style={{ color: '#ef4444' }}>*</span>
                  </label>
                  <input
                    type="email"
                    placeholder="e.g. dlu-waf-alerts@gmail.com"
                    value={senderEmail}
                    onChange={(e) => setSenderEmail(e.target.value)}
                    style={{
                      width: '100%',
                      height: '40px',
                      padding: '0 14px',
                      borderRadius: '8px',
                      border: '1px solid #cbd5e1',
                      fontSize: '13.5px',
                    }}
                  />
                </div>

                <div>
                  <label style={{ display: 'block', fontSize: '13px', fontWeight: 700, color: '#1e293b', marginBottom: '6px' }}>
                    {t('tg_email_app_pass')} <span style={{ color: '#ef4444' }}>*</span>
                  </label>
                  <input
                    type="password"
                    placeholder="e.g. abcd efgh ijkl mnop"
                    value={appPassword}
                    onChange={(e) => setAppPassword(e.target.value)}
                    style={{
                      width: '100%',
                      height: '40px',
                      padding: '0 14px',
                      borderRadius: '8px',
                      border: '1px solid #cbd5e1',
                      fontSize: '13.5px',
                      fontFamily: 'monospace',
                    }}
                  />
                </div>
              </div>

              <div style={{ padding: '12px 16px', borderRadius: '8px', background: '#eff6ff', border: '1px solid #bfdbfe', fontSize: '12px', color: '#1e40af', lineHeight: 1.5 }}>
                <i className="fa-solid fa-circle-info" style={{ marginRight: '6px' }}></i>
                {lang === 'vi' ? (
                  <>
                    <strong>Cách tạo App Password 16 chữ cái cho Gmail:</strong> Mở <code>myaccount.google.com</code> → Bảo mật → Xác minh 2 bước → Mật khẩu ứng dụng (App Passwords) → Đặt tên "DLU WAF Enterprise" để tạo.
                  </>
                ) : (
                  <>
                    <strong>How to generate 16-character App Password for Gmail:</strong> Visit <code>myaccount.google.com</code> → Security → 2-Step Verification → App Passwords → Create named "DLU WAF Enterprise".
                  </>
                )}
              </div>

              {/* Action Buttons */}
              <div style={{ display: 'flex', gap: '10px', paddingTop: '10px', flexWrap: 'wrap' }}>
                <button
                  type="submit"
                  disabled={savingEmail}
                  style={{
                    padding: '10px 24px',
                    borderRadius: '8px',
                    border: 'none',
                    background: '#10b981',
                    color: '#ffffff',
                    fontSize: '13.5px',
                    fontWeight: 700,
                    cursor: savingEmail ? 'not-allowed' : 'pointer',
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '8px',
                    boxShadow: '0 2px 6px rgba(16, 185, 129, 0.25)',
                  }}
                >
                  <i className={`fa-solid ${savingEmail ? 'fa-spinner fa-spin' : 'fa-floppy-disk'}`}></i>
                  <span>{t('tg_email_btn_save')}</span>
                </button>

                <button
                  type="button"
                  onClick={handleTestEmail}
                  disabled={sendingEmailTest}
                  style={{
                    padding: '10px 18px',
                    borderRadius: '8px',
                    border: '1px solid #cbd5e1',
                    background: '#ffffff',
                    color: '#0f172a',
                    fontSize: '13px',
                    fontWeight: 700,
                    cursor: sendingEmailTest ? 'not-allowed' : 'pointer',
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '8px',
                  }}
                >
                  <i className={`fa-solid ${sendingEmailTest ? 'fa-spinner fa-spin' : 'fa-paper-plane'}`}></i>
                  <span>{t('tg_email_btn_test')}</span>
                </button>

                <button
                  type="button"
                  onClick={handleSendReportNow}
                  disabled={sendingReport}
                  style={{
                    padding: '10px 18px',
                    borderRadius: '8px',
                    border: '1px solid #fca5a5',
                    background: '#fef2f2',
                    color: '#dc2626',
                    fontSize: '13px',
                    fontWeight: 700,
                    cursor: sendingReport ? 'not-allowed' : 'pointer',
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '8px',
                  }}
                >
                  <i className={`fa-solid ${sendingReport ? 'fa-spinner fa-spin' : 'fa-file-pdf'}`}></i>
                  <span>{t('tg_email_btn_report')}</span>
                </button>
              </div>
            </div>
          </form>
        )}

        {/* TAB 3: WEBHOOK DISPATCHER (DISCORD & SLACK) */}
        {activeTab === 'webhook' && (
          <form onSubmit={handleSaveWebhooks} style={{ width: '100%' }}>
            <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
              {/* Introduction Banner */}
              <div
                style={{
                  background: 'linear-gradient(135deg, #eef2ff 0%, #f5f3ff 100%)',
                  border: '1px solid #c7d2fe',
                  borderRadius: '12px',
                  padding: '16px 20px',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '14px',
                }}
              >
                <div
                  style={{
                    width: '42px',
                    height: '42px',
                    borderRadius: '10px',
                    background: '#6366f1',
                    color: '#ffffff',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    fontSize: '20px',
                    flexShrink: 0,
                  }}
                >
                  <i className="fa-solid fa-tower-broadcast"></i>
                </div>
                <div>
                  <div style={{ fontSize: '14.5px', fontWeight: 800, color: '#3730a3' }}>
                    {t('tg_webhook_banner_title')}
                  </div>
                  <div style={{ fontSize: '12.5px', color: '#4f46e5', marginTop: '2px' }}>
                    {t('tg_webhook_banner_desc')}
                  </div>
                </div>
              </div>

              {/* CARD 1: DISCORD WEBHOOK */}
              <div
                style={{
                  background: '#ffffff',
                  border: discordEnabled ? '1.5px solid #818cf8' : '1px solid #e2e8f0',
                  borderRadius: '12px',
                  padding: '20px',
                  boxShadow: '0 2px 4px rgba(0,0,0,0.02)',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '16px' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                    <div
                      style={{
                        width: '36px',
                        height: '36px',
                        borderRadius: '8px',
                        background: '#5865F2',
                        color: '#fff',
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'center',
                        fontSize: '18px',
                      }}
                    >
                      <i className="fa-brands fa-discord"></i>
                    </div>
                    <div>
                      <div style={{ fontSize: '14px', fontWeight: 800, color: '#0f172a' }}>
                        {t('tg_webhook_discord_title')}
                      </div>
                      <div style={{ fontSize: '12px', color: '#64748b' }}>
                        {t('tg_webhook_discord_sub')}
                      </div>
                    </div>
                  </div>

                  <label className="switch-green" style={{ margin: 0 }}>
                    <input
                      type="checkbox"
                      checked={discordEnabled}
                      onChange={(e) => setDiscordEnabled(e.target.checked)}
                    />
                    <span className="slider round"></span>
                  </label>
                </div>

                <div style={{ marginBottom: '12px' }}>
                  <label style={{ display: 'block', fontSize: '12.5px', fontWeight: 700, color: '#334155', marginBottom: '6px' }}>
                    Discord Webhook URL
                  </label>
                  <input
                    type="url"
                    placeholder="https://discord.com/api/webhooks/123456789/abcdef..."
                    value={discordUrl}
                    onChange={(e) => setDiscordUrl(e.target.value)}
                    style={{
                      width: '100%',
                      height: '40px',
                      padding: '0 14px',
                      borderRadius: '8px',
                      border: '1px solid #cbd5e1',
                      fontSize: '13px',
                      fontFamily: 'monospace',
                    }}
                  />
                </div>

                <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                  <button
                    type="button"
                    onClick={handleTestDiscord}
                    disabled={testingDiscord || !discordUrl.trim()}
                    style={{
                      padding: '8px 16px',
                      borderRadius: '8px',
                      border: '1px solid #c7d2fe',
                      background: '#eef2ff',
                      color: '#4f46e5',
                      fontSize: '12.5px',
                      fontWeight: 700,
                      cursor: testingDiscord || !discordUrl.trim() ? 'not-allowed' : 'pointer',
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: '6px',
                      opacity: testingDiscord || !discordUrl.trim() ? 0.6 : 1,
                    }}
                  >
                    <i className={`fa-solid ${testingDiscord ? 'fa-spinner fa-spin' : 'fa-paper-plane'}`}></i>
                    <span>{testingDiscord ? (lang === 'vi' ? 'Đang gửi...' : 'Sending...') : t('tg_webhook_discord_btn_test')}</span>
                  </button>
                </div>
              </div>

              {/* CARD 2: SLACK WEBHOOK */}
              <div
                style={{
                  background: '#ffffff',
                  border: slackEnabled ? '1.5px solid #10b981' : '1px solid #e2e8f0',
                  borderRadius: '12px',
                  padding: '20px',
                  boxShadow: '0 2px 4px rgba(0,0,0,0.02)',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '16px' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                    <div
                      style={{
                        width: '36px',
                        height: '36px',
                        borderRadius: '8px',
                        background: '#4A154B',
                        color: '#fff',
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'center',
                        fontSize: '18px',
                      }}
                    >
                      <i className="fa-brands fa-slack"></i>
                    </div>
                    <div>
                      <div style={{ fontSize: '14px', fontWeight: 800, color: '#0f172a' }}>
                        {t('tg_webhook_slack_title')}
                      </div>
                      <div style={{ fontSize: '12px', color: '#64748b' }}>
                        {t('tg_webhook_slack_sub')}
                      </div>
                    </div>
                  </div>

                  <label className="switch-green" style={{ margin: 0 }}>
                    <input
                      type="checkbox"
                      checked={slackEnabled}
                      onChange={(e) => setSlackEnabled(e.target.checked)}
                    />
                    <span className="slider round"></span>
                  </label>
                </div>

                <div style={{ marginBottom: '12px' }}>
                  <label style={{ display: 'block', fontSize: '12.5px', fontWeight: 700, color: '#334155', marginBottom: '6px' }}>
                    Slack Incoming Webhook URL
                  </label>
                  <input
                    type="url"
                    placeholder="https://hooks.slack.com/services/T00/B00/XXXX"
                    value={slackUrl}
                    onChange={(e) => setSlackUrl(e.target.value)}
                    style={{
                      width: '100%',
                      height: '40px',
                      padding: '0 14px',
                      borderRadius: '8px',
                      border: '1px solid #cbd5e1',
                      fontSize: '13px',
                      fontFamily: 'monospace',
                    }}
                  />
                </div>

                <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                  <button
                    type="button"
                    onClick={handleTestSlack}
                    disabled={testingSlack || !slackUrl.trim()}
                    style={{
                      padding: '8px 16px',
                      borderRadius: '8px',
                      border: '1px solid #a7f3d0',
                      background: '#ecfdf5',
                      color: '#059669',
                      fontSize: '12.5px',
                      fontWeight: 700,
                      cursor: testingSlack || !slackUrl.trim() ? 'not-allowed' : 'pointer',
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: '6px',
                      opacity: testingSlack || !slackUrl.trim() ? 0.6 : 1,
                    }}
                  >
                    <i className={`fa-solid ${testingSlack ? 'fa-spinner fa-spin' : 'fa-paper-plane'}`}></i>
                    <span>{testingSlack ? (lang === 'vi' ? 'Đang gửi...' : 'Sending...') : t('tg_webhook_slack_btn_test')}</span>
                  </button>
                </div>
              </div>

              {/* Guide Note */}
              <div style={{ padding: '12px 16px', borderRadius: '8px', background: '#f8fafc', border: '1px solid #e2e8f0', fontSize: '12px', color: '#475569', lineHeight: 1.6 }}>
                <i className="fa-solid fa-circle-info" style={{ color: '#0284c7', marginRight: '6px' }}></i>
                <strong>{lang === 'vi' ? 'Hướng dẫn tạo Webhook:' : 'How to configure Webhooks:'}</strong>
                <ul style={{ margin: '4px 0 0 16px', padding: 0 }}>
                  <li><strong>Discord:</strong> {lang === 'vi' ? 'Vào Cài đặt máy chủ → Tích hợp (Integrations) → Webhooks → Tạo Webhook mới → Sao chép URL.' : 'Open Server Settings → Integrations → Webhooks → New Webhook → Copy Webhook URL.'}</li>
                  <li><strong>Slack:</strong> {lang === 'vi' ? 'Vào api.slack.com/apps → Tạo App → Kích hoạt Incoming Webhooks → Thêm Webhook vào kênh của bạn.' : 'Go to api.slack.com/apps → Create App → Activate Incoming Webhooks → Add New Webhook to your SOC channel.'}</li>
                </ul>
              </div>

              {/* Submit Button */}
              <div style={{ display: 'flex', gap: '12px', paddingTop: '6px' }}>
                <button
                  type="submit"
                  disabled={savingWebhook}
                  style={{
                    padding: '10px 26px',
                    borderRadius: '8px',
                    border: 'none',
                    background: '#6366f1',
                    color: '#ffffff',
                    fontSize: '13.5px',
                    fontWeight: 700,
                    cursor: savingWebhook ? 'not-allowed' : 'pointer',
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '8px',
                    boxShadow: '0 2px 6px rgba(99, 102, 241, 0.25)',
                  }}
                >
                  <i className={`fa-solid ${savingWebhook ? 'fa-spinner fa-spin' : 'fa-floppy-disk'}`}></i>
                  <span>{savingWebhook ? (lang === 'vi' ? 'Đang lưu...' : 'Saving...') : t('tg_webhook_btn_save')}</span>
                </button>
              </div>
            </div>
          </form>
        )}
      </div>
    </div>
  );
}
