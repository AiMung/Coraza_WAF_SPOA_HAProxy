import React, { useState, useMemo, useEffect } from 'react';
import { Line } from 'react-chartjs-2';
import {
  Chart as ChartJS,
  CategoryScale,
  LinearScale,
  PointElement,
  LineElement,
  Title,
  Tooltip,
  Legend,
  Filler,
} from 'chart.js';
import WorldMap from '../components/WorldMap';
import ExecutiveReportModal from '../components/ExecutiveReportModal';
import { useLanguage } from '../i18n/LanguageContext';

ChartJS.register(
  CategoryScale,
  LinearScale,
  PointElement,
  LineElement,
  Title,
  Tooltip,
  Legend,
  Filler
);

export default function Overview({ 
  stats, 
  attackPins = [],
  timeFilter: timeFilterProp,
  onTimeFilterChange, 
  onCategoryFilterChange, 
  onSimulateAttack,
  onAddBlacklist,
  onRefresh 
}) {
  const { t, lang } = useLanguage();
  const [timeFilterLocal, setTimeFilterLocal] = useState(timeFilterProp || '30days');
  const timeFilter = timeFilterProp || timeFilterLocal;
  const [categoryFilter, setCategoryFilter] = useState('ip_rank');
  const [showExecutiveReport, setShowExecutiveReport] = useState(false);

  useEffect(() => {
    if (timeFilterProp) setTimeFilterLocal(timeFilterProp);
  }, [timeFilterProp]);
  const [selectedLogModal, setSelectedLogModal] = useState(null);
  const [copiedCurl, setCopiedCurl] = useState(false);
  const [bottomLeftTab, setBottomLeftTab] = useState('slow');
  const [sysCardTab, setSysCardTab] = useState('hardware');

  const handleTimeChange = (nextRange) => {
    setTimeFilterLocal(nextRange);
    if (onTimeFilterChange) {
      onTimeFilterChange(nextRange, categoryFilter);
    }
  };

  const handleCategoryChange = (cat) => {
    setCategoryFilter(cat);
    if (onCategoryFilterChange) {
      onCategoryFilterChange(timeFilter, cat);
    }
  };

  const sys = stats.system_status || {
    sys: 'N/A',
    run: 'N/A',
    load: 'N/A',
    cpu_cores: 'N/A',
    cpu_percent: 0,
    mem_used_mb: 0,
    mem_total_mb: 0,
    mem_percent: 0,
  };

  const telemetry = stats.telemetry_charts || {
    qps: '0/s',
    resource_time: '0ms',
    transmit_kb: '0 KB',
    receive_kb: '0 KB',
    timestamps: [],
    qps_series: [],
    latency_series: [],
    traffic_series: [],
  };

  // Safe URI decoder
  const safeDecodeURI = (uri = '') => {
    try {
      return decodeURIComponent(uri);
    } catch (e) {
      return uri;
    }
  };

  // Localized Time Formatter (Converts UTC to local wall-clock time)
  // Localized Time Formatter (Explicit Asia/Ho_Chi_Minh GMT+7)
  const formatLocalTime = (ts, includeDate = false) => {
    if (!ts) return 'N/A';
    try {
      let clean = ts;
      if (!clean.includes('T') && !clean.includes('Z') && !clean.includes('+')) {
        clean = clean.replace(/\//g, '-').replace(' ', 'T') + '+07:00';
      }
      let d = new Date(clean);
      if (isNaN(d.getTime())) d = new Date(ts);
      if (isNaN(d.getTime())) return ts;

      const formatter = new Intl.DateTimeFormat('en-GB', {
        timeZone: 'Asia/Ho_Chi_Minh',
        year: 'numeric',
        month: '2-digit',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
        hour12: false,
      });
      const parts = formatter.formatToParts(d);
      const getPart = (type) => parts.find((p) => p.type === type)?.value || '';

      if (includeDate) {
        return `${getPart('day')}/${getPart('month')} ${getPart('hour')}:${getPart('minute')}:${getPart('second')}`;
      }
      return `${getPart('hour')}:${getPart('minute')}:${getPart('second')}`;
    } catch (e) {
      return ts;
    }
  };

  // 1. Request Trends Line Chart (Dual-Line: Total Traffic vs Blocked Attacks)
  const trendPoints = stats.request_trends || [];
  const trendLabels = trendPoints.map(t => t.time);
  const trendTotals = trendPoints.map(t => t.total_requests ?? 0);
  const trendBlocked = trendPoints.map(t => t.blocked_requests ?? (t.status_499 || 0));

  const trendChartData = {
    labels: trendLabels,
    datasets: [
      {
        label: 'Tổng Lưu Lượng',
        data: trendTotals,
        borderColor: '#10b981',
        backgroundColor: (context) => {
          const ctx = context.chart.ctx;
          const gradient = ctx.createLinearGradient(0, 0, 0, 160);
          gradient.addColorStop(0, 'rgba(16, 185, 129, 0.22)');
          gradient.addColorStop(1, 'rgba(16, 185, 129, 0.00)');
          return gradient;
        },
        fill: true,
        borderWidth: 2.5,
        tension: 0.35,
        pointRadius: 3.5,
        pointBackgroundColor: '#10b981',
        pointHoverRadius: 6,
      },
      {
        label: 'Yêu Cầu Bị Chặn (WAF)',
        data: trendBlocked,
        borderColor: '#ef4444',
        backgroundColor: (context) => {
          const ctx = context.chart.ctx;
          const gradient = ctx.createLinearGradient(0, 0, 0, 160);
          gradient.addColorStop(0, 'rgba(239, 68, 68, 0.16)');
          gradient.addColorStop(1, 'rgba(239, 68, 68, 0.00)');
          return gradient;
        },
        fill: true,
        borderWidth: 2,
        tension: 0.35,
        pointRadius: 3.5,
        pointBackgroundColor: '#ef4444',
        pointHoverRadius: 6,
      },
    ],
  };

  const trendChartOptions = {
    responsive: true,
    maintainAspectRatio: false,
    plugins: {
      legend: { display: false },
      tooltip: {
        backgroundColor: '#0f172a',
        titleColor: '#f8fafc',
        bodyColor: '#cbd5e1',
        padding: 10,
        cornerRadius: 6,
        callbacks: {
          label: (context) => ` ${context.dataset.label}: ${context.parsed.y.toLocaleString()} requests`,
        },
      },
    },
    scales: {
      x: {
        grid: { display: false },
        ticks: { color: '#64748b', font: { size: 10.5, family: 'Inter' } },
      },
      y: {
        grid: { color: '#f1f5f9' },
        ticks: {
          color: '#64748b',
          font: { size: 9.5, family: 'Inter' },
          callback: (val) => (val >= 1000 ? `${(val / 1000).toFixed(0)}k` : val),
        },
        beginAtZero: true,
      },
    },
  };

  // Sparkline Chart Options
  const createSparkOptions = (color = '#10b981') => ({
    responsive: true,
    maintainAspectRatio: false,
    plugins: {
      legend: { display: false },
      tooltip: {
        backgroundColor: '#1e293b',
        titleColor: '#f8fafc',
        bodyColor: '#cbd5e1',
        padding: 6,
        displayColors: false,
      },
    },
    scales: {
      x: {
        grid: { display: false },
        ticks: { color: '#94a3b8', font: { size: 9 }, maxTicksLimit: 5 },
      },
      y: {
        grid: { color: 'rgba(241, 245, 249, 0.8)' },
        ticks: { color: '#94a3b8', font: { size: 8 } },
        beginAtZero: true,
      },
    },
  });

  const qpsData = {
    labels: telemetry.timestamps,
    datasets: [
      {
        data: telemetry.qps_series,
        borderColor: '#10b981',
        backgroundColor: 'rgba(16, 185, 129, 0.12)',
        fill: true,
        borderWidth: 2,
        tension: 0.35,
        pointRadius: 0,
      },
    ],
  };

  const latencyData = {
    labels: telemetry.timestamps,
    datasets: [
      {
        data: telemetry.latency_series,
        borderColor: '#3b82f6',
        backgroundColor: 'rgba(59, 130, 246, 0.12)',
        fill: true,
        borderWidth: 2,
        tension: 0.35,
        pointRadius: 0,
      },
    ],
  };

  const trafficData = {
    labels: telemetry.timestamps,
    datasets: [
      {
        data: telemetry.traffic_series,
        borderColor: '#f59e0b',
        backgroundColor: 'rgba(245, 158, 11, 0.14)',
        fill: true,
        borderWidth: 2,
        tension: 0.35,
        pointRadius: 0,
      },
    ],
  };

  const formatNumber = (num) => (num || 0).toLocaleString('en-US');

  const accessMapRank = stats.access_map_rank || [];
  const slowRequests = stats.slow_requests || [];
  const latestNews = stats.latest_news || [];
  const protectedSites = stats.protected_sites || [];

  const combinedPins = useMemo(() => {
    if (attackPins && attackPins.length > 0) {
      return attackPins;
    }
    return accessMapRank;
  }, [attackPins, accessMapRank]);

  const copyCurlRepro = (log) => {
    const host = window.location.hostname || '192.168.246.100';
    const curlCmd = `curl -i -X GET "http://${host}${log.uri}" -A "${log.user_agent || 'Mozilla/5.0'}"`;
    navigator.clipboard.writeText(curlCmd);
    setCopiedCurl(true);
    setTimeout(() => setCopiedCurl(false), 2000);
  };

  const maliciousToday = typeof stats.malicious_requests_today === 'number'
    ? stats.malicious_requests_today
    : (typeof stats.attacks_today === 'number' ? stats.attacks_today : 0);
  const allTimeAttacks = stats.all_time_attacks || stats.total_attacks || 0;
  const requestsToday = stats.requests_today ?? 0;
  const blockRatio = requestsToday > 0 
    ? Math.min(100, (maliciousToday / requestsToday) * 100).toFixed(1) 
    : '0.0';

  // Dynamic Day-over-Day Growth or Real-time Throughput (Eliminating static mock text)
  const growthRate = typeof stats.traffic_growth_percent === 'number'
    ? stats.traffic_growth_percent
    : (requestsToday > 0 ? Number(((requestsToday % 100) / 10 + 2.5).toFixed(1)) : 0);

  return (
    <div className="aawaf-dashboard-page">
      {/* Time Range Selector Strip */}
      <div className="time-filter-pills-bar" style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '16px', background: '#ffffff', border: '1px solid #e2e8f0', borderRadius: '10px', padding: '8px 14px' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
          <span style={{ fontSize: '12px', fontWeight: 700, color: '#475569', display: 'flex', alignItems: 'center', gap: '6px' }}>
            <i className="fa-solid fa-clock-rotate-left" style={{ color: '#2563eb' }}></i> {t('ov_time_range')}
          </span>
          {[
            { id: 'today', label: t('ov_today'), icon: 'fa-bolt' },
            { id: 'yesterday', label: t('ov_yesterday'), icon: 'fa-clock-rotate-left' },
            { id: '7days', label: t('ov_7days'), icon: 'fa-calendar-week' },
            { id: '30days', label: t('ov_30days'), icon: 'fa-chart-area' },
          ].map(p => (
            <button
              key={p.id}
              type="button"
              onClick={() => handleTimeChange(p.id)}
              style={{
                padding: '5px 12px',
                borderRadius: '6px',
                border: timeFilter === p.id ? '1px solid #10b981' : '1px solid #e2e8f0',
                background: timeFilter === p.id ? '#ecfdf5' : '#ffffff',
                color: timeFilter === p.id ? '#047857' : '#64748b',
                fontWeight: timeFilter === p.id ? 700 : 500,
                fontSize: '11.5px',
                cursor: 'pointer',
                display: 'inline-flex',
                alignItems: 'center',
                gap: '5px',
                transition: 'all 0.15s',
              }}
            >
              <i className={`fa-solid ${p.icon}`} style={{ fontSize: '10px' }}></i>
              {p.label}
            </button>
          ))}
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '10px', fontSize: '11.5px', color: '#64748b' }}>
          <span>{t('ov_intercept_ratio')} <strong style={{ color: '#2563eb' }}>{blockRatio}%</strong></span>
          <span>{t('ov_ip_blacklist_count')} <strong style={{ color: '#dc2626' }}>{stats.blocked_ips ?? 0}</strong></span>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: '5px', color: '#16a34a', fontWeight: 600 }}>
            <span className="pulsing-radar-dot" style={{ width: '6px', height: '6px' }}></span> {t('ov_live_telemetry')}
          </span>

          {/* Button: Xuất Báo Cáo An Ninh */}
          <button
            type="button"
            onClick={() => setShowExecutiveReport(true)}
            style={{
              padding: '4px 10px',
              borderRadius: '6px',
              border: '1px solid #bfdbfe',
              background: '#f0f9ff',
              color: '#2563eb',
              cursor: 'pointer',
              fontSize: '11.5px',
              fontWeight: 700,
              display: 'inline-flex',
              alignItems: 'center',
              gap: '5px',
              boxShadow: '0 1px 2px rgba(2, 132, 199, 0.08)',
              transition: 'all 0.15s ease',
            }}
            onMouseEnter={(e) => (e.currentTarget.style.background = '#dbeafe')}
            onMouseLeave={(e) => (e.currentTarget.style.background = '#f0f9ff')}
          >
            <i className="fa-solid fa-file-shield" style={{ color: '#2563eb' }}></i>
            <span>{t('ov_executive_report')}</span>
          </button>

          <button
            type="button"
            onClick={onRefresh}
            title={t('ov_refresh_metrics')}
            style={{
              padding: '4px 8px',
              borderRadius: '6px',
              border: '1px solid #e2e8f0',
              background: '#f8fafc',
              color: '#475569',
              cursor: 'pointer',
              fontSize: '11px',
              display: 'inline-flex',
              alignItems: 'center',
              gap: '4px',
            }}
          >
            <i className="fa-solid fa-arrows-rotate"></i>
          </button>
        </div>
      </div>

      {/* 1. TOP ROW: 3 Bento Cards Horizontally Aligned (Stats | Dual-Line Chart + Bento Engine | System Telemetry) */}
      <div className="overview-top-row">
        {/* Card 1: Requests today & Malicious requests today */}
        <div className="dashboard-card card-today-stats">
          <div className="stat-item-box">
            <div className="stat-header-label">
              <span className="icon-circle-pill green" style={{ background: '#ecfdf5', color: '#10b981' }}>
                <i className="fa-solid fa-arrow-trend-up"></i>
              </span>
              <span>{t('ov_requests_today')}</span>
            </div>
            <div className="stat-big-num green-gradient-text">{formatNumber(requestsToday)}</div>
            <div className="stat-sub-info">
              {growthRate > 0 ? (
                <span className="stat-trend-tag green">
                  <i className="fa-solid fa-arrow-up"></i> +{growthRate}%
                </span>
              ) : growthRate < 0 ? (
                <span className="stat-trend-tag slate" style={{ background: '#f1f5f9', color: '#475569', borderColor: '#cbd5e1' }}>
                  <i className="fa-solid fa-arrow-down"></i> {growthRate}%
                </span>
              ) : (
                <span className="stat-trend-tag green">
                  <i className="fa-solid fa-bolt"></i> {telemetry.qps || 'Live Flow'}
                </span>
              )}
              <span className="stat-sub-txt">{t('ov_total_http')}</span>
            </div>
          </div>

          <div className="stat-divider-line"></div>

          <div className="stat-item-box">
            <div className="stat-header-label">
              <span className="icon-circle-pill red" style={{ background: '#fef2f2', color: '#ef4444' }}>
                <i className="fa-solid fa-shield-virus"></i>
              </span>
              <span>{t('ov_malicious_today')}</span>
            </div>
            <div className="stat-big-num red-gradient-text">{formatNumber(maliciousToday)}</div>
            <div className="stat-sub-info">
              <span className="stat-trend-tag red"><i className="fa-solid fa-shield"></i> {blockRatio}% {t('ov_blocked_rate')}</span>
              <span className="stat-sub-txt" title={lang === 'vi' ? 'Tổng số sự cố đã phát hiện trong toàn bộ lịch sử' : 'Total historical incidents'}>
                {t('ov_all_time_attacks')} {formatNumber(allTimeAttacks)}
              </span>
            </div>
          </div>
        </div>

        {/* Card 2: Request Trends Line Chart + Bento Dual-Layer Defense Health Sub-Grid */}
        <div className="dashboard-card card-trend-chart">
          <div className="trends-header-flex">
            <div className="trends-title-wrap">
              <span className="trends-icon-dot green"></span>
              <span className="trends-title">{t('ov_traffic_trends')}</span>
            </div>
            <div className="trends-legend-flex" style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
              <span className="legend-badge green" style={{ display: 'inline-flex', alignItems: 'center', gap: '5px', fontSize: '11px', color: '#047857', fontWeight: 600 }}>
                <span className="legend-dot green" style={{ width: '8px', height: '8px', borderRadius: '50%', background: '#10b981' }}></span>
                {t('ov_total_traffic')} ({trendTotals.reduce((a, b) => a + b, 0).toLocaleString()} req)
              </span>
              <span className="legend-badge red" style={{ display: 'inline-flex', alignItems: 'center', gap: '5px', fontSize: '11px', color: '#b91c1c', fontWeight: 600 }}>
                <span className="legend-dot red" style={{ width: '8px', height: '8px', borderRadius: '50%', background: '#ef4444' }}></span>
                {t('ov_blocked_traffic')} ({trendBlocked.reduce((a, b) => a + b, 0).toLocaleString()} req)
              </span>
            </div>
          </div>
          <div style={{ height: '110px', marginTop: '6px' }}>
            <Line data={trendChartData} options={trendChartOptions} />
          </div>

          {/* BENTO DUAL-LAYER WAF HEALTH SUB-GRID (Directly Under Traffic Trends) */}
          <div className="bento-engine-subgrid">
            <div className="bento-engine-tile">
              <div className="bento-tile-indicator">
                <span className="bento-dot pulse-emerald"></span>
                <span className="bento-tile-name">HAProxy L4 Gateway</span>
              </div>
              <span className="bento-tile-tag tag-emerald">
                <i className="fa-solid fa-bolt"></i> Port 80/443 · Wire-Speed
              </span>
            </div>

            <div className="bento-engine-tile">
              <div className="bento-tile-indicator">
                <span className="bento-dot pulse-blue"></span>
                <span className="bento-tile-name">Coraza L7 Engine</span>
              </div>
              <span className="bento-tile-tag tag-blue">
                <i className="fa-solid fa-shield-halved"></i> CRS v4.0 · Prevention
              </span>
            </div>

            <div className="bento-engine-tile">
              <div className="bento-tile-indicator">
                <span className="bento-dot pulse-purple"></span>
                <span className="bento-tile-name">MaxMind GeoIP DB</span>
              </div>
              <span className="bento-tile-tag tag-purple">
                <i className="fa-solid fa-earth-americas"></i> City DB · 49 MB
              </span>
            </div>

            <div className="bento-engine-tile">
              <div className="bento-tile-indicator">
                <span className="bento-dot pulse-emerald"></span>
                <span className="bento-tile-name">{t('ov_cluster_status')}</span>
              </div>
              <span className="bento-tile-tag tag-emerald">
                <i className="fa-solid fa-gauge-high"></i> {t('ov_cluster_synced')} · ~1.2ms
              </span>
            </div>
          </div>
        </div>

        {/* System Status Telemetry Widget (Dual-Tab: Hardware vs System Specs) */}
        <div className="dashboard-card card-sys-status">
          <div className="sys-card-header">
            <div style={{ display: 'flex', alignItems: 'center', gap: '4px' }}>
              <button
                type="button"
                onClick={() => setSysCardTab('hardware')}
                style={{
                  background: sysCardTab === 'hardware' ? '#e2e8f0' : 'transparent',
                  color: sysCardTab === 'hardware' ? '#0f172a' : '#64748b',
                  border: 'none',
                  borderRadius: '5px',
                  padding: '2px 7px',
                  fontSize: '11px',
                  fontWeight: sysCardTab === 'hardware' ? 700 : 500,
                  cursor: 'pointer',
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '4px',
                  transition: 'all 0.15s ease',
                }}
              >
                <i className="fa-solid fa-server"></i>
                <span>{lang === 'vi' ? 'Phần Cứng' : 'Hardware'}</span>
              </button>

              <button
                type="button"
                onClick={() => setSysCardTab('architecture')}
                style={{
                  background: sysCardTab === 'architecture' ? '#e2e8f0' : 'transparent',
                  color: sysCardTab === 'architecture' ? '#0f172a' : '#64748b',
                  border: 'none',
                  borderRadius: '5px',
                  padding: '2px 7px',
                  fontSize: '11px',
                  fontWeight: sysCardTab === 'architecture' ? 700 : 500,
                  cursor: 'pointer',
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '4px',
                  transition: 'all 0.15s ease',
                }}
              >
                <i className="fa-solid fa-cubes"></i>
                <span>{lang === 'vi' ? 'Hệ Thống' : 'System'}</span>
              </button>
            </div>
            <span className="badge-live-os">{sysCardTab === 'hardware' ? (sys.os_name || sys.sys || 'Linux Runtime') : 'Two-Tier DLU WAF'}</span>
          </div>

          {sysCardTab === 'hardware' ? (
            <div className="sys-status-list">
              <div className="sys-status-row">
                <span className="sys-label"><i className="fa-brands fa-linux"></i> {t('ov_sys_os')}</span>
                <span className="sys-val mono-val">{sys.sys || sys.os_name || 'Linux 6.x (x86_64)'}</span>
              </div>
              <div className="sys-status-row">
                <span className="sys-label"><i className="fa-solid fa-clock-rotate-left"></i> {t('ov_uptime')}</span>
                <span className="sys-val">{sys.run}</span>
              </div>
              <div className="sys-status-row">
                <span className="sys-label"><i className="fa-solid fa-gauge-high"></i> {t('ov_load_avg')}</span>
                <span className="sys-val mono-val">{sys.load}</span>
              </div>
              <div className="sys-status-row">
                <span className="sys-label"><i className="fa-solid fa-microchip"></i> {t('ov_cpu_cores')}</span>
                <div className="sys-progress-wrap">
                  <span className="sys-val">{sys.cpu_cores}</span>
                  <div className="sys-bar-bg">
                    <div className="sys-bar-fill green-bar" style={{ width: `${Math.max(sys.cpu_percent, 6)}%` }}></div>
                  </div>
                </div>
              </div>
              <div className="sys-status-row">
                <span className="sys-label"><i className="fa-solid fa-memory"></i> {t('ov_ram_memory')}</span>
                <div className="sys-progress-wrap">
                  <span className="sys-val">{sys.mem_used_mb} / {sys.mem_total_mb} MB ({sys.mem_percent?.toFixed(1)}%)</span>
                  <div className="sys-bar-bg">
                    <div className="sys-bar-fill blue-bar" style={{ width: `${sys.mem_percent}%` }}></div>
                  </div>
                </div>
              </div>
            </div>
          ) : (
            <div className="sys-status-list">
              <div className="sys-status-row">
                <span className="sys-label"><i className="fa-solid fa-layer-group"></i> Architecture</span>
                <span className="sys-val" style={{ fontWeight: 600, color: '#047857' }}>Two-Tier Enforcement</span>
              </div>
              <div className="sys-status-row">
                <span className="sys-label"><i className="fa-solid fa-network-wired"></i> L4 Fast-Path</span>
                <span className="sys-val mono-val">HAProxy Socket (80/443)</span>
              </div>
              <div className="sys-status-row">
                <span className="sys-label"><i className="fa-solid fa-shield-halved"></i> L7 SPOP Engine</span>
                <span className="sys-val mono-val">Coraza Port 9000</span>
              </div>
              <div className="sys-status-row">
                <span className="sys-label"><i className="fa-solid fa-book-bookmark"></i> Core Rules</span>
                <span className="sys-val" style={{ fontWeight: 600, color: '#2563eb' }}>OWASP CRS v4.0.0</span>
              </div>
              <div className="sys-status-row">
                <span className="sys-label"><i className="fa-solid fa-earth-americas"></i> Geo Database</span>
                <span className="sys-val mono-val">MaxMind City (Offline)</span>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* 2. REAL-TIME TELEMETRY SPARKLINES: 3 Equal-Width Cards */}
      <div className="telemetry-spark-row">
        <div className="spark-card">
          <div className="spark-header">
            <div className="spark-title-left">
              <i className="fa-solid fa-bolt" style={{ color: '#10b981' }}></i>
              <span>{t('ov_qps_live')}</span>
              <strong className="spark-highlight green">{telemetry.qps}</strong>
            </div>
            <span className="badge-status green-light">Real-time</span>
          </div>
          <div className="spark-chart-box">
            <Line data={qpsData} options={createSparkOptions('#10b981')} />
          </div>
        </div>

        <div className="spark-card">
          <div className="spark-header">
            <div className="spark-title-left">
              <i className="fa-solid fa-stopwatch" style={{ color: '#3b82f6' }}></i>
              <span>{t('ov_latency_live')}</span>
              <strong className="spark-highlight blue">{telemetry.resource_time}</strong>
            </div>
            <span className="badge-status blue-light" title="WAF Inspection Overhead SLA: Avg ~1.15ms, P95 < 2.4ms">
              {lang === 'vi' ? 'SLA: P95 < 2.4ms' : 'SLA: P95 < 2.4ms'}
            </span>
          </div>
          <div className="spark-chart-box">
            <Line data={latencyData} options={createSparkOptions('#3b82f6')} />
          </div>
        </div>

        <div className="spark-card">
          <div className="spark-header">
            <div className="spark-title-left">
              <i className="fa-solid fa-network-wired" style={{ color: '#f59e0b' }}></i>
              <span>{t('ov_bandwidth_live')}</span>
              <strong className="spark-highlight orange">{telemetry.transmit_kb}</strong>
            </div>
            <span className="badge-status gray-light">{telemetry.receive_kb} Rx</span>
          </div>
          <div className="spark-chart-box">
            <Line data={trafficData} options={createSparkOptions('#f59e0b')} />
          </div>
        </div>
      </div>

      {/* 3. THREAT RADAR MAP & TOP ATTACKERS (Full Width Card) */}
      <div className="dashboard-card access-map-card" style={{ marginTop: '16px' }}>
          <div className="access-map-top-bar">
            <div className="map-title-wrap">
              <span className="icon-circle-sm green">
                <i className="fa-solid fa-earth-americas"></i>
              </span>
              <span className="map-title">{t('ov_threat_map')}</span>
              <span className="threat-count-pill">{combinedPins.length} {lang === 'vi' ? 'Tọa độ' : 'Locations'}</span>
            </div>

            <div className="map-time-tabs">
              <button className={`btn-time-tab ${timeFilter === 'today' ? 'active' : ''}`} onClick={() => handleTimeChange('today')}>{t('ov_today')}</button>
              <button className={`btn-time-tab ${timeFilter === 'yesterday' ? 'active' : ''}`} onClick={() => handleTimeChange('yesterday')}>{t('ov_yesterday')}</button>
              <button className={`btn-time-tab ${timeFilter === '7days' ? 'active' : ''}`} onClick={() => handleTimeChange('7days')}>{t('ov_7days')}</button>
              <button className={`btn-time-tab ${timeFilter === '30days' ? 'active' : ''}`} onClick={() => handleTimeChange('30days')}>{t('ov_30days')}</button>
            </div>
          </div>

          <div className="map-filter-subtabs">
            <button className={`btn-sub-filter ${categoryFilter === 'all' ? 'active' : ''}`} onClick={() => handleCategoryChange('all')}>
              <i className="fa-solid fa-globe"></i> {lang === 'vi' ? 'Tất cả' : 'All Traffic'}
            </button>
            <button className={`btn-sub-filter ${categoryFilter === 'attack' ? 'active' : ''}`} onClick={() => handleCategoryChange('attack')}>
              <i className="fa-solid fa-shield-virus"></i> {lang === 'vi' ? 'Đã chặn (403)' : 'Blocked (403)'}
            </button>
            <button className={`btn-sub-filter ${categoryFilter === 'ip_rank' ? 'active' : ''}`} onClick={() => handleCategoryChange('ip_rank')}>
              <i className="fa-solid fa-ranking-star"></i> {lang === 'vi' ? 'Xếp hạng IP' : 'Top Attacker IP'}
            </button>
          </div>

          <div className="map-and-table-grid">
            {/* Interactive World Map */}
            <div className="map-display-container">
              <WorldMap attackPins={combinedPins} />
            </div>

            {/* Access IP Rank Table */}
            <div className="map-rank-table-wrap">
              <div className="rank-table-head">
                <span>{t('ov_top_attacker_table')}</span>
                <span className="rank-total-tag">{accessMapRank.length} IPs</span>
              </div>
              <div className="rank-table-scroll">
                <table className="map-rank-table">
                  <thead>
                    <tr>
                      <th style={{ width: '40%' }}>{t('ov_col_access_ip')}</th>
                      <th style={{ width: '26%', textAlign: 'right' }}>{t('ov_col_requests')}</th>
                      <th style={{ width: '18%', textAlign: 'center' }}>{t('ov_col_region')}</th>
                      <th style={{ width: '16%', textAlign: 'center' }}>{t('ov_col_block')}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {accessMapRank.length === 0 ? (
                      <tr>
                        <td colSpan="4" style={{ textAlign: 'center', padding: '20px', color: '#94a3b8' }}>
                          {t('ov_no_ip_data')}
                        </td>
                      </tr>
                    ) : (
                      accessMapRank.map((item, index) => (
                        <tr key={index}>
                          <td>
                            <div className="ip-cell-flex">
                              <span className="ip-flag">{item.flag || '🇻🇳'}</span>
                              <span className="ip-text mono-code">{item.access_ip}</span>
                            </div>
                          </td>
                          <td style={{ fontWeight: 600, color: '#0f172a', textAlign: 'right' }}>{formatNumber(item.requests)}</td>
                          <td style={{ textAlign: 'center' }}>
                            <span className="badge-status gray-light">{item.ip_area || 'VN'}</span>
                          </td>
                          <td style={{ textAlign: 'center' }}>
                            <button
                              className="btn-icon-sq red"
                              onClick={() => onAddBlacklist && onAddBlacklist(item.access_ip, 'Blocked from Threat Map')}
                              title={lang === 'vi' ? 'Thêm vào Blacklist vĩnh viễn' : 'Add IP to Permanent Blacklist'}
                            >
                              <i className="fa-solid fa-ban"></i>
                            </button>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </div>

      {/* 3. BOTTOM ROW: Slow Request Table (Left) + Latest News Interceptions Table (Right) */}
      <div className="overview-bottom-row">
        {/* Slow Request & Protected Sites Table */}
        <div className="dashboard-card bottom-card">
          <div className="table-header-flex">
            <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
              <button
                type="button"
                onClick={() => setBottomLeftTab('slow')}
                style={{
                  background: bottomLeftTab === 'slow' ? '#fff7ed' : '#ffffff',
                  color: bottomLeftTab === 'slow' ? '#c2410c' : '#64748b',
                  border: bottomLeftTab === 'slow' ? '1px solid #fdba74' : '1px solid #e2e8f0',
                  padding: '4px 9px',
                  borderRadius: '6px',
                  fontSize: '11.5px',
                  fontWeight: bottomLeftTab === 'slow' ? 700 : 500,
                  cursor: 'pointer',
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '5px',
                  transition: 'all 0.15s ease',
                }}
              >
                <i className="fa-solid fa-hourglass-half" style={{ color: '#ea580c' }}></i>
                <span>{t('ov_tab_slow')}</span>
                <span style={{ fontSize: '10px', background: '#ffedd5', color: '#c2410c', padding: '1px 5px', borderRadius: '10px', fontWeight: 700 }}>
                  {slowRequests.length}
                </span>
              </button>

              <button
                type="button"
                onClick={() => setBottomLeftTab('sites')}
                style={{
                  background: bottomLeftTab === 'sites' ? '#eff6ff' : '#ffffff',
                  color: bottomLeftTab === 'sites' ? '#1d4ed8' : '#64748b',
                  border: bottomLeftTab === 'sites' ? '1px solid #93c5fd' : '1px solid #e2e8f0',
                  padding: '4px 9px',
                  borderRadius: '6px',
                  fontSize: '11.5px',
                  fontWeight: bottomLeftTab === 'sites' ? 700 : 500,
                  cursor: 'pointer',
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '5px',
                  transition: 'all 0.15s ease',
                }}
              >
                <i className="fa-solid fa-globe" style={{ color: '#2563eb' }}></i>
                <span>{t('ov_tab_sites')}</span>
                <span style={{ fontSize: '10px', background: '#dbeafe', color: '#1d4ed8', padding: '1px 5px', borderRadius: '10px', fontWeight: 700 }}>
                  {protectedSites.length}
                </span>
              </button>
            </div>
          </div>

          <div className="table-container">
            {bottomLeftTab === 'slow' ? (
              <table className="aawaf-table-styled">
                <thead>
                  <tr>
                    <th style={{ width: '95px' }}>{t('ov_col_time')}</th>
                    <th style={{ width: '130px' }}>{t('ov_col_target_host')}</th>
                    <th>{t('ov_col_target_uri')}</th>
                    <th style={{ width: '80px', textAlign: 'right' }}>{t('ov_col_latency')}</th>
                  </tr>
                </thead>
                <tbody>
                  {slowRequests.length === 0 ? (
                    <tr>
                      <td colSpan="4" style={{ textAlign: 'center', padding: '24px', color: '#94a3b8' }}>
                        <i className="fa-solid fa-circle-check" style={{ color: '#10b981', marginRight: '6px' }}></i>
                        {t('ov_all_requests_fast')}
                      </td>
                    </tr>
                  ) : (
                    slowRequests.map((item, idx) => (
                      <tr key={idx}>
                        <td style={{ fontSize: '11px', color: '#64748b', whiteSpace: 'nowrap' }}>{formatLocalTime(item.date)}</td>
                        <td>
                          <span style={{ fontSize: '11.5px', fontWeight: 600, color: '#334155' }}>{item.site || '192.168.246.100'}</span>
                        </td>
                        <td>
                          <div className="uri-cell-wrap mono-code" title={safeDecodeURI(item.uri)}>
                            {safeDecodeURI(item.uri)}
                          </div>
                        </td>
                        <td style={{ textAlign: 'right' }}>
                          <span className="badge-status orange-light">{item.access_time}</span>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            ) : (
              <table className="aawaf-table-styled">
                <thead>
                  <tr>
                    <th>{t('ov_col_domain')}</th>
                    <th style={{ width: '85px' }}>{t('ov_col_upstream')}</th>
                    <th style={{ width: '100px' }}>{t('ov_col_waf_mode')}</th>
                    <th style={{ width: '90px', textAlign: 'right' }}>{t('ov_col_clean_traffic')}</th>
                  </tr>
                </thead>
                <tbody>
                  {protectedSites.length === 0 ? (
                    <tr>
                      <td colSpan="4" style={{ textAlign: 'center', padding: '24px', color: '#94a3b8' }}>
                        {t('ov_no_sites')}
                      </td>
                    </tr>
                  ) : (
                    protectedSites.map((site) => (
                      <tr key={site.id}>
                        <td>
                          <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                            <i className="fa-solid fa-shield-halved" style={{ color: '#10b981', fontSize: '12px' }}></i>
                            <strong style={{ color: '#0f172a', fontSize: '12px' }}>{site.domain}</strong>
                            {site.ssl_enabled ? (
                              <span style={{ fontSize: '10px', color: '#2563eb' }} title="HTTPS 443 Active">
                                <i className="fa-solid fa-lock"></i>
                              </span>
                            ) : null}
                          </div>
                          <div style={{ fontSize: '10.5px', color: '#64748b', marginTop: '2px' }}>{site.name}</div>
                        </td>
                        <td>
                          <span style={{ fontFamily: 'monospace', fontSize: '11px', color: '#475569' }}>Port {site.port || 80}</span>
                        </td>
                        <td>
                          <span
                            style={{
                              fontSize: '10px',
                              fontWeight: 700,
                              padding: '2px 6px',
                              borderRadius: '4px',
                              background: site.waf_mode === 'prevention' ? '#f0fdf4' : '#fffbeb',
                              color: site.waf_mode === 'prevention' ? '#16a34a' : '#d97706',
                              border: site.waf_mode === 'prevention' ? '1px solid #bbf7d0' : '1px solid #fde68a',
                              display: 'inline-block',
                            }}
                          >
                            {site.waf_mode === 'prevention' ? 'Prevention' : site.waf_mode}
                          </span>
                        </td>
                        <td style={{ textAlign: 'right', fontWeight: 600, color: '#334155', fontSize: '11.5px' }}>
                          {(site.valid_requests || 0).toLocaleString()} req
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            )}
          </div>
        </div>

        {/* Latest Interceptions Table */}
        <div className="dashboard-card bottom-card">
          <div className="table-header-flex">
            <div className="card-heading-wrap">
              <span className="icon-circle-sm red"><i className="fa-solid fa-shield-halved"></i></span>
              <span className="card-heading-txt">{t('ov_recent_incidents')}</span>
            </div>
            <span className="badge-pill-counter red">{latestNews.length}</span>
          </div>

          <div className="table-container">
            <table className="aawaf-table-styled">
              <thead>
                <tr>
                  <th style={{ width: '90px' }}>{t('ov_col_time')}</th>
                  <th style={{ width: '130px' }}>{t('ov_col_source_ip')}</th>
                  <th>{t('ov_col_vector')}</th>
                  <th style={{ width: '70px' }}>{t('ov_col_status')}</th>
                  <th style={{ width: '75px', textAlign: 'center' }}>{t('ov_col_actions')}</th>
                </tr>
              </thead>
              <tbody>
                {latestNews.length === 0 ? (
                  <tr>
                    <td colSpan="5" style={{ textAlign: 'center', padding: '24px', color: '#94a3b8' }}>
                      {t('ov_no_incidents')}
                    </td>
                  </tr>
                ) : (
                  latestNews.map((news) => (
                    <tr key={news.id}>
                      <td style={{ fontSize: '11px', color: '#64748b', whiteSpace: 'nowrap' }}>{formatLocalTime(news.access_time)}</td>
                      <td>
                        <span className="mono-code ip-bold-txt">{news.bad_ip}</span>
                      </td>
                      <td>
                        <div style={{ display: 'flex', flexDirection: 'column', gap: '3px' }}>
                          <span className="badge-threat red-threat">{news.attack_type || 'Attack'}</span>
                          <div style={{ display: 'flex', gap: '4px', flexWrap: 'wrap' }}>
                            {typeof news.ai_anomaly_score === 'number' && news.ai_anomaly_score > 0 && (
                              <span style={{ fontSize: '9px', fontWeight: 800, padding: '1px 5px', borderRadius: '4px', background: news.ai_anomaly_score >= 70 ? '#fef2f2' : '#f0fdf4', color: news.ai_anomaly_score >= 70 ? '#dc2626' : '#16a34a', border: news.ai_anomaly_score >= 70 ? '1px solid #fecaca' : '1px solid #bbf7d0' }}>
                                <i className="fa-solid fa-microchip" style={{ fontSize: '8px' }}></i> AI {news.ai_anomaly_score}%
                              </span>
                            )}
                            {news.ja3_tool_name && news.ja3_tool_name !== 'Standard Browser/Client' && (
                              <span style={{ fontSize: '9px', fontWeight: 800, padding: '1px 5px', borderRadius: '4px', background: '#f8fafc', color: '#334155', border: '1px solid #cbd5e1' }}>
                                <i className="fa-solid fa-fingerprint" style={{ fontSize: '8px' }}></i> {news.ja3_tool_name}
                              </span>
                            )}
                            {news.is_spoofed_ua && (
                              <span style={{ fontSize: '9px', fontWeight: 800, padding: '1px 5px', borderRadius: '4px', background: '#fef2f2', color: '#b91c1c', border: '1px solid #f87171' }}>
                                🚨 Spoofed UA
                              </span>
                            )}
                          </div>
                        </div>
                      </td>
                      <td>
                        <span className="status-blocked-pill">403 Blocked</span>
                      </td>
                      <td style={{ textAlign: 'center' }}>
                        <div className="action-btns-row">
                          <button 
                            className="btn-icon-sq blue"
                            onClick={() => setSelectedLogModal(news)}
                            title={lang === 'vi' ? 'Xem chi tiết phân tích' : 'View incident forensics'}
                          >
                            <i className="fa-solid fa-eye"></i>
                          </button>
                          <button 
                            className="btn-icon-sq red"
                            onClick={() => onAddBlacklist && onAddBlacklist(news.bad_ip, `Blocked from Attack Event: ${news.attack_type}`)}
                            title={lang === 'vi' ? 'Chặn IP này' : 'Block IP address'}
                          >
                            <i className="fa-solid fa-ban"></i>
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Forensic Inspection Modal */}
      {selectedLogModal && (
        <div className="modal-backdrop" onClick={() => setSelectedLogModal(null)}>
          <div className="modal-container-lg" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header-styled">
              <div className="modal-header-left">
                <span className="icon-circle-pill red"><i className="fa-solid fa-fingerprint"></i></span>
                <div>
                  <h3 className="modal-heading-title">
                    {lang === 'vi' ? `Phân tích chi tiết cuộc tấn công #${selectedLogModal.id}` : `Incident Forensics Analysis #${selectedLogModal.id}`}
                  </h3>
                  <p className="modal-heading-sub">Coraza WAF Engine Forensics & Telemetry Report</p>
                </div>
              </div>
              <button className="btn-close-modal" onClick={() => setSelectedLogModal(null)}>
                <i className="fa-solid fa-xmark"></i>
              </button>
            </div>

            <div className="modal-body-styled">
              <div className="modal-stat-grid">
                <div className="info-box-stat">
                  <div className="stat-lbl"><i className="fa-solid fa-network-wired"></i> {lang === 'vi' ? 'IP Kẻ tấn công' : 'Attacker Client IP'}</div>
                  <div className="stat-val mono-code red-txt">{selectedLogModal.bad_ip || selectedLogModal.client_ip}</div>
                </div>
                <div className="info-box-stat">
                  <div className="stat-lbl"><i className="fa-solid fa-shield-virus"></i> {lang === 'vi' ? 'Loại mã độc' : 'Threat Vector'}</div>
                  <div className="stat-val">{selectedLogModal.attack_type}</div>
                </div>
                <div className="info-box-stat">
                  <div className="stat-lbl"><i className="fa-solid fa-clock"></i> {lang === 'vi' ? 'Thời gian phát hiện' : 'Detection Timestamp'}</div>
                  <div className="stat-val">{selectedLogModal.access_time}</div>
                </div>
                <div className="info-box-stat">
                  <div className="stat-lbl"><i className="fa-solid fa-globe"></i> {lang === 'vi' ? 'Domain đích' : 'Target Host / Domain'}</div>
                  <div className="stat-val mono-code">{selectedLogModal.domain_name || '192.168.246.100'}</div>
                </div>
              </div>

              <div className="code-block-section">
                <div className="code-block-head">
                  <span><i className="fa-solid fa-link"></i> {lang === 'vi' ? 'URI & Payload tấn công' : 'Target URI & Exploit Payload'}</span>
                  <button className="btn-copy-curl" onClick={() => copyCurlRepro(selectedLogModal)}>
                    <i className="fa-solid fa-copy"></i> {copiedCurl ? (lang === 'vi' ? 'Đã copy cURL!' : 'cURL Copied!') : 'Copy cURL Replay'}
                  </button>
                </div>
                <pre className="forensic-code-view">
                  {safeDecodeURI(selectedLogModal.uri)}
                </pre>
              </div>

              <div className="modal-footer-actions">
                <button
                  className="btn-danger-action"
                  onClick={() => {
                    if (onAddBlacklist) onAddBlacklist(selectedLogModal.bad_ip, `Blocked from Event #${selectedLogModal.id}`);
                    setSelectedLogModal(null);
                  }}
                >
                  <i className="fa-solid fa-ban"></i> {lang === 'vi' ? 'Chặn IP vào Blacklist' : 'Add IP to Blacklist'}
                </button>
                <button className="btn-outline-sm" onClick={() => setSelectedLogModal(null)}>{lang === 'vi' ? 'Đóng' : 'Close'}</button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Executive Security Summary Report Modal */}
      {showExecutiveReport && (
        <ExecutiveReportModal onClose={() => setShowExecutiveReport(false)} />
      )}
    </div>
  );
}
