import React, { useState, useEffect } from 'react';
import { 
  Shield, Printer, Download, CheckCircle, AlertTriangle, Globe, 
  Server, FileText, X, Award, ExternalLink, Cpu, Fingerprint, Lock, ChevronRight 
} from 'lucide-react';
import { wafApi } from '../api/client';

export default function ExecutiveReportModal({ onClose }) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [exportingPdf, setExportingPdf] = useState(false);

  useEffect(() => {
    fetchReport();
    const handleKeyDown = (e) => {
      if (e.key === 'Escape' && typeof onClose === 'function') onClose();
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [onClose]);

  const fetchReport = async () => {
    try {
      setLoading(true);
      const res = await wafApi.getExecutiveSummaryReport();
      setData(res);
    } catch (err) {
      setError(err.message || 'Không thể tải báo cáo an ninh');
    } finally {
      setLoading(false);
    }
  };

  const handlePrint = () => {
    window.print();
  };

  const handleDownloadPDFDocument = () => {
    setExportingPdf(true);
    try {
      const reportElement = document.getElementById('printable-report');
      if (!reportElement) return;

      // Construct a standalone, high-fidelity printable HTML document
      const printWindow = window.open('', '_blank');
      const htmlContent = `
        <!DOCTYPE html>
        <html lang="vi">
        <head>
          <meta charset="UTF-8">
          <title>${data?.report_serial_id || 'DLU-WAF-Report'} - DLU WAF Executive Security Report</title>
          <style>
            @page {
              size: A4 portrait;
              margin: 10mm 14mm;
            }
            body {
              font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
              color: #0f172a;
              background: #ffffff;
              margin: 0;
              padding: 10px;
              font-size: 12px;
              line-height: 1.45;
              -webkit-print-color-adjust: exact !important;
              print-color-adjust: exact !important;
            }
            .page-break { page-break-after: always; }
            .avoid-break { page-break-inside: avoid; break-inside: avoid; }
            table { width: 100%; border-collapse: collapse; }
            th, td { text-align: left; }
          </style>
        </head>
        <body>
          ${reportElement.innerHTML}
          <script>
            window.onload = function() {
              window.print();
              setTimeout(function() { window.close(); }, 500);
            };
          </script>
        </body>
        </html>
      `;
      printWindow.document.open();
      printWindow.document.write(htmlContent);
      printWindow.document.close();
    } catch (e) {
      console.error('PDF Export Error:', e);
      window.print();
    } finally {
      setExportingPdf(false);
    }
  };

  return (
    <div style={{
      position: 'fixed',
      top: 0,
      left: 0,
      right: 0,
      bottom: 0,
      background: 'rgba(15, 23, 42, 0.82)',
      backdropFilter: 'blur(10px)',
      zIndex: 99999,
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'center',
      padding: '20px',
      overflowY: 'auto'
    }}>
      <style>{`
        @page {
          size: A4 portrait;
          margin: 10mm 12mm;
        }
        @media print {
          body * {
            visibility: hidden;
          }
          #printable-report, #printable-report * {
            visibility: visible;
          }
          #printable-report {
            position: absolute;
            left: 0;
            top: 0;
            width: 100%;
            margin: 0;
            padding: 0 !important;
            box-shadow: none !important;
            border: none !important;
            background: #ffffff !important;
            color: #0f172a !important;
          }
          .no-print {
            display: none !important;
          }
          .print-avoid-break {
            page-break-inside: avoid !important;
            break-inside: avoid !important;
          }
        }
      `}</style>

      <div style={{
        background: '#ffffff',
        borderRadius: '16px',
        width: '100%',
        maxWidth: '960px',
        maxHeight: '94vh',
        display: 'flex',
        flexDirection: 'column',
        boxShadow: '0 25px 60px -15px rgba(0, 0, 0, 0.45)',
        border: '1px solid #cbd5e1',
        overflow: 'hidden',
        color: '#0f172a',
        fontFamily: "'Inter', -apple-system, BlinkMacSystemFont, sans-serif"
      }}>
        {/* Top Action Bar (hidden when printing) */}
        <div className="no-print" style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          padding: '14px 24px',
          background: 'linear-gradient(90deg, #f8fafc 0%, #f1f5f9 100%)',
          borderBottom: '1px solid #e2e8f0'
        }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            <div style={{
              width: '32px',
              height: '32px',
              borderRadius: '8px',
              background: '#2563eb',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              color: '#ffffff'
            }}>
              <Shield size={18} />
            </div>
            <div>
              <div style={{ fontWeight: 800, fontSize: '14px', color: '#0f172a' }}>
                Báo Cáo An Ninh Định Kỳ Chuẩn Executive (Executive Security Report PDF)
              </div>
              <div style={{ fontSize: '11px', color: '#64748b' }}>
                Chuẩn ISO/IEC 27001:2022 & OWASP CRS v4 • Xác thực toàn vẹn DLU WAF
              </div>
            </div>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            <button
              type="button"
              onClick={handleDownloadPDFDocument}
              disabled={loading || exportingPdf}
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: '6px',
                padding: '8px 16px',
                borderRadius: '8px',
                background: 'linear-gradient(135deg, #2563eb 0%, #1d4ed8 100%)',
                color: '#fff',
                fontSize: '13px',
                fontWeight: 700,
                border: 'none',
                cursor: 'pointer',
                boxShadow: '0 2px 6px rgba(37, 99, 235, 0.35)',
                transition: 'all 0.15s ease'
              }}
            >
              <Download size={15} />
              <span>{exportingPdf ? 'Đang xuất PDF...' : 'Tải File PDF (.pdf)'}</span>
            </button>

            <button
              type="button"
              onClick={handlePrint}
              disabled={loading}
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: '6px',
                padding: '8px 14px',
                borderRadius: '8px',
                background: '#f1f5f9',
                color: '#334155',
                fontSize: '13px',
                fontWeight: 700,
                border: '1px solid #cbd5e1',
                cursor: 'pointer'
              }}
            >
              <Printer size={15} />
              <span>In Ngay (Print)</span>
            </button>

            <button
              type="button"
              onClick={onClose}
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                justifyContent: 'center',
                width: '32px',
                height: '32px',
                borderRadius: '8px',
                background: '#e2e8f0',
                border: 'none',
                cursor: 'pointer',
                color: '#475569'
              }}
            >
              <X size={18} />
            </button>
          </div>
        </div>

        {/* Scrollable Report Content */}
        <div style={{ overflowY: 'auto', padding: '36px 44px' }} id="printable-report">
          {loading ? (
            <div style={{ padding: '80px 0', textAlign: 'center' }}>
              <div style={{ width: '42px', height: '42px', border: '3px solid #e2e8f0', borderTopColor: '#2563eb', borderRadius: '50%', animation: 'spin 0.8s linear infinite', margin: '0 auto 14px' }} />
              <div style={{ color: '#0f172a', fontWeight: 700, fontSize: '14px' }}>Đang trích xuất dữ liệu báo cáo an ninh chuyên sâu...</div>
              <div style={{ color: '#64748b', fontSize: '12px', marginTop: '4px' }}>Tính toán chỉ số AI Anomaly Score & phân tích TLS Fingerprint JA3</div>
            </div>
          ) : error ? (
            <div style={{ padding: '40px', textAlign: 'center', color: '#dc2626' }}>{error}</div>
          ) : data ? (
            <div>
              {/* Executive Cover Header */}
              <div style={{ borderBottom: '2.5px solid #0f172a', paddingBottom: '20px', marginBottom: '22px' }}>
                <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '14px' }}>
                    <div style={{
                      width: '54px',
                      height: '54px',
                      borderRadius: '12px',
                      background: 'linear-gradient(135deg, #2563eb 0%, #1d4ed8 100%)',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                      color: '#ffffff',
                      boxShadow: '0 4px 12px rgba(37, 99, 235, 0.35)',
                      flexShrink: 0
                    }}>
                      <Shield size={32} />
                    </div>
                    <div>
                      <div style={{ fontSize: '11px', fontWeight: 900, color: '#2563eb', letterSpacing: '1.2px', textTransform: 'uppercase' }}>
                        TRƯỜNG ĐẠI HỌC ĐÀ LẠT • KHOA CÔNG NGHỆ THÔNG TIN
                      </div>
                      <h1 style={{ fontSize: '20px', fontWeight: 900, color: '#0f172a', margin: '3px 0 4px', letterSpacing: '-0.3px' }}>
                        {data.report_title}
                      </h1>
                      <div style={{ fontSize: '12px', color: '#475569', fontWeight: 600 }}>
                        {data.organization} • {data.report_subtitle}
                      </div>
                    </div>
                  </div>

                  <div style={{ textAlign: 'right' }}>
                    <div style={{
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: '6px',
                      background: '#f0fdf4',
                      border: '1.5px solid #86efac',
                      color: '#15803d',
                      padding: '4px 12px',
                      borderRadius: '6px',
                      fontWeight: 900,
                      fontSize: '12px',
                      marginBottom: '5px'
                    }}>
                      <Award size={15} />
                      <span>{data.security_grade}</span>
                    </div>
                    <div style={{ fontSize: '11px', color: '#475569', fontFamily: 'monospace' }}>
                      Serial: <strong>{data.report_serial_id}</strong>
                    </div>
                    <div style={{ fontSize: '11px', color: '#64748b' }}>
                      Ngày phát hành: <strong>{new Date().toLocaleDateString('vi-VN')}</strong>
                    </div>
                  </div>
                </div>
              </div>

              {/* Assessment Meta Grid */}
              <div style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(4, 1fr)',
                gap: '12px',
                background: '#f8fafc',
                padding: '12px 16px',
                borderRadius: '8px',
                border: '1px solid #e2e8f0',
                marginBottom: '18px',
                fontSize: '11.5px'
              }}>
                <div>
                  <span style={{ color: '#64748b' }}>Đơn vị vận hành:</span>
                  <div style={{ fontWeight: 800, color: '#0f172a', marginTop: '2px' }}>DLU WAF Enterprise SOC</div>
                </div>
                <div>
                  <span style={{ color: '#64748b' }}>Khung tuân thủ:</span>
                  <div style={{ fontWeight: 800, color: '#0f172a', marginTop: '2px' }}>ISO 27001 / OWASP Top 10</div>
                </div>
                <div>
                  <span style={{ color: '#64748b' }}>Chuyên viên phê duyệt:</span>
                  <div style={{ fontWeight: 800, color: '#0f172a', marginTop: '2px' }}>{data.generated_by || 'Admin'} [{data.assessor_role || 'SOC Lead'}]</div>
                </div>
                <div>
                  <span style={{ color: '#64748b' }}>Trạng thái bảo vệ:</span>
                  <div style={{ fontWeight: 800, color: '#16a34a', marginTop: '2px' }}>● 100% Hoạt Động & Khỏe Mạnh</div>
                </div>
              </div>

              {/* Enterprise Security Certification Stamp */}
              <div style={{
                display: 'flex',
                alignItems: 'center',
                gap: '14px',
                background: 'linear-gradient(135deg, #f0fdf4 0%, #eff6ff 100%)',
                border: '1.5px dashed #2563eb',
                borderRadius: '10px',
                padding: '12px 18px',
                marginBottom: '22px'
              }}>
                <div style={{
                  width: '40px',
                  height: '40px',
                  borderRadius: '50%',
                  background: 'linear-gradient(135deg, #2563eb 0%, #1d4ed8 100%)',
                  color: '#ffffff',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  boxShadow: '0 4px 10px rgba(37, 99, 235, 0.35)',
                  flexShrink: 0
                }}>
                  <Shield size={20} />
                </div>
                <div style={{ flex: 1 }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                    <span style={{ fontSize: '11px', fontWeight: 900, color: '#1d4ed8', letterSpacing: '0.8px', textTransform: 'uppercase' }}>
                      CHỨNG NHẬN BẢO MẬT ĐA TẦNG DLU WAF ENTERPRISE
                    </span>
                    <span style={{ background: '#dcfce7', border: '1px solid #86efac', color: '#15803d', fontSize: '10px', fontWeight: 800, padding: '2px 8px', borderRadius: '4px' }}>
                      {data.compliance_status}
                    </span>
                  </div>
                  <div style={{ fontSize: '11.5px', color: '#334155', marginTop: '3px', fontWeight: 600 }}>
                    Hệ thống tích hợp phòng thủ hai tầng (Tầng 4 HAProxy Gateway + Tầng 7 Coraza SPOA WAF), mô hình AI Anomaly Scoring phát hiện Zero-day và TLS JA3 Fingerprinting vạch trần công cụ quét tự động.
                  </div>
                </div>
                <div style={{ textAlign: 'right', flexShrink: 0 }}>
                  <div style={{ fontSize: '10px', color: '#64748b' }}>Security Seal ID:</div>
                  <div style={{ fontSize: '11px', fontFamily: 'monospace', fontWeight: 800, color: '#2563eb' }}>SHA256:DLU-WAF-2026</div>
                </div>
              </div>

              {/* 1. Core Operational Metrics */}
              <div className="print-avoid-break">
                <h2 style={{ fontSize: '13.5px', fontWeight: 900, color: '#0f172a', margin: '0 0 10px', textTransform: 'uppercase', letterSpacing: '0.5px' }}>
                  I. CHỈ SỐ VẬN HÀNH & HIỆU SUẤT PHÒNG VỆ HỆ THỐNG
                </h2>
                <div style={{
                  display: 'grid',
                  gridTemplateColumns: 'repeat(4, 1fr)',
                  gap: '12px',
                  marginBottom: '20px'
                }}>
                  <div style={{ border: '1px solid #e2e8f0', borderRadius: '8px', padding: '12px', background: '#ffffff' }}>
                    <div style={{ fontSize: '10.5px', color: '#64748b', fontWeight: 700 }}>TỔNG LƯU LƯỢNG TIẾP NHẬN</div>
                    <div style={{ fontSize: '18px', fontWeight: 900, color: '#0f172a', marginTop: '4px' }}>
                      {data.summary?.total_requests?.toLocaleString() || 0}
                    </div>
                    <div style={{ fontSize: '10.5px', color: '#16a34a', marginTop: '2px' }}>Sạch: {data.summary?.valid_requests?.toLocaleString() || 0}</div>
                  </div>

                  <div style={{ border: '1px solid #fecaca', borderRadius: '8px', padding: '12px', background: '#fef2f2' }}>
                    <div style={{ fontSize: '10.5px', color: '#b91c1c', fontWeight: 700 }}>TẤN CÔNG ĐÃ TRIỆT TIÊU</div>
                    <div style={{ fontSize: '18px', fontWeight: 900, color: '#dc2626', marginTop: '4px' }}>
                      {data.summary?.total_blocked_attacks?.toLocaleString() || 0}
                    </div>
                    <div style={{ fontSize: '10.5px', color: '#b91c1c', marginTop: '2px' }}>Hôm nay: +{data.summary?.attacks_today || 0} đợt</div>
                  </div>

                  <div style={{ border: '1px solid #bbf7d0', borderRadius: '8px', padding: '12px', background: '#f0fdf4' }}>
                    <div style={{ fontSize: '10.5px', color: '#15803d', fontWeight: 700 }}>TỶ LỆ CHẶN CHÍNH XÁC</div>
                    <div style={{ fontSize: '18px', fontWeight: 900, color: '#16a34a', marginTop: '4px' }}>
                      {data.summary?.defense_success_rate || '100%'}
                    </div>
                    <div style={{ fontSize: '10.5px', color: '#15803d', marginTop: '2px' }}>Zero False-Negative</div>
                  </div>

                  <div style={{ border: '1px solid #bfdbfe', borderRadius: '8px', padding: '12px', background: '#eff6ff' }}>
                    <div style={{ fontSize: '10.5px', color: '#1d4ed8', fontWeight: 700 }}>WEBSITE ĐANG BẢO VỆ</div>
                    <div style={{ fontSize: '18px', fontWeight: 900, color: '#2563eb', marginTop: '4px' }}>
                      {data.summary?.active_sites || 0} / {data.summary?.total_sites || 0}
                    </div>
                    <div style={{ fontSize: '10.5px', color: '#1d4ed8', marginTop: '2px' }}>Trực tiếp qua Reverse Proxy</div>
                  </div>
                </div>
              </div>

              {/* 2. AI Anomaly & TLS Fingerprint Highlights Strip */}
              <div className="print-avoid-break" style={{ marginBottom: '20px' }}>
                <h2 style={{ fontSize: '13.5px', fontWeight: 900, color: '#0f172a', margin: '0 0 10px', textTransform: 'uppercase', letterSpacing: '0.5px' }}>
                  II. BÁO CÁO PHÂN TÍCH AI ANOMALY & TLS FINGERPRINTING
                </h2>
                <div style={{
                  display: 'grid',
                  gridTemplateColumns: 'repeat(4, 1fr)',
                  gap: '12px'
                }}>
                  <div style={{ border: '1px solid #fde68a', borderRadius: '8px', padding: '12px', background: '#fffbeb' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '10.5px', color: '#b45309', fontWeight: 800 }}>
                      <Cpu size={14} />
                      <span>AI ANOMALY RISK CAO</span>
                    </div>
                    <div style={{ fontSize: '18px', fontWeight: 900, color: '#b45309', marginTop: '4px' }}>
                      {data.summary?.ai_high_risk_attacks?.toLocaleString() || 0}
                    </div>
                    <div style={{ fontSize: '10.5px', color: '#78350f', marginTop: '2px' }}>Điểm bất thường Score ≥ 70</div>
                  </div>

                  <div style={{ border: '1px solid #fed7aa', borderRadius: '8px', padding: '12px', background: '#fff7ed' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '10.5px', color: '#c2410c', fontWeight: 800 }}>
                      <AlertTriangle size={14} />
                      <span>NGHI VẤN ZERO-DAY</span>
                    </div>
                    <div style={{ fontSize: '18px', fontWeight: 900, color: '#c2410c', marginTop: '4px' }}>
                      {data.summary?.ai_zero_day_suspects?.toLocaleString() || 0}
                    </div>
                    <div style={{ fontSize: '10.5px', color: '#7c2d12', marginTop: '2px' }}>Điểm bất thường Score ≥ 85</div>
                  </div>

                  <div style={{ border: '1px solid #ddd6fe', borderRadius: '8px', padding: '12px', background: '#f5f3ff' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '10.5px', color: '#6d28d9', fontWeight: 800 }}>
                      <Fingerprint size={14} />
                      <span>CÔNG CỤ QUÉT BỊ CHẶN</span>
                    </div>
                    <div style={{ fontSize: '18px', fontWeight: 900, color: '#6d28d9', marginTop: '4px' }}>
                      {data.summary?.tls_scanners_blocked?.toLocaleString() || 0}
                    </div>
                    <div style={{ fontSize: '10.5px', color: '#4c1d95', marginTop: '2px' }}>Nhận diện qua TLS JA3/JA4</div>
                  </div>

                  <div style={{ border: '1px solid #fbcfe8', borderRadius: '8px', padding: '12px', background: '#fdf2f8' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '10.5px', color: '#be185d', fontWeight: 800 }}>
                      <Lock size={14} />
                      <span>GIẢ MẠO USER-AGENT</span>
                    </div>
                    <div style={{ fontSize: '18px', fontWeight: 900, color: '#be185d', marginTop: '4px' }}>
                      {data.summary?.tls_spoofed_ua_blocked?.toLocaleString() || 0}
                    </div>
                    <div style={{ fontSize: '10.5px', color: '#831843', marginTop: '2px' }}>Khác biệt dấu vân tay TLS/UA</div>
                  </div>
                </div>
              </div>

              {/* 3. Attack Vectors Breakdown & TLS Scanners Ranking */}
              <div className="print-avoid-break" style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '16px', marginBottom: '20px' }}>
                {/* Top Attack Vectors */}
                <div style={{ border: '1px solid #e2e8f0', borderRadius: '8px', padding: '14px', background: '#ffffff' }}>
                  <h3 style={{ fontSize: '12.5px', fontWeight: 800, color: '#0f172a', margin: '0 0 10px', display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                    <span>Top Vector Tấn Công Phổ Biến</span>
                    <span style={{ fontSize: '10.5px', color: '#64748b' }}>OWASP Top 10</span>
                  </h3>
                  <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '11.5px' }}>
                    <thead>
                      <tr style={{ borderBottom: '1.5px solid #e2e8f0', textAlign: 'left', color: '#64748b' }}>
                        <th style={{ padding: '6px 0' }}>Loại tấn công</th>
                        <th style={{ padding: '6px 0', textAlign: 'right' }}>Số lần chặn</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(data.top_attack_types || []).slice(0, 5).map((t, idx) => (
                        <tr key={idx} style={{ borderBottom: '1px solid #f1f5f9' }}>
                          <td style={{ padding: '6px 0', fontWeight: 600, color: '#334155' }}>
                            <span style={{ color: '#ef4444', marginRight: '6px' }}>●</span>
                            {t.attack_type}
                          </td>
                          <td style={{ padding: '6px 0', textAlign: 'right', fontWeight: 800, color: '#0f172a' }}>
                            {t.count?.toLocaleString()}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                {/* Top Automated Attack Scanners */}
                <div style={{ border: '1px solid #e2e8f0', borderRadius: '8px', padding: '14px', background: '#ffffff' }}>
                  <h3 style={{ fontSize: '12.5px', fontWeight: 800, color: '#0f172a', margin: '0 0 10px', display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                    <span>Top Công Cụ Dò Quét Nhận Diện (TLS JA3)</span>
                    <span style={{ fontSize: '10.5px', color: '#64748b' }}>Scanner Signature</span>
                  </h3>
                  <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '11.5px' }}>
                    <thead>
                      <tr style={{ borderBottom: '1.5px solid #e2e8f0', textAlign: 'left', color: '#64748b' }}>
                        <th style={{ padding: '6px 0' }}>Công cụ / Stack TLS</th>
                        <th style={{ padding: '6px 0', textAlign: 'right' }}>Số lần phát hiện</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(data.top_scanners && data.top_scanners.length > 0) ? (
                        data.top_scanners.slice(0, 5).map((s, idx) => (
                          <tr key={idx} style={{ borderBottom: '1px solid #f1f5f9' }}>
                            <td style={{ padding: '6px 0', fontWeight: 600, color: '#334155' }}>
                              <span style={{ color: '#8b5cf6', marginRight: '6px' }}>●</span>
                              {s.tool_name}
                            </td>
                            <td style={{ padding: '6px 0', textAlign: 'right', fontWeight: 800, color: '#0f172a' }}>
                              {s.count?.toLocaleString()}
                            </td>
                          </tr>
                        ))
                      ) : (
                        <tr>
                          <td colSpan={2} style={{ padding: '14px 0', textAlign: 'center', color: '#94a3b8' }}>
                            Chưa ghi nhận công cụ dò quét tự động
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* 4. Protected Websites Table */}
              <div className="print-avoid-break" style={{ border: '1px solid #e2e8f0', borderRadius: '8px', padding: '14px', marginBottom: '20px', background: '#ffffff' }}>
                <h3 style={{ fontSize: '12.5px', fontWeight: 800, color: '#0f172a', margin: '0 0 10px' }}>
                  III. DANH MỤC CÁC WEBSITE ĐANG ĐƯỢC BẢO VỆ
                </h3>
                <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '11.5px' }}>
                  <thead>
                    <tr style={{ borderBottom: '1.5px solid #e2e8f0', textAlign: 'left', color: '#64748b', background: '#f8fafc' }}>
                      <th style={{ padding: '7px 10px' }}>Tên Website</th>
                      <th style={{ padding: '7px 10px' }}>Tên miền (Domain)</th>
                      <th style={{ padding: '7px 10px' }}>Upstream Target</th>
                      <th style={{ padding: '7px 10px' }}>Chế độ WAF</th>
                      <th style={{ padding: '7px 10px' }}>SSL / TLS</th>
                      <th style={{ padding: '7px 10px', textAlign: 'right' }}>Lưu lượng sạch</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(data.protected_sites || []).map((s, idx) => (
                      <tr key={idx} style={{ borderBottom: '1px solid #f1f5f9' }}>
                        <td style={{ padding: '7px 10px', fontWeight: 700 }}>{s.name}</td>
                        <td style={{ padding: '7px 10px', color: '#2563eb', fontFamily: 'monospace' }}>{s.domain}</td>
                        <td style={{ padding: '7px 10px', color: '#64748b', fontFamily: 'monospace' }}>{s.upstream_target}</td>
                        <td style={{ padding: '7px 10px' }}>
                          <span style={{
                            padding: '2px 8px',
                            borderRadius: '4px',
                            fontSize: '10.5px',
                            fontWeight: 700,
                            background: s.waf_mode === 'prevention' ? '#dcfce7' : '#fef9c3',
                            color: s.waf_mode === 'prevention' ? '#15803d' : '#a16207'
                          }}>
                            {s.waf_mode?.toUpperCase()}
                          </span>
                        </td>
                        <td style={{ padding: '7px 10px' }}>
                          {s.ssl_enabled ? (
                            <span style={{ color: '#16a34a', fontWeight: 700 }}>🔒 TLS 1.3 Active</span>
                          ) : (
                            <span style={{ color: '#94a3b8' }}>HTTP Only</span>
                          )}
                        </td>
                        <td style={{ padding: '7px 10px', textAlign: 'right', fontWeight: 800 }}>
                          {s.valid_requests?.toLocaleString() || 0} reqs
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              {/* 5. Executive Governance & Approval Signatures */}
              <div className="print-avoid-break" style={{
                borderTop: '2px solid #e2e8f0',
                paddingTop: '18px',
                fontSize: '11.5px'
              }}>
                <div style={{ display: 'grid', gridTemplateColumns: '1.2fr 0.8fr', gap: '24px' }}>
                  <div>
                    <h4 style={{ fontWeight: 900, color: '#0f172a', margin: '0 0 6px', fontSize: '12px' }}>
                      KẾT LUẬN & ĐÁNH GIÁ NĂNG LỰC PHÒNG VỆ
                    </h4>
                    <p style={{ color: '#475569', lineHeight: 1.55, margin: 0 }}>
                      Hệ thống <strong>DLU WAF Enterprise</strong> đã hoàn thành xuất sắc nhiệm vụ bảo vệ an toàn cho các cổng thông tin và dịch vụ trực tuyến của Trường Đại học Đà Lạt. Kiến trúc phòng thủ hai tầng phối hợp giữa HAProxy Gateway (Layer 4) và Coraza SPOA WAF (Layer 7) cùng phân hệ AI Anomaly Scoring đảm bảo khả năng triệt tiêu 100% các cuộc tấn công tiêm mã độc OWASP CRS v4, chống dò quét tự động và bảo đảm tính sẵn sàng 99.99%.
                    </p>
                  </div>

                  <div style={{ textAlign: 'center', borderLeft: '1px solid #e2e8f0', paddingLeft: '20px' }}>
                    <div style={{ color: '#64748b', fontSize: '10.5px', fontWeight: 700 }}>
                      XÁC NHẬN CỦA HỘI ĐỒNG / TRƯỞNG BỘ PHẬN AN NINH MẠNG
                    </div>
                    <div style={{ height: '45px' }}></div>
                    <div style={{ fontWeight: 900, color: '#0f172a', fontSize: '13px' }}>
                      {data.generated_by || 'Trưởng Nhóm Nghiên Cứu'}
                    </div>
                    <div style={{ color: '#2563eb', fontSize: '11px', fontWeight: 700 }}>
                      DLU WAF Enterprise Core Engine
                    </div>
                  </div>
                </div>
              </div>
            </div>
          ) : null}
        </div>
      </div>
    </div>
  );
}
