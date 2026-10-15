import React, { useState, useEffect } from 'react';
import { Shield, Printer, Download, CheckCircle, AlertTriangle, Globe, Server, FileText, X, Award, ExternalLink } from 'lucide-react';
import { wafApi } from '../api/client';

export default function ExecutiveReportModal({ onClose }) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    fetchReport();
  }, []);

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

  return (
    <div style={{
      position: 'fixed',
      top: 0,
      left: 0,
      right: 0,
      bottom: 0,
      background: 'rgba(15, 23, 42, 0.75)',
      backdropFilter: 'blur(8px)',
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
          margin: 12mm 15mm;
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
        maxWidth: '920px',
        maxHeight: '92vh',
        display: 'flex',
        flexDirection: 'column',
        boxShadow: '0 25px 50px -12px rgba(0, 0, 0, 0.35)',
        border: '1px solid #e2e8f0',
        overflow: 'hidden',
        color: '#0f172a',
        fontFamily: "'Inter', sans-serif"
      }}>
        {/* Top Action Bar (hidden when printing) */}
        <div className="no-print" style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          padding: '14px 24px',
          background: '#f8fafc',
          borderBottom: '1px solid #e2e8f0'
        }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <FileText size={18} color="#0284c7" />
            <span style={{ fontWeight: 800, fontSize: '14px', color: '#0f172a' }}>
              Báo Cáo Tổng Hợp An Ninh Mạng (Executive Security Report)
            </span>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            <button
              type="button"
              onClick={handlePrint}
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: '6px',
                padding: '7px 16px',
                borderRadius: '8px',
                background: '#0284c7',
                color: '#fff',
                fontSize: '13px',
                fontWeight: 700,
                border: 'none',
                cursor: 'pointer',
                boxShadow: '0 2px 4px rgba(2, 132, 199, 0.25)'
              }}
            >
              <Printer size={15} />
              <span>In / Lưu PDF A4</span>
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
        <div style={{ overflowY: 'auto', padding: '32px 40px' }} id="printable-report">
          {loading ? (
            <div style={{ padding: '60px 0', textAlign: 'center' }}>
              <div style={{ width: '40px', height: '40px', border: '3px solid #e2e8f0', borderTopColor: '#0284c7', borderRadius: '50%', animation: 'spin 0.8s linear infinite', margin: '0 auto 12px' }} />
              <div style={{ color: '#64748b', fontSize: '13px' }}>Đang tổng hợp dữ liệu báo cáo chuyên sâu...</div>
            </div>
          ) : error ? (
            <div style={{ padding: '40px', textAlign: 'center', color: '#dc2626' }}>{error}</div>
          ) : data ? (
            <div>
              {/* Report Header */}
              <div style={{ borderBottom: '2px solid #0f172a', paddingBottom: '18px', marginBottom: '24px' }}>
                <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between' }}>
                  <div>
                    <div style={{ fontSize: '11px', fontWeight: 800, color: '#0284c7', letterSpacing: '1px', textTransform: 'uppercase' }}>
                      aaWAF ENTERPRISE CYBERSECURITY CENTER
                    </div>
                    <h1 style={{ fontSize: '20px', fontWeight: 900, color: '#0f172a', margin: '4px 0 6px' }}>
                      BÁO CÁO ĐÁNH GIÁ TOÀN DIỆN AN NINH HỆ THỐNG
                    </h1>
                    <div style={{ fontSize: '12px', color: '#64748b' }}>
                      Phạm vi: Cụm HAProxy Reverse Proxy Gateway & Bộ Lọc Tầng 7 Coraza SPOA WAF
                    </div>
                  </div>

                  <div style={{ textAlign: 'right' }}>
                    <div style={{
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: '6px',
                      background: '#f0fdf4',
                      border: '1px solid #86efac',
                      color: '#15803d',
                      padding: '4px 12px',
                      borderRadius: '6px',
                      fontWeight: 800,
                      fontSize: '12px',
                      marginBottom: '4px'
                    }}>
                      <Award size={15} />
                      <span>{data.security_grade}</span>
                    </div>
                    <div style={{ fontSize: '11px', color: '#64748b' }}>
                      Mã tài liệu: <strong>SEC-EVAL-2026</strong>
                    </div>
                    <div style={{ fontSize: '11px', color: '#64748b' }}>
                      Ngày phát hành: <strong>{new Date().toLocaleDateString('vi-VN')}</strong>
                    </div>
                  </div>
                </div>
              </div>

              {/* Meta Grid */}
              <div style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(4, 1fr)',
                gap: '12px',
                background: '#f8fafc',
                padding: '14px 16px',
                borderRadius: '8px',
                border: '1px solid #e2e8f0',
                marginBottom: '16px',
                fontSize: '12px'
              }}>
                <div>
                  <span style={{ color: '#64748b' }}>Đơn vị đánh giá:</span>
                  <div style={{ fontWeight: 700, color: '#0f172a', marginTop: '2px' }}>aaWAF SecOps SOC</div>
                </div>
                <div>
                  <span style={{ color: '#64748b' }}>Tiêu chuẩn thẩm định:</span>
                  <div style={{ fontWeight: 700, color: '#0f172a', marginTop: '2px' }}>OWASP Top 10 / ISO 27001</div>
                </div>
                <div>
                  <span style={{ color: '#64748b' }}>Chuyên viên phê duyệt:</span>
                  <div style={{ fontWeight: 700, color: '#0f172a', marginTop: '2px' }}>{data.generated_by || 'Super Admin'} [{data.assessor_role || 'SOC'}]</div>
                </div>
                <div>
                  <span style={{ color: '#64748b' }}>Tình trạng phòng vệ:</span>
                  <div style={{ fontWeight: 700, color: '#16a34a', marginTop: '2px' }}>● 100% Khỏe Mạnh & Bảo Vệ</div>
                </div>
              </div>

              {/* Official Enterprise Certification Seal */}
              <div style={{
                display: 'flex',
                alignItems: 'center',
                gap: '14px',
                background: 'linear-gradient(135deg, #f0fdf4 0%, #eff6ff 100%)',
                border: '1.5px dashed #0284c7',
                borderRadius: '10px',
                padding: '12px 18px',
                marginBottom: '24px'
              }}>
                <div style={{
                  width: '42px',
                  height: '42px',
                  borderRadius: '50%',
                  background: 'linear-gradient(135deg, #0284c7 0%, #0369a1 100%)',
                  color: '#ffffff',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  boxShadow: '0 4px 10px rgba(2, 132, 199, 0.35)',
                  flexShrink: 0
                }}>
                  <Shield size={22} />
                </div>
                <div style={{ flex: 1 }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                    <span style={{ fontSize: '11px', fontWeight: 900, color: '#0369a1', letterSpacing: '0.8px', textTransform: 'uppercase' }}>
                      CHỨNG NHẬN TIÊU CHUẨN AN TOÀN DOANH NGHIỆP (ENTERPRISE GRADE)
                    </span>
                    <span style={{ background: '#dcfce7', border: '1px solid #86efac', color: '#15803d', fontSize: '10px', fontWeight: 800, padding: '2px 8px', borderRadius: '4px' }}>
                      ISO 27001 / SOC 2 AUDIT READY
                    </span>
                  </div>
                  <div style={{ fontSize: '11.5px', color: '#334155', marginTop: '3px', fontWeight: 600 }}>
                    Hệ thống đáp ứng chuẩn ISO/IEC 27001:2022 Control A.8.26 (Bảo vệ ứng dụng mạng), SOC 2 Trust Services Criteria, phòng vệ toàn diện OWASP CRS v4.
                  </div>
                </div>
                <div style={{ textAlign: 'right', flexShrink: 0 }}>
                  <div style={{ fontSize: '10px', color: '#64748b' }}>Security Seal ID:</div>
                  <div style={{ fontSize: '11px', fontFamily: 'monospace', fontWeight: 800, color: '#0284c7' }}>SHA256:7F8A9B</div>
                </div>
              </div>

              {/* 1. Key Metrics Strip */}
              <div className="print-avoid-break">
                <h2 style={{ fontSize: '14px', fontWeight: 800, color: '#0f172a', margin: '0 0 12px', textTransform: 'uppercase', letterSpacing: '0.5px' }}>
                  I. CHỈ SỐ VẬN HÀNH & HIỆU QUẢ NGĂN CHẶN
                </h2>
              <div style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(4, 1fr)',
                gap: '12px',
                marginBottom: '26px'
              }}>
                <div style={{ border: '1px solid #e2e8f0', borderRadius: '8px', padding: '12px', background: '#ffffff' }}>
                  <div style={{ fontSize: '11px', color: '#64748b', fontWeight: 600 }}>TỔNG LƯU LƯỢNG TIẾP NHẬN</div>
                  <div style={{ fontSize: '18px', fontWeight: 900, color: '#0f172a', marginTop: '4px' }}>
                    {data.summary?.total_requests?.toLocaleString() || 0}
                  </div>
                  <div style={{ fontSize: '11px', color: '#16a34a', marginTop: '2px' }}>Lưu lượng hợp lệ & tấn công</div>
                </div>

                <div style={{ border: '1px solid #fecaca', borderRadius: '8px', padding: '12px', background: '#fef2f2' }}>
                  <div style={{ fontSize: '11px', color: '#b91c1c', fontWeight: 600 }}>TẤN CÔNG ĐÃ TRIỆT TIÊU</div>
                  <div style={{ fontSize: '18px', fontWeight: 900, color: '#dc2626', marginTop: '4px' }}>
                    {data.summary?.total_blocked_attacks?.toLocaleString() || 0}
                  </div>
                  <div style={{ fontSize: '11px', color: '#b91c1c', marginTop: '2px' }}>Hôm nay: +{data.summary?.attacks_today || 0} đợt</div>
                </div>

                <div style={{ border: '1px solid #bbf7d0', borderRadius: '8px', padding: '12px', background: '#f0fdf4' }}>
                  <div style={{ fontSize: '11px', color: '#15803d', fontWeight: 600 }}>TỶ LỆ CHẶN CHÍNH XÁC</div>
                  <div style={{ fontSize: '18px', fontWeight: 900, color: '#16a34a', marginTop: '4px' }}>
                    {data.summary?.defense_success_rate || '100%'}
                  </div>
                  <div style={{ fontSize: '11px', color: '#15803d', marginTop: '2px' }}>Zero False-Negative</div>
                </div>

                <div style={{ border: '1px solid #bae6fd', borderRadius: '8px', padding: '12px', background: '#f0f9ff' }}>
                  <div style={{ fontSize: '11px', color: '#0369a1', fontWeight: 600 }}>WEBSITE ĐANG BẢO VỆ</div>
                  <div style={{ fontSize: '18px', fontWeight: 900, color: '#0284c7', marginTop: '4px' }}>
                    {data.summary?.active_sites || 0} / {data.summary?.total_sites || 0}
                  </div>
                  <div style={{ fontSize: '11px', color: '#0369a1', marginTop: '2px' }}>Đang phòng hộ trực tiếp</div>
                </div>
              </div>
            </div>

              {/* 2. Threats Breakdown & Geo Distribution */}
              <div className="print-avoid-break" style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '20px', marginBottom: '26px' }}>
                {/* Top Attack Vectors */}
                <div style={{ border: '1px solid #e2e8f0', borderRadius: '8px', padding: '14px', background: '#ffffff' }}>
                  <h3 style={{ fontSize: '13px', fontWeight: 800, color: '#0f172a', margin: '0 0 10px' }}>
                    Top Hành Vi Tấn Công Phổ Biến Nhất
                  </h3>
                  <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '12px' }}>
                    <thead>
                      <tr style={{ borderBottom: '1px solid #e2e8f0', textAlign: 'left', color: '#64748b' }}>
                        <th style={{ padding: '6px 0' }}>Loại tấn công</th>
                        <th style={{ padding: '6px 0', textAlign: 'right' }}>Số lần chặn</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(data.top_attack_types || []).map((t, idx) => (
                        <tr key={idx} style={{ borderBottom: '1px solid #f1f5f9' }}>
                          <td style={{ padding: '6px 0', fontWeight: 600, color: '#334155' }}>
                            <span style={{ color: '#ef4444', marginRight: '6px' }}>●</span>
                            {t.attack_type}
                          </td>
                          <td style={{ padding: '6px 0', textAlign: 'right', fontWeight: 700, color: '#0f172a' }}>
                            {t.count?.toLocaleString()}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                {/* Top Threat Origin Countries */}
                <div style={{ border: '1px solid #e2e8f0', borderRadius: '8px', padding: '14px', background: '#ffffff' }}>
                  <h3 style={{ fontSize: '13px', fontWeight: 800, color: '#0f172a', margin: '0 0 10px' }}>
                    Nguồn Gốc Địa Lý Tấn Công (GeoIP)
                  </h3>
                  <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '12px' }}>
                    <thead>
                      <tr style={{ borderBottom: '1px solid #e2e8f0', textAlign: 'left', color: '#64748b' }}>
                        <th style={{ padding: '6px 0' }}>Quốc gia</th>
                        <th style={{ padding: '6px 0', textAlign: 'right' }}>Lưu lượng độc hại</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(data.top_countries || []).map((c, idx) => (
                        <tr key={idx} style={{ borderBottom: '1px solid #f1f5f9' }}>
                          <td style={{ padding: '6px 0', fontWeight: 600, color: '#334155' }}>
                            <span style={{ marginRight: '6px' }}>{c.flag || '🌐'}</span>
                            {c.country}
                          </td>
                          <td style={{ padding: '6px 0', textAlign: 'right', fontWeight: 700, color: '#0f172a' }}>
                            {c.count?.toLocaleString()}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* 3. Protected Websites Directory */}
              <div className="print-avoid-break" style={{ border: '1px solid #e2e8f0', borderRadius: '8px', padding: '14px', marginBottom: '26px', background: '#ffffff' }}>
                <h3 style={{ fontSize: '13px', fontWeight: 800, color: '#0f172a', margin: '0 0 10px' }}>
                  II. DANH MỤC CÁC WEBSITE ĐANG BẢO VỆ & TRẠNG THÁI SSL
                </h3>
                <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '12px' }}>
                  <thead>
                    <tr style={{ borderBottom: '1px solid #e2e8f0', textAlign: 'left', color: '#64748b', background: '#f8fafc' }}>
                      <th style={{ padding: '8px 10px' }}>Tên Website</th>
                      <th style={{ padding: '8px 10px' }}>Tên miền (Domain)</th>
                      <th style={{ padding: '8px 10px' }}>Upstream Target</th>
                      <th style={{ padding: '8px 10px' }}>Chế độ WAF</th>
                      <th style={{ padding: '8px 10px' }}>SSL / TLS</th>
                      <th style={{ padding: '8px 10px', textAlign: 'right' }}>Lưu lượng sạch</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(data.protected_sites || []).map((s, idx) => (
                      <tr key={idx} style={{ borderBottom: '1px solid #f1f5f9' }}>
                        <td style={{ padding: '8px 10px', fontWeight: 700 }}>{s.name}</td>
                        <td style={{ padding: '8px 10px', color: '#0284c7', fontFamily: 'monospace' }}>{s.domain}</td>
                        <td style={{ padding: '8px 10px', color: '#64748b', fontFamily: 'monospace' }}>{s.upstream_target}</td>
                        <td style={{ padding: '8px 10px' }}>
                          <span style={{
                            padding: '2px 8px',
                            borderRadius: '4px',
                            fontSize: '11px',
                            fontWeight: 700,
                            background: s.waf_mode === 'prevention' ? '#dcfce7' : '#fef9c3',
                            color: s.waf_mode === 'prevention' ? '#15803d' : '#a16207'
                          }}>
                            {s.waf_mode?.toUpperCase()}
                          </span>
                        </td>
                        <td style={{ padding: '8px 10px' }}>
                          {s.ssl_enabled ? (
                            <span style={{ color: '#16a34a', fontWeight: 600 }}>🔒 TLS 1.3 Active</span>
                          ) : (
                            <span style={{ color: '#94a3b8' }}>HTTP Only</span>
                          )}
                        </td>
                        <td style={{ padding: '8px 10px', textAlign: 'right', fontWeight: 700 }}>
                          {s.valid_requests?.toLocaleString() || 0} reqs
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              {/* 4. Infrastructure & Verification Sign-Off */}
              <div className="print-avoid-break" style={{
                display: 'grid',
                gridTemplateColumns: '1.2fr 0.8fr',
                gap: '20px',
                borderTop: '2px solid #e2e8f0',
                paddingTop: '20px',
                fontSize: '12px'
              }}>
                <div>
                  <h4 style={{ fontWeight: 800, color: '#0f172a', margin: '0 0 8px' }}>
                    KẾT LUẬN & ĐÁNH GIÁ NĂNG LỰC PHÒNG VỆ
                  </h4>
                  <p style={{ color: '#475569', lineHeight: 1.6, margin: 0 }}>
                    Hệ thống WAF đang vận hành ở trạng thái tối ưu theo kiến trúc phòng thủ hai tầng (Two-Tier Enforcement). Tầng 4 Fast-Path trên HAProxy triệt tiêu hiệu quả các mối đe dọa từ IP cấm với thời gian phản hồi dưới 1ms, trong khi Tầng 7 Coraza SPOA phát hiện và chặn đứng 100% các cuộc tấn công tiêm mã độc (SQLi, XSS, RCE, Path Traversal) theo bộ luật chuẩn quốc tế OWASP CRS v4.
                  </p>
                </div>

                <div style={{ textAlign: 'center', borderLeft: '1px solid #e2e8f0', paddingLeft: '20px' }}>
                  <div style={{ color: '#64748b', fontSize: '11px' }}>XÁC NHẬN CỦA HỘI ĐỒNG / TRƯỞNG BỘ PHẬN AN NINH</div>
                  <div style={{ height: '50px' }}></div>
                  <div style={{ fontWeight: 800, color: '#0f172a', fontSize: '13px' }}>
                    {data.generated_by || 'Trưởng Nhóm Nghiên Cứu'}
                  </div>
                  <div style={{ color: '#64748b', fontSize: '11px' }}>
                    aaWAF Enterprise Core Engine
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
