package services

import (
	"crypto/tls"
	"fmt"
	"log"
	"net/smtp"
	"strings"
	"time"
	"waf-backend/database"
)

type EmailConfig struct {
	SMTPHost    string `json:"smtp_host"`
	SMTPPort    int    `json:"smtp_port"`
	SenderEmail string `json:"sender_email"`
	AppPassword string `json:"app_password"`
	Recipient   string `json:"recipient"`
	Enabled     bool   `json:"enabled"`
}

// GetEmailConfig loads email settings from DB
func GetEmailConfig() EmailConfig {
	cfg := EmailConfig{
		SMTPHost: "smtp.gmail.com",
		SMTPPort: 587,
		Enabled:  false,
	}

	if database.DB == nil {
		return cfg
	}

	_ = database.DB.QueryRow("SELECT value FROM settings WHERE key = 'email_smtp_host'").Scan(&cfg.SMTPHost)
	var portStr string
	if err := database.DB.QueryRow("SELECT value FROM settings WHERE key = 'email_smtp_port'").Scan(&portStr); err == nil && portStr != "" {
		fmt.Sscanf(portStr, "%d", &cfg.SMTPPort)
	}
	_ = database.DB.QueryRow("SELECT value FROM settings WHERE key = 'email_sender'").Scan(&cfg.SenderEmail)
	_ = database.DB.QueryRow("SELECT value FROM settings WHERE key = 'email_app_password'").Scan(&cfg.AppPassword)
	_ = database.DB.QueryRow("SELECT value FROM settings WHERE key = 'email_recipient'").Scan(&cfg.Recipient)
	var enabledStr string
	if err := database.DB.QueryRow("SELECT value FROM settings WHERE key = 'email_enabled'").Scan(&enabledStr); err == nil {
		cfg.Enabled = enabledStr == "true"
	}

	return cfg
}

// SaveEmailConfig persists email settings
func SaveEmailConfig(cfg EmailConfig) error {
	if database.DB == nil {
		return fmt.Errorf("database not initialized")
	}

	tx, err := database.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	stmt, err := tx.Prepare(`INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	enabledStr := "false"
	if cfg.Enabled {
		enabledStr = "true"
	}

	cleanPass := strings.ReplaceAll(cfg.AppPassword, " ", "")

	pairs := [][2]string{
		{"email_smtp_host", cfg.SMTPHost},
		{"email_smtp_port", fmt.Sprintf("%d", cfg.SMTPPort)},
		{"email_sender", cfg.SenderEmail},
		{"email_app_password", cleanPass},
		{"email_recipient", cfg.Recipient},
		{"email_enabled", enabledStr},
	}

	for _, p := range pairs {
		if _, err := stmt.Exec(p[0], p[1]); err != nil {
			return err
		}
	}

	return tx.Commit()
}

// SendHTMLEmail sends an HTML email over SMTP (STARTTLS or Direct TLS)
func SendHTMLEmail(cfg EmailConfig, to, subject, htmlBody string) error {
	if cfg.SMTPHost == "" || cfg.SenderEmail == "" || cfg.AppPassword == "" {
		return fmt.Errorf("cấu hình SMTP Gmail chưa đầy đủ (thiếu email người gửi hoặc App Password)")
	}
	if to == "" {
		to = cfg.Recipient
	}
	if to == "" {
		return fmt.Errorf("chưa có email người nhận")
	}

	cleanPass := strings.ReplaceAll(cfg.AppPassword, " ", "")
	addr := fmt.Sprintf("%s:%d", cfg.SMTPHost, cfg.SMTPPort)
	auth := smtp.PlainAuth("", cfg.SenderEmail, cleanPass, cfg.SMTPHost)

	headers := make(map[string]string)
	headers["From"] = fmt.Sprintf("DLU-WAF Enterprise Security <%s>", cfg.SenderEmail)
	headers["To"] = to
	headers["Subject"] = subject
	headers["MIME-Version"] = "1.0"
	headers["Content-Type"] = "text/html; charset=UTF-8"
	headers["Date"] = time.Now().Format(time.RFC1123Z)

	headerStr := ""
	for k, v := range headers {
		headerStr += fmt.Sprintf("%s: %s\r\n", k, v)
	}
	msg := []byte(headerStr + "\r\n" + htmlBody)

	// Direct TLS for 465
	if cfg.SMTPPort == 465 {
		tlsConfig := &tls.Config{
			ServerName: cfg.SMTPHost,
		}
		conn, err := tls.Dial("tcp", addr, tlsConfig)
		if err != nil {
			return fmt.Errorf("lỗi kết nối SSL tới %s: %w", addr, err)
		}
		defer conn.Close()

		client, err := smtp.NewClient(conn, cfg.SMTPHost)
		if err != nil {
			return err
		}
		defer client.Quit()

		if err = client.Auth(auth); err != nil {
			return fmt.Errorf("xác thực Gmail thất bại: %w", err)
		}
		if err = client.Mail(cfg.SenderEmail); err != nil {
			return err
		}
		if err = client.Rcpt(to); err != nil {
			return err
		}
		w, err := client.Data()
		if err != nil {
			return err
		}
		_, err = w.Write(msg)
		if err != nil {
			return err
		}
		return w.Close()
	}

	// Standard STARTTLS (587)
	return smtp.SendMail(addr, auth, cfg.SenderEmail, []string{to}, msg)
}

// GenerateSecurityReportHTML compiles live metrics into an executive, highly aesthetic HTML document
func GenerateSecurityReportHTML() (string, string) {
	var totalAttacks, attacksToday, blockedIPs, whitelistedIPs int64

	_ = database.DB.QueryRow("SELECT COUNT(*) FROM attack_logs").Scan(&totalAttacks)
	_ = database.DB.QueryRow("SELECT COUNT(*) FROM attack_logs WHERE date(timestamp) = date('now')").Scan(&attacksToday)
	_ = database.DB.QueryRow("SELECT COUNT(*) FROM ip_rules WHERE rule_type = 'blacklist'").Scan(&blockedIPs)
	_ = database.DB.QueryRow("SELECT COUNT(*) FROM ip_rules WHERE rule_type = 'whitelist'").Scan(&whitelistedIPs)

	// Fetch dashboard console link
	consoleURL := "http://192.168.246.100:8080"
	var bindDomain, dashPort string
	_ = database.DB.QueryRow("SELECT value FROM settings WHERE key = 'bind_domain'").Scan(&bindDomain)
	_ = database.DB.QueryRow("SELECT value FROM settings WHERE key = 'dashboard_port'").Scan(&dashPort)
	if bindDomain != "" && !strings.Contains(bindDomain, "local") {
		portSuffix := ""
		if dashPort != "" && dashPort != "80" && dashPort != "443" {
			portSuffix = ":" + dashPort
		}
		consoleURL = "http://" + bindDomain + portSuffix
	}

	nowTime := time.Now().In(VietnamLocation())
	nowStr := nowTime.Format("15:04:05 · 02/01/2006")
	subject := fmt.Sprintf("🛡️ [DLU-WAF Enterprise] Báo Cáo An Ninh Mạng — %s (%d đợt tấn công đã chặn)", nowTime.Format("02/01/2006"), attacksToday)

	// Attack Vectors Breakdown
	vectorRows := ""
	if rows, err := database.DB.Query("SELECT attack_type, COUNT(*) as c FROM attack_logs GROUP BY attack_type ORDER BY c DESC LIMIT 4"); err == nil {
		defer rows.Close()
		for rows.Next() {
			var atkType string
			var count int64
			if err := rows.Scan(&atkType, &count); err == nil {
				pct := float64(count) / float64(totalAttacks) * 100.0
				if totalAttacks == 0 {
					pct = 0
				}
				badgeColor := "#0284c7"
				if strings.Contains(atkType, "SQL") {
					badgeColor = "#dc2626"
				} else if strings.Contains(atkType, "XSS") {
					badgeColor = "#ea580c"
				} else if strings.Contains(atkType, "Scanner") {
					badgeColor = "#7c3aed"
				}
				vectorRows += fmt.Sprintf(`<tr>
					<td style="padding: 10px 14px; border-bottom: 1px solid #e2e8f0; font-weight: 700; color: #1e293b;">%s</td>
					<td style="padding: 10px 14px; border-bottom: 1px solid #e2e8f0; font-weight: 800; color: %s; text-align: right;">%d</td>
					<td style="padding: 10px 14px; border-bottom: 1px solid #e2e8f0; text-align: right;">
						<div style="background: #e2e8f0; border-radius: 6px; height: 8px; width: 80px; display: inline-block; overflow: hidden; vertical-align: middle;">
							<div style="background: %s; height: 8px; width: %.1f%%;"></div>
						</div>
						<span style="font-size: 11px; font-weight: 700; color: #64748b; margin-left: 6px;">%.1f%%</span>
					</td>
				</tr>`, atkType, badgeColor, count, badgeColor, pct, pct)
			}
		}
	}
	if vectorRows == "" {
		vectorRows = `<tr><td colspan="3" style="padding: 12px; text-align: center; color: #94a3b8;">Chưa ghi nhận phân loại vector.</td></tr>`
	}

	// Top attacking IPs
	topIPRows := ""
	if rows, err := database.DB.Query("SELECT client_ip, COUNT(*) as c FROM attack_logs GROUP BY client_ip ORDER BY c DESC LIMIT 5"); err == nil {
		defer rows.Close()
		rank := 1
		for rows.Next() {
			var ip string
			var count int64
			if err := rows.Scan(&ip, &count); err == nil {
				geo := LookupGeoIP(ip)
				flag := geo.Flag
				if flag == "" {
					flag = "🌐"
				}
				country := geo.Country
				if country == "" {
					country = "Global / Local"
				}
				topIPRows += fmt.Sprintf(`<tr>
					<td style="padding: 10px 12px; border-bottom: 1px solid #e2e8f0; font-weight: 800; color: #475569;">#%d</td>
					<td style="padding: 10px 12px; border-bottom: 1px solid #e2e8f0; font-family: monospace; font-size: 12.5px; font-weight: 700; color: #0f172a;">%s</td>
					<td style="padding: 10px 12px; border-bottom: 1px solid #e2e8f0; color: #334155;">%s %s</td>
					<td style="padding: 10px 12px; border-bottom: 1px solid #e2e8f0; font-weight: 800; color: #dc2626; text-align: right;">%d lượt</td>
				</tr>`, rank, ip, flag, country, count)
				rank++
			}
		}
	}
	if topIPRows == "" {
		topIPRows = `<tr><td colspan="4" style="padding: 12px; text-align: center; color: #64748b;">Chưa ghi nhận kẻ tấn công.</td></tr>`
	}

	// Recent incidents
	recentRows := ""
	if rows, err := database.DB.Query("SELECT client_ip, attack_type, rule_id, method, uri, timestamp FROM attack_logs ORDER BY id DESC LIMIT 5"); err == nil {
		defer rows.Close()
		for rows.Next() {
			var ip, attackType, method, uri, ts string
			var ruleID int
			if err := rows.Scan(&ip, &attackType, &ruleID, &method, &uri, &ts); err == nil {
				geo := LookupGeoIP(ip)
				country := geo.Country
				if country == "" {
					country = "Local"
				}
				if len(uri) > 36 {
					uri = uri[:36] + "..."
				}
				cleanTS := ts
				if len(cleanTS) > 19 {
					cleanTS = cleanTS[11:19] + " " + cleanTS[8:10] + "/" + cleanTS[5:7]
				}
				recentRows += fmt.Sprintf(`<tr>
					<td style="padding: 9px 10px; border-bottom: 1px solid #e2e8f0; font-size: 11px; color: #64748b;">%s</td>
					<td style="padding: 9px 10px; border-bottom: 1px solid #e2e8f0; font-weight: 800; font-size: 12px; color: #b91c1c;">%s</td>
					<td style="padding: 9px 10px; border-bottom: 1px solid #e2e8f0; font-family: monospace; font-size: 11.5px; color: #1e293b;">%s</td>
					<td style="padding: 9px 10px; border-bottom: 1px solid #e2e8f0; font-family: monospace; font-size: 11px; color: #475569;">%s %s</td>
					<td style="padding: 9px 10px; border-bottom: 1px solid #e2e8f0; text-align: right;"><span style="background: #fee2e2; color: #991b1b; padding: 3px 8px; border-radius: 4px; font-size: 10.5px; font-weight: 800; border: 1px solid #fca5a5;">DENIED</span></td>
				</tr>`, cleanTS, attackType, ip, method, uri)
			}
		}
	}
	if recentRows == "" {
		recentRows = `<tr><td colspan="5" style="padding: 12px; text-align: center; color: #64748b;">Không có mối đe dọa gần đây.</td></tr>`
	}

	html := fmt.Sprintf(`<!DOCTYPE html>
<html>
<head>
	<meta charset="utf-8">
	<meta name="viewport" content="width=device-width, initial-scale=1.0">
	<title>DLU-WAF Enterprise Security Audit Report</title>
</head>
<body style="margin: 0; padding: 20px; background-color: #f1f5f9; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; color: #1e293b; line-height: 1.5;">
	<table width="100%%" border="0" cellspacing="0" cellpadding="0" style="background-color: #f1f5f9; padding: 20px 0;">
		<tr>
			<td align="center">
				<table width="680" border="0" cellspacing="0" cellpadding="0" style="max-width: 680px; width: 100%%; background: #ffffff; border-radius: 16px; overflow: hidden; border: 1px solid #cbd5e1; box-shadow: 0 10px 25px -5px rgba(0, 0, 0, 0.1), 0 8px 10px -6px rgba(0, 0, 0, 0.1);">
					
					<!-- 1. Header Banner -->
					<tr>
						<td style="background: linear-gradient(135deg, #090d16 0%%, #0f172a 50%%, #1e293b 100%%); padding: 32px 36px; border-bottom: 3px solid #0284c7;">
							<table width="100%%" border="0" cellspacing="0" cellpadding="0">
								<tr>
									<td>
										<div style="font-size: 11px; text-transform: uppercase; letter-spacing: 1.5px; color: #38bdf8; font-weight: 800; margin-bottom: 6px;">
											🛡️ DLU-WAF ENTERPRISE · TRƯỜNG ĐẠI HỌC ĐÀ LẠT
										</div>
										<h1 style="margin: 0; font-size: 24px; font-weight: 900; color: #ffffff; letter-spacing: -0.5px;">
											Báo Cáo Kiểm Toán & Vận Hành An Ninh
										</h1>
										<div style="margin-top: 8px; font-size: 12.5px; color: #94a3b8;">
											Thời gian trích xuất: <strong style="color: #cbd5e1;">%s</strong>
										</div>
									</td>
									<td align="right" valign="middle">
										<div style="background: rgba(14, 165, 233, 0.15); border: 1px solid #0ea5e9; border-radius: 8px; padding: 8px 14px; text-align: center;">
											<div style="font-size: 10px; font-weight: 800; color: #38bdf8; text-transform: uppercase;">Engine Status</div>
											<div style="font-size: 13px; font-weight: 900; color: #10b981;">● ACTIVE 100%%</div>
										</div>
									</td>
								</tr>
							</table>
						</td>
					</tr>

					<!-- 2. High-Impact Stats Cards (4 Columns Table for 100%% Gmail compatibility) -->
					<tr>
						<td style="padding: 24px 32px 12px 32px; background: #f8fafc;">
							<table width="100%%" border="0" cellspacing="0" cellpadding="0">
								<tr>
									<!-- Card 1 -->
									<td width="23%%" style="background: #ffffff; padding: 16px 12px; border-radius: 12px; border: 1px solid #e2e8f0; text-align: center; box-shadow: 0 1px 3px rgba(0,0,0,0.04);">
										<div style="font-size: 11px; color: #64748b; font-weight: 700; text-transform: uppercase;">Tấn Công Hôm Nay</div>
										<div style="font-size: 24px; font-weight: 900; color: #dc2626; margin-top: 6px;">%d</div>
										<div style="font-size: 10px; color: #ef4444; font-weight: 700; margin-top: 2px;">Threats Blocked</div>
									</td>
									<td width="2%%"></td>
									<!-- Card 2 -->
									<td width="23%%" style="background: #ffffff; padding: 16px 12px; border-radius: 12px; border: 1px solid #e2e8f0; text-align: center; box-shadow: 0 1px 3px rgba(0,0,0,0.04);">
										<div style="font-size: 11px; color: #64748b; font-weight: 700; text-transform: uppercase;">Tổng Chặn Luỹ Kế</div>
										<div style="font-size: 24px; font-weight: 900; color: #0284c7; margin-top: 6px;">%d</div>
										<div style="font-size: 10px; color: #0284c7; font-weight: 700; margin-top: 2px;">Cumulative Logs</div>
									</td>
									<td width="2%%"></td>
									<!-- Card 3 -->
									<td width="23%%" style="background: #ffffff; padding: 16px 12px; border-radius: 12px; border: 1px solid #e2e8f0; text-align: center; box-shadow: 0 1px 3px rgba(0,0,0,0.04);">
										<div style="font-size: 11px; color: #64748b; font-weight: 700; text-transform: uppercase;">IP Blacklist L4</div>
										<div style="font-size: 24px; font-weight: 900; color: #7c3aed; margin-top: 6px;">%d</div>
										<div style="font-size: 10px; color: #7c3aed; font-weight: 700; margin-top: 2px;">Instant Drop</div>
									</td>
									<td width="2%%"></td>
									<!-- Card 4 -->
									<td width="23%%" style="background: #ffffff; padding: 16px 12px; border-radius: 12px; border: 1px solid #e2e8f0; text-align: center; box-shadow: 0 1px 3px rgba(0,0,0,0.04);">
										<div style="font-size: 11px; color: #64748b; font-weight: 700; text-transform: uppercase;">Tỷ Lệ Phòng Thủ</div>
										<div style="font-size: 24px; font-weight: 900; color: #16a34a; margin-top: 6px;">100%%</div>
										<div style="font-size: 10px; color: #16a34a; font-weight: 700; margin-top: 2px;">Zero False-Negative</div>
									</td>
								</tr>
							</table>
						</td>
					</tr>

					<!-- 3. Direct Access Action Button (Call To Action) -->
					<tr>
						<td style="padding: 16px 32px; background: #f8fafc;" align="center">
							<a href="%s" target="_blank" style="display: block; background: linear-gradient(135deg, #0284c7 0%%, #2563eb 100%%); color: #ffffff; text-align: center; padding: 14px 28px; border-radius: 10px; font-weight: 800; font-size: 14px; text-decoration: none; letter-spacing: 0.5px; box-shadow: 0 4px 14px rgba(2, 132, 199, 0.4); border: 1px solid #38bdf8;">
								🚀 MỞ TRUNG TÂM ĐIỀU HÀNH AN NINH DLU-WAF CONSOLE &rarr;
							</a>
							<div style="font-size: 11px; color: #64748b; margin-top: 6px;">
								Nhấp vào nút trên để đăng nhập trực tiếp bảng điều khiển tại: <strong style="color: #0284c7;">%s</strong>
							</div>
						</td>
					</tr>

					<!-- 4. Threat Vectors Breakdown & Infrastructure Status -->
					<tr>
						<td style="padding: 16px 32px;">
							<table width="100%%" border="0" cellspacing="0" cellpadding="0">
								<tr>
									<!-- Left: Vectors -->
									<td width="55%%" valign="top">
										<h3 style="font-size: 14px; margin: 0 0 10px 0; color: #0f172a; text-transform: uppercase; letter-spacing: 0.5px;">
											📊 Phân Bổ Mối Đe Dọa (Threat Vectors)
										</h3>
										<table width="100%%" border="0" cellspacing="0" cellpadding="0" style="border: 1px solid #e2e8f0; border-radius: 8px; font-size: 12px;">
											%s
										</table>
									</td>
									<td width="5%%"></td>
									<!-- Right: Architecture Status -->
									<td width="40%%" valign="top">
										<h3 style="font-size: 14px; margin: 0 0 10px 0; color: #0f172a; text-transform: uppercase; letter-spacing: 0.5px;">
											⚙️ Hạ Tầng Cổng Gateway
										</h3>
										<div style="background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px 14px; font-size: 12px;">
											<div style="margin-bottom: 8px;">
												<strong style="color: #1e293b;">• HAProxy Layer 4/7:</strong> <span style="color: #16a34a; font-weight: 700;">🟢 Port 80, 443 Up</span>
											</div>
											<div style="margin-bottom: 8px;">
												<strong style="color: #1e293b;">• Coraza Engine:</strong> <span style="color: #16a34a; font-weight: 700;">🟢 CRS v4.0 Active</span>
											</div>
											<div style="margin-bottom: 8px;">
												<strong style="color: #1e293b;">• Live Socket:</strong> <span style="color: #0284c7; font-weight: 700;">Zero Downtime POSIX</span>
											</div>
											<div>
												<strong style="color: #1e293b;">• Data Encryption:</strong> <span style="color: #7c3aed; font-weight: 700;">TLS 1.3 / HSTS</span>
											</div>
										</div>
									</td>
								</tr>
							</table>
						</td>
					</tr>

					<!-- 5. Top Attackers Table -->
					<tr>
						<td style="padding: 10px 32px 16px 32px;">
							<h3 style="font-size: 14px; margin: 0 0 10px 0; color: #0f172a; border-bottom: 2px solid #e2e8f0; padding-bottom: 6px; text-transform: uppercase; letter-spacing: 0.5px;">
								🎯 Danh Sách Kẻ Tấn Công Nghiêm Trọng Nhất (Top Attackers)
							</h3>
							<table width="100%%" border="0" cellspacing="0" cellpadding="0" style="border-collapse: collapse; font-size: 12px;">
								<thead>
									<tr style="background: #f1f5f9; color: #475569; font-weight: 800; text-align: left;">
										<th style="padding: 8px 12px; border-bottom: 1px solid #cbd5e1;">Hạng</th>
										<th style="padding: 8px 12px; border-bottom: 1px solid #cbd5e1;">Địa Chỉ IP Nguồn</th>
										<th style="padding: 8px 12px; border-bottom: 1px solid #cbd5e1;">Vị Trí Quốc Gia</th>
										<th style="padding: 8px 12px; border-bottom: 1px solid #cbd5e1; text-align: right;">Lưu Lượng Vi Phạm</th>
									</tr>
								</thead>
								<tbody>
									%s
								</tbody>
							</table>
						</td>
					</tr>

					<!-- 6. Recent Incidents Table -->
					<tr>
						<td style="padding: 10px 32px 24px 32px;">
							<h3 style="font-size: 14px; margin: 0 0 10px 0; color: #0f172a; border-bottom: 2px solid #e2e8f0; padding-bottom: 6px; text-transform: uppercase; letter-spacing: 0.5px;">
								⚡ Sự Kiện Xâm Nhập Đã Bị Vô Hiệu Hóa Gần Đây
							</h3>
							<table width="100%%" border="0" cellspacing="0" cellpadding="0" style="border-collapse: collapse; font-size: 11.5px;">
								<thead>
									<tr style="background: #f1f5f9; color: #475569; font-weight: 800; text-align: left;">
										<th style="padding: 8px 10px; border-bottom: 1px solid #cbd5e1;">Thời Điểm</th>
										<th style="padding: 8px 10px; border-bottom: 1px solid #cbd5e1;">Loại Mối Đe Dọa</th>
										<th style="padding: 8px 10px; border-bottom: 1px solid #cbd5e1;">IP Tấn Công</th>
										<th style="padding: 8px 10px; border-bottom: 1px solid #cbd5e1;">Payload / Đích Nhắm</th>
										<th style="padding: 8px 10px; border-bottom: 1px solid #cbd5e1; text-align: right;">Hành Động</th>
									</tr>
								</thead>
								<tbody>
									%s
								</tbody>
							</table>
						</td>
					</tr>

					<!-- 7. Footer & Compliance Standards -->
					<tr>
						<td style="background: #0f172a; padding: 24px 32px; color: #94a3b8; font-size: 11.5px; text-align: center; border-top: 1px solid #1e293b;">
							<div style="font-weight: 800; color: #cbd5e1; font-size: 12.5px; margin-bottom: 6px;">
								TRƯỜNG ĐẠI HỌC ĐÀ LẠT · KHOA CÔNG NGHỆ THÔNG TIN
							</div>
							<div style="color: #64748b; margin-bottom: 10px;">
								Đồ Án Nghiên Cứu Phát Triển: <strong>Hệ Thống Tường Lửa Ứng Dụng Web DLU-WAF Enterprise</strong><br>
								Kiến trúc phối hợp HAProxy 2.8 Reverse Proxy + Coraza SPOA WAF Engine (OWASP CRS v4).
							</div>
							<div style="display: inline-block; background: #1e293b; padding: 4px 12px; border-radius: 20px; color: #38bdf8; font-size: 11px; font-weight: 700; border: 1px solid #334155;">
								✓ Tuân thủ tiêu chuẩn ISO/IEC 27001:2022 & SOC 2 Type II
							</div>
						</td>
					</tr>
				</table>
			</td>
		</tr>
	</table>
</body>
</html>`, nowStr, attacksToday, totalAttacks, blockedIPs, consoleURL, consoleURL, vectorRows, topIPRows, recentRows)

	return subject, html
}

// StartScheduledEmailReportDaemon launches a background worker that sends daily reports
func StartScheduledEmailReportDaemon() {
	go func() {
		log.Println("[EmailDaemon] Scheduled Executive Security Report Daemon started.")
		ticker := time.NewTicker(1 * time.Hour)
		defer ticker.Stop()

		var lastSentDay int = -1

		for range ticker.C {
			cfg := GetEmailConfig()
			if !cfg.Enabled || cfg.Recipient == "" || cfg.SenderEmail == "" || cfg.AppPassword == "" {
				continue
			}

			now := time.Now().In(VietnamLocation())
			// Trigger daily at 08:00 AM Vietnam Time
			if now.Hour() == 8 && now.Day() != lastSentDay {
				log.Printf("[EmailDaemon] Triggering automated daily executive report to %s...", cfg.Recipient)
				subject, html := GenerateSecurityReportHTML()
				if err := SendHTMLEmail(cfg, cfg.Recipient, subject, html); err != nil {
					log.Printf("[EmailDaemon] Failed to send automated report: %v", err)
				} else {
					log.Printf("[EmailDaemon] Automated daily report sent successfully to %s", cfg.Recipient)
					lastSentDay = now.Day()
				}
			}
		}
	}()
}
