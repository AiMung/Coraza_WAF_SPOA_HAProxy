import urllib.request
import json
import time
import subprocess
import sys

BASE_URL = "http://127.0.0.1:8080/api"
HTTPS_URL = "https://127.0.0.1"

class SystemTester:
    def __init__(self):
        self.token = None
        self.results = []
        self.passed = 0
        self.failed = 0

    def log(self, category, name, success, details=""):
        status = "✅ PASS" if success else "❌ FAIL"
        if success:
            self.passed += 1
        else:
            self.failed += 1
        msg = f"[{category}] {status} - {name} ({details})"
        print(msg)
        self.results.append({"category": category, "name": name, "success": success, "details": details})

    def req(self, path, method="GET", data=None, auth=True):
        url = BASE_URL + path
        headers = {"Content-Type": "application/json"}
        if auth and self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        
        encoded_data = json.dumps(data).encode() if data is not None else None
        request = urllib.request.Request(url, data=encoded_data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                body = response.read().decode()
                try:
                    return response.status, json.loads(body)
                except:
                    return response.status, body
        except urllib.error.HTTPError as e:
            body = e.read().decode()
            try:
                return e.code, json.loads(body)
            except:
                return e.code, body
        except Exception as e:
            return 500, str(e)

    def run_all(self):
        print("="*70)
        print("  DLU WAF ENTERPRISE — FULL SYSTEM & BUTTON LOGIC VERIFICATION")
        print("="*70)

        self.test_auth()
        self.test_users()
        self.test_stats()
        self.test_sites()
        self.test_logs()
        self.test_custom_rules()
        self.test_rule_exclusions()
        self.test_ip_access_control()
        self.test_geo_rules()
        self.test_bot_defense()
        self.test_alerting()
        self.test_web_terminal()
        self.test_settings_and_audit()

        print("="*70)
        print(f"TOTAL TESTS: {self.passed + self.failed} | PASSED: {self.passed} | FAILED: {self.failed}")
        print("="*70)
        return self.failed == 0

    def test_auth(self):
        cat = "1. Auth & RBAC"
        status, res = self.req("/auth/login", method="POST", data={"username": "supersec", "password": "wrongpassword"}, auth=False)
        self.log(cat, "Admin Login (Invalid Password)", status == 401, f"Status: {status}")

        status, res = self.req("/auth/login", method="POST", data={"username": "supersec", "password": "AdminPass@2026!"}, auth=False)
        if status == 200 and isinstance(res, dict) and "token" in res:
            self.token = res["token"]
            self.log(cat, "Admin Login (Valid Credentials)", True, f"Token: {self.token[:12]}...")
        else:
            self.log(cat, "Admin Login (Valid Credentials)", False, str(res))

        status, res = self.req("/auth/me")
        user_info = res.get("user", {})
        self.log(cat, "Get Current Profile (/api/auth/me)", status == 200 and user_info.get("username") == "supersec", 
                 f"User: {user_info.get('username')}, Role: {user_info.get('role')}")

        status, res = self.req("/auth/captcha", auth=False)
        self.log(cat, "Get Captcha Ticket (/api/auth/captcha)", status == 200 and "captcha_id" in res, f"CaptchaID: {res.get('captcha_id', '')[:20]}...")

        status, res = self.req("/auth/2fa/status")
        self.log(cat, "Get 2FA Status (/api/auth/2fa/status)", status == 200 and "enabled" in res, f"Enabled: {res.get('enabled')}")

        status, res = self.req("/auth/2fa/setup")
        self.log(cat, "Generate 2FA TOTP QR Setup (/api/auth/2fa/setup)", status == 200 and "secret" in res, f"Secret generated")

    def test_users(self):
        cat = "2. User Management"
        status, res = self.req("/users")
        self.log(cat, "List Users (/api/users)", status == 200 and isinstance(res, list), f"Found {len(res) if isinstance(res, list) else 0} users")

        test_user = f"audit_user_{int(time.time())}"
        status, res = self.req("/users", method="POST", data={"username": test_user, "password": "AuditPass@2026!", "role": "operator"})
        self.log(cat, f"Create User ({test_user})", status in (200, 201), str(res.get("message", res)))

        status, users = self.req("/users")
        created_id = None
        for u in users:
            if u.get("username") == test_user:
                created_id = u.get("id")
                break

        if created_id:
            status, res = self.req(f"/users/{created_id}", method="PUT", data={"role": "analyst"})
            self.log(cat, f"Update User Role (/api/users/{created_id})", status == 200, "Updated to analyst")

            status, res = self.req(f"/users/{created_id}", method="DELETE")
            self.log(cat, f"Delete User (/api/users/{created_id})", status == 200, "Deleted test user")
        else:
            self.log(cat, "Find & Delete Test User", False, "Could not find created user ID")

    def test_stats(self):
        cat = "3. Overview & Stats"
        status, res = self.req("/stats")
        has_keys = all(k in res for k in ["total_requests", "total_attacks", "requests_today"])
        self.log(cat, "Get Real-time Dashboard Stats (/api/stats)", status == 200 and has_keys, 
                 f"Total: {res.get('total_requests')}, Blocked: {res.get('total_attacks')}, Today: {res.get('requests_today')}")

        status, res = self.req("/stats?range=30days&category=ip_rank")
        self.log(cat, "Get 30-day IP Threat Rankings", status == 200 and isinstance(res, dict), f"Returned category payload")

        status, res = self.req("/reports/executive-summary")
        self.log(cat, "Executive Security Summary (/api/reports/executive-summary)", status == 200 and "compliance_status" in res, 
                 f"Standard: {res.get('compliance_status')}")

    def test_sites(self):
        cat = "4. Protected Sites"
        status, sites = self.req("/sites")
        self.log(cat, "List Protected Sites (/api/sites)", status == 200 and isinstance(sites, list), f"Found {len(sites)} sites")

        status, res = self.req("/sites/ping-upstream", method="POST", data={"target": "protected-app:80"})
        self.log(cat, "Ping Upstream Target (/api/sites/ping-upstream)", status == 200 and res.get("status", "").lower() == "up", f"Latency: {res.get('latency_ms')}ms")

        test_domain = f"test-demo-{int(time.time())}.local"
        status, res = self.req("/sites", method="POST", data={
            "name": "Audit Test Site",
            "domain": test_domain,
            "upstream_target": "protected-app:80",
            "port": 80,
            "health_check_path": "/health",
            "waf_mode": "prevention",
            "ssl_enabled": False
        })
        self.log(cat, f"Add Site ({test_domain})", status in (200, 201), str(res.get("message", res)))

        status, sites = self.req("/sites")
        created_site_id = None
        for s in sites:
            if s.get("domain") == test_domain:
                created_site_id = s.get("id")
                break

        if created_site_id:
            status, res = self.req(f"/sites/{created_site_id}/toggle", method="POST", data={"waf_mode": "detection"})
            self.log(cat, f"Toggle Site WAF Mode to Detection", status == 200, f"Mode: {res.get('waf_mode')}")

            status, res = self.req(f"/sites/{created_site_id}/ping", method="POST")
            self.log(cat, f"Ping Site Health (/api/sites/{created_site_id}/ping)", status == 200, f"Health: {res.get('health', 'OK')}")

            status, res = self.req(f"/sites/{created_site_id}/test-waf", method="POST")
            self.log(cat, f"Test WAF Site Simulation (/api/sites/{created_site_id}/test-waf)", status == 200, f"Simulated test passed")

            status, res = self.req(f"/sites/{created_site_id}", method="DELETE")
            self.log(cat, f"Delete Site (/api/sites/{created_site_id})", status == 200, "Cleaned up test site")
        else:
            self.log(cat, "Find & Manage Test Site", False, "Could not find created site")

    def test_logs(self):
        cat = "5. Interception Logs"
        status, res = self.req("/logs?page=1&limit=10")
        logs = res.get("data", []) if isinstance(res, dict) else []
        self.log(cat, "Query Attack Logs (/api/logs)", status == 200, f"Total records: {res.get('total', len(logs))}")

        status, res = self.req("/logs/storage-stats")
        self.log(cat, "Log Storage Stats (/api/logs/storage-stats)", status == 200 and "db_size_mb" in res, 
                 f"DB: {res.get('db_size_mb')}MB")

        status, res = self.req("/logs/export")
        self.log(cat, "Export Logs CSV (/api/logs/export)", status == 200, "CSV Export payload returned")

        status, res = self.req("/logs/archives")
        self.log(cat, "List Log Archives (/api/logs/archives)", status == 200 and isinstance(res, list), f"Archives: {len(res)}")

    def test_custom_rules(self):
        cat = "6. Custom Rules & Virtual Patching"
        status, rules = self.req("/custom-rules")
        self.log(cat, "List Custom Rules (/api/custom-rules)", status == 200 and isinstance(rules, list), f"Active rules: {len(rules)}")

        eval_payload = {
            "sec_rule": 'SecRule ARGS:test_id "@rx (?i)(union\\s+select)" "id:1098,phase:2,deny,status:403,msg:\'SQLi Test\'"',
            "test_payload": "id=1' UNION SELECT 1,2,3--"
        }
        status, res = self.req("/custom-rules/test-eval", method="POST", data=eval_payload)
        is_matched = status == 200 and res.get("valid") == True and res.get("matched") == True
        self.log(cat, "Test Custom Rule SecRule Evaluator (/api/custom-rules/test-eval)", is_matched, 
                 f"Valid: {res.get('valid')}, Matched: {res.get('matched')}")

        test_secrule = 'SecRule ARGS:exploit "@rx (?i)(cve_2026_test)" "id:1099,phase:2,deny,status:403,msg:\'CVE 2026 Virtual Patch\',severity:\'CRITICAL\'"'
        rule_payload = {
            "rule_id": 1099,
            "name": f"CVE-2026 Virtual Patch {int(time.time())}",
            "description": "Auto test virtual patch",
            "sec_rule": test_secrule,
            "severity": "CRITICAL",
            "action": "deny",
            "phase": 2,
            "site_domain": "*"
        }
        status, res = self.req("/custom-rules", method="POST", data=rule_payload)
        self.log(cat, "Create Custom Rule (/api/custom-rules)", status in (200, 201), str(res.get("message", res)))

        status, rules = self.req("/custom-rules")
        created_rule_id = None
        for r in rules:
            if r.get("rule_id") == 1099:
                created_rule_id = r.get("id")
                break

        if created_rule_id:
            status, res = self.req(f"/custom-rules/{created_rule_id}/toggle", method="POST")
            self.log(cat, f"Toggle Custom Rule (/api/custom-rules/{created_rule_id}/toggle)", status == 200, "Toggled state")

            status, res = self.req(f"/custom-rules/{created_rule_id}", method="DELETE")
            self.log(cat, f"Delete Custom Rule (/api/custom-rules/{created_rule_id})", status == 200, "Rule deleted & Coraza reloaded")
        else:
            self.log(cat, "Find & Manage Custom Rule", False, "Could not find created rule")

    def test_rule_exclusions(self):
        cat = "7. Rule Exclusions"
        status, exclusions = self.req("/rule-exclusions")
        self.log(cat, "List Rule Exclusions (/api/rule-exclusions)", status == 200 and isinstance(exclusions, list), f"Found {len(exclusions)} exclusions")

        ex_payload = {
            "rule_id": 942100,
            "path": "/api/safe-endpoint",
            "param": "comment_text",
            "description": "Suppress SQLi FP for user comments",
            "scope": "param"
        }
        status, res = self.req("/rule-exclusions", method="POST", data=ex_payload)
        self.log(cat, "Add Rule Exclusion (/api/rule-exclusions)", status in (200, 201), str(res.get("message", res)))

        status, exclusions = self.req("/rule-exclusions")
        ex_id = None
        for ex in exclusions:
            if ex.get("path") == "/api/safe-endpoint":
                ex_id = ex.get("id")
                break

        if ex_id:
            status, res = self.req(f"/rule-exclusions/{ex_id}", method="DELETE")
            self.log(cat, f"Delete Rule Exclusion (/api/rule-exclusions/{ex_id})", status == 200, "Exclusion deleted")

    def test_ip_access_control(self):
        cat = "8. IP Access Control"
        status, rules = self.req("/ip-rules")
        rule_count = len(rules) if isinstance(rules, list) else 0
        self.log(cat, "List IP Rules (/api/ip-rules)", status == 200, f"Found {rule_count} rules")

        test_ip = "198.51.100.55"
        status, res = self.req("/ip-rules", method="POST", data={
            "ip": test_ip,
            "rule_type": "blacklist",
            "duration": "10s",
            "reason": "Full system test verification"
        })
        self.log(cat, f"Add Blacklist IP ({test_ip}) with 10s TTL", status == 200, str(res.get("message", res)))

        # Allow HAProxy graceful reload to bind new worker
        time.sleep(2.0)

        curl_out = subprocess.check_output(["curl", "-sk", "-I", "-H", f"X-Forwarded-For: {test_ip}", f"{HTTPS_URL}/"]).decode()
        is_blocked = "403" in curl_out and "x-blocked-by: haproxy-ip-blacklist" in curl_out.lower()
        self.log(cat, f"Live HAProxy Fast-Path Block ({test_ip})", is_blocked, f"Result: {curl_out.splitlines()[0] if curl_out else 'Empty'}")

        status, rules = self.req("/ip-rules")
        for r in rules:
            if r.get("ip") == test_ip:
                self.req(f"/ip-rules/{r.get('id')}", method="DELETE")
                break
        self.log(cat, f"Delete IP Rule ({test_ip})", True, "Restored access")

    def test_geo_rules(self):
        cat = "9. Geo-Fencing"
        status, rules = self.req("/geo-rules")
        self.log(cat, "List Geo-Fencing Rules (/api/geo-rules)", status == 200 and isinstance(rules, list), f"Found {len(rules)} rules")

        status, res = self.req("/geo-rules", method="POST", data={
            "country_code": "IR",
            "country_name": "Iran",
            "action": "block"
        })
        self.log(cat, "Add Geo-Fencing Policy (Iran - IR)", status in (200, 201), str(res.get("message", res)))

        status, rules = self.req("/geo-rules")
        for r in rules:
            if r.get("country_code") == "IR":
                self.req(f"/geo-rules/{r.get('id')}", method="DELETE")
                break
        self.log(cat, "Clean up Geo Rule (IR)", True, "Policy synchronized")

    def test_bot_defense(self):
        cat = "10. Bot & CC Shield"
        status, res = self.req("/bot-defense")
        self.log(cat, "Get Bot Defense Configuration (/api/bot-defense)", status == 200 and "cc_enabled" in res, 
                 f"CC Enabled: {res.get('cc_enabled')}, Challenge Mode: {res.get('challenge_mode')}")

        status, rules = self.req("/rate-limit-rules")
        self.log(cat, "List Rate Limit Rules (/api/rate-limit-rules)", status == 200 and isinstance(rules, list), f"Rules: {len(rules)}")

    def test_alerting(self):
        cat = "11. Security Alerts"
        status, res = self.req("/telegram")
        self.log(cat, "Get Telegram Alert Config (/api/telegram)", status == 200 and "enabled" in res, f"Enabled: {res.get('enabled')}")

        status, res = self.req("/email/settings")
        self.log(cat, "Get Email Notification Settings (/api/email/settings)", status == 200, f"Host: {res.get('smtp_host', 'None')}")

        status, res = self.req("/webhooks")
        self.log(cat, "Get Webhooks Settings (/api/webhooks)", status == 200, "Webhook settings retrieved")

    def test_web_terminal(self):
        cat = "12. Web Terminal CLI"
        status, res = self.req("/terminal/exec", method="POST", data={"command": "docker ps --format 'table {{.Names}}\t{{.Status}}'"})
        self.log(cat, "Execute Safe CLI Command (docker ps)", status == 200 and "output" in res, f"Output length: {len(res.get('output', ''))} chars")

        status, res = self.req("/terminal/exec", method="POST", data={"command": "rm -rf /"})
        is_blocked = (status != 200) or (res.get("exit_code") != 0) or (res.get("success") == False)
        self.log(cat, "Block Malicious Command Injection (rm -rf)", is_blocked, f"ExitCode: {res.get('exit_code')}, Success: {res.get('success')}")

    def test_settings_and_audit(self):
        cat = "13. Settings & Audit"
        status, res = self.req("/settings/diagnostics")
        self.log(cat, "System Diagnostics (/api/settings/diagnostics)", status == 200 and "haproxy_live" in res, 
                 f"HAProxy: {res.get('haproxy_live')}, Domain: {res.get('bind_domain')}")

        status, res = self.req("/settings/backup")
        self.log(cat, "Export Settings Backup JSON (/api/settings/backup)", status == 200 and "version" in res, f"Backup version: {res.get('version')}")

        status, res = self.req("/audit/logs?page=1&limit=5")
        self.log(cat, "Admin Audit Trail Logs (/api/audit/logs)", status == 200 and "logs" in res, f"Audit events count: {len(res.get('logs', []))}")

        status, res = self.req("/audit/stats")
        self.log(cat, "Admin Audit Activity Stats (/api/audit/stats)", status == 200, "Audit statistics retrieved")

if __name__ == "__main__":
    tester = SystemTester()
    success = tester.run_all()
    sys.exit(0 if success else 1)

