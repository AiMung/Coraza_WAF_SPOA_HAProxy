import React, { useState, useEffect, useMemo } from 'react';
import { wafApi } from '../api/client';
import { useModal } from '../context/ModalContext';
import { useLanguage } from '../i18n/LanguageContext';

// Virtual Patching Presets for Emergency CVE & Attack Mitigation
const VIRTUAL_PATCHING_PRESETS = [
  {
    key: 'log4j',
    name: 'Log4j JNDI RCE (CVE-2021-44228)',
    badge: 'CVE-2021-44228',
    color: '#2563eb',
    bg: '#f0f9ff',
    icon: 'fa-shield-halved',
    description: 'Chặn khai thác JNDI LDAP/RMI Injection qua biến môi trường hoặc Request Headers',
    severity: 'CRITICAL',
    action: 'deny',
    phase: 2,
    sec_rule: `SecRule REQUEST_LINE|ARGS|ARGS_NAMES|REQUEST_COOKIES|REQUEST_COOKIES_NAMES|REQUEST_HEADERS "@rx (?i)\\$\\{(?:jndi|lower|upper|sys|env|\\$\\{[^}]+}):" \\\n    "id:1006,\\\n    phase:2,\\\n    deny,\\\n    status:403,\\\n    log,\\\n    auditlog,\\\n    msg:'Virtual Patch: Log4j Remote Code Execution CVE-2021-44228 Attempt',\\\n    tag:'cve-2021-44228',tag:'rce',severity:'CRITICAL'"`,
  },
  {
    key: 'spring4shell',
    name: 'Spring4Shell ClassLoader RCE (CVE-2022-22965)',
    badge: 'CVE-2022-22965',
    color: '#2563eb',
    bg: '#f0f9ff',
    icon: 'fa-shield-halved',
    description: 'Chặn kỹ thuật ghi đè ClassLoader AccessLogValve trên ứng dụng Spring Core Framework',
    severity: 'CRITICAL',
    action: 'deny',
    phase: 2,
    sec_rule: `SecRule ARGS|ARGS_NAMES "@rx (?i)(?:class\\.module\\.classLoader|classLoader\\.resources)" \\\n    "id:1006,\\\n    phase:2,\\\n    deny,\\\n    status:403,\\\n    log,\\\n    auditlog,\\\n    msg:'Virtual Patch: Spring4Shell ClassLoader Execution CVE-2022-22965',\\\n    tag:'cve-2022-22965',tag:'rce',severity:'CRITICAL'"`,
  },
  {
    key: 'sqli_advanced',
    name: 'SQLi Deep Inspection (UNION SELECT / Blind)',
    badge: 'SQL Injection',
    color: '#2563eb',
    bg: '#f0f9ff',
    icon: 'fa-database',
    description: 'Bóc tách từ khóa tiêm nhiễm SQL độc hại UNION SELECT, information_schema, sleep, benchmark',
    severity: 'CRITICAL',
    action: 'deny',
    phase: 2,
    sec_rule: `SecRule ARGS|REQUEST_URI "@rx (?i)(?:union\\s+select|select\\s+.*\\s+from|information_schema|benchmark\\s*\\(|sleep\\s*\\()" \\\n    "id:1006,\\\n    phase:2,\\\n    deny,\\\n    status:403,\\\n    log,\\\n    auditlog,\\\n    msg:'Custom Rule: Deep SQL Injection Attack Signature Detected',\\\n    tag:'sqli',tag:'owasp-top-10',severity:'CRITICAL'"`,
  },
  {
    key: 'xss_advanced',
    name: 'XSS Scripting & Event Handler Shield',
    badge: 'XSS Defense',
    color: '#2563eb',
    bg: '#f0f9ff',
    icon: 'fa-code',
    description: 'Chặn chèn mã JavaScript độc hại qua các thuộc tính HTML event onerror, onload, script tag',
    severity: 'CRITICAL',
    action: 'deny',
    phase: 2,
    sec_rule: `SecRule ARGS|REQUEST_URI "@rx (?i)(?:<script[\\s\\S]*?>|javascript:|onerror\\s*=|onload\\s*=|alert\\s*\\(|document\\.cookie)" \\\n    "id:1006,\\\n    phase:2,\\\n    deny,\\\n    status:403,\\\n    log,\\\n    auditlog,\\\n    msg:'Custom Rule: Cross-Site Scripting (XSS) Event Handler Detected',\\\n    tag:'xss',tag:'owasp-top-10',severity:'CRITICAL'"`,
  },
  {
    key: 'lfi_traversal',
    name: 'Path Traversal & System File Access (/etc/passwd)',
    badge: 'LFI / Traversal',
    color: '#2563eb',
    bg: '#f0f9ff',
    icon: 'fa-folder-open',
    description: 'Chặn ký tự nhảy thư mục ../.. và nỗ lực đọc trộm file cấu hình hệ thống máy chủ',
    severity: 'CRITICAL',
    action: 'deny',
    phase: 2,
    sec_rule: `SecRule ARGS|REQUEST_URI "@rx (?i)(?:\\.\\./|\\.\\.\\\\|/etc/passwd|win\\.ini|windows/system32|boot\\.ini)" \\\n    "id:1006,\\\n    phase:2,\\\n    deny,\\\n    status:403,\\\n    log,\\\n    auditlog,\\\n    msg:'Custom Rule: Path Traversal / Sensitive System File Probe',\\\n    tag:'lfi',tag:'path-traversal',severity:'CRITICAL'"`,
  },
  {
    key: 'scanner_shield',
    name: 'Vulnerability Scanner Probing (sqlmap / nikto / masscan)',
    badge: 'Scanner Drop',
    color: '#2563eb',
    bg: '#f0f9ff',
    icon: 'fa-robot',
    description: 'Chặn đứng lưu lượng do các công cụ quét tự động gửi đến từ tầng nhận diện User-Agent',
    severity: 'CRITICAL',
    action: 'deny',
    phase: 1,
    sec_rule: `SecRule REQUEST_HEADERS:User-Agent "@rx (?i)(?:sqlmap|nikto|masscan|acunetix|nessus|nmap|zgrab|gobuster|dirbuster|wpscan)" \\\n    "id:1007,\\\n    phase:1,\\\n    deny,\\\n    status:403,\\\n    log,\\\n    auditlog,\\\n    msg:'Custom Rule: Automated Vulnerability Scanner Tool Blocked',\\\n    tag:'scanner-drop',tag:'reconnaissance',severity:'CRITICAL'"`,
  },
  {
    key: 'api_key_enforce',
    name: 'API Header Secret Key Enforcement (X-API-Key)',
    badge: 'API Security',
    color: '#2563eb',
    bg: '#f0f9ff',
    icon: 'fa-key',
    description: 'Bắt buộc các truy vấn đến /api/ phải có Header X-API-Key hợp lệ, từ chối request thiếu token',
    severity: 'CRITICAL',
    action: 'deny',
    phase: 1,
    sec_rule: `SecRule REQUEST_URI "@beginsWith /api/" \\\n    "id:1008,\\\n    phase:1,\\\n    chain,\\\n    deny,\\\n    status:401,\\\n    log,\\\n    auditlog,\\\n    msg:'API Security: Missing or Invalid API Authorization Token',\\\n    tag:'api-protection',severity:'CRITICAL'"\n    SecRule &REQUEST_HEADERS:X-API-Key "@eq 0"`,
  },
];

export default function CustomRules() {
  const modal = useModal();
  const { lang, t } = useLanguage();
  const [subTab, setSubTab] = useState('rules'); // 'rules' | 'exclusions' | 'ratelimit'

  const [rules, setRules] = useState([]);
  const [sites, setSites] = useState([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState('all');
  const [actionFilter, setActionFilter] = useState('all');
  const [siteFilter, setSiteFilter] = useState('all');

  // Modals
  const [showEditModal, setShowEditModal] = useState(false);
  const [editingRule, setEditingRule] = useState(null);
  const [showCodeModal, setShowCodeModal] = useState(false);
  const [viewingCode, setViewingCode] = useState(null);
  const [showCheatsheetModal, setShowCheatsheetModal] = useState(false);
  const [cheatsheetTab, setCheatsheetTab] = useState('variables'); // 'variables' | 'operators' | 'actions' | 'examples'

  // Rule Studio Mode & No-Code Wizard
  const [editorMode, setEditorMode] = useState('wizard'); // 'wizard' | 'raw'
  const [wizardData, setWizardData] = useState({
    targetVar: 'ARGS',
    operator: '@rx',
    pattern: '(?i)(attack_signature)',
    alertMsg: 'Phát hiện lưu lượng tấn công tùy biến',
    customTag: 'custom',
    statusCode: 403,
  });

  // Simulator State
  const [simPayload, setSimPayload] = useState('');
  const [simResult, setSimResult] = useState(null);
  const [simLoading, setSimLoading] = useState(false);

  // Form State
  const [formData, setFormData] = useState({
    rule_id: 1006,
    name: '',
    description: '',
    sec_rule: '',
    severity: 'CRITICAL',
    action: 'deny',
    phase: 2,
    site_domain: '*',
  });
  const [syntaxCheck, setSyntaxCheck] = useState(null);
  const [actionLoading, setActionLoading] = useState(false);

  // Exclusions State
  const [exclusions, setExclusions] = useState([]);
  const [exclusionsLoading, setExclusionsLoading] = useState(false);
  const [showExclusionModal, setShowExclusionModal] = useState(false);
  const [exclusionForm, setExclusionForm] = useState({
    rule_id: 941100,
    rule_name: '',
    site_domain: '*',
    target_path: '/',
    description: '',
    phase: 2,
  });

  // Rate Limit State
  const [rateLimits, setRateLimits] = useState([]);
  const [rateLimitsLoading, setRateLimitsLoading] = useState(false);
  const [showRateLimitModal, setShowRateLimitModal] = useState(false);
  const [rateLimitForm, setRateLimitForm] = useState({
    name: '',
    site_domain: '*',
    target_path: '/api/',
    rate_limit_rpm: 60,
    burst_limit: 10,
    penalty_type: 'block_15m',
    description: '',
  });

  // Toast
  const [toast, setToast] = useState(null);
  const [selectedExclusionIds, setSelectedExclusionIds] = useState([]);
  const showToast = (message, kind = 'ok') => {
    setToast({ message, kind });
    setTimeout(() => setToast(null), 3000);
  };

  const loadRules = async () => {
    try {
      setLoading(true);
      const [rulesData, sitesData] = await Promise.allSettled([
        wafApi.customRules(),
        wafApi.sites(),
      ]);
      if (rulesData.status === 'fulfilled') {
        setRules(Array.isArray(rulesData.value) ? rulesData.value : []);
      }
      if (sitesData.status === 'fulfilled') {
        const s = sitesData.value;
        setSites(Array.isArray(s) ? s : s?.data || []);
      }
    } catch (err) {
      showToast('Lỗi nạp danh sách: ' + (err.message || err), 'err');
    } finally {
      setLoading(false);
    }
  };

  const loadExclusions = async () => {
    try {
      setExclusionsLoading(true);
      const data = await wafApi.ruleExclusions();
      setExclusions(Array.isArray(data) ? data : []);
    } catch (err) {
      showToast('Lỗi nạp danh sách ngoại lệ: ' + (err.message || err), 'err');
    } finally {
      setExclusionsLoading(false);
    }
  };

  const loadRateLimits = async () => {
    try {
      setRateLimitsLoading(true);
      const data = await wafApi.rateLimitRules();
      setRateLimits(Array.isArray(data) ? data : []);
    } catch (err) {
      showToast('Lỗi nạp danh sách Rate Limit: ' + (err.message || err), 'err');
    } finally {
      setRateLimitsLoading(false);
    }
  };

  useEffect(() => {
    loadRules();
    loadExclusions();
    loadRateLimits();
  }, []);

  useEffect(() => {
    const handleKeyDown = (e) => {
      if (e.key === 'Escape') {
        if (showExclusionModal) setShowExclusionModal(false);
        else if (showRateLimitModal) setShowRateLimitModal(false);
        else if (showEditModal) setShowEditModal(false);
        else if (showCodeModal) setShowCodeModal(false);
        else if (showCheatsheetModal) setShowCheatsheetModal(false);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [showEditModal, showCodeModal, showCheatsheetModal, showExclusionModal, showRateLimitModal]);

  const handleToggleExclusion = async (ex) => {
    try {
      const res = await wafApi.toggleRuleExclusion(ex.id);
      showToast(res.message || 'Đã đổi trạng thái ngoại lệ');
      setExclusions((prev) => prev.map((e) => (e.id === ex.id ? { ...e, enabled: !e.enabled } : e)));
    } catch (err) {
      showToast('Lỗi đổi trạng thái: ' + (err.message || err), 'err');
    }
  };

  const handleDeleteExclusion = async (ex) => {
    const ok = await modal.confirm({
      title: lang === 'vi' ? 'Xóa Ngoại Lệ CRS' : 'Delete CRS Exclusion',
      message: lang === 'vi'
        ? `Bạn có chắc muốn xóa ngoại lệ cho Rule #${ex.rule_id} trên đường dẫn ${ex.target_path}?`
        : `Are you sure you want to remove exclusion for Rule #${ex.rule_id} on path ${ex.target_path}?`,
      confirmText: lang === 'vi' ? 'Xóa Ngoại Lệ' : 'Delete Exclusion',
      cancelText: lang === 'vi' ? 'Hủy Bỏ' : 'Cancel',
      variant: 'danger',
    });
    if (!ok) return;
    try {
      await wafApi.deleteRuleExclusion(ex.id);
      showToast(lang === 'vi' ? `Đã xóa ngoại lệ #${ex.rule_id}` : `Deleted exclusion #${ex.rule_id}`);
      setSelectedExclusionIds((prev) => prev.filter((id) => id !== ex.id));
      loadExclusions();
    } catch (err) {
      showToast((lang === 'vi' ? 'Lỗi xóa ngoại lệ: ' : 'Failed to delete exclusion: ') + (err.message || err), 'err');
    }
  };

  const handleBulkDeleteExclusions = async () => {
    if (selectedExclusionIds.length === 0) return;
    const ok = await modal.confirm({
      title: lang === 'vi' ? 'Xóa Hàng Loạt Ngoại Lệ CRS' : 'Bulk Delete CRS Exclusions',
      message: lang === 'vi'
        ? `Bạn có chắc muốn xóa vĩnh viễn ${selectedExclusionIds.length} ngoại lệ đã chọn? Coraza WAF sẽ lập tức khôi phục kiểm tra toàn diện 100% cho các quy tắc này.`
        : `Are you sure you want to permanently delete ${selectedExclusionIds.length} selected exclusions? Full CRS protection will be restored.`,
      confirmText: lang === 'vi' ? `Xóa ${selectedExclusionIds.length} Ngoại Lệ` : `Delete ${selectedExclusionIds.length} Exclusions`,
      cancelText: lang === 'vi' ? 'Hủy Bỏ' : 'Cancel',
      variant: 'danger',
    });
    if (!ok) return;

    try {
      setActionLoading(true);
      await wafApi.bulkDeleteRuleExclusions(selectedExclusionIds);
      showToast(lang === 'vi' ? `Đã xóa thành công ${selectedExclusionIds.length} ngoại lệ CRS` : `Successfully deleted ${selectedExclusionIds.length} exclusions`);
      setSelectedExclusionIds([]);
      loadExclusions();
    } catch (err) {
      showToast((lang === 'vi' ? 'Lỗi xóa hàng loạt: ' : 'Failed to bulk delete: ') + (err.message || err), 'err');
    } finally {
      setActionLoading(false);
    }
  };

  const handleSaveExclusion = async (e) => {
    e.preventDefault();
    try {
      setActionLoading(true);
      await wafApi.addRuleExclusion({
        ...exclusionForm,
        rule_id: Number(exclusionForm.rule_id),
        target_param: (exclusionForm.target_param || '').trim(),
        phase: Number(exclusionForm.phase) || 2,
      });
      showToast(lang === 'vi' ? 'Đã tạo và kích hoạt ngoại lệ Coraza CRS thành công' : 'Successfully created and applied CRS rule exclusion');
      setShowExclusionModal(false);
      loadExclusions();
    } catch (err) {
      showToast((lang === 'vi' ? 'Lỗi lưu ngoại lệ: ' : 'Failed to save exclusion: ') + (err.message || err), 'err');
    } finally {
      setActionLoading(false);
    }
  };

  const handleToggleRateLimit = async (rl) => {
    try {
      const res = await wafApi.toggleRateLimitRule(rl.id);
      showToast(res.message || (lang === 'vi' ? 'Đã đổi trạng thái quy tắc Rate Limit' : 'Updated Rate Limit rule status'));
      setRateLimits((prev) => prev.map((r) => (r.id === rl.id ? { ...r, enabled: !r.enabled } : r)));
    } catch (err) {
      showToast((lang === 'vi' ? 'Lỗi đổi trạng thái: ' : 'Status update failed: ') + (err.message || err), 'err');
    }
  };

  const handleDeleteRateLimit = async (rl) => {
    const ok = await modal.confirm({
      title: lang === 'vi' ? 'Xóa Giới Hạn Tần Suất' : 'Delete Rate Limit Rule',
      message: lang === 'vi'
        ? `Bạn có chắc muốn xóa quy tắc giới hạn tần suất "${rl.name}"?`
        : `Are you sure you want to delete rate limit rule "${rl.name}"?`,
      confirmText: lang === 'vi' ? 'Xóa Quy Tắc' : 'Delete Rule',
      cancelText: lang === 'vi' ? 'Hủy Bỏ' : 'Cancel',
      variant: 'danger',
    });
    if (!ok) return;
    try {
      await wafApi.deleteRateLimitRule(rl.id);
      showToast(`Đã xóa quy tắc ${rl.name}`);
      loadRateLimits();
    } catch (err) {
      showToast('Lỗi xóa: ' + (err.message || err), 'err');
    }
  };

  const handleSaveRateLimit = async (e) => {
    e.preventDefault();
    try {
      setActionLoading(true);
      await wafApi.addRateLimitRule({
        name: rateLimitForm.name,
        target_path: rateLimitForm.target_path,
        limit_reqs: Number(rateLimitForm.rate_limit_rpm || rateLimitForm.limit_reqs) || 60,
        window_secs: 60,
        action: rateLimitForm.penalty_type || rateLimitForm.action || 'block_15m',
      });
      showToast('Đã kích hoạt quy tắc Rate Limiting thành công');
      setShowRateLimitModal(false);
      loadRateLimits();
    } catch (err) {
      showToast('Lỗi lưu: ' + (err.message || err), 'err');
    } finally {
      setActionLoading(false);
    }
  };

  const generateSecRuleFromWizard = (w, f) => {
    const targetVar = w.targetVar || 'ARGS';
    const op = w.operator || '@rx';
    const pattern = w.pattern || '(?i)(attack_signature)';
    const ruleId = f.rule_id || 1006;
    const phase = f.phase || (targetVar.includes('HEADERS') || targetVar.includes('URI') ? 1 : 2);
    const action = f.action || 'deny';
    const status = action === 'deny' ? (w.statusCode || 403) : 403;
    const sev = f.severity || 'CRITICAL';
    const msg = w.alertMsg || f.name || 'Phát hiện chữ ký tấn công tùy biến';
    const tag = w.customTag || 'custom';
    const siteDomain = f.site_domain || '*';

    let secRuleStr = '';
    if (siteDomain && siteDomain !== '*') {
      secRuleStr = `SecRule REQUEST_HEADERS:Host "@rx (?i)^${siteDomain.replace(/\./g, '\\.')}(?::\\d+)?$" \\\n    "id:${ruleId},\\\n    phase:${phase},\\\n    chain,\\\n    ${action},\\\n    status:${status},\\\n    log,\\\n    auditlog,\\\n    msg:'${msg.replace(/'/g, "\\'")}',\\\n    tag:'${tag}',tag:'site-scoped',severity:'${sev}'"\\n    SecRule ${targetVar} "${op} ${pattern}"`;
    } else {
      secRuleStr = `SecRule ${targetVar} "${op} ${pattern}" \\\n    "id:${ruleId},\\\n    phase:${phase},\\\n    ${action},\\\n    status:${status},\\\n    log,\\\n    auditlog,\\\n    msg:'${msg.replace(/'/g, "\\'")}',\\\n    tag:'${tag}',severity:'${sev}'"`;
    }

    setFormData((prev) => ({
      ...prev,
      sec_rule: secRuleStr,
      phase,
    }));
  };

  const updateWizardField = (field, val) => {
    const updated = { ...wizardData, [field]: val };
    setWizardData(updated);
    generateSecRuleFromWizard(updated, formData);
  };

  const handleRunSimulation = async (payloadOverride) => {
    const payloadToTest = typeof payloadOverride === 'string' ? payloadOverride : simPayload;
    if (!formData.sec_rule.trim()) {
      showToast(lang === 'vi' ? 'Vui lòng nhập SecRule trước khi thử nghiệm' : 'Please provide SecRule before testing', 'err');
      return;
    }
    if (!payloadToTest.trim()) {
      showToast(lang === 'vi' ? 'Vui lòng nhập chuỗi payload cần kiểm thử' : 'Please input test payload string', 'err');
      return;
    }
    setSimLoading(true);
    setSimResult(null);
    try {
      const res = await wafApi.testCustomRule({
        sec_rule: formData.sec_rule,
        test_payload: payloadToTest,
      });
      setSimResult(res);
      if (typeof payloadOverride === 'string') {
        setSimPayload(payloadOverride);
      }
    } catch (err) {
      setSimResult({
        valid: false,
        error: err.message || 'Lỗi khi chạy mô phỏng',
      });
    } finally {
      setSimLoading(false);
    }
  };

  const openAddModal = () => {
    const maxID = rules.reduce((max, r) => (r.rule_id > max ? r.rule_id : max), 1005);
    const nextID = maxID + 1;

    setEditingRule(null);
    setEditorMode('wizard');
    setSimResult(null);
    setSimPayload('');
    setSyntaxCheck(null);
    const initialWizard = {
      targetVar: 'ARGS',
      operator: '@rx',
      pattern: '(?i)(attack_signature)',
      alertMsg: 'Phát hiện chữ ký tấn công tùy biến',
      customTag: 'custom',
      statusCode: 403,
    };
    setWizardData(initialWizard);
    const initialForm = {
      rule_id: nextID,
      name: '',
      description: '',
      site_domain: '*',
      sec_rule: `SecRule ARGS|REQUEST_URI "@rx (?i)(attack_signature)" \\\n    "id:${nextID},\\\n    phase:2,\\\n    deny,\\\n    status:403,\\\n    log,\\\n    auditlog,\\\n    msg:'Mô tả phát hiện tấn công',\\\n    tag:'custom',\\\n    severity:'CRITICAL'"`,
      severity: 'CRITICAL',
      action: 'deny',
      phase: 2,
    };
    setFormData(initialForm);
    setShowEditModal(true);
  };

  const openEditModal = (rule) => {
    setEditingRule(rule);
    setEditorMode('raw'); // Preserve raw format for fine-grained editing
    setSimResult(null);
    setSimPayload('');
    setSyntaxCheck(null);
    setFormData({
      rule_id: rule.rule_id,
      name: rule.name,
      description: rule.description || '',
      site_domain: rule.site_domain || '*',
      sec_rule: rule.sec_rule,
      severity: rule.severity || 'CRITICAL',
      action: rule.action || 'deny',
      phase: rule.phase || 2,
    });
    setShowEditModal(true);
  };

  const applyRulePreset = (preset) => {
    const maxID = rules.reduce((max, r) => (r.rule_id > max ? r.rule_id : max), 1005);
    const nextID = maxID + 1;
    const ruleContent = preset.sec_rule.replace(/id:\d+/, `id:${nextID}`);

    setEditingRule(null);
    setEditorMode('raw');
    setSimResult(null);
    setSimPayload('');
    setSyntaxCheck(null);
    setFormData({
      rule_id: nextID,
      name: preset.name,
      description: preset.description,
      site_domain: '*',
      sec_rule: ruleContent,
      severity: preset.severity || 'CRITICAL',
      action: preset.action || 'deny',
      phase: preset.phase || 2,
    });
    setShowEditModal(true);
    showToast(
      lang === 'vi'
        ? `Đã áp dụng mẫu luật [${preset.badge}]. Bạn có thể tinh chỉnh trước khi lưu!`
        : `Applied preset [${preset.badge}]. You can customize before saving!`
    );
  };

  const handleExportModSecConf = () => {
    const lines = [
      '# =========================================================',
      '# DLU WAF Enterprise - Coraza ModSecurity Custom Rules Export',
      `# Exported At: ${new Date().toISOString()}`,
      `# Total Active Rules: ${activeCount}`,
      '# =========================================================\n',
    ];
    rules.forEach((r) => {
      lines.push(`# Rule ID: ${r.rule_id} - ${r.name}`);
      lines.push(`# Description: ${r.description || 'N/A'}`);
      lines.push(`# Severity: ${r.severity || 'CRITICAL'} | Action: ${r.action || 'deny'} | Phase: ${r.phase || 2}`);
      lines.push(`# Status: ${r.enabled ? 'ENABLED' : 'DISABLED'}`);
      if (r.enabled) {
        lines.push(r.sec_rule);
      } else {
        lines.push(`# [DISABLED] ${r.sec_rule.split('\n').join('\n# ')}`);
      }
      lines.push('');
    });
    const blob = new Blob([lines.join('\n')], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `coraza_custom_rules_${new Date().toISOString().slice(0, 10)}.conf`;
    a.click();
    URL.revokeObjectURL(url);
    showToast(lang === 'vi' ? 'Đã tải xuống tệp coraza_custom_rules.conf' : 'Downloaded coraza_custom_rules.conf');
  };

  const handleExportJSON = () => {
    const jsonStr = JSON.stringify(rules, null, 2);
    const blob = new Blob([jsonStr], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `custom_rules_${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
    showToast(lang === 'vi' ? 'Đã tải xuống tệp JSON cấu trúc' : 'Downloaded custom rules JSON');
  };

  const handleToggle = async (rule) => {
    try {
      const res = await wafApi.toggleCustomRule(rule.id);
      showToast(res.message || 'Đã chuyển trạng thái quy tắc');
      setRules((prev) =>
        prev.map((r) => (r.id === rule.id ? { ...r, enabled: !r.enabled } : r))
      );
    } catch (err) {
      showToast('Lỗi khi bật/tắt rule: ' + (err.message || err), 'err');
    }
  };

  const handleDelete = async (rule) => {
    const ok = await modal.confirm({
      title: lang === 'vi' ? 'Xóa Quy Tắc Tùy Biến' : 'Delete Custom Rule',
      message: lang === 'vi'
        ? `Bạn có chắc chắn muốn xóa quy tắc [${rule.rule_id}] "${rule.name}"? Quy tắc này sẽ bị gỡ bỏ vĩnh viễn khỏi tệp cấu hình của Coraza WAF.`
        : `Are you sure you want to delete custom rule [${rule.rule_id}] "${rule.name}"? This rule will be removed permanently from Coraza WAF.`,
      confirmText: lang === 'vi' ? 'Xóa Quy Tắc' : 'Delete Rule',
      cancelText: lang === 'vi' ? 'Hủy Bỏ' : 'Cancel',
      variant: 'danger',
    });
    if (!ok) return;
    try {
      await wafApi.deleteCustomRule(rule.id);
      showToast('Đã xóa quy tắc thành công');
      setRules((prev) => prev.filter((r) => r.id !== rule.id));
    } catch (err) {
      showToast('Lỗi khi xóa rule: ' + (err.message || err), 'err');
    }
  };

  const handleTestSyntax = async () => {
    if (!formData.sec_rule.trim()) {
      setSyntaxCheck({ valid: false, message: 'Vui lòng nhập nội dung SecRule' });
      return;
    }
    try {
      const res = await wafApi.testCustomRule({ sec_rule: formData.sec_rule });
      setSyntaxCheck(res);
    } catch (err) {
      setSyntaxCheck({ valid: false, error: err.message || 'Lỗi kiểm tra cú pháp' });
    }
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!formData.name.trim() || !formData.sec_rule.trim()) {
      showToast('Vui lòng điền đầy đủ Tên và Nội dung SecRule', 'err');
      return;
    }

    try {
      setActionLoading(true);
      if (editingRule) {
        await wafApi.updateCustomRule(editingRule.id, formData);
        showToast('Đã cập nhật quy tắc WAF thành công');
      } else {
        await wafApi.addCustomRule(formData);
        showToast('Đã tạo mới quy tắc WAF tùy biến');
      }
      setShowEditModal(false);
      loadRules();
    } catch (err) {
      showToast('Lỗi lưu quy tắc: ' + (err.message || err), 'err');
    } finally {
      setActionLoading(false);
    }
  };

  const filteredRules = useMemo(() => {
    return rules.filter((r) => {
      const q = search.toLowerCase().trim();
      const matchSearch =
        !q ||
        r.name.toLowerCase().includes(q) ||
        (r.description && r.description.toLowerCase().includes(q)) ||
        String(r.rule_id).includes(q) ||
        r.sec_rule.toLowerCase().includes(q);

      if (!matchSearch) return false;
      if (severityFilter !== 'all' && r.severity !== severityFilter) return false;
      if (actionFilter !== 'all' && r.action !== actionFilter) return false;
      if (siteFilter !== 'all') {
        const rSite = r.site_domain || '*';
        if (siteFilter === '*' && rSite !== '*') return false;
        if (siteFilter !== '*' && rSite !== siteFilter && rSite !== '*') return false;
      }
      return true;
    });
  }, [rules, search, severityFilter, actionFilter, siteFilter]);

  const activeCount = rules.filter((r) => r.enabled).length;
  const disabledCount = rules.length - activeCount;

  return (
    <div style={{ animation: 'fadeInPanel 0.25s ease', color: '#0f172a' }}>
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
            background: toast.kind === 'err' ? '#dc2626' : '#059669',
            color: '#fff',
            boxShadow: '0 10px 25px -5px rgba(0,0,0,0.15)',
            display: 'flex',
            alignItems: 'center',
            gap: '10px',
            fontSize: '13px',
            fontWeight: 500,
          }}
        >
          <i className={toast.kind === 'err' ? 'fa-solid fa-circle-exclamation' : 'fa-solid fa-circle-check'} />
          {toast.message}
        </div>
      )}

      {/* 1. Sleek Enterprise KPI Metrics Strip */}
      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))',
          gap: '12px',
          marginBottom: '14px',
        }}
      >
        <div
          style={{
            background: '#ffffff',
            border: '1px solid #e2e8f0',
            borderRadius: '10px',
            padding: '14px 18px',
            display: 'flex',
            alignItems: 'center',
            gap: '14px',
            boxShadow: '0 1px 3px rgba(0,0,0,0.03)',
          }}
        >
          <div
            style={{
              width: '40px',
              height: '40px',
              borderRadius: '10px',
              background: '#eff6ff',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              color: '#2563eb',
              fontSize: '18px',
            }}
          >
            <i className="fa-solid fa-code"></i>
          </div>
          <div>
            <div style={{ fontSize: '11px', textTransform: 'uppercase', color: '#64748b', fontWeight: 700, letterSpacing: '0.4px' }}>
              {lang === 'vi' ? 'Tổng Quy Tắc WAF' : 'Total WAF Rules'}
            </div>
            <div style={{ fontSize: '20px', fontWeight: 800, color: '#1d4ed8', marginTop: '2px' }}>
              {rules.length} <span style={{ fontSize: '12px', color: '#94a3b8', fontWeight: 500 }}>rules</span>
            </div>
          </div>
        </div>

        <div
          style={{
            background: '#ffffff',
            border: '1px solid #e2e8f0',
            borderRadius: '10px',
            padding: '14px 18px',
            display: 'flex',
            alignItems: 'center',
            gap: '14px',
            boxShadow: '0 1px 3px rgba(0,0,0,0.03)',
          }}
        >
          <div
            style={{
              width: '40px',
              height: '40px',
              borderRadius: '10px',
              background: '#dcfce7',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              color: '#16a34a',
              fontSize: '18px',
            }}
          >
            <i className="fa-solid fa-circle-check"></i>
          </div>
          <div>
            <div style={{ fontSize: '11px', textTransform: 'uppercase', color: '#64748b', fontWeight: 700, letterSpacing: '0.4px' }}>
              {lang === 'vi' ? 'Đang Kích Hoạt' : 'Active Rules'}
            </div>
            <div style={{ fontSize: '20px', fontWeight: 800, color: '#16a34a', marginTop: '2px' }}>
              {activeCount} <span style={{ fontSize: '12px', color: '#94a3b8', fontWeight: 500 }}>active</span>
            </div>
          </div>
        </div>

        <div
          style={{
            background: '#ffffff',
            border: '1px solid #e2e8f0',
            borderRadius: '10px',
            padding: '14px 18px',
            display: 'flex',
            alignItems: 'center',
            gap: '14px',
            boxShadow: '0 1px 3px rgba(0,0,0,0.03)',
          }}
        >
          <div
            style={{
              width: '40px',
              height: '40px',
              borderRadius: '10px',
              background: '#dbeafe',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              color: '#2563eb',
              fontSize: '18px',
            }}
          >
            <i className="fa-solid fa-shield-halved"></i>
          </div>
          <div>
            <div style={{ fontSize: '11px', textTransform: 'uppercase', color: '#64748b', fontWeight: 700, letterSpacing: '0.4px' }}>
              {lang === 'vi' ? 'Ngoại Lệ CRS' : 'CRS Exclusions'}
            </div>
            <div style={{ fontSize: '20px', fontWeight: 800, color: '#2563eb', marginTop: '2px' }}>
              {exclusions.length} <span style={{ fontSize: '12px', color: '#94a3b8', fontWeight: 500 }}>rules</span>
            </div>
          </div>
        </div>

        <div
          style={{
            background: '#ffffff',
            border: '1px solid #e2e8f0',
            borderRadius: '10px',
            padding: '14px 18px',
            display: 'flex',
            alignItems: 'center',
            gap: '14px',
            boxShadow: '0 1px 3px rgba(0,0,0,0.03)',
          }}
        >
          <div
            style={{
              width: '40px',
              height: '40px',
              borderRadius: '10px',
              background: '#fee2e2',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              color: '#dc2626',
              fontSize: '18px',
            }}
          >
            <i className="fa-solid fa-gauge-high"></i>
          </div>
          <div>
            <div style={{ fontSize: '11px', textTransform: 'uppercase', color: '#64748b', fontWeight: 700, letterSpacing: '0.4px' }}>
              {lang === 'vi' ? 'Chống Flood L7' : 'Rate Limit Policies'}
            </div>
            <div style={{ fontSize: '20px', fontWeight: 800, color: '#dc2626', marginTop: '2px' }}>
              {rateLimits.length} <span style={{ fontSize: '12px', color: '#94a3b8', fontWeight: 500 }}>policies</span>
            </div>
          </div>
        </div>
      </div>

      {/* 2. Header Bar (Light Card) & Action Toolbar */}
      <div
        style={{
          background: '#ffffff',
          border: '1px solid #e2e8f0',
          borderRadius: '10px',
          padding: '14px 18px',
          marginBottom: '14px',
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          flexWrap: 'wrap',
          gap: '12px',
        }}
      >
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            <h3 style={{ fontSize: '16px', fontWeight: 800, color: '#0f172a', margin: 0, display: 'flex', alignItems: 'center', gap: '8px' }}>
              <i className="fa-solid fa-code-branch" style={{ color: '#10b981' }}></i>
              {lang === 'vi' ? 'Quản Lý Quy Tắc WAF (Coraza Custom Rules & CRS Tuning)' : 'WAF Rule Management (Coraza Custom Rules & CRS Tuning)'}
            </h3>
            <span
              style={{
                fontSize: '11px',
                padding: '2px 8px',
                borderRadius: '12px',
                background: '#f1f5f9',
                color: '#475569',
                border: '1px solid #cbd5e1',
                fontWeight: 600,
              }}
            >
              {rules.length} rules
            </span>
          </div>
          <p style={{ margin: '4px 0 0', fontSize: '12px', color: '#64748b' }}>
            {lang === 'vi'
              ? 'Định nghĩa chữ ký phát hiện tấn công, quy tắc SecRule ModSecurity nâng cao và áp dụng thời gian thực lên Coraza SPOA Engine.'
              : 'Define attack detection signatures, advanced ModSecurity SecRules, and apply live hot-reload to Coraza SPOA engine.'}
          </p>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
          <button
            type="button"
            onClick={() => setShowCheatsheetModal(true)}
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: '6px',
              padding: '7px 12px',
              borderRadius: '6px',
              background: '#f8fafc',
              color: '#334155',
              border: '1px solid #cbd5e1',
              fontSize: '12px',
              fontWeight: 600,
              cursor: 'pointer',
              transition: 'all 0.15s',
            }}
            title={lang === 'vi' ? 'Mở bảng tra cứu cú pháp SecRule ModSecurity' : 'Open ModSec SecRule Syntax Cheatsheet'}
          >
            <i className="fa-solid fa-book-open" style={{ color: '#6366f1' }} />
            <span>{lang === 'vi' ? 'Cẩm Nang Cú Pháp' : 'SecRule Cheatsheet'}</span>
          </button>

          <button
            type="button"
            onClick={handleExportModSecConf}
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: '6px',
              padding: '7px 12px',
              borderRadius: '6px',
              background: '#f8fafc',
              color: '#334155',
              border: '1px solid #cbd5e1',
              fontSize: '12px',
              fontWeight: 600,
              cursor: 'pointer',
              transition: 'all 0.15s',
            }}
            title={lang === 'vi' ? 'Xuất toàn bộ quy tắc ra file cấu hình ModSecurity' : 'Export rules to ModSecurity .conf file'}
          >
            <i className="fa-solid fa-file-arrow-down" style={{ color: '#2563eb' }} />
            <span>{lang === 'vi' ? 'Xuất .CONF' : 'Export .CONF'}</span>
          </button>

          <button
            type="button"
            onClick={handleExportJSON}
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: '6px',
              padding: '7px 12px',
              borderRadius: '6px',
              background: '#f8fafc',
              color: '#334155',
              border: '1px solid #cbd5e1',
              fontSize: '12px',
              fontWeight: 600,
              cursor: 'pointer',
              transition: 'all 0.15s',
            }}
            title={lang === 'vi' ? 'Xuất toàn bộ quy tắc ra file JSON cấu trúc' : 'Export rules to JSON'}
          >
            <i className="fa-solid fa-file-code" style={{ color: '#16a34a' }} />
            <span>{lang === 'vi' ? 'Xuất JSON' : 'Export JSON'}</span>
          </button>

          <button
            type="button"
            onClick={openAddModal}
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: '8px',
              padding: '7px 14px',
              borderRadius: '6px',
              background: '#2563eb',
              color: '#fff',
              fontSize: '12.5px',
              fontWeight: 700,
              border: 'none',
              cursor: 'pointer',
              boxShadow: '0 1px 3px rgba(37, 99, 235, 0.3)',
              transition: 'background 0.2s',
            }}
          >
            <i className="fa-solid fa-plus" />
            <span>{lang === 'vi' ? 'Thêm Quy Tắc Mới' : 'Add New Rule'}</span>
          </button>
        </div>
      </div>

      {/* 3. Sub-tab Navigation */}
      <div
        style={{
          display: 'flex',
          gap: '8px',
          marginBottom: '14px',
          borderBottom: '1px solid #e2e8f0',
          paddingBottom: '10px',
        }}
      >
        <button
          type="button"
          onClick={() => setSubTab('rules')}
          style={{
            padding: '8px 16px',
            borderRadius: '8px',
            border: subTab === 'rules' ? '1px solid #93c5fd' : '1px solid #e2e8f0',
            background: subTab === 'rules' ? '#eff6ff' : '#ffffff',
            color: subTab === 'rules' ? '#1d4ed8' : '#475569',
            fontSize: '13px',
            fontWeight: 700,
            cursor: 'pointer',
            display: 'flex',
            alignItems: 'center',
            gap: '8px',
          }}
        >
          <i className="fa-solid fa-code" style={{ color: subTab === 'rules' ? '#2563eb' : '#94a3b8' }}></i>
          <span>{lang === 'vi' ? 'Quy Tắc Tùy Chỉnh (Custom SecRules)' : 'Custom SecRules'}</span>
          <span style={{ fontSize: '11px', background: subTab === 'rules' ? '#dbeafe' : '#f1f5f9', padding: '1px 6px', borderRadius: '10px' }}>
            {rules.length}
          </span>
        </button>

        <button
          type="button"
          onClick={() => setSubTab('exclusions')}
          style={{
            padding: '8px 16px',
            borderRadius: '8px',
            border: subTab === 'exclusions' ? '1px solid #7dd3fc' : '1px solid #e2e8f0',
            background: subTab === 'exclusions' ? '#f0f9ff' : '#ffffff',
            color: subTab === 'exclusions' ? '#1d4ed8' : '#475569',
            fontSize: '13px',
            fontWeight: 700,
            cursor: 'pointer',
            display: 'flex',
            alignItems: 'center',
            gap: '8px',
          }}
        >
          <i className="fa-solid fa-shield-halved" style={{ color: subTab === 'exclusions' ? '#2563eb' : '#94a3b8' }}></i>
          <span>{lang === 'vi' ? 'Triệt Tiêu Cảnh Báo Giả (Rule Exclusions)' : 'Rule Exclusions'}</span>
          <span style={{ fontSize: '11px', background: subTab === 'exclusions' ? '#dbeafe' : '#f1f5f9', padding: '1px 6px', borderRadius: '10px' }}>
            {exclusions.length}
          </span>
        </button>

        <button
          type="button"
          onClick={() => setSubTab('ratelimit')}
          style={{
            padding: '8px 16px',
            borderRadius: '8px',
            border: subTab === 'ratelimit' ? '1px solid #fca5a5' : '1px solid #e2e8f0',
            background: subTab === 'ratelimit' ? '#fef2f2' : '#ffffff',
            color: subTab === 'ratelimit' ? '#b91c1c' : '#475569',
            fontSize: '13px',
            fontWeight: 700,
            cursor: 'pointer',
            display: 'flex',
            alignItems: 'center',
            gap: '8px',
          }}
        >
          <i className="fa-solid fa-gauge-high" style={{ color: subTab === 'ratelimit' ? '#dc2626' : '#94a3b8' }}></i>
          <span>{lang === 'vi' ? 'Chống HTTP Flood L7 (Rate Limiting)' : 'Rate Limiting L7'}</span>
          <span style={{ fontSize: '11px', background: subTab === 'ratelimit' ? '#fee2e2' : '#f1f5f9', padding: '1px 6px', borderRadius: '10px' }}>
            {rateLimits.length}
          </span>
        </button>
      </div>

      {subTab === 'rules' && (
        <>
          {/* Virtual Patching Presets Bar - Enterprise Security Control Style */}
          <div
            style={{
              background: '#ffffff',
              border: '1px solid #e2e8f0',
              borderLeft: '4px solid #2563eb',
              borderRadius: '10px',
              padding: '16px 20px',
              marginBottom: '16px',
              boxShadow: '0 1px 3px rgba(0,0,0,0.04)',
              position: 'relative',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '14px', flexWrap: 'wrap', gap: '10px' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
                <span
                  style={{
                    display: 'inline-flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    width: '34px',
                    height: '34px',
                    borderRadius: '8px',
                    background: '#eff6ff',
                    border: '1px solid #bfdbfe',
                    color: '#1d4ed8',
                    fontSize: '15px',
                  }}
                >
                  <i className="fa-solid fa-shield-virus" />
                </span>
                <div>
                  <div style={{ fontSize: '13.5px', fontWeight: 800, color: '#0f172a', letterSpacing: '0.1px' }}>
                    {lang === 'vi' ? 'THƯ VIỆN BẢN VÁ ẢO & MẪU QUY TẮC AN NINH (VIRTUAL PATCHING PRESETS)' : 'VIRTUAL PATCHING & THREAT DEFENSE PRESETS'}
                  </div>
                  <div style={{ fontSize: '12px', color: '#64748b', marginTop: '2px' }}>
                    {lang === 'vi'
                      ? 'Chọn mẫu chữ ký phòng thủ chuẩn ModSecurity SecRule RFC để áp dụng nhanh cho các lỗ hổng Zero-Day CVE và hiểm họa OWASP Top 10'
                      : 'Apply verified RFC-compliant SecRule templates to rapidly mitigate Zero-Day CVEs and OWASP Top 10 attack vectors'}
                  </div>
                </div>
              </div>
              <span
                style={{
                  fontSize: '11.5px',
                  fontWeight: 600,
                  color: '#0369a1',
                  background: '#f0f9ff',
                  padding: '5px 12px',
                  borderRadius: '6px',
                  border: '1px solid #bae6fd',
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '6px',
                }}
              >
                <i className="fa-solid fa-bolt" style={{ color: '#0284c7' }} />
                {lang === 'vi' ? '1-Chạm Áp Dụng SecRule' : '1-Click SecRule Presets'}
              </span>
            </div>

            <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
              {VIRTUAL_PATCHING_PRESETS.map((p) => {
                const isCve = p.badge.startsWith('CVE-');
                return (
                  <button
                    key={p.key}
                    type="button"
                    onClick={() => applyRulePreset(p)}
                    title={p.description}
                    style={{
                      padding: '6px 12px',
                      borderRadius: '6px',
                      border: '1px solid #e2e8f0',
                      background: '#f8fafc',
                      color: '#1e293b',
                      fontSize: '12px',
                      fontWeight: 600,
                      cursor: 'pointer',
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: '7px',
                      boxShadow: '0 1px 2px rgba(0,0,0,0.03)',
                      transition: 'all 0.15s ease-in-out',
                    }}
                    onMouseEnter={(e) => {
                      e.currentTarget.style.background = '#ffffff';
                      e.currentTarget.style.borderColor = isCve ? '#f87171' : '#3b82f6';
                      e.currentTarget.style.color = isCve ? '#b91c1c' : '#1d4ed8';
                      e.currentTarget.style.transform = 'translateY(-1px)';
                      e.currentTarget.style.boxShadow = isCve ? '0 2px 6px rgba(220,38,38,0.12)' : '0 2px 6px rgba(37,99,235,0.12)';
                    }}
                    onMouseLeave={(e) => {
                      e.currentTarget.style.background = '#f8fafc';
                      e.currentTarget.style.borderColor = '#e2e8f0';
                      e.currentTarget.style.color = '#1e293b';
                      e.currentTarget.style.transform = 'translateY(0)';
                      e.currentTarget.style.boxShadow = '0 1px 2px rgba(0,0,0,0.03)';
                    }}
                  >
                    <span
                      style={{
                        width: '18px',
                        height: '18px',
                        borderRadius: '4px',
                        background: isCve ? '#fef2f2' : '#eff6ff',
                        display: 'inline-flex',
                        alignItems: 'center',
                        justifyContent: 'center',
                        fontSize: '10px',
                        color: isCve ? '#dc2626' : '#2563eb',
                      }}
                    >
                      <i className={`fa-solid ${p.icon}`} />
                    </span>
                    <span style={{ fontFamily: isCve ? 'ui-monospace, SFMono-Regular, Menlo, monospace' : 'inherit', letterSpacing: isCve ? '-0.2px' : 'normal' }}>
                      {p.badge}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Filter and Search Bar (Polished Executive Card) */}
          <div
            style={{
              display: 'flex',
              gap: '12px',
              alignItems: 'center',
              flexWrap: 'wrap',
              marginBottom: '16px',
              padding: '12px 18px',
              background: '#ffffff',
              borderRadius: '10px',
              border: '1px solid #e2e8f0',
              boxShadow: '0 1px 3px rgba(0,0,0,0.02)',
            }}
          >
            <div style={{ flex: 1, minWidth: '220px', position: 'relative' }}>
              <i
                className="fa-solid fa-magnifying-glass"
                style={{ position: 'absolute', left: '12px', top: '50%', transform: 'translateY(-50%)', color: '#94a3b8', fontSize: '12px' }}
              />
              <input
                type="text"
                placeholder={lang === 'vi' ? 'Tìm kiếm theo Tên rule, ID, nội dung SecRule...' : 'Search by Rule Name, ID, SecRule directive...'}
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                style={{
                  width: '100%',
                  padding: '8px 12px 8px 34px',
                  borderRadius: '6px',
                  background: '#f8fafc',
                  border: '1px solid #cbd5e1',
                  color: '#0f172a',
                  fontSize: '12.5px',
                  outline: 'none',
                }}
              />
            </div>

            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              style={{
                padding: '8px 12px',
                borderRadius: '6px',
                background: '#ffffff',
                border: '1px solid #cbd5e1',
                color: '#334155',
                fontSize: '12.5px',
                outline: 'none',
                fontWeight: 600,
              }}
            >
              <option value="all">{lang === 'vi' ? 'Tất cả Mức độ' : 'All Severities'}</option>
              <option value="CRITICAL">CRITICAL ({lang === 'vi' ? 'Cực kỳ nghiêm trọng - 2' : 'Critical - 2'})</option>
              <option value="ERROR">ERROR / HIGH ({lang === 'vi' ? 'Lỗi cao - 3' : 'High / Error - 3'})</option>
              <option value="WARNING">WARNING / MEDIUM ({lang === 'vi' ? 'Cảnh báo - 4' : 'Warning - 4'})</option>
              <option value="NOTICE">NOTICE / LOW ({lang === 'vi' ? 'Ghi nhận - 5' : 'Notice - 5'})</option>
            </select>

            <select
              value={actionFilter}
              onChange={(e) => setActionFilter(e.target.value)}
              style={{
                padding: '8px 12px',
                borderRadius: '6px',
                background: '#ffffff',
                border: '1px solid #cbd5e1',
                color: '#334155',
                fontSize: '12.5px',
                outline: 'none',
                fontWeight: 600,
              }}
            >
              <option value="all">{lang === 'vi' ? 'Tất cả Hành vi' : 'All Actions'}</option>
              <option value="deny">{lang === 'vi' ? 'Chặn (403 Deny)' : 'Block (403 Deny)'}</option>
              <option value="drop">{lang === 'vi' ? 'Ngắt kết nối (Drop)' : 'Silent Drop'}</option>
              <option value="allow">{lang === 'vi' ? 'Cho phép (Allow)' : 'Allow'}</option>
            </select>

            <select
              value={siteFilter}
              onChange={(e) => setSiteFilter(e.target.value)}
              style={{
                padding: '8px 12px',
                borderRadius: '6px',
                background: '#ffffff',
                border: '1px solid #cbd5e1',
                color: '#334155',
                fontSize: '12.5px',
                outline: 'none',
                fontWeight: 600,
              }}
            >
              <option value="all">{lang === 'vi' ? 'Tất cả Website' : 'All Websites'}</option>
              <option value="*">{lang === 'vi' ? '🌍 Toàn cục (Global)' : '🌍 Global Scope'}</option>
              {sites.map((s) => (
                <option key={s.id} value={s.domain}>
                  🌐 {s.domain}
                </option>
              ))}
            </select>

            <button
              onClick={loadRules}
              style={{
                padding: '8px 14px',
                borderRadius: '6px',
                background: '#f8fafc',
                border: '1px solid #cbd5e1',
                color: '#475569',
                fontSize: '12.5px',
                cursor: 'pointer',
                display: 'inline-flex',
                alignItems: 'center',
                gap: '6px',
                fontWeight: 600,
                transition: 'all 0.15s',
              }}
              title={lang === 'vi' ? 'Tải lại danh sách' : 'Refresh list'}
            >
              <i className="fa-solid fa-arrows-rotate" /> {lang === 'vi' ? 'Làm mới' : 'Refresh'}
            </button>
          </div>

          {/* Rules Table (Executive Grade Light Card) */}
          <div
            style={{
              background: '#ffffff',
              borderRadius: '12px',
              border: '1px solid #e2e8f0',
              overflow: 'hidden',
              boxShadow: '0 2px 6px rgba(0,0,0,0.03)',
            }}
          >
            <div style={{ overflowX: 'auto' }}>
              <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '13px', textAlign: 'left' }}>
                <thead>
                  <tr style={{ background: '#f8fafc', color: '#475569', borderBottom: '1px solid #e2e8f0' }}>
                    <th style={{ padding: '12px 16px', fontWeight: 800, width: '100px', fontSize: '11px', textTransform: 'uppercase', letterSpacing: '0.05em' }}>Rule ID</th>
                    <th style={{ padding: '12px 16px', fontWeight: 800, fontSize: '11px', textTransform: 'uppercase', letterSpacing: '0.05em' }}>{lang === 'vi' ? 'Tên Quy Tắc & Mục Đích' : 'Rule Name & Scope'}</th>
                    <th style={{ padding: '12px 16px', fontWeight: 800, width: '140px', fontSize: '11px', textTransform: 'uppercase', letterSpacing: '0.05em' }}>{lang === 'vi' ? 'Giai đoạn' : 'Phase'}</th>
                    <th style={{ padding: '12px 16px', fontWeight: 800, width: '130px', fontSize: '11px', textTransform: 'uppercase', letterSpacing: '0.05em' }}>{lang === 'vi' ? 'Mức độ' : 'Severity'}</th>
                    <th style={{ padding: '12px 16px', fontWeight: 800, width: '120px', fontSize: '11px', textTransform: 'uppercase', letterSpacing: '0.05em' }}>{lang === 'vi' ? 'Hành vi' : 'Action'}</th>
                    <th style={{ padding: '12px 16px', fontWeight: 800, width: '115px', fontSize: '11px', textTransform: 'uppercase', letterSpacing: '0.05em' }}>{lang === 'vi' ? 'Trạng thái' : 'Status'}</th>
                    <th style={{ padding: '12px 16px', fontWeight: 800, width: '125px', textAlign: 'center', fontSize: '11px', textTransform: 'uppercase', letterSpacing: '0.05em' }}>{lang === 'vi' ? 'Thao tác' : 'Actions'}</th>
                  </tr>
                </thead>
                <tbody>
                  {loading ? (
                    <tr>
                      <td colSpan={7} style={{ padding: '40px', textAlign: 'center', color: '#94a3b8' }}>
                        <i className="fa-solid fa-spinner fa-spin" style={{ marginRight: '8px' }} /> {lang === 'vi' ? 'Đang tải danh sách quy tắc WAF...' : 'Loading WAF custom rules...'}
                      </td>
                    </tr>
                  ) : filteredRules.length === 0 ? (
                    <tr>
                      <td colSpan={7} style={{ padding: '40px', textAlign: 'center', color: '#94a3b8' }}>
                        <i className="fa-solid fa-filter" style={{ marginRight: '8px' }} /> {lang === 'vi' ? 'Không tìm thấy quy tắc nào khớp với bộ lọc' : 'No rules match filter criteria'}
                      </td>
                    </tr>
                  ) : (
                    filteredRules.map((rule) => {
                      const isCritical = rule.severity === 'CRITICAL';
                      const isHigh = rule.severity === 'HIGH' || rule.severity === 'ERROR';
                      const isMedium = rule.severity === 'MEDIUM' || rule.severity === 'WARNING';

                      return (
                        <tr
                          key={rule.id}
                          style={{
                            borderBottom: '1px solid #f1f5f9',
                            background: rule.enabled ? '#ffffff' : '#f8fafc',
                            opacity: rule.enabled ? 1 : 0.7,
                            transition: 'background 0.15s',
                          }}
                        >
                          <td style={{ padding: '12px 16px' }}>
                            <span
                              style={{
                                fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
                                fontWeight: 800,
                                padding: '4px 9px',
                                borderRadius: '6px',
                                background: '#eff6ff',
                                color: '#1d4ed8',
                                border: '1px solid #bfdbfe',
                                fontSize: '12px',
                                letterSpacing: '0.4px',
                                boxShadow: '0 1px 2px rgba(29, 78, 216, 0.05)',
                              }}
                            >
                              #{rule.rule_id}
                            </span>
                          </td>
                          <td style={{ padding: '12px 16px' }}>
                            <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                              <span style={{ fontWeight: 700, color: '#0f172a', fontSize: '13px' }}>
                                {rule.name}
                              </span>
                              <span
                                style={{
                                  fontSize: '11px',
                                  padding: '2px 8px',
                                  borderRadius: '6px',
                                  fontWeight: 700,
                                  background: (!rule.site_domain || rule.site_domain === '*') ? '#f1f5f9' : '#ecfdf5',
                                  color: (!rule.site_domain || rule.site_domain === '*') ? '#475569' : '#047857',
                                  border: `1px solid ${(!rule.site_domain || rule.site_domain === '*') ? '#cbd5e1' : '#a7f3d0'}`,
                                  display: 'inline-flex',
                                  alignItems: 'center',
                                  gap: '4px',
                                }}
                              >
                                {(!rule.site_domain || rule.site_domain === '*') ? (
                                  <>
                                    <i className="fa-solid fa-earth-americas" style={{ fontSize: '10px', color: '#64748b' }} />
                                    <span>{lang === 'vi' ? 'Toàn cục (Global)' : 'Global'}</span>
                                  </>
                                ) : (
                                  <>
                                    <i className="fa-solid fa-globe" style={{ fontSize: '10px', color: '#059669' }} />
                                    <span>{rule.site_domain}</span>
                                  </>
                                )}
                              </span>
                            </div>
                            {rule.description && (
                              <div style={{ fontSize: '12px', color: '#64748b', marginTop: '4px', lineHeight: 1.4 }}>
                                {rule.description}
                              </div>
                            )}
                          </td>
                          <td style={{ padding: '12px 16px' }}>
                            <span
                              style={{
                                fontSize: '11.5px',
                                padding: '3px 10px',
                                borderRadius: '6px',
                                fontWeight: 700,
                                whiteSpace: 'nowrap',
                                background: rule.phase === 1 ? '#f0f9ff' : '#faf5ff',
                                color: rule.phase === 1 ? '#1d4ed8' : '#7e22ce',
                                border: `1px solid ${rule.phase === 1 ? '#bae6fd' : '#e9d5ff'}`,
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: '5px',
                              }}
                            >
                              <i className={`fa-solid ${rule.phase === 1 ? 'fa-arrow-right-to-bracket' : 'fa-file-lines'}`} style={{ fontSize: '10px' }} />
                              <span>Phase {rule.phase} · {rule.phase === 1 ? 'Header' : 'Body'}</span>
                            </span>
                          </td>
                          <td style={{ padding: '12px 16px' }}>
                            <span
                              style={{
                                fontSize: '11px',
                                padding: '3px 9px',
                                borderRadius: '6px',
                                fontWeight: 800,
                                letterSpacing: '0.3px',
                                whiteSpace: 'nowrap',
                                background: isCritical
                                  ? '#fef2f2'
                                  : isHigh
                                  ? '#fff7ed'
                                  : isMedium
                                  ? '#fefce8'
                                  : '#eff6ff',
                                color: isCritical
                                  ? '#b91c1c'
                                  : isHigh
                                  ? '#c2410c'
                                  : isMedium
                                  ? '#a16207'
                                  : '#1d4ed8',
                                border: `1px solid ${
                                  isCritical ? '#fecaca' : isHigh ? '#fed7aa' : isMedium ? '#fef08a' : '#bfdbfe'
                                }`,
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: '5px',
                              }}
                            >
                              <i className={`fa-solid ${isCritical ? 'fa-fire' : isHigh ? 'fa-triangle-exclamation' : isMedium ? 'fa-circle-exclamation' : 'fa-circle-info'}`} style={{ fontSize: '10px' }} />
                              <span>{rule.severity || 'CRITICAL'}</span>
                            </span>
                          </td>
                          <td style={{ padding: '12px 16px' }}>
                            <span
                              style={{
                                fontSize: '11.5px',
                                fontWeight: 800,
                                padding: '3px 10px',
                                borderRadius: '6px',
                                whiteSpace: 'nowrap',
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: '5px',
                                background: rule.action === 'deny' ? '#fef2f2' : rule.action === 'drop' ? '#faf5ff' : '#f0fdf4',
                                color: rule.action === 'deny' ? '#dc2626' : rule.action === 'drop' ? '#7c3aed' : '#16a34a',
                                border: `1px solid ${rule.action === 'deny' ? '#fca5a5' : rule.action === 'drop' ? '#ddd6fe' : '#bbf7d0'}`,
                              }}
                            >
                              <i className={`fa-solid ${rule.action === 'deny' ? 'fa-ban' : rule.action === 'drop' ? 'fa-bolt' : 'fa-check'}`} style={{ fontSize: '10px' }} />
                              <span>{rule.action === 'deny' ? '403 Deny' : rule.action === 'drop' ? 'Silent Drop' : 'Allow'}</span>
                            </span>
                          </td>
                          <td style={{ padding: '12px 16px' }}>
                            <button
                              onClick={() => handleToggle(rule)}
                              style={{
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: '6px',
                                padding: '4px 10px',
                                borderRadius: '20px',
                                fontSize: '11.5px',
                                fontWeight: 700,
                                border: `1px solid ${rule.enabled ? '#86efac' : '#cbd5e1'}`,
                                cursor: 'pointer',
                                background: rule.enabled ? '#f0fdf4' : '#f8fafc',
                                color: rule.enabled ? '#15803d' : '#64748b',
                                boxShadow: rule.enabled ? '0 1px 3px rgba(22, 163, 74, 0.12)' : 'none',
                                transition: 'all 0.15s ease',
                              }}
                            >
                              <span
                                style={{
                                  width: '7px',
                                  height: '7px',
                                  borderRadius: '50%',
                                  background: rule.enabled ? '#22c55e' : '#94a3b8',
                                  boxShadow: rule.enabled ? '0 0 6px rgba(34, 197, 94, 0.6)' : 'none',
                                }}
                              />
                              <span>{rule.enabled ? (lang === 'vi' ? 'Kích hoạt' : 'Enabled') : (lang === 'vi' ? 'Tạm tắt' : 'Disabled')}</span>
                            </button>
                          </td>
                          <td style={{ padding: '12px 16px', textAlign: 'center' }}>
                            <div style={{ display: 'inline-flex', gap: '4px', background: '#f8fafc', padding: '3px', borderRadius: '8px', border: '1px solid #e2e8f0' }}>
                              <button
                                onClick={() => {
                                  setViewingCode(rule);
                                  setShowCodeModal(true);
                                }}
                                title={lang === 'vi' ? 'Xem mã SecRule' : 'View SecRule Code'}
                                style={{
                                  width: '28px',
                                  height: '28px',
                                  borderRadius: '6px',
                                  background: '#ffffff',
                                  border: '1px solid #cbd5e1',
                                  color: '#475569',
                                  cursor: 'pointer',
                                  display: 'inline-flex',
                                  alignItems: 'center',
                                  justifyContent: 'center',
                                  fontSize: '11px',
                                  transition: 'all 0.15s',
                                }}
                                onMouseEnter={(e) => { e.currentTarget.style.color = '#2563eb'; e.currentTarget.style.borderColor = '#93c5fd'; }}
                                onMouseLeave={(e) => { e.currentTarget.style.color = '#475569'; e.currentTarget.style.borderColor = '#cbd5e1'; }}
                              >
                                <i className="fa-solid fa-code" />
                              </button>
                              <button
                                onClick={() => openEditModal(rule)}
                                title={lang === 'vi' ? 'Chỉnh sửa rule' : 'Edit Rule'}
                                style={{
                                  width: '28px',
                                  height: '28px',
                                  borderRadius: '6px',
                                  background: '#ffffff',
                                  border: '1px solid #cbd5e1',
                                  color: '#2563eb',
                                  cursor: 'pointer',
                                  display: 'inline-flex',
                                  alignItems: 'center',
                                  justifyContent: 'center',
                                  fontSize: '11px',
                                  transition: 'all 0.15s',
                                }}
                                onMouseEnter={(e) => { e.currentTarget.style.background = '#eff6ff'; e.currentTarget.style.borderColor = '#60a5fa'; }}
                                onMouseLeave={(e) => { e.currentTarget.style.background = '#ffffff'; e.currentTarget.style.borderColor = '#cbd5e1'; }}
                              >
                                <i className="fa-solid fa-pen-to-square" />
                              </button>
                              <button
                                onClick={() => handleDelete(rule)}
                                title={lang === 'vi' ? 'Xóa rule' : 'Delete Rule'}
                                style={{
                                  width: '28px',
                                  height: '28px',
                                  borderRadius: '6px',
                                  background: '#ffffff',
                                  border: '1px solid #cbd5e1',
                                  color: '#dc2626',
                                  cursor: 'pointer',
                                  display: 'inline-flex',
                                  alignItems: 'center',
                                  justifyContent: 'center',
                                  fontSize: '11px',
                                  transition: 'all 0.15s',
                                }}
                                onMouseEnter={(e) => { e.currentTarget.style.background = '#fef2f2'; e.currentTarget.style.borderColor = '#fca5a5'; }}
                                onMouseLeave={(e) => { e.currentTarget.style.background = '#ffffff'; e.currentTarget.style.borderColor = '#cbd5e1'; }}
                              >
                                <i className="fa-solid fa-trash-can" />
                              </button>
                            </div>
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}

  {/* SUBTAB 2: RULE EXCLUSIONS (FALSE-POSITIVE SUPPRESSOR) */}
  {subTab === 'exclusions' && (
    <div>
      {/* Header Action Bar */}
      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          marginBottom: '14px',
          padding: '12px 16px',
          background: '#ffffff',
          borderRadius: '10px',
          border: '1px solid #e2e8f0',
          flexWrap: 'wrap',
          gap: '12px',
        }}
      >
        <div>
          <div style={{ fontSize: '14px', fontWeight: 800, color: '#0f172a' }}>
            {lang === 'vi' ? 'Danh Sách Ngoại Lệ CRS Đang Kích Hoạt (OWASP Rule Exclusions)' : 'Active OWASP CRS Rule Exclusions'}
          </div>
          <div style={{ fontSize: '12px', color: '#64748b', marginTop: '2px' }}>
            {lang === 'vi'
              ? 'Tự động bỏ qua các Rule ID bị nhận nhầm cho các đường dẫn đặc thù bằng chỉ thị ctl:ruleRemoveById và ctl:ruleRemoveTargetById.'
              : 'Suppress false positives for specific paths or parameters using ctl:ruleRemoveById and ctl:ruleRemoveTargetById.'}
          </div>
        </div>
        <button
          type="button"
          onClick={() => {
            setExclusionForm({
              rule_id: 941100,
              rule_name: 'XSS Filter Exception',
              site_domain: '*',
              target_path: '/admin/editor/*',
              description: lang === 'vi' ? 'Ngoại lệ nhập HTML cho quản trị viên' : 'HTML input exception for admin editor',
              phase: 2,
            });
            setShowExclusionModal(true);
          }}
          style={{
            display: 'inline-flex',
            alignItems: 'center',
            gap: '8px',
            padding: '8px 16px',
            borderRadius: '6px',
            background: '#2563eb',
            color: '#fff',
            fontSize: '13px',
            fontWeight: 600,
            border: 'none',
            cursor: 'pointer',
          }}
        >
          <i className="fa-solid fa-plus" /> {lang === 'vi' ? 'Thêm Ngoại Lệ Mới' : 'Add New Exclusion'}
        </button>
      </div>

      {/* Batch Action Bar for Rule Exclusions */}
      {selectedExclusionIds.length > 0 && (
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            padding: '10px 16px',
            borderRadius: '8px',
            background: '#fef2f2',
            border: '1px solid #fecaca',
            marginBottom: '14px',
            animation: 'fadeInPanel 0.15s ease',
          }}
        >
          <div style={{ fontSize: '13px', fontWeight: 700, color: '#dc2626', display: 'flex', alignItems: 'center', gap: '8px' }}>
            <i className="fa-solid fa-list-check" style={{ fontSize: '15px' }} />
            <span>
              {lang === 'vi'
                ? `Đã chọn ${selectedExclusionIds.length} ngoại lệ CRS`
                : `${selectedExclusionIds.length} CRS exclusions selected`}
            </span>
          </div>
          <div style={{ display: 'flex', gap: '8px' }}>
            <button
              type="button"
              onClick={() => setSelectedExclusionIds([])}
              style={{
                padding: '6px 12px',
                borderRadius: '6px',
                border: '1px solid #cbd5e1',
                background: '#ffffff',
                color: '#475569',
                fontSize: '12px',
                fontWeight: 600,
                cursor: 'pointer',
              }}
            >
              {lang === 'vi' ? 'Bỏ chọn' : 'Deselect'}
            </button>
            <button
              type="button"
              disabled={actionLoading}
              onClick={handleBulkDeleteExclusions}
              style={{
                padding: '6px 14px',
                borderRadius: '6px',
                border: 'none',
                background: '#dc2626',
                color: '#ffffff',
                fontSize: '12px',
                fontWeight: 700,
                cursor: actionLoading ? 'not-allowed' : 'pointer',
                display: 'inline-flex',
                alignItems: 'center',
                gap: '6px',
                boxShadow: '0 2px 4px rgba(220, 38, 38, 0.25)',
              }}
            >
              <i className={`fa-solid ${actionLoading ? 'fa-spinner fa-spin' : 'fa-trash-can'}`} />
              <span>
                {lang === 'vi'
                  ? `Xóa ${selectedExclusionIds.length} mục đã chọn`
                  : `Delete ${selectedExclusionIds.length} selected`}
              </span>
            </button>
          </div>
        </div>
      )}

      {/* Table */}
      <div
        style={{
          background: '#ffffff',
          borderRadius: '10px',
          border: '1px solid #e2e8f0',
          overflow: 'hidden',
          boxShadow: '0 1px 3px rgba(0,0,0,0.02)',
        }}
      >
        <div style={{ overflowX: 'auto' }}>
          <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '13px', textAlign: 'left' }}>
            <thead>
              <tr style={{ background: '#f8fafc', color: '#64748b', borderBottom: '1px solid #e2e8f0' }}>
                <th style={{ padding: '12px 14px', width: '40px', textAlign: 'center' }}>
                  <input
                    type="checkbox"
                    checked={exclusions.length > 0 && selectedExclusionIds.length === exclusions.length}
                    onChange={(e) => {
                      if (e.target.checked) {
                        setSelectedExclusionIds(exclusions.map((ex) => ex.id));
                      } else {
                        setSelectedExclusionIds([]);
                      }
                    }}
                    style={{ cursor: 'pointer', width: '15px', height: '15px', accentColor: '#2563eb' }}
                    title={lang === 'vi' ? 'Chọn tất cả ngoại lệ' : 'Select all exclusions'}
                  />
                </th>
                <th style={{ padding: '12px 16px', fontWeight: 700, width: '90px', fontSize: '11.5px', textTransform: 'uppercase' }}>Rule ID</th>
                <th style={{ padding: '12px 16px', fontWeight: 700, fontSize: '11.5px', textTransform: 'uppercase' }}>{lang === 'vi' ? 'Tên & Mô Tả Ngoại Lệ' : 'Name & Description'}</th>
                <th style={{ padding: '12px 16px', fontWeight: 700, width: '140px', fontSize: '11.5px', textTransform: 'uppercase' }}>Domain</th>
                <th style={{ padding: '12px 16px', fontWeight: 700, width: '180px', fontSize: '11.5px', textTransform: 'uppercase' }}>{lang === 'vi' ? 'Đường Dẫn / Prefix' : 'Path / URI Prefix'}</th>
                <th style={{ padding: '12px 16px', fontWeight: 700, fontSize: '11.5px', textTransform: 'uppercase' }}>{lang === 'vi' ? 'Chỉ Thị Coraza Sinh Tự Động' : 'Generated Coraza Directive'}</th>
                <th style={{ padding: '12px 16px', fontWeight: 700, width: '100px', fontSize: '11.5px', textTransform: 'uppercase' }}>{lang === 'vi' ? 'Trạng Thái' : 'Status'}</th>
                <th style={{ padding: '12px 16px', fontWeight: 700, width: '90px', textAlign: 'center', fontSize: '11.5px', textTransform: 'uppercase' }}>{lang === 'vi' ? 'Thao Tác' : 'Actions'}</th>
              </tr>
            </thead>
            <tbody>
              {exclusionsLoading ? (
                <tr>
                  <td colSpan={8} style={{ padding: '40px', textAlign: 'center', color: '#94a3b8' }}>
                    <i className="fa-solid fa-spinner fa-spin" style={{ marginRight: '8px' }} /> {lang === 'vi' ? 'Đang tải danh sách ngoại lệ CRS...' : 'Loading CRS exclusions...'}
                  </td>
                </tr>
              ) : exclusions.length === 0 ? (
                <tr>
                  <td colSpan={8} style={{ padding: '40px', textAlign: 'center', color: '#94a3b8' }}>
                    <i className="fa-solid fa-circle-check" style={{ marginRight: '8px', color: '#10b981' }} /> {lang === 'vi' ? 'Chưa có ngoại lệ nào được tạo. Toàn bộ CRS đang hoạt động ở chế độ nghiêm ngặt chuẩn quốc tế.' : 'No exclusions defined. OWASP CRS is operating in strict mode across all endpoints.'}
                  </td>
                </tr>
              ) : (
                exclusions.map((ex) => (
                  <tr
                    key={ex.id}
                    style={{
                      borderBottom: '1px solid #f1f5f9',
                      background: selectedExclusionIds.includes(ex.id) ? '#eff6ff' : ex.enabled ? '#ffffff' : '#f8fafc',
                      opacity: ex.enabled ? 1 : 0.65,
                      transition: 'background 0.15s ease',
                    }}
                  >
                    <td style={{ padding: '12px 14px', textAlign: 'center' }}>
                      <input
                        type="checkbox"
                        checked={selectedExclusionIds.includes(ex.id)}
                        onChange={(e) => {
                          if (e.target.checked) {
                            setSelectedExclusionIds((prev) => [...prev, ex.id]);
                          } else {
                            setSelectedExclusionIds((prev) => prev.filter((id) => id !== ex.id));
                          }
                        }}
                        style={{ cursor: 'pointer', width: '15px', height: '15px', accentColor: '#2563eb' }}
                      />
                    </td>
                    <td style={{ padding: '12px 16px' }}>
                      <span
                        style={{
                          fontFamily: 'monospace',
                          fontWeight: 700,
                          padding: '3px 8px',
                          borderRadius: '4px',
                          background: '#dbeafe',
                          color: '#2563eb',
                          border: '1px solid #bae6fd',
                          fontSize: '12px',
                        }}
                      >
                        #{ex.rule_id}
                      </span>
                    </td>
                    <td style={{ padding: '12px 16px' }}>
                      <div style={{ fontWeight: 700, color: '#0f172a' }}>{ex.rule_name || 'CRS Exception'}</div>
                      <div style={{ fontSize: '11.5px', color: '#64748b', marginTop: '2px' }}>{ex.description || (lang === 'vi' ? 'Ngoại lệ cảnh báo giả' : 'False positive suppression')}</div>
                    </td>
                    <td style={{ padding: '12px 16px', fontWeight: 600, color: '#334155' }}>
                      {ex.site_domain === '*' ? (
                        <span style={{ padding: '2px 8px', borderRadius: '4px', background: '#f1f5f9', color: '#475569', fontSize: '11.5px' }}>{lang === 'vi' ? 'Tất cả (*)' : 'All (*)'}</span>
                      ) : (
                        <span style={{ color: '#2563eb' }}>{ex.site_domain}</span>
                      )}
                    </td>
                    <td style={{ padding: '12px 16px' }}>
                      <code style={{ background: '#f8fafc', padding: '2px 6px', borderRadius: '4px', border: '1px solid #e2e8f0', color: '#0f172a' }}>
                        {ex.target_path}
                      </code>
                      {ex.target_param ? (
                        <div style={{ marginTop: '4px' }}>
                          <span style={{ fontSize: '11px', padding: '2px 6px', borderRadius: '4px', background: '#dbeafe', color: '#2563eb', fontWeight: 600 }}>
                            <i className="fa-solid fa-bullseye" style={{ marginRight: '4px' }}></i>{ex.target_param}
                          </span>
                        </div>
                      ) : (
                        <div style={{ marginTop: '4px' }}>
                          <span style={{ fontSize: '10.5px', color: '#94a3b8' }}>{lang === 'vi' ? 'Toàn bộ URL' : 'Entire Request'}</span>
                        </div>
                      )}
                    </td>
                    <td style={{ padding: '12px 16px' }}>
                      <code style={{ fontSize: '11px', color: ex.target_param ? '#059669' : '#2563eb', background: ex.target_param ? '#ecfdf5' : '#f0f9ff', padding: '4px 8px', borderRadius: '4px', display: 'block', maxWidth: '380px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                        {ex.target_param
                          ? `SecRule REQUEST_URI "@beginsWith ${ex.target_path}" "...ctl:ruleRemoveTargetById=${ex.rule_id};${ex.target_param}"`
                          : `SecRule REQUEST_URI "@beginsWith ${ex.target_path}" "...ctl:ruleRemoveById=${ex.rule_id}"`}
                      </code>
                    </td>
                    <td style={{ padding: '12px 16px' }}>
                      <button
                        type="button"
                        onClick={() => handleToggleExclusion(ex)}
                        style={{
                          padding: '4px 10px',
                          borderRadius: '12px',
                          border: 'none',
                          fontSize: '11px',
                          fontWeight: 700,
                          cursor: 'pointer',
                          background: ex.enabled ? '#dcfce7' : '#f1f5f9',
                          color: ex.enabled ? '#15803d' : '#64748b',
                        }}
                      >
                        {ex.enabled ? (lang === 'vi' ? 'Đang bật' : 'Enabled') : (lang === 'vi' ? 'Tạm tắt' : 'Disabled')}
                      </button>
                    </td>
                    <td style={{ padding: '12px 16px', textAlign: 'center' }}>
                      <button
                        type="button"
                        onClick={() => handleDeleteExclusion(ex)}
                        style={{
                          background: 'transparent',
                          border: 'none',
                          color: '#ef4444',
                          cursor: 'pointer',
                          padding: '6px',
                          borderRadius: '4px',
                        }}
                        title={lang === 'vi' ? 'Xóa ngoại lệ' : 'Delete exclusion'}
                      >
                        <i className="fa-solid fa-trash-can"></i>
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
  )}

  {/* SUBTAB 3: RATE LIMITING & ANTI-BRUTE FORCE */}
  {subTab === 'ratelimit' && (
    <div>
      {/* Header Action Bar */}
      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          marginBottom: '14px',
          padding: '12px 16px',
          background: '#ffffff',
          borderRadius: '10px',
          border: '1px solid #e2e8f0',
          flexWrap: 'wrap',
          gap: '12px',
        }}
      >
        <div>
          <div style={{ fontSize: '14px', fontWeight: 800, color: '#0f172a' }}>
            {lang === 'vi' ? 'Bộ Lọc Ngưỡng Tần Suất & Chống HTTP Flood L7 (Anti-Brute Force)' : 'L7 Rate Limiting & Anti-Brute Force Engine'}
          </div>
          <div style={{ fontSize: '12px', color: '#64748b', marginTop: '2px' }}>
            {lang === 'vi'
              ? 'Tự động kiểm soát lưu lượng trên từng URI nhạy cảm (/login, /api). Tự động đẩy IP vi phạm vào Blacklist hoặc trả mã HTTP 429.'
              : 'Enforces request quotas on sensitive URIs (/login, /api). Automatically adds violators to IP Blacklist or returns HTTP 429.'}
          </div>
        </div>
        <button
          type="button"
          onClick={() => {
            setRateLimitForm({
              name: lang === 'vi' ? 'Chống Brute Force /login' : 'Anti-Brute Force /login',
              site_domain: '*',
              target_path: '/api/auth/login',
              rate_limit_rpm: 5,
              burst_limit: 10,
              penalty_type: 'block_15m',
              description: lang === 'vi' ? 'Tối đa 5 requests/phút, vi phạm cấm IP 15 phút' : 'Max 5 req/min, 15m IP ban on violation',
            });
            setShowRateLimitModal(true);
          }}
          style={{
            display: 'inline-flex',
            alignItems: 'center',
            gap: '8px',
            padding: '8px 16px',
            borderRadius: '6px',
            background: '#dc2626',
            color: '#fff',
            fontSize: '13px',
            fontWeight: 600,
            border: 'none',
            cursor: 'pointer',
          }}
        >
          <i className="fa-solid fa-plus" /> {lang === 'vi' ? 'Thêm Giới Hạn Tần Suất' : 'Add Rate Limit Policy'}
        </button>
      </div>

      {/* Table */}
      <div
        style={{
          background: '#ffffff',
          borderRadius: '10px',
          border: '1px solid #e2e8f0',
          overflow: 'hidden',
          boxShadow: '0 1px 3px rgba(0,0,0,0.02)',
        }}
      >
        <div style={{ overflowX: 'auto' }}>
          <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '13px', textAlign: 'left' }}>
            <thead>
              <tr style={{ background: '#f8fafc', color: '#64748b', borderBottom: '1px solid #e2e8f0' }}>
                <th style={{ padding: '12px 16px', fontWeight: 700, fontSize: '11.5px', textTransform: 'uppercase' }}>{lang === 'vi' ? 'Tên Quy Tắc' : 'Policy Name'}</th>
                <th style={{ padding: '12px 16px', fontWeight: 700, width: '130px', fontSize: '11.5px', textTransform: 'uppercase' }}>Domain</th>
                <th style={{ padding: '12px 16px', fontWeight: 700, width: '180px', fontSize: '11.5px', textTransform: 'uppercase' }}>{lang === 'vi' ? 'Đường Dẫn Bảo Vệ' : 'Protected URI'}</th>
                <th style={{ padding: '12px 16px', fontWeight: 700, width: '130px', fontSize: '11.5px', textTransform: 'uppercase' }}>{lang === 'vi' ? 'Ngưỡng Tối Đa' : 'Threshold'}</th>
                <th style={{ padding: '12px 16px', fontWeight: 700, width: '170px', fontSize: '11.5px', textTransform: 'uppercase' }}>{lang === 'vi' ? 'Hình Phạt Vi Phạm' : 'Penalty Action'}</th>
                <th style={{ padding: '12px 16px', fontWeight: 700, width: '100px', fontSize: '11.5px', textTransform: 'uppercase' }}>{lang === 'vi' ? 'Trạng Thái' : 'Status'}</th>
                <th style={{ padding: '12px 16px', fontWeight: 700, width: '90px', textAlign: 'center', fontSize: '11.5px', textTransform: 'uppercase' }}>{lang === 'vi' ? 'Thao Tác' : 'Actions'}</th>
              </tr>
            </thead>
            <tbody>
              {rateLimitsLoading ? (
                <tr>
                  <td colSpan={7} style={{ padding: '40px', textAlign: 'center', color: '#94a3b8' }}>
                    <i className="fa-solid fa-spinner fa-spin" style={{ marginRight: '8px' }} /> {lang === 'vi' ? 'Đang tải danh sách Rate Limit...' : 'Loading rate limit policies...'}
                  </td>
                </tr>
              ) : rateLimits.length === 0 ? (
                <tr>
                  <td colSpan={7} style={{ padding: '40px', textAlign: 'center', color: '#94a3b8' }}>
                    <i className="fa-solid fa-gauge-high" style={{ marginRight: '8px', color: '#64748b' }} /> {lang === 'vi' ? 'Chưa cấu hình giới hạn tần suất riêng.' : 'No custom rate limit policies configured.'}
                  </td>
                </tr>
              ) : (
                rateLimits.map((rl) => (
                  <tr
                    key={rl.id}
                    style={{
                      borderBottom: '1px solid #f1f5f9',
                      background: rl.enabled ? '#ffffff' : '#f8fafc',
                      opacity: rl.enabled ? 1 : 0.65,
                    }}
                  >
                    <td style={{ padding: '12px 16px' }}>
                      <div style={{ fontWeight: 700, color: '#0f172a' }}>{rl.name}</div>
                      <div style={{ fontSize: '11.5px', color: '#64748b', marginTop: '2px' }}>{rl.description || (lang === 'vi' ? 'Quy tắc chống flood' : 'Anti-flood policy')}</div>
                    </td>
                    <td style={{ padding: '12px 16px', fontWeight: 600, color: '#334155' }}>
                      {rl.site_domain === '*' ? (
                        <span style={{ padding: '2px 8px', borderRadius: '4px', background: '#f1f5f9', color: '#475569', fontSize: '11.5px' }}>{lang === 'vi' ? 'Tất cả (*)' : 'All (*)'}</span>
                      ) : (
                        <span style={{ color: '#2563eb' }}>{rl.site_domain}</span>
                      )}
                    </td>
                    <td style={{ padding: '12px 16px' }}>
                      <code style={{ background: '#f8fafc', padding: '2px 6px', borderRadius: '4px', border: '1px solid #e2e8f0', color: '#0f172a' }}>
                        {rl.target_path}
                      </code>
                    </td>
                    <td style={{ padding: '12px 16px' }}>
                      <span style={{ fontWeight: 800, color: '#dc2626' }}>{rl.limit_reqs || rl.rate_limit_rpm || 60} req / {rl.window_secs || 60}s</span>
                      <span style={{ fontSize: '11px', color: '#64748b', display: 'block' }}>{lang === 'vi' ? 'Cửa sổ: ' : 'Window: '}{rl.window_secs || 60} {lang === 'vi' ? 'giây' : 'sec'}</span>
                    </td>
                    <td style={{ padding: '12px 16px' }}>
                      {(rl.action === 'block_15m' || rl.penalty_type === 'block_15m') && (
                        <span style={{ padding: '3px 8px', borderRadius: '4px', background: '#fef2f2', color: '#dc2626', border: '1px solid #fecaca', fontSize: '11.5px', fontWeight: 700, display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
                          <i className="fa-solid fa-stopwatch" /> {lang === 'vi' ? 'Cấm Blacklist 15 phút' : 'Ban 15 Mins (Blacklist)'}
                        </span>
                      )}
                      {(rl.action === 'block_1h' || rl.penalty_type === 'block_1h') && (
                        <span style={{ padding: '3px 8px', borderRadius: '4px', background: '#fee2e2', color: '#991b1b', border: '1px solid #fca5a5', fontSize: '11.5px', fontWeight: 700, display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
                          <i className="fa-solid fa-ban" /> {lang === 'vi' ? 'Cấm Blacklist 1 giờ' : 'Ban 1 Hour (Blacklist)'}
                        </span>
                      )}
                      {(rl.action === 'http_429' || rl.action === 'status_429' || rl.penalty_type === 'status_429') && (
                        <span style={{ padding: '3px 8px', borderRadius: '4px', background: '#fef3c7', color: '#d97706', border: '1px solid #fde68a', fontSize: '11.5px', fontWeight: 700, display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
                          <i className="fa-solid fa-hand" /> {lang === 'vi' ? 'Trả mã HTTP 429' : 'Return HTTP 429'}
                        </span>
                      )}
                    </td>
                    <td style={{ padding: '12px 16px' }}>
                      <button
                        type="button"
                        onClick={() => handleToggleRateLimit(rl)}
                        style={{
                          padding: '4px 10px',
                          borderRadius: '12px',
                          border: 'none',
                          fontSize: '11px',
                          fontWeight: 700,
                          cursor: 'pointer',
                          background: rl.enabled ? '#dcfce7' : '#f1f5f9',
                          color: rl.enabled ? '#15803d' : '#64748b',
                        }}
                      >
                        {rl.enabled ? (lang === 'vi' ? 'Đang bật' : 'Enabled') : (lang === 'vi' ? 'Tạm tắt' : 'Disabled')}
                      </button>
                    </td>
                    <td style={{ padding: '12px 16px', textAlign: 'center' }}>
                      <button
                        type="button"
                        onClick={() => handleDeleteRateLimit(rl)}
                        style={{
                          background: 'transparent',
                          border: 'none',
                          color: '#ef4444',
                          cursor: 'pointer',
                          padding: '6px',
                          borderRadius: '4px',
                        }}
                        title={lang === 'vi' ? 'Xóa quy tắc' : 'Delete policy'}
                      >
                        <i className="fa-solid fa-trash-can"></i>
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
  )}

      {/* Modal: View SecRule Code */}
      {showCodeModal && viewingCode && (
        <div
          style={{
            position: 'fixed',
            inset: 0,
            background: 'rgba(15, 23, 42, 0.4)',
            backdropFilter: 'blur(3px)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            zIndex: 999,
          }}
          onClick={() => setShowCodeModal(false)}
        >
          <div
            style={{
              background: '#ffffff',
              borderRadius: '10px',
              border: '1px solid #e2e8f0',
              width: '90%',
              maxWidth: '650px',
              padding: '24px',
              color: '#0f172a',
              boxShadow: '0 20px 25px -5px rgba(0,0,0,0.1)',
            }}
            onClick={(e) => e.stopPropagation()}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '16px' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <i className="fa-solid fa-file-code" style={{ color: '#2563eb', fontSize: '18px' }} />
                <h3 style={{ margin: 0, fontSize: '16px', fontWeight: 700 }}>
                  SecRule Directive: {viewingCode.name}
                </h3>
              </div>
              <button
                onClick={() => setShowCodeModal(false)}
                style={{ background: 'none', border: 'none', color: '#94a3b8', fontSize: '18px', cursor: 'pointer' }}
              >
                <i className="fa-solid fa-xmark" />
              </button>
            </div>

            <pre
              style={{
                background: '#0f172a',
                padding: '16px',
                borderRadius: '8px',
                color: '#34d399',
                fontSize: '13px',
                fontFamily: 'monospace',
                whiteSpace: 'pre-wrap',
                wordBreak: 'break-all',
                maxHeight: '350px',
                overflowY: 'auto',
              }}
            >
              {viewingCode.sec_rule}
            </pre>

            <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: '16px', gap: '10px' }}>
              <button
                onClick={() => {
                  navigator.clipboard.writeText(viewingCode.sec_rule);
                  showToast(lang === 'vi' ? 'Đã sao chép mã SecRule vào Clipboard' : 'SecRule directive copied to clipboard');
                }}
                style={{
                  padding: '8px 16px',
                  borderRadius: '6px',
                  background: '#f1f5f9',
                  border: '1px solid #cbd5e1',
                  color: '#334155',
                  cursor: 'pointer',
                  fontSize: '13px',
                  fontWeight: 600,
                }}
              >
                <i className="fa-solid fa-copy" /> {lang === 'vi' ? 'Sao chép' : 'Copy'}
              </button>
              <button
                onClick={() => setShowCodeModal(false)}
                style={{
                  padding: '8px 16px',
                  borderRadius: '6px',
                  background: '#2563eb',
                  border: 'none',
                  color: '#fff',
                  cursor: 'pointer',
                  fontSize: '13px',
                  fontWeight: 600,
                }}
              >
                {lang === 'vi' ? 'Đóng' : 'Close'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Modal: Add / Edit Rule */}
      {showEditModal && (
        <div
          style={{
            position: 'fixed',
            inset: 0,
            background: 'rgba(15, 23, 42, 0.4)',
            backdropFilter: 'blur(3px)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            zIndex: 999,
          }}
          onClick={() => setShowEditModal(false)}
        >
          <div
            style={{
              background: '#ffffff',
              borderRadius: '10px',
              border: '1px solid #e2e8f0',
              width: '92%',
              maxWidth: '840px',
              maxHeight: '90vh',
              overflowY: 'auto',
              padding: '24px',
              color: '#0f172a',
              boxShadow: '0 20px 25px -5px rgba(0,0,0,0.1)',
            }}
            onClick={(e) => e.stopPropagation()}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '14px' }}>
              <div>
                <h3 style={{ margin: 0, fontSize: '17px', fontWeight: 700, color: '#0f172a' }}>
                  {editingRule
                    ? (lang === 'vi' ? `Chỉnh Sửa Quy Tắc [${editingRule.rule_id}]` : `Edit Rule [${editingRule.rule_id}]`)
                    : (lang === 'vi' ? 'Studio Soạn Thảo & Thử Nghiệm Quy Tắc WAF' : 'Custom WAF Rule Studio & Simulator')}
                </h3>
                <div style={{ fontSize: '12px', color: '#64748b', marginTop: '2px' }}>
                  {lang === 'vi' ? 'Hỗ trợ soạn thảo trực quan không cần code, phạm vi theo từng Website và mô phỏng payload' : 'Visual No-Code Builder, Per-Site Scope & Interactive Payload Simulator'}
                </div>
              </div>
              <button
                onClick={() => setShowEditModal(false)}
                style={{ background: 'none', border: 'none', color: '#94a3b8', fontSize: '18px', cursor: 'pointer' }}
              >
                <i className="fa-solid fa-xmark" />
              </button>
            </div>

            {/* Mode Switcher Tabs */}
            <div style={{ display: 'flex', gap: '8px', borderBottom: '1px solid #e2e8f0', paddingBottom: '12px', marginBottom: '14px' }}>
              <button
                type="button"
                onClick={() => setEditorMode('wizard')}
                style={{
                  padding: '7px 14px',
                  borderRadius: '6px',
                  fontSize: '12.5px',
                  fontWeight: 700,
                  cursor: 'pointer',
                  background: editorMode === 'wizard' ? '#2563eb' : '#f1f5f9',
                  color: editorMode === 'wizard' ? '#ffffff' : '#64748b',
                  border: 'none',
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '6px',
                  transition: 'all 0.15s ease',
                }}
              >
                <i className="fa-solid fa-wand-magic-sparkles" />
                {lang === 'vi' ? 'Bộ Dựng Trực Quan (No-Code Wizard)' : 'Visual No-Code Wizard'}
              </button>
              <button
                type="button"
                onClick={() => setEditorMode('raw')}
                style={{
                  padding: '7px 14px',
                  borderRadius: '6px',
                  fontSize: '12.5px',
                  fontWeight: 700,
                  cursor: 'pointer',
                  background: editorMode === 'raw' ? '#2563eb' : '#f1f5f9',
                  color: editorMode === 'raw' ? '#ffffff' : '#64748b',
                  border: 'none',
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '6px',
                  transition: 'all 0.15s ease',
                }}
              >
                <i className="fa-solid fa-code" />
                {lang === 'vi' ? 'Mã SecRule Thô (Raw Code)' : 'Raw SecRule Directive'}
              </button>
            </div>

            <form onSubmit={handleSubmit} style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
              {/* Row 1: Rule ID + Name + Site Scope */}
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 2fr 1.6fr', gap: '12px' }}>
                <div>
                  <label style={{ display: 'block', fontSize: '12px', fontWeight: 600, color: '#475569', marginBottom: '6px' }}>
                    {lang === 'vi' ? 'Rule ID' : 'Rule ID'}
                  </label>
                  <input
                    type="number"
                    value={formData.rule_id}
                    disabled={!!editingRule}
                    onChange={(e) => {
                      const newId = parseInt(e.target.value) || 0;
                      setFormData({ ...formData, rule_id: newId });
                      if (editorMode === 'wizard') {
                        generateSecRuleFromWizard(wizardData, { ...formData, rule_id: newId });
                      }
                    }}
                    style={{
                      width: '100%',
                      padding: '8px 12px',
                      borderRadius: '6px',
                      background: editingRule ? '#f1f5f9' : '#ffffff',
                      border: '1px solid #cbd5e1',
                      color: '#2563eb',
                      fontFamily: 'monospace',
                      fontWeight: 700,
                    }}
                  />
                </div>
                <div>
                  <label style={{ display: 'block', fontSize: '12px', fontWeight: 600, color: '#475569', marginBottom: '6px' }}>
                    {lang === 'vi' ? 'Tên Quy Tắc *' : 'Rule Name *'}
                  </label>
                  <input
                    type="text"
                    required
                    placeholder={lang === 'vi' ? 'VD: Chặn khai thác lỗ hổng Log4j / RCE' : 'e.g. Block Log4j / RCE Exploit'}
                    value={formData.name}
                    onChange={(e) => {
                      const newName = e.target.value;
                      setFormData({ ...formData, name: newName });
                      if (editorMode === 'wizard' && !wizardData.alertMsg) {
                        generateSecRuleFromWizard({ ...wizardData, alertMsg: newName }, { ...formData, name: newName });
                      }
                    }}
                    style={{
                      width: '100%',
                      padding: '8px 12px',
                      borderRadius: '6px',
                      background: '#ffffff',
                      border: '1px solid #cbd5e1',
                      color: '#0f172a',
                    }}
                  />
                </div>
                <div>
                  <label style={{ display: 'block', fontSize: '12px', fontWeight: 600, color: '#475569', marginBottom: '6px' }}>
                    {lang === 'vi' ? 'Phạm vi Website (Scope)' : 'Target Website'}
                  </label>
                  <select
                    value={formData.site_domain || '*'}
                    onChange={(e) => {
                      const newScope = e.target.value;
                      setFormData({ ...formData, site_domain: newScope });
                      if (editorMode === 'wizard') {
                        generateSecRuleFromWizard(wizardData, { ...formData, site_domain: newScope });
                      }
                    }}
                    style={{
                      width: '100%',
                      padding: '8px 12px',
                      borderRadius: '6px',
                      background: '#ffffff',
                      border: '1px solid #cbd5e1',
                      color: '#0f172a',
                      fontSize: '12.5px',
                    }}
                  >
                    <option value="*">{lang === 'vi' ? '🌍 Toàn cục (Global - Mọi Site)' : '🌍 Global (All Sites)'}</option>
                    {sites.map((s) => (
                      <option key={s.id} value={s.domain}>
                        🌐 {s.domain} ({s.name})
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              {/* Description */}
              <div>
                <label style={{ display: 'block', fontSize: '12px', fontWeight: 600, color: '#475569', marginBottom: '6px' }}>
                  {lang === 'vi' ? 'Mô Tả Chi Tiết' : 'Description'}
                </label>
                <input
                  type="text"
                  placeholder={lang === 'vi' ? 'Mô tả hành vi hoặc CVE bảo mật liên quan' : 'Describe behavior or associated CVE'}
                  value={formData.description}
                  onChange={(e) => setFormData({ ...formData, description: e.target.value })}
                  style={{
                    width: '100%',
                    padding: '8px 12px',
                    borderRadius: '6px',
                    background: '#ffffff',
                    border: '1px solid #cbd5e1',
                    color: '#0f172a',
                  }}
                />
              </div>

              {/* Mode 1: No-Code Visual Wizard */}
              {editorMode === 'wizard' ? (
                <div style={{ background: '#f8fafc', padding: '16px', borderRadius: '8px', border: '1px solid #e2e8f0', display: 'flex', flexDirection: 'column', gap: '12px' }}>
                  <div style={{ fontSize: '13px', fontWeight: 700, color: '#1e293b', display: 'flex', alignItems: 'center', gap: '6px' }}>
                    <i className="fa-solid fa-sliders" style={{ color: '#2563eb' }} />
                    {lang === 'vi' ? 'Điều Kiện Phát Hiện (Inspection Logic)' : 'Inspection Logic'}
                  </div>

                  <div style={{ display: 'grid', gridTemplateColumns: '1.2fr 1fr 2fr', gap: '10px' }}>
                    <div>
                      <label style={{ display: 'block', fontSize: '11.5px', fontWeight: 600, color: '#64748b', marginBottom: '4px' }}>
                        {lang === 'vi' ? 'Biến cần quét (Variable)' : 'Variable'}
                      </label>
                      <select
                        value={wizardData.targetVar}
                        onChange={(e) => updateWizardField('targetVar', e.target.value)}
                        style={{ width: '100%', padding: '7px 10px', borderRadius: '5px', border: '1px solid #cbd5e1', fontSize: '12px', background: '#fff' }}
                      >
                        <option value="ARGS">ARGS (Tham số URL & Body)</option>
                        <option value="REQUEST_URI">REQUEST_URI (Đường dẫn URL)</option>
                        <option value="REQUEST_HEADERS:User-Agent">REQUEST_HEADERS:User-Agent</option>
                        <option value="REQUEST_BODY">REQUEST_BODY (Nội dung Body POST)</option>
                        <option value="REQUEST_COOKIES">REQUEST_COOKIES (Cookies phiên)</option>
                      </select>
                    </div>

                    <div>
                      <label style={{ display: 'block', fontSize: '11.5px', fontWeight: 600, color: '#64748b', marginBottom: '4px' }}>
                        {lang === 'vi' ? 'Toán tử so khớp' : 'Operator'}
                      </label>
                      <select
                        value={wizardData.operator}
                        onChange={(e) => updateWizardField('operator', e.target.value)}
                        style={{ width: '100%', padding: '7px 10px', borderRadius: '5px', border: '1px solid #cbd5e1', fontSize: '12px', background: '#fff' }}
                      >
                        <option value="@rx">@rx (Regex Pattern)</option>
                        <option value="@contains">@contains (Chứa chuỗi con)</option>
                        <option value="@beginsWith">@beginsWith (Bắt đầu bằng)</option>
                        <option value="@streq">@streq (Bằng chính xác 100%)</option>
                      </select>
                    </div>

                    <div>
                      <label style={{ display: 'block', fontSize: '11.5px', fontWeight: 600, color: '#64748b', marginBottom: '4px' }}>
                        {lang === 'vi' ? 'Chuỗi kiểm tra / Biểu thức Regex *' : 'Pattern / Regex Value *'}
                      </label>
                      <input
                        type="text"
                        required
                        placeholder="VD: (?i)(union\s+select|select\s+.*from)"
                        value={wizardData.pattern}
                        onChange={(e) => updateWizardField('pattern', e.target.value)}
                        style={{ width: '100%', padding: '7px 10px', borderRadius: '5px', border: '1px solid #cbd5e1', fontSize: '12px', background: '#fff', fontFamily: 'monospace' }}
                      />
                    </div>
                  </div>

                  <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 2fr', gap: '10px' }}>
                    <div>
                      <label style={{ display: 'block', fontSize: '11.5px', fontWeight: 600, color: '#64748b', marginBottom: '4px' }}>
                        {lang === 'vi' ? 'Mức độ nghiêm trọng' : 'Severity'}
                      </label>
                      <select
                        value={formData.severity}
                        onChange={(e) => {
                          const newSev = e.target.value;
                          setFormData({ ...formData, severity: newSev });
                          generateSecRuleFromWizard(wizardData, { ...formData, severity: newSev });
                        }}
                        style={{ width: '100%', padding: '7px 10px', borderRadius: '5px', border: '1px solid #cbd5e1', fontSize: '12px', background: '#fff' }}
                      >
                        <option value="CRITICAL">CRITICAL (Cực kỳ nghiêm trọng - 2)</option>
                        <option value="ERROR">ERROR (Lỗi cao - 3)</option>
                        <option value="WARNING">WARNING (Cảnh báo - 4)</option>
                        <option value="NOTICE">NOTICE (Thông báo - 5)</option>
                      </select>
                    </div>

                    <div>
                      <label style={{ display: 'block', fontSize: '11.5px', fontWeight: 600, color: '#64748b', marginBottom: '4px' }}>
                        {lang === 'vi' ? 'Hành vi can thiệp' : 'Action'}
                      </label>
                      <select
                        value={formData.action}
                        onChange={(e) => {
                          const newAct = e.target.value;
                          setFormData({ ...formData, action: newAct });
                          generateSecRuleFromWizard(wizardData, { ...formData, action: newAct });
                        }}
                        style={{ width: '100%', padding: '7px 10px', borderRadius: '5px', border: '1px solid #cbd5e1', fontSize: '12px', background: '#fff' }}
                      >
                        <option value="deny">403 Deny (Chặn tức thì)</option>
                        <option value="drop">Silent Drop (Ngắt kết nối)</option>
                        <option value="allow">Allow (Cho phép)</option>
                      </select>
                    </div>

                    <div>
                      <label style={{ display: 'block', fontSize: '11.5px', fontWeight: 600, color: '#64748b', marginBottom: '4px' }}>
                        {lang === 'vi' ? 'Thông điệp cảnh báo (Log Message)' : 'Alert Message'}
                      </label>
                      <input
                        type="text"
                        value={wizardData.alertMsg}
                        onChange={(e) => updateWizardField('alertMsg', e.target.value)}
                        style={{ width: '100%', padding: '7px 10px', borderRadius: '5px', border: '1px solid #cbd5e1', fontSize: '12px', background: '#fff' }}
                      />
                    </div>
                  </div>

                  {/* Auto-generated Preview */}
                  <div>
                    <label style={{ display: 'block', fontSize: '11px', fontWeight: 600, color: '#64748b', marginBottom: '4px' }}>
                      {lang === 'vi' ? 'Mã SecRule tự động sinh (Live Preview):' : 'Auto-generated SecRule Preview:'}
                    </label>
                    <pre style={{ margin: 0, padding: '8px 12px', background: '#0f172a', color: '#34d399', borderRadius: '6px', fontSize: '11.5px', fontFamily: 'monospace', overflowX: 'auto', whiteSpace: 'pre-wrap' }}>
                      {formData.sec_rule}
                    </pre>
                  </div>
                </div>
              ) : (
                /* Mode 2: Raw Code Directive Editor */
                <div>
                  <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: '12px', marginBottom: '12px' }}>
                    <div>
                      <label style={{ display: 'block', fontSize: '12px', fontWeight: 600, color: '#475569', marginBottom: '6px' }}>
                        {lang === 'vi' ? 'Mức độ nghiêm trọng' : 'Severity'}
                      </label>
                      <select
                        value={formData.severity}
                        onChange={(e) => setFormData({ ...formData, severity: e.target.value })}
                        style={{ width: '100%', padding: '8px 12px', borderRadius: '6px', background: '#ffffff', border: '1px solid #cbd5e1', color: '#0f172a' }}
                      >
                        <option value="CRITICAL">CRITICAL (Cực kỳ nghiêm trọng - 2)</option>
                        <option value="ERROR">ERROR (Lỗi cao - 3)</option>
                        <option value="WARNING">WARNING (Cảnh báo - 4)</option>
                        <option value="NOTICE">NOTICE (Ghi nhận thông báo - 5)</option>
                      </select>
                    </div>
                    <div>
                      <label style={{ display: 'block', fontSize: '12px', fontWeight: 600, color: '#475569', marginBottom: '6px' }}>
                        {lang === 'vi' ? 'Hành vi can thiệp' : 'Action'}
                      </label>
                      <select
                        value={formData.action}
                        onChange={(e) => setFormData({ ...formData, action: e.target.value })}
                        style={{ width: '100%', padding: '8px 12px', borderRadius: '6px', background: '#ffffff', border: '1px solid #cbd5e1', color: '#0f172a' }}
                      >
                        <option value="deny">403 Deny</option>
                        <option value="drop">Silent Drop</option>
                        <option value="allow">Allow</option>
                      </select>
                    </div>
                    <div>
                      <label style={{ display: 'block', fontSize: '12px', fontWeight: 600, color: '#475569', marginBottom: '6px' }}>
                        {lang === 'vi' ? 'Giai đoạn (Phase)' : 'Phase'}
                      </label>
                      <select
                        value={formData.phase}
                        onChange={(e) => setFormData({ ...formData, phase: parseInt(e.target.value) || 2 })}
                        style={{ width: '100%', padding: '8px 12px', borderRadius: '6px', background: '#ffffff', border: '1px solid #cbd5e1', color: '#0f172a' }}
                      >
                        <option value={1}>Phase 1 ({lang === 'vi' ? 'Headers / URL' : 'Headers / URL'})</option>
                        <option value={2}>Phase 2 ({lang === 'vi' ? 'Body / POST Data' : 'Body / POST Data'})</option>
                      </select>
                    </div>
                  </div>

                  <div>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '6px' }}>
                      <label style={{ fontSize: '12px', fontWeight: 600, color: '#475569' }}>
                        {lang === 'vi' ? 'Nội dung SecRule (Coraza / ModSecurity v2 Syntax) *' : 'SecRule Directive (Coraza / ModSecurity Syntax) *'}
                      </label>
                      <button
                        type="button"
                        onClick={handleTestSyntax}
                        style={{ background: '#f1f5f9', border: '1px solid #cbd5e1', color: '#2563eb', padding: '3px 10px', borderRadius: '4px', fontSize: '11px', fontWeight: 600, cursor: 'pointer' }}
                      >
                        <i className="fa-solid fa-vial-circle-check" /> {lang === 'vi' ? 'Kiểm tra cú pháp' : 'Test Syntax'}
                      </button>
                    </div>

                    <textarea
                      rows={6}
                      required
                      value={formData.sec_rule}
                      onChange={(e) => {
                        setFormData({ ...formData, sec_rule: e.target.value });
                        setSyntaxCheck(null);
                      }}
                      style={{
                        width: '100%',
                        padding: '10px 12px',
                        borderRadius: '6px',
                        background: '#0f172a',
                        border: '1px solid #cbd5e1',
                        color: '#34d399',
                        fontFamily: 'monospace',
                        fontSize: '12px',
                        lineHeight: 1.4,
                      }}
                    />

                    {syntaxCheck && (
                      <div
                        style={{
                          marginTop: '6px',
                          padding: '8px 12px',
                          borderRadius: '4px',
                          fontSize: '12px',
                          background: syntaxCheck.valid ? '#f0fdf4' : '#fef2f2',
                          color: syntaxCheck.valid ? '#16a34a' : '#dc2626',
                          border: `1px solid ${syntaxCheck.valid ? '#bbf7d0' : '#fecaca'}`,
                          fontWeight: 600,
                        }}
                      >
                        <i className={syntaxCheck.valid ? 'fa-solid fa-circle-check' : 'fa-solid fa-circle-exclamation'} />{' '}
                        {syntaxCheck.message || syntaxCheck.error}
                      </div>
                    )}
                  </div>
                </div>
              )}

              {/* Feature 1: Interactive Rule Simulator Sandbox */}
              <div
                style={{
                  background: '#0f172a',
                  borderRadius: '8px',
                  padding: '14px',
                  border: '1px solid #1e293b',
                  color: '#f8fafc',
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '8px' }}>
                  <div style={{ fontSize: '12.5px', fontWeight: 700, color: '#38bdf8', display: 'flex', alignItems: 'center', gap: '6px' }}>
                    <i className="fa-solid fa-flask-vial" />
                    {lang === 'vi' ? 'Hộp Cát Thử Nghiệm Payload Trực Tiếp (Interactive Simulator)' : 'Interactive Payload Simulator Sandbox'}
                  </div>
                  <span style={{ fontSize: '11px', color: '#94a3b8' }}>
                    {lang === 'vi' ? 'Thử nghiệm trước khi lưu để chống báo động giả' : 'Simulate before save to prevent False Positives'}
                  </span>
                </div>

                {/* Quick Test Chips */}
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px', marginBottom: '10px' }}>
                  <span style={{ fontSize: '11px', color: '#64748b', alignSelf: 'center', marginRight: '4px' }}>
                    {lang === 'vi' ? 'Mẫu test nhanh:' : 'Quick tests:'}
                  </span>
                  {[
                    { label: 'SQLi Attack', payload: "?id=1' UNION SELECT 1,2,3--" },
                    { label: 'XSS Script', payload: "<script>alert('xss')</script>" },
                    { label: 'Spring4Shell', payload: 'class.module.classLoader.resources=exploit' },
                    { label: 'Path Traversal', payload: '../../../../etc/passwd' },
                    { label: 'Scanner UA', payload: 'sqlmap/1.7#stable' },
                    { label: 'Safe Traffic', payload: 'q=laptop&sort=price_asc' },
                  ].map((chip) => (
                    <button
                      key={chip.label}
                      type="button"
                      onClick={() => handleRunSimulation(chip.payload)}
                      style={{
                        padding: '3px 8px',
                        background: '#1e293b',
                        border: '1px solid #334155',
                        color: '#cbd5e1',
                        borderRadius: '4px',
                        fontSize: '11px',
                        cursor: 'pointer',
                        transition: 'all 0.15s ease',
                      }}
                      onMouseEnter={(e) => (e.target.style.background = '#334155')}
                      onMouseLeave={(e) => (e.target.style.background = '#1e293b')}
                    >
                      {chip.label}
                    </button>
                  ))}
                </div>

                {/* Simulator Input Bar */}
                <div style={{ display: 'flex', gap: '8px' }}>
                  <input
                    type="text"
                    placeholder={lang === 'vi' ? 'Nhập chuỗi payload kiểm thử (vd: ?id=1 UNION SELECT...)' : 'Input test payload string...'}
                    value={simPayload}
                    onChange={(e) => setSimPayload(e.target.value)}
                    style={{
                      flex: 1,
                      padding: '8px 12px',
                      borderRadius: '5px',
                      background: '#1e293b',
                      border: '1px solid #334155',
                      color: '#f8fafc',
                      fontSize: '12px',
                      fontFamily: 'monospace',
                      outline: 'none',
                    }}
                  />
                  <button
                    type="button"
                    disabled={simLoading}
                    onClick={() => handleRunSimulation()}
                    style={{
                      padding: '8px 16px',
                      borderRadius: '5px',
                      background: '#3b82f6',
                      color: '#fff',
                      border: 'none',
                      fontSize: '12px',
                      fontWeight: 700,
                      cursor: 'pointer',
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: '6px',
                    }}
                  >
                    {simLoading ? (
                      <i className="fa-solid fa-spinner fa-spin" />
                    ) : (
                      <i className="fa-solid fa-bolt" />
                    )}
                    {lang === 'vi' ? 'Chạy Thử' : 'Simulate'}
                  </button>
                </div>

                {/* Simulator Live Result Card */}
                {simResult && (
                  <div
                    style={{
                      marginTop: '10px',
                      padding: '10px 14px',
                      borderRadius: '6px',
                      background: simResult.matched ? 'rgba(239, 68, 68, 0.15)' : 'rgba(34, 197, 94, 0.15)',
                      border: `1px solid ${simResult.matched ? '#ef4444' : '#22c55e'}`,
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      fontSize: '12px',
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                      <i
                        className={simResult.matched ? 'fa-solid fa-shield-virus' : 'fa-solid fa-circle-check'}
                        style={{ color: simResult.matched ? '#f87171' : '#4ade80', fontSize: '15px' }}
                      />
                      <div>
                        <span style={{ fontWeight: 700, color: simResult.matched ? '#fca5a5' : '#86efac' }}>
                          {simResult.matched ? (lang === 'vi' ? 'KẾT QUẢ: BỊ CHẶN (MATCHED)' : 'RESULT: BLOCKED (MATCHED)') : (lang === 'vi' ? 'KẾT QUẢ: CHO PHÉP QUA (SAFE)' : 'RESULT: PASSED (SAFE)')}
                        </span>
                        <div style={{ color: '#cbd5e1', fontSize: '11.5px', marginTop: '2px' }}>
                          {simResult.message}
                        </div>
                      </div>
                    </div>
                    {simResult.matched && (
                      <span
                        style={{
                          padding: '3px 8px',
                          borderRadius: '4px',
                          background: '#dc2626',
                          color: '#fff',
                          fontWeight: 700,
                          fontSize: '11px',
                          fontFamily: 'monospace',
                        }}
                      >
                        {simResult.action || '403 Forbidden'}
                      </span>
                    )}
                  </div>
                )}
              </div>

              {/* Form Action Buttons */}
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '10px', marginTop: '4px' }}>
                <button
                  type="button"
                  onClick={() => setShowEditModal(false)}
                  style={{
                    padding: '8px 16px',
                    borderRadius: '6px',
                    background: '#f1f5f9',
                    border: '1px solid #cbd5e1',
                    color: '#475569',
                    cursor: 'pointer',
                    fontWeight: 600,
                  }}
                >
                  {lang === 'vi' ? 'Hủy' : 'Cancel'}
                </button>
                <button
                  type="submit"
                  disabled={actionLoading}
                  style={{
                    padding: '8px 20px',
                    borderRadius: '6px',
                    background: '#2563eb',
                    border: 'none',
                    color: '#fff',
                    cursor: 'pointer',
                    fontWeight: 600,
                  }}
                >
                  {actionLoading ? (
                    <span>
                      <i className="fa-solid fa-spinner fa-spin" /> {lang === 'vi' ? 'Đang lưu...' : 'Saving...'}
                    </span>
                  ) : editingRule ? (
                    lang === 'vi' ? 'Cập Nhật Quy Tắc' : 'Update Rule'
                  ) : (
                    lang === 'vi' ? 'Lưu & Áp Dụng Ngay' : 'Save & Hot-Reload'
                  )}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Modal: Add Rule Exclusion */}
      {showExclusionModal && (
        <div
          style={{
            position: 'fixed',
            inset: 0,
            background: 'rgba(15, 23, 42, 0.45)',
            backdropFilter: 'blur(3px)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            zIndex: 999,
            padding: '16px',
          }}
          onClick={() => setShowExclusionModal(false)}
        >
          <div
            style={{
              background: '#ffffff',
              borderRadius: '12px',
              border: '1px solid #e2e8f0',
              width: '100%',
              maxWidth: '600px',
              boxShadow: '0 25px 50px -12px rgba(0,0,0,0.25)',
              overflow: 'hidden',
            }}
            onClick={(e) => e.stopPropagation()}
          >
            <div
              style={{
                padding: '16px 20px',
                borderBottom: '1px solid #e2e8f0',
                background: '#f8fafc',
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                <i className="fa-solid fa-shield-halved" style={{ color: '#2563eb', fontSize: '18px' }} />
                <h3 style={{ margin: 0, fontSize: '15px', fontWeight: 800, color: '#0f172a' }}>
                  {lang === 'vi' ? 'Thêm Ngoại Lệ CRS (Rule Exclusion)' : 'Add CRS Rule Exclusion'}
                </h3>
              </div>
              <button
                onClick={() => setShowExclusionModal(false)}
                style={{ background: 'none', border: 'none', color: '#94a3b8', fontSize: '18px', cursor: 'pointer' }}
              >
                <i className="fa-solid fa-xmark" />
              </button>
            </div>

            <form onSubmit={handleSaveExclusion} style={{ padding: '20px' }}>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 2fr', gap: '14px', marginBottom: '14px' }}>
                <div>
                  <label style={{ display: 'block', fontSize: '11px', fontWeight: 700, color: '#475569', textTransform: 'uppercase', marginBottom: '4px' }}>
                    Rule ID
                  </label>
                  <input
                    type="number"
                    required
                    value={exclusionForm.rule_id}
                    onChange={(e) => setExclusionForm({ ...exclusionForm, rule_id: e.target.value })}
                    style={{
                      width: '100%',
                      padding: '8px 12px',
                      borderRadius: '6px',
                      border: '1px solid #cbd5e1',
                      fontSize: '13px',
                      background: '#f8fafc',
                      fontWeight: 700,
                    }}
                  />
                </div>
                <div>
                  <label style={{ display: 'block', fontSize: '11px', fontWeight: 700, color: '#475569', textTransform: 'uppercase', marginBottom: '4px' }}>
                    {lang === 'vi' ? 'Tên Ngoại Lệ' : 'Exclusion Name'}
                  </label>
                  <input
                    type="text"
                    required
                    value={exclusionForm.rule_name}
                    onChange={(e) => setExclusionForm({ ...exclusionForm, rule_name: e.target.value })}
                    placeholder={lang === 'vi' ? 'VD: XSS Filter - Admin Editor' : 'e.g. XSS Filter - Admin Editor'}
                    style={{
                      width: '100%',
                      padding: '8px 12px',
                      borderRadius: '6px',
                      border: '1px solid #cbd5e1',
                      fontSize: '13px',
                    }}
                  />
                </div>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '14px', marginBottom: '14px' }}>
                <div>
                  <label style={{ display: 'block', fontSize: '11px', fontWeight: 700, color: '#475569', textTransform: 'uppercase', marginBottom: '4px' }}>
                    {lang === 'vi' ? 'Domain Áp Dụng' : 'Target Domain'}
                  </label>
                  <input
                    type="text"
                    required
                    value={exclusionForm.site_domain}
                    onChange={(e) => setExclusionForm({ ...exclusionForm, site_domain: e.target.value })}
                    placeholder={lang === 'vi' ? '* hoặc blog.company.com' : '* or blog.company.com'}
                    style={{
                      width: '100%',
                      padding: '8px 12px',
                      borderRadius: '6px',
                      border: '1px solid #cbd5e1',
                      fontSize: '13px',
                    }}
                  />
                  <div style={{ fontSize: '11px', color: '#64748b', marginTop: '3px' }}>{lang === 'vi' ? 'Nhập * để áp dụng toàn hệ thống' : 'Use * to apply system-wide'}</div>
                </div>

                <div>
                  <label style={{ display: 'block', fontSize: '11px', fontWeight: 700, color: '#475569', textTransform: 'uppercase', marginBottom: '4px' }}>
                    {lang === 'vi' ? 'Đường Dẫn / URI Prefix' : 'Target URI / Path'}
                  </label>
                  <input
                    type="text"
                    required
                    value={exclusionForm.target_path}
                    onChange={(e) => setExclusionForm({ ...exclusionForm, target_path: e.target.value })}
                    placeholder="/admin/editor/*"
                    style={{
                      width: '100%',
                      padding: '8px 12px',
                      borderRadius: '6px',
                      border: '1px solid #cbd5e1',
                      fontSize: '13px',
                      fontFamily: 'monospace',
                    }}
                  />
                  <div style={{ fontSize: '11px', color: '#64748b', marginTop: '3px' }}>{lang === 'vi' ? 'Tiền tố URI khớp chuỗi' : 'URI path prefix match'}</div>
                </div>
              </div>

              <div style={{ marginBottom: '14px' }}>
                <label style={{ display: 'block', fontSize: '11px', fontWeight: 700, color: '#1d4ed8', textTransform: 'uppercase', marginBottom: '4px' }}>
                  {lang === 'vi' ? 'Tham Số Cần Bỏ Qua (Target Parameter — Bỏ trống nếu muốn áp dụng toàn bộ URL)' : 'Target Parameter (Leave blank to apply to entire URL)'}
                </label>
                <input
                  type="text"
                  value={exclusionForm.target_param || ''}
                  onChange={(e) => setExclusionForm({ ...exclusionForm, target_param: e.target.value })}
                  placeholder={lang === 'vi' ? 'VD: ARGS:comment, ARGS:editor_html, REQUEST_COOKIES:session_id' : 'e.g. ARGS:comment, ARGS:editor_html, REQUEST_COOKIES:session_id'}
                  style={{
                    width: '100%',
                    padding: '8px 12px',
                    borderRadius: '6px',
                    border: '1px solid #7dd3fc',
                    fontSize: '13px',
                    fontFamily: 'monospace',
                  }}
                />
                <div style={{ fontSize: '11px', color: '#2563eb', marginTop: '3px' }}>
                  {lang === 'vi'
                    ? 'Chuẩn CRS: ctl:ruleRemoveTargetById giúp chỉ bỏ qua tham số chỉ định, bảo toàn an ninh cho các tham số khác.'
                    : 'CRS Best Practice: ctl:ruleRemoveTargetById suppresses false positives for target parameter only, preserving full inspection elsewhere.'}
                </div>
              </div>

              <div style={{ marginBottom: '16px' }}>
                <label style={{ display: 'block', fontSize: '11px', fontWeight: 700, color: '#475569', textTransform: 'uppercase', marginBottom: '4px' }}>
                  {lang === 'vi' ? 'Lý Do / Ghi Chú Nghiệp Vụ' : 'Business Rationale / Notes'}
                </label>
                <input
                  type="text"
                  value={exclusionForm.description}
                  onChange={(e) => setExclusionForm({ ...exclusionForm, description: e.target.value })}
                  placeholder={lang === 'vi' ? 'Khách hàng gõ dấu ngoặc kép hoặc HTML hợp lệ...' : 'Valid customer input containing quotes or HTML...'}
                  style={{
                    width: '100%',
                    padding: '8px 12px',
                    borderRadius: '6px',
                    border: '1px solid #cbd5e1',
                    fontSize: '13px',
                  }}
                />
              </div>

              {/* Preview Directive */}
              <div
                style={{
                  background: '#0f172a',
                  borderRadius: '8px',
                  padding: '12px 14px',
                  marginBottom: '18px',
                  border: '1px solid #334155',
                }}
              >
                <div style={{ fontSize: '11px', color: '#94a3b8', fontWeight: 700, marginBottom: '4px', textTransform: 'uppercase' }}>
                  {lang === 'vi' ? 'Chỉ thị Coraza SPOA sẽ được sinh tự động:' : 'Generated Coraza Directive Preview:'}
                </div>
                <code style={{ fontSize: '12px', color: '#38bdf8', fontFamily: 'monospace', wordBreak: 'break-all', display: 'block' }}>
                  {exclusionForm.target_param && exclusionForm.target_param.trim()
                    ? `SecRule REQUEST_URI "@beginsWith ${exclusionForm.target_path || '/'}" "id:3000XX,phase:${exclusionForm.phase || 2},pass,nolog,ctl:ruleRemoveTargetById=${exclusionForm.rule_id || 0};${exclusionForm.target_param.trim()}"`
                    : `SecRule REQUEST_URI "@beginsWith ${exclusionForm.target_path || '/'}" "id:3000XX,phase:${exclusionForm.phase || 2},pass,nolog,ctl:ruleRemoveById=${exclusionForm.rule_id || 0}"`}
                </code>
              </div>

              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '10px' }}>
                <button
                  type="button"
                  onClick={() => setShowExclusionModal(false)}
                  style={{
                    padding: '8px 16px',
                    borderRadius: '6px',
                    background: '#f1f5f9',
                    border: '1px solid #cbd5e1',
                    color: '#475569',
                    fontSize: '13px',
                    fontWeight: 600,
                    cursor: 'pointer',
                  }}
                >
                  {lang === 'vi' ? 'Hủy' : 'Cancel'}
                </button>
                <button
                  type="submit"
                  disabled={actionLoading}
                  style={{
                    padding: '8px 20px',
                    borderRadius: '6px',
                    background: '#2563eb',
                    border: 'none',
                    color: '#fff',
                    fontSize: '13px',
                    fontWeight: 700,
                    cursor: 'pointer',
                    display: 'flex',
                    alignItems: 'center',
                    gap: '8px',
                  }}
                >
                  <i className={`fa-solid ${actionLoading ? 'fa-spinner fa-spin' : 'fa-bolt'}`} />
                  <span>{actionLoading ? (lang === 'vi' ? 'Đang kích hoạt...' : 'Activating...') : (lang === 'vi' ? 'Kích Hoạt Ngoại Lệ Ngay' : 'Apply Exclusion')}</span>
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Modal: Add Rate Limit Rule */}
      {showRateLimitModal && (
        <div
          style={{
            position: 'fixed',
            inset: 0,
            background: 'rgba(15, 23, 42, 0.45)',
            backdropFilter: 'blur(3px)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            zIndex: 999,
            padding: '16px',
          }}
          onClick={() => setShowRateLimitModal(false)}
        >
          <div
            style={{
              background: '#ffffff',
              borderRadius: '12px',
              border: '1px solid #e2e8f0',
              width: '100%',
              maxWidth: '600px',
              boxShadow: '0 25px 50px -12px rgba(0,0,0,0.25)',
              overflow: 'hidden',
            }}
            onClick={(e) => e.stopPropagation()}
          >
            <div
              style={{
                padding: '16px 20px',
                borderBottom: '1px solid #e2e8f0',
                background: '#f8fafc',
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                <i className="fa-solid fa-gauge-high" style={{ color: '#dc2626', fontSize: '18px' }} />
                <h3 style={{ margin: 0, fontSize: '15px', fontWeight: 800, color: '#0f172a' }}>
                  {lang === 'vi' ? 'Thêm Quy Tắc Rate Limiting (Chống HTTP Flood)' : 'Add Rate Limiting Policy'}
                </h3>
              </div>
              <button
                onClick={() => setShowRateLimitModal(false)}
                style={{ background: 'none', border: 'none', color: '#94a3b8', fontSize: '18px', cursor: 'pointer' }}
              >
                <i className="fa-solid fa-xmark" />
              </button>
            </div>

            <form onSubmit={handleSaveRateLimit} style={{ padding: '20px' }}>
              <div style={{ marginBottom: '14px' }}>
                <label style={{ display: 'block', fontSize: '11px', fontWeight: 700, color: '#475569', textTransform: 'uppercase', marginBottom: '4px' }}>
                  {lang === 'vi' ? 'Tên Quy Tắc' : 'Policy Name'}
                </label>
                <input
                  type="text"
                  required
                  value={rateLimitForm.name}
                  onChange={(e) => setRateLimitForm({ ...rateLimitForm, name: e.target.value })}
                  placeholder={lang === 'vi' ? 'VD: Chống Brute Force /login' : 'e.g. Anti-Brute Force /login'}
                  style={{
                    width: '100%',
                    padding: '8px 12px',
                    borderRadius: '6px',
                    border: '1px solid #cbd5e1',
                    fontSize: '13px',
                  }}
                />
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '14px', marginBottom: '14px' }}>
                <div>
                  <label style={{ display: 'block', fontSize: '11px', fontWeight: 700, color: '#475569', textTransform: 'uppercase', marginBottom: '4px' }}>
                    {lang === 'vi' ? 'Domain Áp Dụng' : 'Target Domain'}
                  </label>
                  <input
                    type="text"
                    required
                    value={rateLimitForm.site_domain}
                    onChange={(e) => setRateLimitForm({ ...rateLimitForm, site_domain: e.target.value })}
                    placeholder={lang === 'vi' ? '* hoặc api.company.com' : '* or api.company.com'}
                    style={{
                      width: '100%',
                      padding: '8px 12px',
                      borderRadius: '6px',
                      border: '1px solid #cbd5e1',
                      fontSize: '13px',
                    }}
                  />
                  <div style={{ fontSize: '11px', color: '#64748b', marginTop: '3px' }}>{lang === 'vi' ? 'Nhập * để áp dụng toàn site' : 'Use * to apply to all sites'}</div>
                </div>

                <div>
                  <label style={{ display: 'block', fontSize: '11px', fontWeight: 700, color: '#475569', textTransform: 'uppercase', marginBottom: '4px' }}>
                    {lang === 'vi' ? 'Đường Dẫn / URI Prefix' : 'Protected URI Prefix'}
                  </label>
                  <input
                    type="text"
                    required
                    value={rateLimitForm.target_path}
                    onChange={(e) => setRateLimitForm({ ...rateLimitForm, target_path: e.target.value })}
                    placeholder="/api/auth/login"
                    style={{
                      width: '100%',
                      padding: '8px 12px',
                      borderRadius: '6px',
                      border: '1px solid #cbd5e1',
                      fontSize: '13px',
                      fontFamily: 'monospace',
                    }}
                  />
                  <div style={{ fontSize: '11px', color: '#64748b', marginTop: '3px' }}>{lang === 'vi' ? 'Đường dẫn cần bảo vệ' : 'Target URI to protect'}</div>
                </div>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '14px', marginBottom: '14px' }}>
                <div>
                  <label style={{ display: 'block', fontSize: '11px', fontWeight: 700, color: '#475569', textTransform: 'uppercase', marginBottom: '4px' }}>
                    {lang === 'vi' ? 'Ngưỡng Tối Đa (Requests / Phút)' : 'Threshold (Requests / Min)'}
                  </label>
                  <input
                    type="number"
                    required
                    min={1}
                    value={rateLimitForm.rate_limit_rpm}
                    onChange={(e) => setRateLimitForm({ ...rateLimitForm, rate_limit_rpm: e.target.value })}
                    style={{
                      width: '100%',
                      padding: '8px 12px',
                      borderRadius: '6px',
                      border: '1px solid #cbd5e1',
                      fontSize: '13px',
                      fontWeight: 700,
                      color: '#dc2626',
                    }}
                  />
                </div>

                <div>
                  <label style={{ display: 'block', fontSize: '11px', fontWeight: 700, color: '#475569', textTransform: 'uppercase', marginBottom: '4px' }}>
                    {lang === 'vi' ? 'Ngưỡng Bùng Nổ (Burst Buffer)' : 'Burst Buffer'}
                  </label>
                  <input
                    type="number"
                    min={0}
                    value={rateLimitForm.burst_limit}
                    onChange={(e) => setRateLimitForm({ ...rateLimitForm, burst_limit: e.target.value })}
                    style={{
                      width: '100%',
                      padding: '8px 12px',
                      borderRadius: '6px',
                      border: '1px solid #cbd5e1',
                      fontSize: '13px',
                    }}
                  />
                </div>
              </div>

              <div style={{ marginBottom: '14px' }}>
                <label style={{ display: 'block', fontSize: '11px', fontWeight: 700, color: '#475569', textTransform: 'uppercase', marginBottom: '4px' }}>
                  {lang === 'vi' ? 'Hình Phạt Khi Vượt Ngưỡng (Penalty Action)' : 'Penalty Action'}
                </label>
                <select
                  value={rateLimitForm.penalty_type}
                  onChange={(e) => setRateLimitForm({ ...rateLimitForm, penalty_type: e.target.value })}
                  style={{
                    width: '100%',
                    padding: '8px 12px',
                    borderRadius: '6px',
                    border: '1px solid #cbd5e1',
                    fontSize: '13px',
                    background: '#ffffff',
                    fontWeight: 600,
                  }}
                >
                  <option value="block_15m">{lang === 'vi' ? '🔴 Tự động cấm IP tạm thời 15 phút (Đẩy vào Blacklist)' : '🔴 Auto-ban IP for 15 minutes (Push to Blacklist)'}</option>
                  <option value="block_1h">{lang === 'vi' ? '🔴 Tự động cấm IP tạm thời 1 giờ (Đẩy vào Blacklist)' : '🔴 Auto-ban IP for 1 hour (Push to Blacklist)'}</option>
                  <option value="status_429">{lang === 'vi' ? '🟡 Trả về mã lỗi HTTP 429 Too Many Requests' : '🟡 Return HTTP 429 Too Many Requests'}</option>
                </select>
              </div>

              <div style={{ marginBottom: '18px' }}>
                <label style={{ display: 'block', fontSize: '11px', fontWeight: 700, color: '#475569', textTransform: 'uppercase', marginBottom: '4px' }}>
                  {lang === 'vi' ? 'Mô Tả / Ghi Chú' : 'Description / Notes'}
                </label>
                <input
                  type="text"
                  value={rateLimitForm.description}
                  onChange={(e) => setRateLimitForm({ ...rateLimitForm, description: e.target.value })}
                  placeholder={lang === 'vi' ? 'Bảo vệ endpoint xác thực tài khoản...' : 'Protect authentication endpoint...'}
                  style={{
                    width: '100%',
                    padding: '8px 12px',
                    borderRadius: '6px',
                    border: '1px solid #cbd5e1',
                    fontSize: '13px',
                  }}
                />
              </div>

              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '10px' }}>
                <button
                  type="button"
                  onClick={() => setShowRateLimitModal(false)}
                  style={{
                    padding: '8px 16px',
                    borderRadius: '6px',
                    background: '#f1f5f9',
                    border: '1px solid #cbd5e1',
                    color: '#475569',
                    fontSize: '13px',
                    fontWeight: 600,
                    cursor: 'pointer',
                  }}
                >
                  {lang === 'vi' ? 'Hủy' : 'Cancel'}
                </button>
                <button
                  type="submit"
                  disabled={actionLoading}
                  style={{
                    padding: '8px 20px',
                    borderRadius: '6px',
                    background: '#dc2626',
                    border: 'none',
                    color: '#fff',
                    fontSize: '13px',
                    fontWeight: 700,
                    cursor: 'pointer',
                    display: 'flex',
                    alignItems: 'center',
                    gap: '8px',
                  }}
                >
                  <i className={`fa-solid ${actionLoading ? 'fa-spinner fa-spin' : 'fa-check'}`} />
                  <span>{actionLoading ? (lang === 'vi' ? 'Đang lưu...' : 'Saving...') : (lang === 'vi' ? 'Kích Hoạt Rate Limit' : 'Activate Policy')}</span>
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* 5. MODSECURITY / CORAZA SECRULE SYNTAX CHEATSHEET MODAL */}
      {showCheatsheetModal && (
        <div
          style={{
            position: 'fixed',
            inset: 0,
            background: 'rgba(15, 23, 42, 0.6)',
            backdropFilter: 'blur(4px)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            zIndex: 1000,
            padding: '20px',
          }}
          onClick={() => setShowCheatsheetModal(false)}
        >
          <div
            style={{
              background: '#ffffff',
              borderRadius: '12px',
              border: '1px solid #cbd5e1',
              width: '100%',
              maxWidth: '850px',
              maxHeight: '85vh',
              overflowY: 'auto',
              boxShadow: '0 25px 50px -12px rgba(0, 0, 0, 0.25)',
              display: 'flex',
              flexDirection: 'column',
            }}
            onClick={(e) => e.stopPropagation()}
          >
            {/* Modal Header */}
            <div
              style={{
                padding: '16px 20px',
                borderBottom: '1px solid #e2e8f0',
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                background: '#f8fafc',
                borderTopLeftRadius: '12px',
                borderTopRightRadius: '12px',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                <div
                  style={{
                    width: '34px',
                    height: '34px',
                    borderRadius: '8px',
                    background: '#e0e7ff',
                    color: '#4f46e5',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    fontSize: '16px',
                  }}
                >
                  <i className="fa-solid fa-book-open"></i>
                </div>
                <div>
                  <h3 style={{ margin: 0, fontSize: '15px', fontWeight: 800, color: '#0f172a' }}>
                    {lang === 'vi' ? 'Cẩm Nang Cú Pháp Coraza / ModSecurity SecRule' : 'ModSecurity & Coraza SecRule Syntax Reference'}
                  </h3>
                  <div style={{ fontSize: '11.5px', color: '#64748b' }}>
                    SecRule VARIABLES "@OPERATOR [ARGS]" "ACTIONS" (OWASP CRS Core Engine Standard)
                  </div>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setShowCheatsheetModal(false)}
                style={{ background: 'none', border: 'none', color: '#94a3b8', fontSize: '18px', cursor: 'pointer', padding: '4px' }}
              >
                <i className="fa-solid fa-xmark"></i>
              </button>
            </div>

            {/* Modal Subtabs */}
            <div style={{ display: 'flex', borderBottom: '1px solid #e2e8f0', padding: '0 20px', background: '#ffffff', gap: '8px' }}>
              {[
                { key: 'variables', label: lang === 'vi' ? '1. Biến (Variables)' : '1. Variables', icon: 'fa-cube' },
                { key: 'operators', label: lang === 'vi' ? '2. Toán Tử (Operators)' : '2. Operators', icon: 'fa-calculator' },
                { key: 'actions', label: lang === 'vi' ? '3. Hành Động (Actions)' : '3. Actions', icon: 'fa-bolt' },
                { key: 'phases', label: lang === 'vi' ? '4. Giai Đoạn (Phases)' : '4. Phases', icon: 'fa-layer-group' },
                { key: 'examples', label: lang === 'vi' ? '5. Ví Dụ Mẫu' : '5. Examples', icon: 'fa-code' },
              ].map((tab) => (
                <button
                  key={tab.key}
                  type="button"
                  onClick={() => setCheatsheetTab(tab.key)}
                  style={{
                    padding: '12px 14px',
                    border: 'none',
                    background: 'none',
                    borderBottom: cheatsheetTab === tab.key ? '2px solid #4f46e5' : '2px solid transparent',
                    color: cheatsheetTab === tab.key ? '#4f46e5' : '#64748b',
                    fontWeight: cheatsheetTab === tab.key ? 700 : 500,
                    fontSize: '12.5px',
                    cursor: 'pointer',
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '6px',
                  }}
                >
                  <i className={`fa-solid ${tab.icon}`} />
                  <span>{tab.label}</span>
                </button>
              ))}
            </div>

            {/* Modal Body */}
            <div style={{ padding: '20px', fontSize: '12.5px', color: '#334155', lineHeight: 1.6 }}>
              {cheatsheetTab === 'variables' && (
                <div>
                  <p style={{ margin: '0 0 12px', color: '#64748b' }}>
                    {lang === 'vi'
                      ? 'Biến (Variables) là thành phần xác định vùng dữ liệu gói tin HTTP mà Engine WAF sẽ trích xuất để kiểm tra.'
                      : 'Variables specify which parts of the incoming HTTP transaction are inspected.'}
                  </p>
                  <table style={{ width: '100%', borderCollapse: 'collapse', border: '1px solid #e2e8f0', borderRadius: '6px', overflow: 'hidden' }}>
                    <thead>
                      <tr style={{ background: '#f8fafc', borderBottom: '1px solid #cbd5e1', textAlign: 'left' }}>
                        <th style={{ padding: '8px 12px', width: '30%', fontWeight: 700 }}>{lang === 'vi' ? 'Tên Biến (Variable)' : 'Variable Name'}</th>
                        <th style={{ padding: '8px 12px', width: '70%', fontWeight: 700 }}>{lang === 'vi' ? 'Ý Nghĩa & Vùng Dữ Liệu' : 'Description & Target Buffer'}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {[
                        { name: 'ARGS', desc: lang === 'vi' ? 'Toàn bộ tham số trong Query String (GET) và Form Body (POST).' : 'All arguments in Query String (GET) and Form Body (POST).' },
                        { name: 'ARGS:param_name', desc: lang === 'vi' ? 'Chỉ định riêng một tham số cụ thể (VD: ARGS:username, ARGS:id).' : 'Target a specific argument (e.g. ARGS:username, ARGS:id).' },
                        { name: 'REQUEST_URI', desc: lang === 'vi' ? 'Đường dẫn URL hoàn chỉnh bao gồm cả query string (VD: /search?q=abc).' : 'Full Request URI including query string (e.g. /search?q=abc).' },
                        { name: 'REQUEST_HEADERS', desc: lang === 'vi' ? 'Tập hợp tất cả các trường HTTP Header trong request.' : 'All incoming HTTP request headers.' },
                        { name: 'REQUEST_HEADERS:User-Agent', desc: lang === 'vi' ? 'Chuỗi nhận diện trình duyệt hoặc công cụ client.' : 'User-Agent header identifying client browser or automation.' },
                        { name: 'REQUEST_COOKIES', desc: lang === 'vi' ? 'Tất cả Cookie của phiên làm việc.' : 'All request session cookies.' },
                        { name: 'REQUEST_BODY', desc: lang === 'vi' ? 'Nội dung thân gói tin (Payload JSON, XML, Form multipart).' : 'Raw request payload body (JSON, XML, Form multipart).' },
                        { name: 'REMOTE_ADDR', desc: lang === 'vi' ? 'Địa chỉ IP nguồn của client đang gửi request.' : 'Client remote IP address.' },
                      ].map((v, i) => (
                        <tr key={i} style={{ borderBottom: '1px solid #e2e8f0', background: i % 2 === 0 ? '#ffffff' : '#f8fafc' }}>
                          <td style={{ padding: '8px 12px', fontWeight: 700, fontFamily: 'monospace', color: '#2563eb' }}>{v.name}</td>
                          <td style={{ padding: '8px 12px' }}>{v.desc}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              {cheatsheetTab === 'operators' && (
                <div>
                  <p style={{ margin: '0 0 12px', color: '#64748b' }}>
                    {lang === 'vi'
                      ? 'Toán tử (Operators) bắt đầu bằng ký tự @, dùng để so khớp giá trị của biến với mẫu tấn công.'
                      : 'Operators start with @ and perform pattern matching against inspected variables.'}
                  </p>
                  <table style={{ width: '100%', borderCollapse: 'collapse', border: '1px solid #e2e8f0', borderRadius: '6px', overflow: 'hidden' }}>
                    <thead>
                      <tr style={{ background: '#f8fafc', borderBottom: '1px solid #cbd5e1', textAlign: 'left' }}>
                        <th style={{ padding: '8px 12px', width: '30%', fontWeight: 700 }}>{lang === 'vi' ? 'Toán Tử (Operator)' : 'Operator'}</th>
                        <th style={{ padding: '8px 12px', width: '70%', fontWeight: 700 }}>{lang === 'vi' ? 'Cách Hoạt Động & Ví Dụ' : 'Behavior & Example'}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {[
                        { op: '@rx pattern', desc: lang === 'vi' ? 'So khớp biểu thức chính quy (PCRE Regex). Ví dụ: @rx (?i)union\\s+select' : 'PCRE Regular Expression match. e.g. @rx (?i)union\\s+select' },
                        { op: '@pm phrase1 phrase2', desc: lang === 'vi' ? 'So khớp tập cụm từ (Parallel Match / Aho-Corasick) cực nhanh.' : 'Parallel matching of keyword phrases (Aho-Corasick algorithm).' },
                        { op: '@beginsWith /prefix', desc: lang === 'vi' ? 'Kiểm tra chuỗi có bắt đầu bằng tiền tố chỉ định (VD: @beginsWith /admin).' : 'Checks if string starts with prefix (e.g. @beginsWith /admin).' },
                        { op: '@contains string', desc: lang === 'vi' ? 'Kiểm tra chuỗi có chứa chuỗi con hay không (VD: @contains <script>).' : 'Sub-string containment check (e.g. @contains <script>).' },
                        { op: '@ipMatch CIDR', desc: lang === 'vi' ? 'So khớp dải địa chỉ IP (VD: @ipMatch 192.168.1.0/24).' : 'IP / CIDR address matching (e.g. @ipMatch 192.168.1.0/24).' },
                        { op: '@eq number', desc: lang === 'vi' ? 'So sánh số học bằng (Equal). Thường dùng: &REQUEST_HEADERS:X-Key @eq 0.' : 'Numerical equality test. e.g. &REQUEST_HEADERS:X-Key @eq 0.' },
                      ].map((o, i) => (
                        <tr key={i} style={{ borderBottom: '1px solid #e2e8f0', background: i % 2 === 0 ? '#ffffff' : '#f8fafc' }}>
                          <td style={{ padding: '8px 12px', fontWeight: 700, fontFamily: 'monospace', color: '#7c3aed' }}>{o.op}</td>
                          <td style={{ padding: '8px 12px' }}>{o.desc}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              {cheatsheetTab === 'actions' && (
                <div>
                  <p style={{ margin: '0 0 12px', color: '#64748b' }}>
                    {lang === 'vi'
                      ? 'Hành động (Actions) định đoạt cách WAF phản ứng khi quy tắc được kích hoạt (Chặn, Ghi log, Chuyển tiếp).'
                      : 'Actions define what WAF does when a rule matches (Block, Log, Pass, Transform).'}
                  </p>
                  <table style={{ width: '100%', borderCollapse: 'collapse', border: '1px solid #e2e8f0', borderRadius: '6px', overflow: 'hidden' }}>
                    <thead>
                      <tr style={{ background: '#f8fafc', borderBottom: '1px solid #cbd5e1', textAlign: 'left' }}>
                        <th style={{ padding: '8px 12px', width: '35%', fontWeight: 700 }}>{lang === 'vi' ? 'Hành Động (Action)' : 'Action'}</th>
                        <th style={{ padding: '8px 12px', width: '65%', fontWeight: 700 }}>{lang === 'vi' ? 'Ý Nghĩa Vận Hành' : 'Operational Behavior'}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {[
                        { act: 'deny, status:403', desc: lang === 'vi' ? 'Chặn đứng kết nối ngay lập tức và trả về mã lỗi HTTP 403 Forbidden.' : 'Terminates transaction immediately and returns HTTP 403 Forbidden.' },
                        { act: 'drop', desc: lang === 'vi' ? 'Đóng kết nối TCP âm thầm mà không gửi gói tin phản hồi (Silent Drop).' : 'Silently drops TCP connection without returning an HTTP response.' },
                        { act: 'pass', desc: lang === 'vi' ? 'Không chặn kết nối, chỉ thực hiện ghi log hoặc chuyển biến sang luật tiếp theo.' : 'Passes connection without blocking, allowing logging or chain.' },
                        { act: 'log, auditlog', desc: lang === 'vi' ? 'Ghi nhận sự kiện vào file audit.log và cơ sở dữ liệu SQLite attack_logs.' : 'Records event in audit.log and SQLite attack_logs database.' },
                        { act: "msg:'...'", desc: lang === 'vi' ? 'Thông điệp mô tả vụ việc hiển thị trên màn hình điều hành SOC.' : 'Descriptive log message rendered in SOC threat console.' },
                        { act: 'ctl:ruleRemoveTargetById=ID;VAR', desc: lang === 'vi' ? 'Ngoại lệ cấp độ Target-Specific triệt tiêu cảnh báo giả cho riêng tham số.' : 'Target-Specific suppression bypassing false positives on selected param.' },
                      ].map((a, i) => (
                        <tr key={i} style={{ borderBottom: '1px solid #e2e8f0', background: i % 2 === 0 ? '#ffffff' : '#f8fafc' }}>
                          <td style={{ padding: '8px 12px', fontWeight: 700, fontFamily: 'monospace', color: '#dc2626' }}>{a.act}</td>
                          <td style={{ padding: '8px 12px' }}>{a.desc}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              {cheatsheetTab === 'phases' && (
                <div>
                  <p style={{ margin: '0 0 12px', color: '#64748b' }}>
                    {lang === 'vi'
                      ? 'Vòng đời xử lý HTTP trong Coraza WAF được chia thành 5 giai đoạn (Phases):'
                      : 'Processing phases in Coraza WAF HTTP pipeline:'}
                  </p>
                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: '12px' }}>
                    <div style={{ background: '#f8fafc', border: '1px solid #e2e8f0', padding: '14px', borderRadius: '8px' }}>
                      <div style={{ fontSize: '13px', fontWeight: 800, color: '#2563eb', display: 'flex', alignItems: 'center', gap: '6px' }}>
                        <span style={{ background: '#dbeafe', padding: '2px 8px', borderRadius: '4px' }}>Phase 1</span>
                        <span>Request Headers</span>
                      </div>
                      <div style={{ fontSize: '12px', color: '#64748b', marginTop: '6px' }}>
                        {lang === 'vi'
                          ? 'Kiểm tra ngay khi HAProxy vừa nhận xong các trường HTTP Headers (URI, Host, User-Agent). Thích hợp cho Scanner Shield, IP Blocking và Geo-fencing.'
                          : 'Inspected as soon as HAProxy finishes reading request headers (URI, Host, User-Agent). Ideal for Scanner Shields, IP Blacklist, and Geo-fencing.'}
                      </div>
                    </div>

                    <div style={{ background: '#f8fafc', border: '1px solid #e2e8f0', padding: '14px', borderRadius: '8px' }}>
                      <div style={{ fontSize: '13px', fontWeight: 800, color: '#16a34a', display: 'flex', alignItems: 'center', gap: '6px' }}>
                        <span style={{ background: '#dcfce7', padding: '2px 8px', borderRadius: '4px' }}>Phase 2</span>
                        <span>Request Body</span>
                      </div>
                      <div style={{ fontSize: '12px', color: '#64748b', marginTop: '6px' }}>
                        {lang === 'vi'
                          ? 'Kiểm tra toàn bộ thân gói tin (Payload POST, JSON, Multipart). Phù hợp nhất cho SQL Injection, XSS, Webshell và RCE.'
                          : 'Inspects full request body (POST payload, JSON, Multipart). Primary engine for SQL Injection, XSS, Webshell, and RCE inspection.'}
                      </div>
                    </div>

                    <div style={{ background: '#f8fafc', border: '1px solid #e2e8f0', padding: '14px', borderRadius: '8px' }}>
                      <div style={{ fontSize: '13px', fontWeight: 800, color: '#d97706', display: 'flex', alignItems: 'center', gap: '6px' }}>
                        <span style={{ background: '#fef3c7', padding: '2px 8px', borderRadius: '4px' }}>Phase 3</span>
                        <span>Response Headers</span>
                      </div>
                      <div style={{ fontSize: '12px', color: '#64748b', marginTop: '6px' }}>
                        {lang === 'vi'
                          ? 'Kiểm tra các trường Header do backend phản hồi về (kiểm soát Content-Type, rò rỉ Server banner).'
                          : 'Inspects upstream response headers (Content-Type validation, server banner disclosure suppression).'}
                      </div>
                    </div>

                    <div style={{ background: '#f8fafc', border: '1px solid #e2e8f0', padding: '14px', borderRadius: '8px' }}>
                      <div style={{ fontSize: '13px', fontWeight: 800, color: '#7c3aed', display: 'flex', alignItems: 'center', gap: '6px' }}>
                        <span style={{ background: '#ede9fe', padding: '2px 8px', borderRadius: '4px' }}>Phase 4 & 5</span>
                        <span>Response Body & Logging</span>
                      </div>
                      <div style={{ fontSize: '12px', color: '#64748b', marginTop: '6px' }}>
                        {lang === 'vi'
                          ? 'Chống lộ lọt dữ liệu nhạy cảm (Data Loss Prevention - số thẻ tín dụng, API keys) và kết thúc phiên ghi log bất đồng bộ.'
                          : 'Data Loss Prevention (credit cards, leaked API keys) and asynchronous audit log serialization.'}
                      </div>
                    </div>
                  </div>
                </div>
              )}

              {cheatsheetTab === 'examples' && (
                <div>
                  <div style={{ marginBottom: '14px' }}>
                    <div style={{ fontWeight: 700, color: '#0f172a', marginBottom: '4px' }}>
                      {lang === 'vi' ? 'Ví dụ 1: Chặn SQL Injection sâu (Deep SQLi Detection)' : 'Example 1: Deep SQL Injection Detection'}
                    </div>
                    <pre style={{ background: '#0f172a', color: '#38bdf8', padding: '12px', borderRadius: '6px', overflowX: 'auto', margin: 0, fontSize: '12px', fontFamily: 'monospace' }}>
{`SecRule ARGS|REQUEST_URI "@rx (?i)(?:union\\s+select|select\\s+.*\\s+from)" \\
    "id:1001,phase:2,deny,status:403,log,auditlog,\\
     msg:'Custom Rule: SQL Injection UNION Pattern Detected',severity:'CRITICAL'"`}
                    </pre>
                  </div>

                  <div>
                    <div style={{ fontWeight: 700, color: '#0f172a', marginBottom: '4px' }}>
                      {lang === 'vi' ? 'Ví dụ 2: Ngoại lệ cho tham số trình soạn thảo (Fine-Grained Target-Specific)' : 'Example 2: Target-Specific Argument Exclusion'}
                    </div>
                    <pre style={{ background: '#0f172a', color: '#34d399', padding: '12px', borderRadius: '6px', overflowX: 'auto', margin: 0, fontSize: '12px', fontFamily: 'monospace' }}>
{`SecRule REQUEST_URI "@beginsWith /admin/posts/edit" \\
    "id:350001,phase:2,pass,nolog,\\
     msg:'Suppression for XSS Rule 941100 on editor_body',\\
     ctl:ruleRemoveTargetById=941100;ARGS:editor_body"`}
                    </pre>
                  </div>
                </div>
              )}
            </div>

            {/* Modal Footer */}
            <div
              style={{
                padding: '12px 20px',
                borderTop: '1px solid #e2e8f0',
                display: 'flex',
                justifyContent: 'flex-end',
                background: '#f8fafc',
                borderBottomLeftRadius: '12px',
                borderBottomRightRadius: '12px',
              }}
            >
              <button
                type="button"
                onClick={() => setShowCheatsheetModal(false)}
                style={{
                  padding: '7px 16px',
                  borderRadius: '6px',
                  border: '1px solid #cbd5e1',
                  background: '#ffffff',
                  color: '#475569',
                  fontSize: '12.5px',
                  fontWeight: 600,
                  cursor: 'pointer',
                }}
              >
                {lang === 'vi' ? 'Đóng Cẩm Nang' : 'Close Reference'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
