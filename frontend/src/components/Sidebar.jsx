import React from 'react';
import { useLanguage } from '../i18n/LanguageContext';
import { useAuth } from '../context/AuthContext';
import { useModal } from '../context/ModalContext';

export default function Sidebar({ activeTab, setActiveTab, totalBlocked = 0 }) {
  const { t } = useLanguage();
  const { user, logout } = useAuth();
  const modal = useModal();

  const handleLogout = async () => {
    const ok = await modal.confirm({
      title: t('login_logout_title', 'Xác Nhận Đăng Xuất'),
      message: t('login_logout_confirm', 'Bạn có chắc chắn muốn kết thúc phiên làm việc quản trị?'),
      confirmText: t('btn_logout', 'Đăng Xuất'),
      cancelText: t('btn_cancel', 'Hủy Bỏ'),
      variant: 'warning',
    });
    if (ok) {
      logout();
    }
  };

  const navItems = [
    { id: 'overview', icon: 'fa-solid fa-house', label: t('nav_overview') },
    { id: 'website', icon: 'fa-solid fa-globe', label: t('nav_website') },
    { id: 'logs', icon: 'fa-solid fa-file-shield', label: t('nav_logs'), badge: totalBlocked },
    { id: 'ip-control', icon: 'fa-solid fa-user-shield', label: t('nav_ip_control') },
    { id: 'rules', icon: 'fa-solid fa-pen-ruler', label: t('nav_rules') },
    { id: 'bot', icon: 'fa-solid fa-robot', label: t('nav_bot') },
    { id: 'telegram', icon: 'fa-brands fa-telegram', label: t('nav_telegram') },
    { id: 'modules', icon: 'fa-solid fa-cubes', label: t('nav_modules') || 'Module Hub' },
    ...(user?.role === 'superadmin' || user?.role === 'secops'
      ? [{ id: 'terminal', icon: 'fa-solid fa-terminal', label: t('nav_terminal') || 'Web Terminal CLI' }]
      : []),
    { id: 'settings', icon: 'fa-solid fa-gear', label: t('nav_settings') },
  ];

  return (
    <aside className="aawaf-sidebar">
      <div className="sidebar-brand">
        <div className="brand-icon-wrapper">
          <i className="fa-solid fa-shield-halved"></i>
        </div>
        <div>
          <span className="brand-text">DLU WAF</span>
          <div className="brand-sub">Open-Source · Enterprise</div>
        </div>
      </div>

      <nav className="sidebar-nav">
        {navItems.map((item) => (
          <button
            key={item.id}
            className={`nav-link ${activeTab === item.id ? 'active' : ''}`}
            onClick={() => setActiveTab(item.id)}
          >
            <i className={item.icon}></i>
            <span>{item.label}</span>
            {item.badge > 0 && item.id === 'logs' ? (
              <span className="nav-badge-pill">{item.badge > 99 ? '99+' : item.badge}</span>
            ) : null}
          </button>
        ))}

        <button className="nav-link logout-link" onClick={handleLogout}>
          <i className="fa-solid fa-arrow-right-from-bracket"></i>
          <span>{t('nav_logout')}</span>
        </button>
      </nav>
    </aside>
  );
}
