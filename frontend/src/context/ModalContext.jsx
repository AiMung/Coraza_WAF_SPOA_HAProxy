import React, { createContext, useContext, useState, useEffect, useCallback, useRef } from 'react';
import { useLanguage } from '../i18n/LanguageContext';

const ModalContext = createContext();

export function ModalProvider({ children }) {
  const { lang } = useLanguage();

  const [modalState, setModalState] = useState({
    isOpen: false,
    type: 'confirm', // 'confirm' or 'alert'
    variant: 'danger', // 'danger', 'warning', 'info', 'success'
    title: '',
    message: '',
    confirmText: '',
    cancelText: '',
    resolve: null,
  });

  const [toasts, setToasts] = useState([]);
  const toastIdRef = useRef(0);

  const confirm = useCallback(({
    title,
    message,
    confirmText,
    cancelText,
    variant = 'danger'
  }) => {
    return new Promise((resolve) => {
      setModalState({
        isOpen: true,
        type: 'confirm',
        variant,
        title: title || (lang === 'en' ? 'Confirm Action' : 'Xác Nhận Hành Động'),
        message: message || (lang === 'en' ? 'Are you sure you want to proceed with this operation?' : 'Bạn có chắc chắn muốn thực hiện thao tác này?'),
        confirmText: confirmText || (lang === 'en' ? 'Confirm' : 'Xác Nhận'),
        cancelText: cancelText || (lang === 'en' ? 'Cancel' : 'Hủy Bỏ'),
        resolve,
      });
    });
  }, [lang]);

  const alert = useCallback(({
    title,
    message = '',
    confirmText,
    variant = 'info'
  }) => {
    return new Promise((resolve) => {
      setModalState({
        isOpen: true,
        type: 'alert',
        variant,
        title: title || (lang === 'en' ? 'System Notification' : 'Thông Báo Hệ Thống'),
        message,
        confirmText: confirmText || (lang === 'en' ? 'OK' : 'Đồng Ý'),
        cancelText: '',
        resolve,
      });
    });
  }, [lang]);

  const showToast = useCallback((message, type = 'info', duration = 3500) => {
    const id = ++toastIdRef.current;
    setToasts((prev) => [...prev, { id, message, type }]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, duration);
  }, []);

  const handleClose = (result) => {
    if (modalState.resolve) {
      modalState.resolve(result);
    }
    setModalState((prev) => ({ ...prev, isOpen: false, resolve: null }));
  };

  useEffect(() => {
    const handleKeyDown = (e) => {
      if (e.key === 'Escape' && modalState.isOpen) {
        handleClose(false);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [modalState.isOpen]);

  const getVariantStyles = (variant) => {
    switch (variant) {
      case 'danger':
        return {
          icon: 'fa-solid fa-triangle-exclamation',
          iconBg: 'rgba(239, 68, 68, 0.16)',
          iconBorder: 'rgba(239, 68, 68, 0.35)',
          iconColor: '#f87171',
          accentBar: 'linear-gradient(90deg, #ef4444 0%, #f43f5e 100%)',
          btnBg: 'linear-gradient(135deg, #ef4444 0%, #dc2626 100%)',
          btnHover: 'linear-gradient(135deg, #dc2626 0%, #b91c1c 100%)',
          glow: 'rgba(239, 68, 68, 0.35)',
          btnIcon: 'fa-solid fa-trash-can',
        };
      case 'warning':
        return {
          icon: 'fa-solid fa-circle-exclamation',
          iconBg: 'rgba(245, 158, 11, 0.16)',
          iconBorder: 'rgba(245, 158, 11, 0.35)',
          iconColor: '#fbbf24',
          accentBar: 'linear-gradient(90deg, #f59e0b 0%, #fbbf24 100%)',
          btnBg: 'linear-gradient(135deg, #f59e0b 0%, #d97706 100%)',
          btnHover: 'linear-gradient(135deg, #d97706 0%, #b45309 100%)',
          glow: 'rgba(245, 158, 11, 0.35)',
          btnIcon: 'fa-solid fa-right-from-bracket',
        };
      case 'success':
        return {
          icon: 'fa-solid fa-circle-check',
          iconBg: 'rgba(16, 185, 129, 0.16)',
          iconBorder: 'rgba(16, 185, 129, 0.35)',
          iconColor: '#34d399',
          accentBar: 'linear-gradient(90deg, #10b981 0%, #34d399 100%)',
          btnBg: 'linear-gradient(135deg, #10b981 0%, #059669 100%)',
          btnHover: 'linear-gradient(135deg, #059669 0%, #047857 100%)',
          glow: 'rgba(16, 185, 129, 0.35)',
          btnIcon: 'fa-solid fa-check',
        };
      case 'info':
      default:
        return {
          icon: 'fa-solid fa-circle-info',
          iconBg: 'rgba(14, 165, 233, 0.16)',
          iconBorder: 'rgba(14, 165, 233, 0.35)',
          iconColor: '#38bdf8',
          accentBar: 'linear-gradient(90deg, #2563eb 0%, #60a5fa 100%)',
          btnBg: 'linear-gradient(135deg, #2563eb 0%, #1d4ed8 100%)',
          btnHover: 'linear-gradient(135deg, #1d4ed8 0%, #1e40af 100%)',
          glow: 'rgba(14, 165, 233, 0.35)',
          btnIcon: 'fa-solid fa-check',
        };
    }
  };

  const currentStyles = getVariantStyles(modalState.variant);

  return (
    <ModalContext.Provider value={{ confirm, alert, showAlert: alert, showConfirm: confirm, showToast }}>
      {children}

      {/* Modern Ultra-Polished Glassmorphic Confirmation / Alert Dialog */}
      {modalState.isOpen && (
        <div
          style={{
            position: 'fixed',
            inset: 0,
            zIndex: 2147483647,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            backgroundColor: 'rgba(7, 11, 20, 0.82)',
            backdropFilter: 'blur(12px)',
            WebkitBackdropFilter: 'blur(12px)',
            animation: 'fadeInModal 0.2s cubic-bezier(0.16, 1, 0.3, 1)',
            padding: '20px',
          }}
          onClick={() => handleClose(false)}
        >
          <div
            style={{
              position: 'relative',
              width: '100%',
              maxWidth: '470px',
              background: 'linear-gradient(145deg, #1e293b 0%, #0f172a 100%)',
              color: '#f8fafc',
              borderRadius: '18px',
              border: '1px solid rgba(255, 255, 255, 0.1)',
              boxShadow: `0 25px 60px -12px rgba(0, 0, 0, 0.8), 0 0 0 1px rgba(255, 255, 255, 0.06), 0 12px 32px -8px ${currentStyles.glow}`,
              padding: '28px 26px 24px',
              transform: 'scale(1)',
              overflow: 'hidden',
              animation: 'modalScaleIn 0.22s cubic-bezier(0.16, 1, 0.3, 1)',
            }}
            onClick={(e) => e.stopPropagation()}
          >
            {/* Top Glowing Accent Line */}
            <div
              style={{
                position: 'absolute',
                top: 0,
                left: 0,
                right: 0,
                height: '3.5px',
                background: currentStyles.accentBar,
                boxShadow: `0 2px 10px ${currentStyles.glow}`,
              }}
            />

            <div style={{ display: 'flex', alignItems: 'flex-start', gap: '18px', marginBottom: '22px' }}>
              <div
                style={{
                  width: '52px',
                  height: '52px',
                  borderRadius: '14px',
                  backgroundColor: currentStyles.iconBg,
                  border: `1px solid ${currentStyles.iconBorder}`,
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  flexShrink: 0,
                  boxShadow: `0 8px 20px -4px ${currentStyles.glow}`,
                }}
              >
                <i
                  className={currentStyles.icon}
                  style={{ color: currentStyles.iconColor, fontSize: '24px' }}
                ></i>
              </div>
              <div style={{ flex: 1 }}>
                <h3
                  style={{
                    margin: 0,
                    fontSize: '18px',
                    fontWeight: 700,
                    color: '#ffffff',
                    letterSpacing: '-0.02em',
                    lineHeight: 1.3,
                  }}
                >
                  {modalState.title}
                </h3>
                <p
                  style={{
                    margin: '10px 0 0',
                    fontSize: '14px',
                    color: '#94a3b8',
                    lineHeight: '1.6',
                  }}
                >
                  {modalState.message}
                </p>
              </div>
            </div>

            <div
              style={{
                display: 'flex',
                justifyContent: 'flex-end',
                alignItems: 'center',
                gap: '12px',
                marginTop: '26px',
                paddingTop: '16px',
                borderTop: '1px solid rgba(255, 255, 255, 0.08)',
              }}
            >
              {modalState.type === 'confirm' && (
                <button
                  type="button"
                  onClick={() => handleClose(false)}
                  style={{
                    padding: '10px 20px',
                    borderRadius: '10px',
                    border: '1px solid rgba(255, 255, 255, 0.14)',
                    backgroundColor: 'rgba(255, 255, 255, 0.05)',
                    color: '#cbd5e1',
                    fontSize: '13.5px',
                    fontWeight: 600,
                    cursor: 'pointer',
                    transition: 'all 0.18s ease',
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '8px',
                  }}
                  onMouseEnter={(e) => {
                    e.currentTarget.style.backgroundColor = 'rgba(255, 255, 255, 0.1)';
                    e.currentTarget.style.borderColor = 'rgba(255, 255, 255, 0.25)';
                    e.currentTarget.style.color = '#ffffff';
                  }}
                  onMouseLeave={(e) => {
                    e.currentTarget.style.backgroundColor = 'rgba(255, 255, 255, 0.05)';
                    e.currentTarget.style.borderColor = 'rgba(255, 255, 255, 0.14)';
                    e.currentTarget.style.color = '#cbd5e1';
                  }}
                >
                  <i className="fa-solid fa-xmark" style={{ fontSize: '13px', opacity: 0.8 }}></i>
                  <span>{modalState.cancelText}</span>
                </button>
              )}
              <button
                type="button"
                onClick={() => handleClose(true)}
                style={{
                  padding: '10px 22px',
                  borderRadius: '10px',
                  border: 'none',
                  background: currentStyles.btnBg,
                  color: '#ffffff',
                  fontSize: '13.5px',
                  fontWeight: 700,
                  cursor: 'pointer',
                  boxShadow: `0 4px 16px ${currentStyles.glow}`,
                  transition: 'all 0.18s ease',
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '8px',
                }}
                onMouseEnter={(e) => {
                  e.currentTarget.style.background = currentStyles.btnHover;
                  e.currentTarget.style.transform = 'translateY(-1px)';
                  e.currentTarget.style.boxShadow = `0 6px 20px ${currentStyles.glow}`;
                }}
                onMouseLeave={(e) => {
                  e.currentTarget.style.background = currentStyles.btnBg;
                  e.currentTarget.style.transform = 'translateY(0)';
                  e.currentTarget.style.boxShadow = `0 4px 16px ${currentStyles.glow}`;
                }}
              >
                <i className={modalState.type === 'confirm' ? currentStyles.btnIcon : 'fa-solid fa-check'} style={{ fontSize: '13px' }}></i>
                <span>{modalState.confirmText}</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Modern Slide-in Toast Container */}
      {toasts.length > 0 && (
        <div
          style={{
            position: 'fixed',
            top: '24px',
            right: '24px',
            zIndex: 100000,
            display: 'flex',
            flexDirection: 'column',
            gap: '12px',
            pointerEvents: 'none',
          }}
        >
          {toasts.map((t) => {
            const styles = getVariantStyles(t.type);
            return (
              <div
                key={t.id}
                style={{
                  pointerEvents: 'auto',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '14px',
                  padding: '14px 20px',
                  borderRadius: '12px',
                  background: 'linear-gradient(145deg, #1e293b 0%, #0f172a 100%)',
                  color: '#f8fafc',
                  border: '1px solid rgba(255, 255, 255, 0.12)',
                  borderLeft: `4px solid ${styles.iconColor}`,
                  boxShadow: '0 12px 30px -5px rgba(0, 0, 0, 0.65)',
                  fontSize: '13.5px',
                  fontWeight: 600,
                  animation: 'toastSlideIn 0.25s cubic-bezier(0.16, 1, 0.3, 1)',
                  minWidth: '290px',
                  maxWidth: '440px',
                }}
              >
                <i className={styles.icon} style={{ color: styles.iconColor, fontSize: '18px' }}></i>
                <span style={{ flex: 1, lineHeight: 1.4 }}>{t.message}</span>
              </div>
            );
          })}
        </div>
      )}
    </ModalContext.Provider>
  );
}

export function useModal() {
  const context = useContext(ModalContext);
  if (!context) {
    throw new Error('useModal must be used within a ModalProvider');
  }
  return context;
}
