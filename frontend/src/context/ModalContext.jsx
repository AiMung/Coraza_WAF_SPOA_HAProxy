import React, { createContext, useContext, useState, useCallback, useRef } from 'react';

const ModalContext = createContext();

export function ModalProvider({ children }) {
  const [modalState, setModalState] = useState({
    isOpen: false,
    type: 'confirm', // 'confirm' or 'alert'
    variant: 'danger', // 'danger', 'warning', 'info', 'success'
    title: '',
    message: '',
    confirmText: 'Xác Nhận',
    cancelText: 'Hủy Bỏ',
    resolve: null,
  });

  const [toasts, setToasts] = useState([]);
  const toastIdRef = useRef(0);

  const confirm = useCallback(({
    title = 'Xác Nhận Hành Động',
    message = 'Bạn có chắc chắn muốn thực hiện thao tác này?',
    confirmText = 'Xác Nhận',
    cancelText = 'Hủy Bỏ',
    variant = 'danger'
  }) => {
    return new Promise((resolve) => {
      setModalState({
        isOpen: true,
        type: 'confirm',
        variant,
        title,
        message,
        confirmText,
        cancelText,
        resolve,
      });
    });
  }, []);

  const alert = useCallback(({
    title = 'Thông Báo',
    message = '',
    confirmText = 'Đồng Ý',
    variant = 'info'
  }) => {
    return new Promise((resolve) => {
      setModalState({
        isOpen: true,
        type: 'alert',
        variant,
        title,
        message,
        confirmText,
        cancelText: '',
        resolve,
      });
    });
  }, []);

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

  const getVariantStyles = (variant) => {
    switch (variant) {
      case 'danger':
        return {
          icon: 'fa-solid fa-triangle-exclamation',
          iconBg: 'rgba(239, 68, 68, 0.15)',
          iconColor: '#ef4444',
          btnBg: '#ef4444',
          btnHover: '#dc2626',
        };
      case 'warning':
        return {
          icon: 'fa-solid fa-circle-exclamation',
          iconBg: 'rgba(245, 158, 11, 0.15)',
          iconColor: '#f59e0b',
          btnBg: '#f59e0b',
          btnHover: '#d97706',
        };
      case 'success':
        return {
          icon: 'fa-solid fa-circle-check',
          iconBg: 'rgba(16, 185, 129, 0.15)',
          iconColor: '#10b981',
          btnBg: '#10b981',
          btnHover: '#059669',
        };
      case 'info':
      default:
        return {
          icon: 'fa-solid fa-circle-info',
          iconBg: 'rgba(2, 132, 199, 0.15)',
          iconColor: '#0284c7',
          btnBg: '#0284c7',
          btnHover: '#0369a1',
        };
    }
  };

  const currentStyles = getVariantStyles(modalState.variant);

  return (
    <ModalContext.Provider value={{ confirm, alert, showToast }}>
      {children}

      {/* Modern Glassmorphic Confirmation / Alert Dialog */}
      {modalState.isOpen && (
        <div
          style={{
            position: 'fixed',
            inset: 0,
            zIndex: 99999,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            backgroundColor: 'rgba(11, 15, 25, 0.75)',
            backdropFilter: 'blur(8px)',
            animation: 'fadeIn 0.18s ease-out',
            padding: '16px',
          }}
          onClick={() => handleClose(false)}
        >
          <div
            style={{
              width: '100%',
              maxWidth: '440px',
              backgroundColor: '#1e293b',
              color: '#f8fafc',
              borderRadius: '16px',
              border: '1px solid rgba(255, 255, 255, 0.1)',
              boxShadow: '0 25px 50px -12px rgba(0, 0, 0, 0.6), 0 0 0 1px rgba(255, 255, 255, 0.05)',
              padding: '24px',
              transform: 'scale(1)',
              animation: 'modalScaleIn 0.2s cubic-bezier(0.16, 1, 0.3, 1)',
            }}
            onClick={(e) => e.stopPropagation()}
          >
            <div style={{ display: 'flex', alignItems: 'flex-start', gap: '16px', marginBottom: '18px' }}>
              <div
                style={{
                  width: '46px',
                  height: '46px',
                  borderRadius: '12px',
                  backgroundColor: currentStyles.iconBg,
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  flexShrink: 0,
                }}
              >
                <i
                  className={currentStyles.icon}
                  style={{ color: currentStyles.iconColor, fontSize: '22px' }}
                ></i>
              </div>
              <div style={{ flex: 1 }}>
                <h3
                  style={{
                    margin: 0,
                    fontSize: '17px',
                    fontWeight: 700,
                    color: '#f8fafc',
                    letterSpacing: '-0.01em',
                  }}
                >
                  {modalState.title}
                </h3>
                <p
                  style={{
                    margin: '8px 0 0',
                    fontSize: '13.5px',
                    color: '#94a3b8',
                    lineHeight: '1.5',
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
                gap: '10px',
                marginTop: '24px',
              }}
            >
              {modalState.type === 'confirm' && (
                <button
                  type="button"
                  onClick={() => handleClose(false)}
                  style={{
                    padding: '9px 18px',
                    borderRadius: '8px',
                    border: '1px solid rgba(255, 255, 255, 0.12)',
                    backgroundColor: 'rgba(255, 255, 255, 0.05)',
                    color: '#cbd5e1',
                    fontSize: '13.5px',
                    fontWeight: 600,
                    cursor: 'pointer',
                    transition: 'all 0.15s ease',
                  }}
                  onMouseEnter={(e) => (e.target.style.backgroundColor = 'rgba(255, 255, 255, 0.1)')}
                  onMouseLeave={(e) => (e.target.style.backgroundColor = 'rgba(255, 255, 255, 0.05)')}
                >
                  {modalState.cancelText}
                </button>
              )}
              <button
                type="button"
                onClick={() => handleClose(true)}
                style={{
                  padding: '9px 20px',
                  borderRadius: '8px',
                  border: 'none',
                  backgroundColor: currentStyles.btnBg,
                  color: '#ffffff',
                  fontSize: '13.5px',
                  fontWeight: 700,
                  cursor: 'pointer',
                  boxShadow: `0 4px 12px ${currentStyles.iconBg}`,
                  transition: 'all 0.15s ease',
                }}
                onMouseEnter={(e) => (e.target.style.backgroundColor = currentStyles.btnHover)}
                onMouseLeave={(e) => (e.target.style.backgroundColor = currentStyles.btnBg)}
              >
                {modalState.confirmText}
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
            top: '20px',
            right: '20px',
            zIndex: 100000,
            display: 'flex',
            flexDirection: 'column',
            gap: '10px',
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
                  gap: '12px',
                  padding: '12px 18px',
                  borderRadius: '10px',
                  backgroundColor: '#0f172a',
                  color: '#f8fafc',
                  border: '1px solid rgba(255, 255, 255, 0.12)',
                  boxShadow: '0 10px 25px -5px rgba(0, 0, 0, 0.5)',
                  fontSize: '13px',
                  fontWeight: 600,
                  animation: 'toastSlideIn 0.25s ease-out',
                  minWidth: '280px',
                  maxWidth: '420px',
                }}
              >
                <i className={styles.icon} style={{ color: styles.iconColor, fontSize: '16px' }}></i>
                <span style={{ flex: 1 }}>{t.message}</span>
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
