import React, { createContext, useContext, useState, useEffect, useCallback } from 'react';
import { API_BASE } from '../api/client';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [token, setToken] = useState(() => {
    return localStorage.getItem('aawaf_token') || '';
  });
  const [user, setUser] = useState(() => {
    const saved = localStorage.getItem('aawaf_user');
    try {
      return saved ? JSON.parse(saved) : null;
    } catch {
      return null;
    }
  });
  const [loading, setLoading] = useState(true);

  // Check session validity on startup
  useEffect(() => {
    let isMounted = true;
    async function verifySession() {
      const storedToken = localStorage.getItem('aawaf_token');
      if (!storedToken) {
        if (isMounted) setLoading(false);
        return;
      }

      try {
        const res = await fetch(`${API_BASE}/auth/me`, {
          headers: {
            Authorization: `Bearer ${storedToken}`,
          },
        });
        if (res.ok) {
          const data = await res.json();
          if (isMounted && data.authenticated) {
            setUser(data.user);
            setToken(storedToken);
          }
        } else {
          // Token invalid or expired
          if (isMounted) {
            setToken('');
            setUser(null);
            localStorage.removeItem('aawaf_token');
            localStorage.removeItem('aawaf_user');
          }
        }
      } catch {
        // Network or server starting up - retain local credentials temporarily
      } finally {
        if (isMounted) setLoading(false);
      }
    }

    verifySession();
    return () => {
      isMounted = false;
    };
  }, []);

  const login = useCallback(async (username, password) => {
    const res = await fetch(`${API_BASE}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password }),
    });

    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || 'Đăng nhập không thành công');
    }

    if (data.token) {
      localStorage.setItem('aawaf_token', data.token);
      localStorage.setItem('aawaf_user', JSON.stringify(data.user || { username, role: 'Super Administrator' }));
      setToken(data.token);
      setUser(data.user || { username, role: 'Super Administrator' });
      return data;
    }
    throw new Error('Không nhận được mã xác thực phiên');
  }, []);

  const logout = useCallback(async () => {
    try {
      if (token) {
        await fetch(`${API_BASE}/auth/logout`, {
          method: 'POST',
          headers: { Authorization: `Bearer ${token}` },
        });
      }
    } catch {
      /* ignore error on logout */
    } finally {
      localStorage.removeItem('aawaf_token');
      localStorage.removeItem('aawaf_user');
      setToken('');
      setUser(null);
    }
  }, [token]);

  return (
    <AuthContext.Provider
      value={{
        token,
        user,
        isAuthenticated: Boolean(token),
        loading,
        login,
        logout,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return ctx;
}
