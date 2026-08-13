import React, { createContext, useContext, useState, useEffect } from 'react';
import type { User, UserRole } from '../types';
import { authService } from '../services/api';

interface AuthContextType {
  user: User | null;
  isAuthenticated: boolean;
  login: (username: string, role?: UserRole) => Promise<void>;
  logout: () => void;
}

const AuthContext = createContext<AuthContextType | undefined>(undefined);

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [user, setUser] = useState<User | null>(() => authService.getCurrentUser() || {
    id: 1,
    username: 'sec_analyst',
    email: 'analyst@threatpath.io',
    role: 'Security Analyst'
  });

  useEffect(() => {
    if (!localStorage.getItem('threatpath_token')) {
      const demoUser: User = {
        id: 1,
        username: 'sec_analyst',
        email: 'analyst@threatpath.io',
        role: 'Security Analyst'
      };
      localStorage.setItem('threatpath_user', JSON.stringify(demoUser));
    }
  }, []);

  const login = async (username: string, role: UserRole = 'Security Analyst') => {
    try {
      const data = await authService.login(username, role);
      setUser(data.user);
    } catch {
      const mockUser: User = {
        id: 1,
        username: username || 'sec_analyst',
        email: `${username || 'analyst'}@threatpath.io`,
        role: role
      };
      localStorage.setItem('threatpath_token', 'mock_jwt_token_demo_12345');
      localStorage.setItem('threatpath_user', JSON.stringify(mockUser));
      setUser(mockUser);
    }
  };

  const logout = () => {
    authService.logout();
    setUser(null);
  };

  return (
    <AuthContext.Provider value={{ user, isAuthenticated: !!user, login, logout }}>
      {children}
    </AuthContext.Provider>
  );
};

export const useAuth = () => {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
};
