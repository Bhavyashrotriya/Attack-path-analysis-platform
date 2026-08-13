import axios from 'axios';
import type {
  Asset,
  Vulnerability,
  Relationship,
  AttackPath,
  MitreTechnique,
  DashboardStats,
  RiskPriorityItem,
  SimulationRequest,
  SimulationResult,
  SecurityReport,
  AuditLog,
  User,
  UserRole
} from '../types';

const API_BASE_URL = '/api/v1';

const api = axios.create({
  baseURL: API_BASE_URL,
  headers: {
    'Content-Type': 'application/json',
  },
});

// Interceptor to attach JWT token to all outgoing requests
api.interceptors.request.use((config) => {
  const token = localStorage.getItem('threatpath_token');
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

// Response interceptor to catch 401 Unauthorized (expired/invalid JWT)
api.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response && error.response.status === 401) {
      console.warn('[ThreatPath Auth] 401 Unauthorized received. Clearing token and redirecting to login.');
      localStorage.removeItem('threatpath_token');
      localStorage.removeItem('threatpath_user');
    }
    return Promise.reject(error);
  }
);

export const authService = {
  login: async (username: string, role: UserRole = 'Security Analyst') => {
    const password = username === 'admin_user' ? 'DemoPassword123!' : 'password123';
    const response = await api.post<{ access_token: string; token_type: string; user: User }>('/auth/login', {
      username,
      password,
      role,
    });
    if (response.data.access_token) {
      localStorage.setItem('threatpath_token', response.data.access_token);
      localStorage.setItem('threatpath_user', JSON.stringify(response.data.user));
    }
    return response.data;
  },

  getCurrentUser: (): User | null => {
    const token = localStorage.getItem('threatpath_token');
    const userStr = localStorage.getItem('threatpath_user');
    if (token && userStr) {
      try {
        return JSON.parse(userStr);
      } catch {
        return null;
      }
    }
    return null;
  },

  logout: () => {
    localStorage.removeItem('threatpath_token');
    localStorage.removeItem('threatpath_user');
  },
};

export const dashboardService = {
  getStats: async (): Promise<DashboardStats> => {
    const response = await api.get<DashboardStats>('/dashboard/stats');
    return response.data;
  },
};

export const assetService = {
  getAll: async (): Promise<Asset[]> => {
    const response = await api.get<Asset[]>('/assets');
    return response.data;
  },
  getById: async (id: number): Promise<Asset> => {
    const response = await api.get<Asset>(`/assets/${id}`);
    return response.data;
  },
  create: async (data: Partial<Asset>): Promise<Asset> => {
    const response = await api.post<Asset>('/assets', data);
    return response.data;
  },
  update: async (id: number, data: Partial<Asset>): Promise<Asset> => {
    const response = await api.put<Asset>(`/assets/${id}`, data);
    return response.data;
  },
  delete: async (id: number): Promise<void> => {
    await api.delete(`/assets/${id}`);
  },
};

export const vulnerabilityService = {
  getAll: async (): Promise<Vulnerability[]> => {
    const response = await api.get<Vulnerability[]>('/vulnerabilities');
    return response.data;
  },
  getById: async (id: number): Promise<Vulnerability> => {
    const response = await api.get<Vulnerability>(`/vulnerabilities/${id}`);
    return response.data;
  },
  updateStatus: async (id: number, status: string): Promise<Vulnerability> => {
    const response = await api.put<Vulnerability>(`/vulnerabilities/${id}/status`, { status });
    return response.data;
  },
};

export const relationshipService = {
  getAll: async (): Promise<Relationship[]> => {
    const response = await api.get<Relationship[]>('/relationships');
    return response.data;
  },
};

export const attackPathService = {
  getAll: async (): Promise<AttackPath[]> => {
    const response = await api.get<AttackPath[]>('/attack-paths');
    return response.data;
  },
  getById: async (id: number): Promise<AttackPath> => {
    const response = await api.get<AttackPath>(`/attack-paths/${id}`);
    return response.data;
  },
  analyze: async (): Promise<{ message: string; paths_count: number }> => {
    const response = await api.post<{ message: string; paths_count: number }>('/attack-paths/analyze');
    return response.data;
  },
};

export const riskService = {
  getPrioritizations: async (): Promise<RiskPriorityItem[]> => {
    const response = await api.get<RiskPriorityItem[]>('/risk/prioritize');
    return response.data;
  },
  explainVulnerability: async (vulnId: number): Promise<{ why_high_risk: string[]; risk_score: number }> => {
    const response = await api.get<{ why_high_risk: string[]; risk_score: number }>(`/risk/explain/${vulnId}`);
    return response.data;
  },
};

export const simulationService = {
  runSimulation: async (request: SimulationRequest): Promise<SimulationResult> => {
    const response = await api.post<SimulationResult>('/simulation/run', request);
    return response.data;
  },
};

export const mitreService = {
  getAll: async (): Promise<MitreTechnique[]> => {
    const response = await api.get<MitreTechnique[]>('/mitre/techniques');
    return response.data;
  },
};

export const reportService = {
  generateReport: async (): Promise<SecurityReport> => {
    const response = await api.post<SecurityReport>('/reports/generate');
    return response.data;
  },
};

export const auditService = {
  getLogs: async (): Promise<AuditLog[]> => {
    const response = await api.get<AuditLog[]>('/audit-logs');
    return response.data;
  },
};

export default api;
