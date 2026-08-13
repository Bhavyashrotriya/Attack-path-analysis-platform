import React, { useEffect, useState } from 'react';
import {
  Server,
  ShieldAlert,
  GitFork,
  AlertOctagon,
  Flame,
  ChevronRight,
  Zap,
  Lock
} from 'lucide-react';
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
  CartesianGrid
} from 'recharts';
import { dashboardService } from '../services/api';
import type { DashboardStats } from '../types';

interface DashboardProps {
  onNavigate: (tab: string) => void;
}

export const Dashboard: React.FC<DashboardProps> = ({ onNavigate }) => {
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    loadStats();
  }, []);

  const loadStats = async () => {
    try {
      const data = await dashboardService.getStats();
      setStats(data);
    } catch (err) {
      console.error('Error loading stats:', err);
    } finally {
      setLoading(false);
    }
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center h-96">
        <div className="flex flex-col items-center space-y-3">
          <div className="w-10 h-10 border-4 border-cyan-500 border-t-transparent rounded-full animate-spin"></div>
          <p className="text-xs font-mono text-cyan-400">Loading ThreatPath Engine Metrics...</p>
        </div>
      </div>
    );
  }

  const severityData = stats?.vulnerabilities_by_severity
    ? Object.entries(stats.vulnerabilities_by_severity).map(([name, value]) => ({ name, value }))
    : [];

  const criticalityData = stats?.assets_by_criticality
    ? Object.entries(stats.assets_by_criticality).map(([name, value]) => ({ name, value }))
    : [];

  const riskPieData = stats?.risk_distribution
    ? Object.entries(stats.risk_distribution).map(([name, value]) => ({ name, value }))
    : [];

  const SEVERITY_COLORS: Record<string, string> = {
    Critical: '#ef4444',
    High: '#f97316',
    Medium: '#eab308',
    Low: '#3b82f6',
  };

  return (
    <div className="space-y-6">
      <div className="p-4 rounded-xl bg-gradient-to-r from-cyan-950/40 via-slate-900 to-indigo-950/40 border border-cyan-500/20 flex flex-col md:flex-row items-start md:items-center justify-between gap-4 shadow-lg">
        <div className="flex items-center space-x-3">
          <div className="p-2.5 bg-cyan-500/10 rounded-lg text-cyan-400 border border-cyan-500/20">
            <Zap className="w-5 h-5" />
          </div>
          <div>
            <h3 className="text-sm font-bold text-white font-mono">Defensive Risk Prioritization Active</h3>
            <p className="text-xs text-slate-400">
              Vulnerabilities are evaluated against downstream reachability to critical databases rather than CVSS alone.
            </p>
          </div>
        </div>
        <button
          onClick={() => onNavigate('risk-prioritization')}
          className="px-4 py-2 bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs rounded-lg transition-colors flex items-center space-x-1.5 shrink-0"
        >
          <span>View Priority Fixes</span>
          <ChevronRight className="w-4 h-4" />
        </button>
      </div>

      <div className="grid grid-cols-2 lg:grid-cols-6 gap-4">
        <div className="p-4 bg-slate-900/80 border border-slate-800 rounded-xl relative overflow-hidden">
          <div className="flex items-center justify-between">
            <span className="text-[11px] font-medium text-slate-400 uppercase font-mono">Total Assets</span>
            <Server className="w-4 h-4 text-slate-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-white font-mono">{stats?.total_assets || 0}</div>
          <span className="text-[10px] text-slate-500 font-mono">35 seeded targets</span>
        </div>

        <div className="p-4 bg-slate-900/80 border border-slate-800 rounded-xl relative overflow-hidden">
          <div className="flex items-center justify-between">
            <span className="text-[11px] font-medium text-slate-400 uppercase font-mono">Open Vulns</span>
            <ShieldAlert className="w-4 h-4 text-amber-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-white font-mono">{stats?.open_vulnerabilities || 0}</div>
          <span className="text-[10px] text-amber-400 font-mono">Active risk findings</span>
        </div>

        <div className="p-4 bg-slate-900/80 border border-slate-800 rounded-xl relative overflow-hidden">
          <div className="flex items-center justify-between">
            <span className="text-[11px] font-medium text-slate-400 uppercase font-mono">Critical Vulns</span>
            <AlertOctagon className="w-4 h-4 text-red-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-red-400 font-mono">{stats?.critical_vulnerabilities || 0}</div>
          <span className="text-[10px] text-red-400/80 font-mono">Immediate attention</span>
        </div>

        <div className="p-4 bg-slate-900/80 border border-slate-800 rounded-xl relative overflow-hidden">
          <div className="flex items-center justify-between">
            <span className="text-[11px] font-medium text-slate-400 uppercase font-mono">Critical Assets</span>
            <Lock className="w-4 h-4 text-purple-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-purple-300 font-mono">{stats?.critical_assets || 0}</div>
          <span className="text-[10px] text-purple-400 font-mono">High-value databases</span>
        </div>

        <div className="p-4 bg-slate-900/80 border border-slate-800 rounded-xl relative overflow-hidden">
          <div className="flex items-center justify-between">
            <span className="text-[11px] font-medium text-slate-400 uppercase font-mono">Attack Paths</span>
            <GitFork className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-cyan-400 font-mono">{stats?.total_attack_paths || 0}</div>
          <span className="text-[10px] text-cyan-400/80 font-mono">NetworkX Paths</span>
        </div>

        <div className="p-4 bg-slate-900/80 border border-slate-800 rounded-xl relative overflow-hidden border-l-4 border-l-red-500">
          <div className="flex items-center justify-between">
            <span className="text-[11px] font-medium text-slate-400 uppercase font-mono">High Risk Paths</span>
            <Flame className="w-4 h-4 text-red-500" />
          </div>
          <div className="mt-2 text-2xl font-bold text-red-500 font-mono">{stats?.high_risk_attack_paths || 0}</div>
          <span className="text-[10px] text-red-400 font-mono">Risk score ≥ 60</span>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="p-5 bg-slate-900/80 border border-slate-800 rounded-xl">
          <h3 className="text-xs font-bold text-slate-200 uppercase tracking-wider font-mono mb-4">
            Vulnerabilities by Severity
          </h3>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={severityData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1f293d" />
                <XAxis dataKey="name" stroke="#9ca3af" tick={{ fontSize: 11 }} />
                <YAxis stroke="#9ca3af" tick={{ fontSize: 11 }} />
                <Tooltip
                  contentStyle={{ backgroundColor: '#111827', borderColor: '#1f293d', borderRadius: '8px', fontSize: '12px' }}
                />
                <Bar dataKey="value" radius={[4, 4, 0, 0]}>
                  {severityData.map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={SEVERITY_COLORS[entry.name] || '#3b82f6'} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="p-5 bg-slate-900/80 border border-slate-800 rounded-xl">
          <h3 className="text-xs font-bold text-slate-200 uppercase tracking-wider font-mono mb-4">
            Attack Path Risk Levels
          </h3>
          <div className="h-64 flex items-center justify-center">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={riskPieData}
                  cx="50%"
                  cy="50%"
                  innerRadius={55}
                  outerRadius={80}
                  paddingAngle={4}
                  dataKey="value"
                >
                  {riskPieData.map((entry, index) => (
                    <Cell key={`pie-cell-${index}`} fill={SEVERITY_COLORS[entry.name] || '#6366f1'} />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{ backgroundColor: '#111827', borderColor: '#1f293d', borderRadius: '8px', fontSize: '12px' }}
                />
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className="flex justify-center gap-4 text-xs font-mono text-slate-400 mt-2">
            {riskPieData.map((d) => (
              <div key={d.name} className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: SEVERITY_COLORS[d.name] || '#6366f1' }}></span>
                <span>{d.name}: {d.value}</span>
              </div>
            ))}
          </div>
        </div>

        <div className="p-5 bg-slate-900/80 border border-slate-800 rounded-xl">
          <h3 className="text-xs font-bold text-slate-200 uppercase tracking-wider font-mono mb-4">
            Asset Inventory Criticality
          </h3>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={criticalityData} layout="vertical">
                <CartesianGrid strokeDasharray="3 3" stroke="#1f293d" />
                <XAxis type="number" stroke="#9ca3af" tick={{ fontSize: 11 }} />
                <YAxis type="category" dataKey="name" stroke="#9ca3af" tick={{ fontSize: 11 }} />
                <Tooltip
                  contentStyle={{ backgroundColor: '#111827', borderColor: '#1f293d', borderRadius: '8px', fontSize: '12px' }}
                />
                <Bar dataKey="value" fill="#06b6d4" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="p-5 bg-slate-900/80 border border-slate-800 rounded-xl">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-xs font-bold text-slate-200 uppercase tracking-wider font-mono flex items-center gap-2">
              <Flame className="w-4 h-4 text-amber-400" />
              Top Actionable Recommendations
            </h3>
            <button
              onClick={() => onNavigate('risk-prioritization')}
              className="text-xs text-cyan-400 hover:underline font-mono"
            >
              View All →
            </button>
          </div>

          <div className="space-y-3">
            {stats?.top_recommendations?.slice(0, 4).map((rec, i) => (
              <div
                key={rec.id || i}
                className="p-3 bg-slate-950 border border-slate-800 rounded-lg flex items-center justify-between hover:border-cyan-500/40 transition-colors cursor-pointer"
                onClick={() => onNavigate('risk-prioritization')}
              >
                <div className="space-y-1 max-w-[80%]">
                  <div className="flex items-center space-x-2">
                    <span className="text-xs font-bold text-white font-mono">{rec.cve}</span>
                    <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-cyan-500/10 text-cyan-300 border border-cyan-500/20">
                      {rec.asset_name}
                    </span>
                  </div>
                  <p className="text-xs text-slate-400 line-clamp-1">{rec.remediation}</p>
                </div>
                <div className="text-right font-mono">
                  <span className="text-xs font-extrabold text-red-400">Risk: {rec.threatpath_risk_score}</span>
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="p-5 bg-slate-900/80 border border-slate-800 rounded-xl">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-xs font-bold text-slate-200 uppercase tracking-wider font-mono flex items-center gap-2">
              <Server className="w-4 h-4 text-cyan-400" />
              Top Risky Assets
            </h3>
            <button
              onClick={() => onNavigate('assets')}
              className="text-xs text-cyan-400 hover:underline font-mono"
            >
              View Inventory →
            </button>
          </div>

          <div className="space-y-2">
            {stats?.top_risky_assets?.slice(0, 4).map((asset) => (
              <div
                key={asset.id}
                className="p-3 bg-slate-950 border border-slate-800 rounded-lg flex items-center justify-between"
              >
                <div className="flex items-center space-x-3">
                  <div className="w-8 h-8 rounded bg-slate-800 flex items-center justify-center text-xs font-mono font-bold text-cyan-400">
                    {asset.hostname.substring(0, 3)}
                  </div>
                  <div>
                    <h4 className="text-xs font-bold text-white font-mono">{asset.hostname}</h4>
                    <p className="text-[10px] text-slate-400">{asset.name}</p>
                  </div>
                </div>
                <div className="flex items-center space-x-4 font-mono text-xs">
                  <span className={`px-2 py-0.5 rounded text-[10px] ${
                    asset.criticality === 'Critical' ? 'bg-red-500/20 text-red-400' : 'bg-amber-500/20 text-amber-300'
                  }`}>
                    {asset.criticality}
                  </span>
                  <span className="text-slate-300">{asset.vulnerability_count} Vulns</span>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};
