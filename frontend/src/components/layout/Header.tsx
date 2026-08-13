import React from 'react';
import { Search, Bell, Cpu, RefreshCw } from 'lucide-react';

interface HeaderProps {
  currentTab: string;
  onRefresh?: () => void;
}

export const Header: React.FC<HeaderProps> = ({ currentTab, onRefresh }) => {
  const getTabTitle = (tab: string) => {
    switch (tab) {
      case 'dashboard':
        return { title: 'Security Executive Dashboard', subtitle: 'Overview of enterprise attack surface, critical vulnerabilities, and posture' };
      case 'attack-graph':
        return { title: 'Attack Graph Visualizer', subtitle: 'Interactive NetworkX attack graph modeling asset reachability & lateral movement' };
      case 'risk-prioritization':
        return { title: 'ThreatPath Risk Prioritization', subtitle: 'Contextual risk analysis ranking vulnerabilities by attack path impact' };
      case 'what-if-simulation':
        return { title: 'What-If Security Simulation Engine', subtitle: 'Predictive ROI simulation comparing attack path risk before & after defense controls' };
      case 'attack-paths':
        return { title: 'Attack Path Inventory', subtitle: 'Enumerated attack vectors connecting entry points to high-value database targets' };
      case 'vulnerabilities':
        return { title: 'Vulnerability Management', subtitle: 'Filterable vulnerability repository mapped to affected assets & CVSS scores' };
      case 'assets':
        return { title: 'Enterprise Asset Inventory', subtitle: 'Categorized network assets, exposure factors, and asset criticality metrics' };
      case 'mitre-attack':
        return { title: 'MITRE ATT&CK Matrix Mapping', subtitle: 'Tactics and techniques correlated with active simulated attack paths' };
      case 'reports':
        return { title: 'Security Report Generator', subtitle: 'Exportable executive risk summaries and remediation recommendations' };
      case 'audit-logs':
        return { title: 'Security Audit Logs', subtitle: 'Full record of simulation runs, vulnerability status changes, and user actions' };
      default:
        return { title: 'ThreatPath Platform', subtitle: 'Graph-based Attack Path Analysis' };
    }
  };

  const info = getTabTitle(currentTab);

  return (
    <header className="h-16 bg-[#0F172A]/80 backdrop-blur border-b border-slate-800 px-6 flex items-center justify-between sticky top-0 z-20">
      <div>
        <h2 className="text-base font-bold text-slate-100 font-sans tracking-tight flex items-center gap-2">
          {info.title}
          <span className="inline-flex items-center gap-1 text-[10px] font-mono px-2 py-0.5 rounded-full bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
            <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse"></span>
            LIVE GRAPH ACTIVE
          </span>
        </h2>
        <p className="text-xs text-slate-400 font-normal">{info.subtitle}</p>
      </div>

      <div className="flex items-center space-x-3">
        <div className="relative">
          <Search className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" />
          <input
            type="text"
            placeholder="Search CVE, Asset, Path..."
            className="pl-8 pr-3 py-1.5 bg-slate-900 border border-slate-700/80 rounded-lg text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500 focus:ring-1 focus:ring-cyan-500 w-52 transition-all font-mono"
          />
        </div>

        {onRefresh && (
          <button
            onClick={onRefresh}
            className="p-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded-lg border border-slate-700 transition-colors flex items-center gap-1.5 text-xs px-2.5 font-medium"
            title="Recalculate Attack Graph"
          >
            <RefreshCw className="w-3.5 h-3.5 text-cyan-400" />
            <span>Recalculate</span>
          </button>
        )}

        <div className="flex items-center space-x-2 px-3 py-1.5 bg-slate-900 border border-slate-800 rounded-lg">
          <Cpu className="w-3.5 h-3.5 text-cyan-400" />
          <span className="text-[11px] font-mono text-slate-300">Engine: <span className="text-cyan-400 font-semibold">NetworkX</span></span>
        </div>

        <button className="relative p-2 text-slate-400 hover:text-slate-200 hover:bg-slate-800 rounded-lg border border-slate-800 transition-colors">
          <Bell className="w-4 h-4" />
          <span className="absolute top-1.5 right-1.5 w-2 h-2 bg-cyan-500 rounded-full ring-2 ring-slate-900"></span>
        </button>
      </div>
    </header>
  );
};
