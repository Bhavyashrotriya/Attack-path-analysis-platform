import React, { useEffect, useState } from 'react';
import {
  Flame,
  HelpCircle,
  Sliders,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Server,
  Database
} from 'lucide-react';
import { riskService } from '../services/api';
import type { RiskPriorityItem } from '../types';

interface RiskPrioritizationProps {
  onSimulate: (vulnId: number) => void;
}

export const RiskPrioritization: React.FC<RiskPrioritizationProps> = ({ onSimulate }) => {
  const [priorities, setPriorities] = useState<RiskPriorityItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [expandedId, setExpandedId] = useState<number | null>(null);

  useEffect(() => {
    loadPriorities();
  }, []);

  const loadPriorities = async () => {
    try {
      const data = await riskService.getPrioritizations();
      setPriorities(data);
      if (data.length > 0) {
        setExpandedId(data[0].vulnerability_id);
      }
    } catch (err) {
      console.error('Error loading risk priorities:', err);
    } finally {
      setLoading(false);
    }
  };

  const getRiskScoreColor = (score: number) => {
    if (score >= 80) return 'text-red-500 bg-red-500/10 border-red-500/30';
    if (score >= 60) return 'text-orange-400 bg-orange-500/10 border-orange-500/30';
    if (score >= 35) return 'text-amber-400 bg-amber-500/10 border-amber-500/30';
    return 'text-blue-400 bg-blue-500/10 border-blue-500/30';
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center h-96">
        <div className="flex flex-col items-center space-y-3">
          <div className="w-10 h-10 border-4 border-cyan-500 border-t-transparent rounded-full animate-spin"></div>
          <p className="text-xs font-mono text-cyan-400">Calculating Contextual ThreatPath Risk Scores...</p>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6 max-w-6xl mx-auto font-sans">
      <div className="p-6 bg-slate-900 border border-slate-800 rounded-2xl relative overflow-hidden">
        <div className="flex items-start space-x-4">
          <div className="p-3 bg-gradient-to-tr from-amber-500 to-red-600 rounded-xl text-white shadow-lg shadow-amber-500/20">
            <Flame className="w-7 h-7" />
          </div>
          <div>
            <h2 className="text-lg font-extrabold text-white font-mono flex items-center gap-2">
              Contextual Vulnerability Prioritization
            </h2>
            <p className="text-xs text-slate-400 mt-1 max-w-3xl leading-relaxed">
              Standard CVSS scoring ignores network topology. ThreatPath evaluates whether a vulnerability creates a viable attack path toward critical assets like customer databases or domain controllers.
            </p>
          </div>
        </div>
      </div>

      <div className="space-y-4">
        {priorities.map((item, index) => {
          const isExpanded = expandedId === item.vulnerability_id;

          return (
            <div
              key={item.vulnerability_id}
              className={`p-5 bg-slate-900/90 border ${
                isExpanded ? 'border-cyan-500/60 shadow-xl shadow-cyan-500/5' : 'border-slate-800'
              } rounded-2xl transition-all`}
            >
              <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
                <div className="flex items-start space-x-4">
                  <div className="w-10 h-10 rounded-xl bg-slate-800 border border-slate-700 flex items-center justify-center font-mono font-bold text-sm text-cyan-400 shrink-0">
                    #{index + 1}
                  </div>

                  <div className="space-y-1">
                    <div className="flex items-center space-x-3">
                      <span className="text-xs font-bold text-white font-mono">{item.cve}</span>
                      <span className="text-xs font-semibold text-slate-300">{item.title}</span>
                      <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700">
                        CVSS {item.cvss_score}
                      </span>
                    </div>

                    <div className="flex flex-wrap items-center gap-3 text-xs font-mono text-slate-400">
                      <span className="flex items-center gap-1">
                        <Server className="w-3.5 h-3.5 text-cyan-400" />
                        Asset: <strong className="text-slate-200">{item.asset_name}</strong>
                      </span>
                      <span>•</span>
                      <span className="flex items-center gap-1">
                        <Database className="w-3.5 h-3.5 text-purple-400" />
                        Downstream Critical Assets: <strong className="text-purple-300">{item.affected_critical_assets_count}</strong>
                      </span>
                      <span>•</span>
                      <span>Attack Paths: <strong className="text-cyan-300">{item.associated_attack_paths_count}</strong></span>
                    </div>
                  </div>
                </div>

                <div className="flex items-center space-x-4 shrink-0">
                  <div className={`px-4 py-2 rounded-xl border font-mono text-center ${getRiskScoreColor(item.threatpath_risk_score)}`}>
                    <div className="text-[10px] uppercase font-bold tracking-wider">ThreatPath Risk</div>
                    <div className="text-xl font-extrabold">{item.threatpath_risk_score}/100</div>
                  </div>

                  <button
                    onClick={() => onSimulate(item.vulnerability_id)}
                    className="px-4 py-2 bg-gradient-to-r from-cyan-500 to-indigo-600 hover:from-cyan-400 hover:to-indigo-500 text-white font-bold text-xs rounded-xl shadow-lg transition-all flex items-center space-x-1.5 border border-cyan-400/30"
                  >
                    <Sliders className="w-3.5 h-3.5" />
                    <span>Simulate Fix</span>
                  </button>

                  <button
                    onClick={() => setExpandedId(isExpanded ? null : item.vulnerability_id)}
                    className="p-2 text-slate-400 hover:text-white bg-slate-800 rounded-xl transition-colors"
                  >
                    {isExpanded ? <ChevronUp className="w-5 h-5" /> : <ChevronDown className="w-5 h-5" />}
                  </button>
                </div>
              </div>

              {isExpanded && (
                <div className="mt-5 pt-5 border-t border-slate-800 space-y-4">
                  <div className="p-3.5 bg-slate-950 border border-slate-800 rounded-xl">
                    <h4 className="text-xs font-bold text-cyan-400 uppercase font-mono mb-1 flex items-center gap-1.5">
                      <CheckCircle2 className="w-4 h-4 text-cyan-400" />
                      Recommended Remediation Action
                    </h4>
                    <p className="text-xs text-slate-300 font-mono">{item.remediation}</p>
                  </div>

                  <div className="p-4 bg-slate-950/80 border border-amber-500/20 rounded-xl">
                    <h4 className="text-xs font-bold text-amber-400 uppercase font-mono mb-3 flex items-center gap-1.5">
                      <HelpCircle className="w-4 h-4 text-amber-400" />
                      Why is this Vulnerability Prioritized High Risk?
                    </h4>

                    <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                      {item.why_high_risk.map((reason, rIdx) => (
                        <div key={rIdx} className="flex items-center space-x-2 text-xs font-mono text-slate-300">
                          <span className="w-1.5 h-1.5 rounded-full bg-amber-400 shrink-0"></span>
                          <span>{reason}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
};
