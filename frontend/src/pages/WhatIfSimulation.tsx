import React, { useEffect, useState } from 'react';
import {
  Sliders,
  ShieldCheck,
  ArrowRight,
  CheckCircle2,
  Flame
} from 'lucide-react';
import { simulationService, vulnerabilityService } from '../services/api';
import type { SimulationResult, Vulnerability } from '../types';

interface WhatIfSimulationProps {
  initialVulnId?: number | null;
}

export const WhatIfSimulation: React.FC<WhatIfSimulationProps> = ({ initialVulnId }) => {
  const [controlType, setControlType] = useState<'patch_vulnerability' | 'disable_account' | 'remove_relationship' | 'enable_mfa' | 'segment_network'>('patch_vulnerability');
  const [vulnerabilities, setVulnerabilities] = useState<Vulnerability[]>([]);
  const [selectedVulnId, setSelectedVulnId] = useState<number | undefined>(initialVulnId || undefined);
  const [costLevel, setCostLevel] = useState<'Low' | 'Medium' | 'High'>('Medium');
  const [result, setResult] = useState<SimulationResult | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    loadOptions();
  }, []);

  const loadOptions = async () => {
    try {
      const vulns = await vulnerabilityService.getAll();
      setVulnerabilities(vulns);
      if (!selectedVulnId && vulns.length > 0) {
        setSelectedVulnId(vulns[0].id);
      }
    } catch (err) {
      console.error('Error loading simulation options:', err);
    }
  };

  const handleRunSimulation = async () => {
    setLoading(true);
    try {
      const data = await simulationService.runSimulation({
        control_type: controlType,
        target_vulnerability_id: selectedVulnId,
        estimated_cost: costLevel,
      });
      setResult(data);
    } catch (err) {
      console.error('Error running simulation:', err);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6 max-w-6xl mx-auto font-sans">
      <div className="p-6 bg-slate-900 border border-slate-800 rounded-2xl relative overflow-hidden">
        <div className="flex items-start space-x-4">
          <div className="p-3 bg-gradient-to-tr from-emerald-500 to-cyan-600 rounded-xl text-white shadow-lg shadow-emerald-500/20">
            <Sliders className="w-7 h-7" />
          </div>
          <div>
            <h2 className="text-lg font-extrabold text-white font-mono">What-If Defensive Security Simulation</h2>
            <p className="text-xs text-slate-400 mt-1 max-w-3xl leading-relaxed">
              Test defensive controls on a temporary graph instance before deployment. ThreatPath recalculates all attack paths to quantify exact risk reduction points and financial ROI efficiency.
            </p>
          </div>
        </div>
      </div>

      <div className="p-6 bg-slate-900/90 border border-slate-800 rounded-2xl space-y-6">
        <h3 className="text-xs font-bold text-slate-200 uppercase font-mono tracking-wider flex items-center gap-2">
          <ShieldCheck className="w-4 h-4 text-cyan-400" />
          Select Proposed Security Control
        </h3>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div>
            <label className="block text-xs font-mono text-slate-400 mb-1.5">Defensive Action</label>
            <select
              value={controlType}
              onChange={(e) => setControlType(e.target.value as any)}
              className="w-full px-3 py-2.5 bg-slate-950 border border-slate-800 rounded-xl text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
            >
              <option value="patch_vulnerability">Patch Vulnerability</option>
              <option value="enable_mfa">Enable Multi-Factor Authentication</option>
              <option value="segment_network">Network Segmentation Rule</option>
              <option value="remove_relationship">Remove Trust Relationship</option>
            </select>
          </div>

          <div>
            <label className="block text-xs font-mono text-slate-400 mb-1.5">Target Vulnerability / Asset</label>
            <select
              value={selectedVulnId || ''}
              onChange={(e) => setSelectedVulnId(Number(e.target.value))}
              className="w-full px-3 py-2.5 bg-slate-950 border border-slate-800 rounded-xl text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
            >
              {vulnerabilities.map((v) => (
                <option key={v.id} value={v.id}>
                  {v.cve} - {v.title.substring(0, 35)}...
                </option>
              ))}
            </select>
          </div>

          <div>
            <label className="block text-xs font-mono text-slate-400 mb-1.5">Estimated Implementation Cost</label>
            <select
              value={costLevel}
              onChange={(e) => setCostLevel(e.target.value as any)}
              className="w-full px-3 py-2.5 bg-slate-950 border border-slate-800 rounded-xl text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
            >
              <option value="Low">Low Cost ($)</option>
              <option value="Medium">Medium Cost ($$)</option>
              <option value="High">High Cost ($$$)</option>
            </select>
          </div>
        </div>

        <button
          onClick={handleRunSimulation}
          disabled={loading}
          className="w-full py-3 bg-gradient-to-r from-emerald-500 to-cyan-600 hover:from-emerald-400 hover:to-cyan-500 text-slate-950 font-bold text-xs rounded-xl shadow-lg shadow-emerald-500/20 transition-all flex items-center justify-center space-x-2"
        >
          {loading ? (
            <span>Recalculating Temporary Graph State...</span>
          ) : (
            <>
              <span>Execute What-If Graph Simulation</span>
              <ArrowRight className="w-4 h-4" />
            </>
          )}
        </button>
      </div>

      {result && (
        <div className="space-y-6">
          <div className="p-4 bg-emerald-500/10 border border-emerald-500/30 rounded-xl flex items-center justify-between">
            <div className="flex items-center space-x-3">
              <CheckCircle2 className="w-5 h-5 text-emerald-400" />
              <div>
                <h4 className="text-xs font-bold text-emerald-300 font-mono uppercase">{result.status_summary}</h4>
                <p className="text-xs text-slate-300 font-mono">Control Applied: {result.control_applied}</p>
              </div>
            </div>
            <div className="text-right font-mono">
              <span className="text-xs text-slate-400 block">Security Control ROI</span>
              <span className="text-lg font-extrabold text-emerald-400">{result.roi_score.toFixed(1)} / 100</span>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <div className="p-5 bg-slate-900 border border-red-500/30 rounded-2xl space-y-4">
              <div className="flex items-center justify-between border-b border-slate-800 pb-3">
                <span className="text-xs font-bold text-red-400 font-mono uppercase flex items-center gap-1.5">
                  <Flame className="w-4 h-4 text-red-500" />
                  BEFORE Defense Implementation
                </span>
                <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-red-500/20 text-red-400">Baseline</span>
              </div>

              <div className="space-y-3 font-mono text-xs">
                <div className="flex justify-between">
                  <span className="text-slate-400">Total Attack Paths:</span>
                  <span className="font-bold text-white">{result.before_metrics.total_attack_paths}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">High Risk Attack Paths:</span>
                  <span className="font-bold text-red-400">{result.before_metrics.high_risk_paths}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">Max Risk Score:</span>
                  <span className="font-bold text-red-400">{result.before_metrics.max_risk_score} / 100</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">Avg Risk Score:</span>
                  <span className="font-bold text-slate-200">{result.before_metrics.avg_risk_score.toFixed(1)}</span>
                </div>
              </div>
            </div>

            <div className="p-5 bg-slate-900 border border-emerald-500/30 rounded-2xl space-y-4">
              <div className="flex items-center justify-between border-b border-slate-800 pb-3">
                <span className="text-xs font-bold text-emerald-400 font-mono uppercase flex items-center gap-1.5">
                  <ShieldCheck className="w-4 h-4 text-emerald-400" />
                  AFTER Defense Implementation
                </span>
                <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-400">Simulated</span>
              </div>

              <div className="space-y-3 font-mono text-xs">
                <div className="flex justify-between">
                  <span className="text-slate-400">Total Attack Paths:</span>
                  <span className="font-bold text-emerald-400">{result.after_metrics.total_attack_paths}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">High Risk Attack Paths:</span>
                  <span className="font-bold text-emerald-400">{result.after_metrics.high_risk_paths}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">Max Risk Score:</span>
                  <span className="font-bold text-emerald-400">{result.after_metrics.max_risk_score} / 100</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">Avg Risk Score:</span>
                  <span className="font-bold text-emerald-300">{result.after_metrics.avg_risk_score.toFixed(1)}</span>
                </div>
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="p-4 bg-slate-900 border border-slate-800 rounded-xl font-mono text-center">
              <span className="text-[11px] text-slate-400 block uppercase">Risk Points Reduced</span>
              <span className="text-2xl font-extrabold text-cyan-400">-{result.risk_reduction_points} Points</span>
            </div>

            <div className="p-4 bg-slate-900 border border-slate-800 rounded-xl font-mono text-center">
              <span className="text-[11px] text-slate-400 block uppercase">Percentage Reduction</span>
              <span className="text-2xl font-extrabold text-emerald-400">-{result.risk_reduction_percentage.toFixed(1)}%</span>
            </div>

            <div className="p-4 bg-slate-900 border border-slate-800 rounded-xl font-mono text-center">
              <span className="text-[11px] text-slate-400 block uppercase">Implementation Cost</span>
              <span className="text-2xl font-extrabold text-amber-400">{result.estimated_cost}</span>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
