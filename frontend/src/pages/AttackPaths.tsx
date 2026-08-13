import React, { useEffect, useState } from 'react';
import { GitFork, ArrowRight } from 'lucide-react';
import { attackPathService } from '../services/api';
import type { AttackPath } from '../types';

export const AttackPaths: React.FC = () => {
  const [paths, setPaths] = useState<AttackPath[]>([]);
  const [loading, setLoading] = useState(true);
  const [selectedPath, setSelectedPath] = useState<AttackPath | null>(null);

  useEffect(() => {
    loadPaths();
  }, []);

  const loadPaths = async () => {
    try {
      const data = await attackPathService.getAll();
      setPaths(data);
    } catch (err) {
      console.error('Error loading attack paths:', err);
    } finally {
      setLoading(false);
    }
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center h-96">
        <div className="flex flex-col items-center space-y-3">
          <div className="w-10 h-10 border-4 border-cyan-500 border-t-transparent rounded-full animate-spin"></div>
          <p className="text-xs font-mono text-cyan-400">Enumerating Graph Attack Paths...</p>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6 max-w-6xl mx-auto font-sans">
      <div className="p-6 bg-slate-900 border border-slate-800 rounded-2xl flex items-center justify-between">
        <div className="flex items-center space-x-3">
          <div className="p-3 bg-cyan-500/10 rounded-xl text-cyan-400 border border-cyan-500/20">
            <GitFork className="w-6 h-6" />
          </div>
          <div>
            <h2 className="text-lg font-bold text-white font-mono">Discovered Enterprise Attack Paths</h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Full list of multi-stage attack vectors enumerated by the NetworkX graph engine.
            </p>
          </div>
        </div>
        <span className="text-xs font-mono text-cyan-400 px-3 py-1 bg-cyan-500/10 rounded-lg border border-cyan-500/20">
          {paths.length} Enumerated Paths
        </span>
      </div>

      <div className="space-y-4">
        {paths.map((path) => (
          <div
            key={path.id}
            className="p-5 bg-slate-900/80 border border-slate-800 hover:border-cyan-500/40 rounded-2xl transition-all cursor-pointer"
            onClick={() => setSelectedPath(path)}
          >
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
              <div className="space-y-2">
                <div className="flex items-center space-x-3">
                  <span className="text-xs font-bold text-cyan-400 font-mono">{path.path_identifier}</span>
                  <span className={`text-[10px] font-mono px-2 py-0.5 rounded font-bold ${
                    path.severity === 'Critical' ? 'bg-red-500/20 text-red-400 border border-red-500/30' : 'bg-amber-500/20 text-amber-300'
                  }`}>
                    {path.severity} Severity
                  </span>
                </div>

                <div className="flex items-center space-x-2 text-xs font-mono text-slate-200">
                  <span className="px-2 py-1 bg-slate-950 rounded border border-slate-800 text-slate-300 font-semibold">
                    {path.entry_point_name}
                  </span>
                  <ArrowRight className="w-4 h-4 text-cyan-400" />
                  <span className="px-2 py-1 bg-slate-950 rounded border border-slate-800 text-slate-300">
                    {path.path_nodes.length > 2 ? `${path.path_nodes.length - 2} intermediate hops` : 'Direct Hop'}
                  </span>
                  <ArrowRight className="w-4 h-4 text-cyan-400" />
                  <span className="px-2 py-1 bg-purple-950/80 rounded border border-purple-800 text-purple-300 font-bold">
                    {path.target_name}
                  </span>
                </div>

                <p className="text-xs text-slate-400 line-clamp-1">{path.explanation}</p>
              </div>

              <div className="text-right font-mono shrink-0">
                <div className="text-[10px] text-slate-400 uppercase">Path Risk Score</div>
                <div className={`text-xl font-extrabold ${path.risk_score >= 80 ? 'text-red-400' : 'text-amber-400'}`}>
                  {path.risk_score} / 100
                </div>
              </div>
            </div>

            {selectedPath?.id === path.id && (
              <div className="mt-4 pt-4 border-t border-slate-800 space-y-3">
                <h4 className="text-xs font-bold text-cyan-400 uppercase font-mono">Full Step-by-Step Node Execution Sequence</h4>
                <div className="space-y-2">
                  {path.path_nodes.map((node, stepIdx) => (
                    <div key={stepIdx} className="p-3 bg-slate-950 border border-slate-800 rounded-lg flex items-center justify-between text-xs font-mono">
                      <div className="flex items-center space-x-3">
                        <span className="w-6 h-6 rounded-full bg-slate-800 flex items-center justify-center text-cyan-400 font-bold text-[10px]">
                          {node.step_number}
                        </span>
                        <span className="font-bold text-white">{node.asset_name}</span>
                        <span className="text-slate-400">({node.asset_type})</span>
                      </div>
                      <span className="text-slate-300 text-[11px]">{node.action_description || 'Attacker hop'}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        ))}
      </div>
    </div>
  );
};
