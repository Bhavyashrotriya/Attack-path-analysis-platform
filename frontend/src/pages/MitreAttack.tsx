import React, { useEffect, useState } from 'react';
import { Crosshair } from 'lucide-react';
import { mitreService } from '../services/api';
import type { MitreTechnique } from '../types';

export const MitreAttack: React.FC = () => {
  const [techniques, setTechniques] = useState<MitreTechnique[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    loadTechniques();
  }, []);

  const loadTechniques = async () => {
    try {
      const data = await mitreService.getAll();
      setTechniques(data);
    } catch (err) {
      console.error('Error loading MITRE techniques:', err);
    } finally {
      setLoading(false);
    }
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center h-96">
        <div className="flex flex-col items-center space-y-3">
          <div className="w-10 h-10 border-4 border-cyan-500 border-t-transparent rounded-full animate-spin"></div>
          <p className="text-xs font-mono text-cyan-400">Correlating MITRE ATT&CK Matrix...</p>
        </div>
      </div>
    );
  }

  const tacticsMap: Record<string, MitreTechnique[]> = {};
  techniques.forEach((tech) => {
    if (!tacticsMap[tech.tactic]) {
      tacticsMap[tech.tactic] = [];
    }
    tacticsMap[tech.tactic].push(tech);
  });

  return (
    <div className="space-y-6 max-w-6xl mx-auto font-sans">
      <div className="p-6 bg-slate-900 border border-slate-800 rounded-2xl flex items-center justify-between">
        <div className="flex items-center space-x-3">
          <div className="p-3 bg-indigo-500/10 rounded-xl text-indigo-400 border border-indigo-500/20">
            <Crosshair className="w-6 h-6" />
          </div>
          <div>
            <h2 className="text-lg font-bold text-white font-mono">MITRE ATT&CK Framework Mapping</h2>
            <p className="text-xs text-slate-400 mt-0.5">Tactics and techniques correlated with active simulated attack paths in ThreatPath.</p>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        {Object.entries(tacticsMap).map(([tactic, techList]) => (
          <div key={tactic} className="p-4 bg-slate-900 border border-slate-800 rounded-2xl space-y-3">
            <h3 className="text-xs font-bold text-cyan-400 uppercase font-mono border-b border-slate-800 pb-2">
              {tactic}
            </h3>

            <div className="space-y-2">
              {techList.map((t) => (
                <div key={t.id} className="p-3 bg-slate-950 border border-slate-800 rounded-xl space-y-1 hover:border-cyan-500/40 transition-colors">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-bold text-white font-mono">{t.technique_id}</span>
                    <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-indigo-500/20 text-indigo-300">
                      {t.name}
                    </span>
                  </div>
                  <p className="text-[11px] text-slate-400 font-mono line-clamp-2">{t.description}</p>
                </div>
              ))}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
};
