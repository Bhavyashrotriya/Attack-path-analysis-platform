import React from 'react';
import {
  ShieldAlert,
  GitFork,
  Flame,
  Sliders,
  ArrowRight,
  Zap,
  ChevronRight
} from 'lucide-react';

interface LandingPageProps {
  onLaunch: () => void;
}

export const LandingPage: React.FC<LandingPageProps> = ({ onLaunch }) => {
  return (
    <div className="min-h-screen bg-[#0B0F19] text-slate-100 flex flex-col font-sans select-none overflow-x-hidden">
      <nav className="h-20 border-b border-slate-800/80 px-8 flex items-center justify-between max-w-7xl w-full mx-auto">
        <div className="flex items-center space-x-3">
          <div className="w-10 h-10 rounded-xl bg-gradient-to-tr from-cyan-500 to-indigo-600 flex items-center justify-center shadow-lg shadow-cyan-500/20">
            <ShieldAlert className="w-6 h-6 text-white" />
          </div>
          <div>
            <span className="font-bold text-xl text-white tracking-wider font-mono">THREAT<span className="text-cyan-400">PATH</span></span>
            <span className="text-[10px] block text-cyan-400 font-mono tracking-widest uppercase">Attack Path Engine</span>
          </div>
        </div>
        <div className="flex items-center space-x-4">
          <span className="text-xs text-slate-400 font-mono hidden md:inline-block">v1.0.0-PROD</span>
          <button
            onClick={onLaunch}
            className="px-5 py-2.5 bg-gradient-to-r from-cyan-500 to-indigo-600 hover:from-cyan-400 hover:to-indigo-500 text-white font-semibold text-xs rounded-xl shadow-lg shadow-cyan-500/25 transition-all flex items-center space-x-2 border border-cyan-400/30"
          >
            <span>Launch Platform</span>
            <ArrowRight className="w-4 h-4" />
          </button>
        </div>
      </nav>

      <div className="flex-1 flex flex-col justify-center max-w-6xl w-full mx-auto px-6 py-16 text-center relative">
        <div className="absolute -top-10 left-1/2 -translate-x-1/2 w-96 h-96 bg-cyan-500/10 blur-3xl rounded-full pointer-events-none"></div>

        <div className="inline-flex items-center space-x-2 px-3 py-1.5 rounded-full bg-slate-900 border border-slate-800 text-cyan-400 text-xs font-mono mb-6 mx-auto shadow-sm">
          <Zap className="w-3.5 h-3.5" />
          <span>Graph-Based Risk Prioritization & Defensive Security Analysis</span>
        </div>

        <h1 className="text-4xl sm:text-6xl font-extrabold text-white tracking-tight leading-tight max-w-4xl mx-auto">
          Don't Just Rank CVEs by CVSS.<br />
          <span className="bg-gradient-to-r from-cyan-400 via-indigo-300 to-purple-400 bg-clip-text text-transparent">
            Visualize Realistic Attack Paths.
          </span>
        </h1>

        <p className="mt-6 text-base sm:text-lg text-slate-400 max-w-2xl mx-auto leading-relaxed">
          ThreatPath models enterprise assets, vulnerabilities, and network trust relationships into a directed graph to answer the critical SOC question:
          <span className="text-slate-200 font-semibold italic block mt-1">"What should the security team fix FIRST, and WHY?"</span>
        </p>

        <div className="mt-10 flex flex-col sm:flex-row items-center justify-center gap-4">
          <button
            onClick={onLaunch}
            className="w-full sm:w-auto px-8 py-4 bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-sm rounded-xl shadow-xl shadow-cyan-500/20 transition-all flex items-center justify-center space-x-2"
          >
            <span>Explore Live Attack Graph Demo</span>
            <ChevronRight className="w-5 h-5" />
          </button>
        </div>

        <div className="mt-20 grid grid-cols-1 md:grid-cols-3 gap-6 text-left">
          <div className="p-6 bg-slate-900/60 border border-slate-800 rounded-2xl backdrop-blur relative overflow-hidden group hover:border-cyan-500/50 transition-all">
            <div className="w-12 h-12 rounded-xl bg-cyan-500/10 flex items-center justify-center text-cyan-400 mb-4 border border-cyan-500/20">
              <GitFork className="w-6 h-6" />
            </div>
            <h3 className="text-base font-bold text-white mb-2">NetworkX Attack Graph Engine</h3>
            <p className="text-xs text-slate-400 leading-relaxed">
              Uses BFS reachability, DFS traversal, and Dijkstra weighted shortest-path algorithms to model multi-stage attacker movement from entry points to critical databases.
            </p>
          </div>

          <div className="p-6 bg-slate-900/60 border border-slate-800 rounded-2xl backdrop-blur relative overflow-hidden group hover:border-amber-500/50 transition-all">
            <div className="w-12 h-12 rounded-xl bg-amber-500/10 flex items-center justify-center text-amber-400 mb-4 border border-amber-500/20">
              <Flame className="w-6 h-6" />
            </div>
            <h3 className="text-base font-bold text-white mb-2">Contextual Risk Model</h3>
            <p className="text-xs text-slate-400 leading-relaxed">
              Combines CVSS severity, exploitability, exposure factors, and downstream asset criticality to generate explainable 0–100 risk prioritization scores.
            </p>
          </div>

          <div className="p-6 bg-slate-900/60 border border-slate-800 rounded-2xl backdrop-blur relative overflow-hidden group hover:border-emerald-500/50 transition-all">
            <div className="w-12 h-12 rounded-xl bg-emerald-500/10 flex items-center justify-center text-emerald-400 mb-4 border border-emerald-500/20">
              <Sliders className="w-6 h-6" />
            </div>
            <h3 className="text-base font-bold text-white mb-2">What-If Security Simulation</h3>
            <p className="text-xs text-slate-400 leading-relaxed">
              Simulate defensive changes (patching, segmenting, MFA) on temporary graph states to calculate exact Risk Reduction points and Remediation ROI scores.
            </p>
          </div>
        </div>
      </div>

      <footer className="border-t border-slate-800/80 py-6 text-center text-xs text-slate-400 font-mono">
        ThreatPath Defensive Cybersecurity Platform • Graph-Based Risk Prioritization & Attack Surface Analysis
      </footer>
    </div>
  );
};
