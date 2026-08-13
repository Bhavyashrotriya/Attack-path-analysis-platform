import React, { useState } from 'react';
import { FileText, Printer, CheckCircle2, Zap } from 'lucide-react';
import { reportService } from '../services/api';
import type { SecurityReport } from '../types';

export const ReportGenerator: React.FC = () => {
  const [report, setReport] = useState<SecurityReport | null>(null);
  const [loading, setLoading] = useState(false);

  const handleGenerateReport = async () => {
    setLoading(true);
    try {
      const data = await reportService.generateReport();
      setReport(data);
    } catch (err) {
      console.error('Error generating report:', err);
    } finally {
      setLoading(false);
    }
  };

  const handlePrint = () => {
    window.print();
  };

  return (
    <div className="space-y-6 max-w-5xl mx-auto font-sans">
      <div className="p-6 bg-slate-900 border border-slate-800 rounded-2xl flex flex-col sm:flex-row items-center justify-between gap-4">
        <div className="flex items-center space-x-3">
          <div className="p-3 bg-cyan-500/10 rounded-xl text-cyan-400 border border-cyan-500/20">
            <FileText className="w-6 h-6" />
          </div>
          <div>
            <h2 className="text-lg font-bold text-white font-mono">Executive Security Report Generator</h2>
            <p className="text-xs text-slate-400 mt-0.5">Generate formal risk posture reports suitable for CISO/SOC management presentation.</p>
          </div>
        </div>

        <button
          onClick={handleGenerateReport}
          disabled={loading}
          className="px-5 py-2.5 bg-gradient-to-r from-cyan-500 to-indigo-600 hover:from-cyan-400 hover:to-indigo-500 text-white font-bold text-xs rounded-xl shadow-lg transition-all flex items-center space-x-2 shrink-0 border border-cyan-400/30"
        >
          {loading ? <span>Generating Report...</span> : (
            <>
              <Zap className="w-4 h-4" />
              <span>Generate Executive Report</span>
            </>
          )}
        </button>
      </div>

      {report && (
        <div className="bg-slate-900 border border-slate-800 rounded-2xl p-8 space-y-6 shadow-2xl relative">
          <div className="flex items-center justify-between border-b border-slate-800 pb-4 print:hidden">
            <div className="flex items-center space-x-2 text-xs font-mono text-cyan-400">
              <CheckCircle2 className="w-4 h-4 text-emerald-400" />
              <span>Report Generated Successfully • {report.generated_at}</span>
            </div>
            <button
              onClick={handlePrint}
              className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-mono rounded-lg transition-colors flex items-center gap-1.5"
            >
              <Printer className="w-3.5 h-3.5" />
              <span>Print / Export PDF</span>
            </button>
          </div>

          <div className="space-y-6">
            <div className="border-b border-slate-800 pb-4">
              <h1 className="text-2xl font-bold text-white font-mono">THREATPATH EXECUTIVE SECURITY REPORT</h1>
              <p className="text-xs text-slate-400 font-mono mt-1">Attack Path Analysis & Contextual Risk Prioritization Summary</p>
            </div>

            <div className="space-y-2">
              <h3 className="text-xs font-bold text-cyan-400 uppercase font-mono">Executive Summary</h3>
              <p className="text-xs text-slate-300 font-mono leading-relaxed bg-slate-950 p-4 rounded-xl border border-slate-800">
                {report.executive_summary}
              </p>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 font-mono text-center">
              <div className="p-4 bg-slate-950 rounded-xl border border-slate-800">
                <span className="text-[10px] text-slate-400 uppercase">Assets Evaluated</span>
                <div className="text-xl font-bold text-white mt-1">{report.environment_overview.total_assets}</div>
              </div>
              <div className="p-4 bg-slate-950 rounded-xl border border-slate-800">
                <span className="text-[10px] text-slate-400 uppercase">Critical Databases</span>
                <div className="text-xl font-bold text-purple-400 mt-1">{report.environment_overview.critical_assets}</div>
              </div>
              <div className="p-4 bg-slate-950 rounded-xl border border-slate-800">
                <span className="text-[10px] text-slate-400 uppercase">Attack Paths Found</span>
                <div className="text-xl font-bold text-cyan-400 mt-1">{report.environment_overview.total_attack_paths}</div>
              </div>
              <div className="p-4 bg-slate-950 rounded-xl border border-slate-800">
                <span className="text-[10px] text-slate-400 uppercase">Overall Posture Score</span>
                <div className="text-xl font-bold text-amber-400 mt-1">{report.environment_overview.overall_posture_score} / 100</div>
              </div>
            </div>

            <div className="space-y-3">
              <h3 className="text-xs font-bold text-cyan-400 uppercase font-mono">Recommended Immediate Security Controls</h3>
              <div className="space-y-2">
                {report.recommended_actions.map((action, i) => (
                  <div key={i} className="p-3 bg-slate-950 rounded-lg border border-slate-800 text-xs font-mono text-slate-200 flex items-start space-x-2">
                    <span className="text-cyan-400 font-bold">{i + 1}.</span>
                    <span>{action}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
