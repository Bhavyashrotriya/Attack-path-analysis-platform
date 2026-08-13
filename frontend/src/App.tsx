import React, { useState } from 'react';
import { AuthProvider, useAuth } from './context/AuthContext';
import { Layout } from './components/layout/Layout';
import { LandingPage } from './pages/LandingPage';
import { Login } from './pages/Login';
import { Dashboard } from './pages/Dashboard';
import { AttackGraph } from './pages/AttackGraph';
import { RiskPrioritization } from './pages/RiskPrioritization';
import { WhatIfSimulation } from './pages/WhatIfSimulation';
import { AttackPaths } from './pages/AttackPaths';
import { Vulnerabilities } from './pages/Vulnerabilities';
import { AssetInventory } from './pages/AssetInventory';
import { MitreAttack } from './pages/MitreAttack';
import { ReportGenerator } from './pages/ReportGenerator';
import { AuditLogs } from './pages/AuditLogs';

const AppContent: React.FC = () => {
  const { isAuthenticated } = useAuth();
  const [viewState, setViewState] = useState<'landing' | 'login' | 'app'>('landing');
  const [currentTab, setCurrentTab] = useState('dashboard');
  const [simulationVulnId, setSimulationVulnId] = useState<number | null>(null);

  const handleLaunchPlatform = () => {
    if (isAuthenticated) {
      setViewState('app');
    } else {
      setViewState('login');
    }
  };

  const handleLoginSuccess = () => {
    setViewState('app');
  };

  const handleTriggerSimulateFix = (vulnId: number) => {
    setSimulationVulnId(vulnId);
    setCurrentTab('what-if-simulation');
  };

  if (viewState === 'landing') {
    return <LandingPage onLaunch={handleLaunchPlatform} />;
  }

  if (viewState === 'login' && !isAuthenticated) {
    return <Login onSuccess={handleLoginSuccess} />;
  }

  return (
    <Layout currentTab={currentTab} setCurrentTab={setCurrentTab}>
      {currentTab === 'dashboard' && <Dashboard onNavigate={setCurrentTab} />}
      {currentTab === 'attack-graph' && <AttackGraph />}
      {currentTab === 'risk-prioritization' && (
        <RiskPrioritization onSimulate={handleTriggerSimulateFix} />
      )}
      {currentTab === 'what-if-simulation' && (
        <WhatIfSimulation initialVulnId={simulationVulnId} />
      )}
      {currentTab === 'attack-paths' && <AttackPaths />}
      {currentTab === 'vulnerabilities' && <Vulnerabilities />}
      {currentTab === 'assets' && <AssetInventory />}
      {currentTab === 'mitre-attack' && <MitreAttack />}
      {currentTab === 'reports' && <ReportGenerator />}
      {currentTab === 'audit-logs' && <AuditLogs />}
    </Layout>
  );
};

export default function App() {
  return (
    <AuthProvider>
      <AppContent />
    </AuthProvider>
  );
}
